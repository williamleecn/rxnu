#![forbid(unsafe_code)]

//! Wave 5 Track 8 Integration Tests (`xnu-12377.121.6` Darwin 25 `TCP_CONNECTION_INFO`).

use std::sync::Arc;
use std::thread;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_CLOSE, SYS_GETSOCKOPT, SYS_SETSOCKOPT, SYS_SOCKET};
use rxnu_bsd::syscall::net_tcp_conn_info::{
    read_socket_opt_meta, remove_socket_opt_meta, tcp_opt_shard_align, tcp_opt_shard_count,
    tcp_opt_shard_index, TcpConnectionInfoWire, IPPROTO_TCP_LEVEL, TCP_ADAPTIVE_READ_TIMEOUT,
    TCP_ADAPTIVE_WRITE_TIMEOUT, TCP_CONNECTIONTIMEOUT, TCP_CONNECTION_INFO,
    TCP_CONNECTION_INFO_WIRE_SIZE, TCP_ENABLE_ECN, TCP_FASTOPEN, TCP_KEEPALIVE, TCP_KEEPCNT,
    TCP_KEEPINTVL, TCP_NOTSENT_LOWAT, TCP_RXT_CONNDROPTIME, TCP_RXT_FINDROP, TCP_SENDMOREACKS,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_net::{AF_INET, SOCK_STREAM};

struct TestHarness {
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
    stats: SyscallStats,
}

impl TestHarness {
    fn new(pid: u32) -> Self {
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new(pid, 0, RamFs::new(false), false);
        let va = proc
            .task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(0, true, false, 0x1_0000, 0, VmProt::RW)
            .expect("map scratch user pages");
        Self { router, proc, va, stats: SyscallStats::default() }
    }

    fn call_ok(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        let frame = SyscallFrame {
            raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
            arg0_rdi: a0,
            arg1_rsi: a1,
            arg2_rdx: a2,
            arg3_r10: a3,
            arg4_r8: a4,
            arg5_r9: a5,
            user_rip: 0x1000_0100,
            user_rsp: 0x7FFF_5FBF_F000,
            user_rflags: 0x202,
            rbx: 0,
            rbp: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
        };
        match self.router.dispatch(&self.proc, &frame, &mut self.stats) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("syscall #{num} expected ReturnToUser, got {other:?}"),
        }
    }

    fn vm_write(&self, addr: u64, bytes: &[u8]) {
        self.proc.task.vm.lock().write_user_bytes(addr, bytes).unwrap();
    }

    fn vm_read(&self, addr: u64, len: usize) -> Vec<u8> {
        self.proc.task.vm.lock().read_user_bytes(addr, len).unwrap()
    }

    fn setsockopt_u32(&mut self, fd: u64, level: i32, opt: i32, val: u32) {
        let val_va = self.va + 0x100;
        self.vm_write(val_va, &val.to_le_bytes());
        assert_eq!(self.call_ok(SYS_SETSOCKOPT, fd, level as u64, opt as u64, val_va, 4, 0), 0);
    }

    fn getsockopt_u32(&mut self, fd: u64, level: i32, opt: i32) -> u32 {
        let (val_va, len_va) = (self.va + 0x120, self.va + 0x130);
        self.vm_write(val_va, &[0xFF; 4]);
        self.vm_write(len_va, &4u32.to_le_bytes());
        assert_eq!(
            self.call_ok(SYS_GETSOCKOPT, fd, level as u64, opt as u64, val_va, len_va, 0),
            0
        );
        assert_eq!(u32::from_le_bytes(self.vm_read(len_va, 4).try_into().unwrap()), 4);
        u32::from_le_bytes(self.vm_read(val_va, 4).try_into().unwrap())
    }

    fn getsockopt_tcp_info_raw(&mut self, fd: u64, requested_len: u32) -> Vec<u8> {
        let (buf_va, len_va) = (self.va + 0x200, self.va + 0x300);
        self.vm_write(buf_va, &[0xAA; 128]);
        self.vm_write(len_va, &requested_len.to_le_bytes());
        assert_eq!(
            self.call_ok(
                SYS_GETSOCKOPT,
                fd,
                IPPROTO_TCP_LEVEL as u64,
                TCP_CONNECTION_INFO as u64,
                buf_va,
                len_va,
                0
            ),
            0
        );
        let out_len = u32::from_le_bytes(self.vm_read(len_va, 4).try_into().unwrap()) as usize;
        self.vm_read(buf_va, out_len)
    }
}

#[test]
fn darwin25_tcp_conn_info_wire_layout_and_xnu_constants() {
    assert_eq!(TCP_CONNECTION_INFO_WIRE_SIZE, 112);
    assert_eq!(TCP_KEEPALIVE, 0x10);
    assert_eq!(TCP_CONNECTIONTIMEOUT, 0x20);
    assert_eq!(TCP_RXT_CONNDROPTIME, 0x80);
    assert_eq!(TCP_RXT_FINDROP, 0x100);
    assert_eq!(TCP_KEEPINTVL, 0x101);
    assert_eq!(TCP_KEEPCNT, 0x102);
    assert_eq!(TCP_SENDMOREACKS, 0x103);
    assert_eq!(TCP_ENABLE_ECN, 0x104);
    assert_eq!(TCP_FASTOPEN, 0x105);
    assert_eq!(TCP_CONNECTION_INFO, 0x106);
    assert_eq!(TCP_NOTSENT_LOWAT, 0x201);

    assert_eq!(tcp_opt_shard_count(), 16);
    assert_eq!(tcp_opt_shard_align(), 64);

    let mut seen = [false; 16];
    for key in 0..256usize {
        seen[tcp_opt_shard_index(key)] = true;
    }
    assert!(seen.iter().all(|&hit| hit), "SplitMix64 must populate all 16 shards");

    let sample = TcpConnectionInfoWire {
        tcpi_state: 4,
        tcpi_snd_wscale: 7,
        tcpi_rcv_wscale: 7,
        pad1: 0,
        tcpi_options: 0x07,
        tcpi_flags: 0x01,
        tcpi_rto: 200,
        tcpi_maxseg: 16_344,
        tcpi_txpackets: 11,
        tcpi_txbytes: 2_048,
        tcpi_rxpackets: 9,
        tcpi_rxbytes: 1_024,
        tcpi_txretransmitpackets: 3,
        ..Default::default()
    };
    let wire = sample.encode_le();
    assert_eq!(wire.len(), 112);
    assert_eq!(wire[0], 4);
    assert_eq!(wire[1], 7);
    assert_eq!(wire[2], 7);
    assert_eq!(u32::from_le_bytes(wire[12..16].try_into().unwrap()), 200);
    assert_eq!(u32::from_le_bytes(wire[16..20].try_into().unwrap()), 16_344);
    assert_eq!(u64::from_le_bytes(wire[56..64].try_into().unwrap()), 11);
    assert_eq!(u64::from_le_bytes(wire[64..72].try_into().unwrap()), 2_048);
    assert_eq!(u64::from_le_bytes(wire[80..88].try_into().unwrap()), 9);
    assert_eq!(u64::from_le_bytes(wire[88..96].try_into().unwrap()), 1_024);
    assert_eq!(u64::from_le_bytes(wire[104..112].try_into().unwrap()), 3);
    assert_eq!(TcpConnectionInfoWire::decode_le(&wire), Some(sample));
}

#[test]
fn darwin25_tcp_conn_info_prefix_truncation_and_clamping() {
    let mut h = TestHarness::new(5801);
    let fd = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;

    let full = h.getsockopt_tcp_info_raw(fd, TCP_CONNECTION_INFO_WIRE_SIZE as u32);
    assert_eq!(full.len(), TCP_CONNECTION_INFO_WIRE_SIZE);

    let clamped = h.getsockopt_tcp_info_raw(fd, 128);
    assert_eq!(clamped.len(), TCP_CONNECTION_INFO_WIRE_SIZE);
    assert_eq!(clamped, full);

    let prefix_104 = h.getsockopt_tcp_info_raw(fd, 104);
    assert_eq!(prefix_104.len(), 104);
    assert_eq!(prefix_104.as_slice(), &full[..104]);

    let prefix_56 = h.getsockopt_tcp_info_raw(fd, 56);
    assert_eq!(prefix_56.len(), 56);
    assert_eq!(prefix_56.as_slice(), &full[..56]);

    assert_eq!(h.call_ok(SYS_CLOSE, fd, 0, 0, 0, 0, 0), 0);
}

#[test]
fn darwin25_tcp_options_roundtrip_and_cleanup() {
    let mut h = TestHarness::new(5802);
    let fd = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;

    let cases: [(i32, u32); 12] = [
        (TCP_KEEPALIVE, 30),
        (TCP_CONNECTIONTIMEOUT, 15),
        (TCP_RXT_CONNDROPTIME, 45),
        (TCP_RXT_FINDROP, 1),
        (TCP_KEEPINTVL, 10),
        (TCP_KEEPCNT, 4),
        (TCP_SENDMOREACKS, 1),
        (TCP_ENABLE_ECN, 1),
        (TCP_FASTOPEN, 1),
        (TCP_NOTSENT_LOWAT, 16_384),
        (TCP_ADAPTIVE_READ_TIMEOUT, 3),
        (TCP_ADAPTIVE_WRITE_TIMEOUT, 5),
    ];

    for (opt, val) in cases {
        h.setsockopt_u32(fd, IPPROTO_TCP_LEVEL, opt, val);
    }
    for (opt, expected) in cases {
        assert_eq!(h.getsockopt_u32(fd, IPPROTO_TCP_LEVEL, opt), expected, "opt={opt:#x}");
    }

    let sid = h.proc.fds.lock().get_socket_id(fd as i32).unwrap();
    assert!(read_socket_opt_meta(&h.proc.vfs.net_stack, sid).is_some());
    assert!(remove_socket_opt_meta(&h.proc.vfs.net_stack, sid).is_some());
    assert!(read_socket_opt_meta(&h.proc.vfs.net_stack, sid).is_none());

    assert_eq!(h.call_ok(SYS_CLOSE, fd, 0, 0, 0, 0, 0), 0);
}

#[test]
fn darwin25_tcp_conn_info_concurrent_multithreaded_sockopts() {
    let mut handles = Vec::new();
    for tid in 0..8u32 {
        handles.push(thread::spawn(move || {
            let mut h = TestHarness::new(5810 + tid);
            let mut fds = Vec::new();
            for _ in 0..4 {
                let fd = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
                fds.push(fd);
            }
            for round in 0..16u32 {
                for (idx, &fd) in fds.iter().enumerate() {
                    let keepalive = 10 + tid * 10 + idx as u32 + round;
                    h.setsockopt_u32(fd, IPPROTO_TCP_LEVEL, TCP_KEEPALIVE, keepalive);
                    h.setsockopt_u32(fd, IPPROTO_TCP_LEVEL, TCP_SENDMOREACKS, round & 1);
                    h.setsockopt_u32(fd, IPPROTO_TCP_LEVEL, TCP_ENABLE_ECN, 1);
                    h.setsockopt_u32(fd, IPPROTO_TCP_LEVEL, TCP_FASTOPEN, (idx as u32) & 1);

                    assert_eq!(h.getsockopt_u32(fd, IPPROTO_TCP_LEVEL, TCP_KEEPALIVE), keepalive);
                    assert_eq!(h.getsockopt_u32(fd, IPPROTO_TCP_LEVEL, TCP_ENABLE_ECN), 1);

                    let info = h.getsockopt_tcp_info_raw(fd, TCP_CONNECTION_INFO_WIRE_SIZE as u32);
                    assert_eq!(info.len(), TCP_CONNECTION_INFO_WIRE_SIZE);
                }
            }
            for fd in fds {
                let sid = h.proc.fds.lock().get_socket_id(fd as i32).unwrap();
                let _ = remove_socket_opt_meta(&h.proc.vfs.net_stack, sid);
                assert_eq!(h.call_ok(SYS_CLOSE, fd, 0, 0, 0, 0, 0), 0);
            }
        }));
    }
    for handle in handles {
        handle.join().expect("worker thread panicked");
    }
}
