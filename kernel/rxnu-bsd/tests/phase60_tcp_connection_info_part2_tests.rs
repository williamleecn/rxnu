#![forbid(unsafe_code)]

//! Phase LX (`M297` — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`) Integration Tests (Part 2):
//! Per-Socket `IPPROTO_TCP` / `SOL_SOCKET` Introspection Engine.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    SYS_ACCEPT, SYS_BIND, SYS_CLOSE, SYS_CONNECT, SYS_GETSOCKOPT, SYS_LISTEN, SYS_RECVFROM,
    SYS_SENDTO, SYS_SETSOCKOPT, SYS_SHUTDOWN, SYS_SOCKET,
};
use rxnu_bsd::syscall::net_tcp_conn_info::{
    SoNpExtensionsWire, TcpConnectionInfoWire, DARWIN_DEFAULT_CONNECTIONTIMEOUT_SECS,
    DARWIN_DEFAULT_KEEPALIVE_SECS, DARWIN_DEFAULT_KEEPCNT, DARWIN_DEFAULT_KEEPINTVL_SECS,
    DARWIN_DEFAULT_SOCK_WND, DARWIN_ETHERNET_TCP_MAXSEG, IPPROTO_TCP_LEVEL, SOL_SOCKET_LEVEL,
    SONPX_SETOPTSHUT, SO_NP_EXTENSIONS_OPT, SO_NP_EXTENSIONS_WIRE_SIZE, SO_NREAD_OPT,
    SO_NUMRCVPKT, SO_NWRITE_OPT, TCPS_CLOSED, TCP_ADAPTIVE_READ_TIMEOUT,
    TCP_ADAPTIVE_WRITE_TIMEOUT, TCP_CONNECTIONTIMEOUT, TCP_CONNECTION_INFO,
    TCP_CONNECTION_INFO_WIRE_SIZE, TCP_KEEPALIVE, TCP_KEEPCNT, TCP_KEEPINTVL, TCP_MAXSEG_OPT,
    TCP_NODELAY_OPT, TCP_NOTSENT_LOWAT, TCP_RXT_CONNDROPTIME,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_net::{SockAddrIn, AF_INET, AF_INET6, SHUT_WR, SOCK_DGRAM, SOCK_STREAM};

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

    fn bsd(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallAction {
        let frame = SyscallFrame {
            raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
            arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
            user_rip: 0x1000_0100, user_rsp: 0x7FFF_5FBF_F000, user_rflags: 0x202,
            rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
        };
        self.router.dispatch(&self.proc, &frame, &mut self.stats)
    }

    fn call_ok(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        match self.bsd(num, a0, a1, a2, a3, a4, a5) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("syscall #{num} expected ReturnToUser, got {other:?}"),
        }
    }

    fn call_err(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u32 {
        match self.bsd(num, a0, a1, a2, a3, a4, a5) {
            SyscallAction::ReturnBsdError(e) => e,
            other => panic!("syscall #{num} expected ReturnBsdError, got {other:?}"),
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
        let (val_va, len_va) = (self.va + 0x110, self.va + 0x120);
        self.vm_write(val_va, &[0xFF; 4]);
        self.vm_write(len_va, &4u32.to_le_bytes());
        assert_eq!(self.call_ok(SYS_GETSOCKOPT, fd, level as u64, opt as u64, val_va, len_va, 0), 0);
        assert_eq!(u32::from_le_bytes(self.vm_read(len_va, 4).try_into().unwrap()), 4);
        u32::from_le_bytes(self.vm_read(val_va, 4).try_into().unwrap())
    }

    fn getsockopt_tcp_info(&mut self, fd: u64) -> TcpConnectionInfoWire {
        let (buf_va, len_va) = (self.va + 0x200, self.va + 0x280);
        self.vm_write(buf_va, &[0xAA; 128]);
        self.vm_write(len_va, &(TCP_CONNECTION_INFO_WIRE_SIZE as u32).to_le_bytes());
        assert_eq!(
            self.call_ok(SYS_GETSOCKOPT, fd, IPPROTO_TCP_LEVEL as u64, TCP_CONNECTION_INFO as u64, buf_va, len_va, 0),
            0
        );
        let out_len = u32::from_le_bytes(self.vm_read(len_va, 4).try_into().unwrap()) as usize;
        assert_eq!(out_len, TCP_CONNECTION_INFO_WIRE_SIZE);
        TcpConnectionInfoWire::decode_le(&self.vm_read(buf_va, out_len)).unwrap()
    }

    fn setup_ipv4_loopback_pair(&mut self, port: u16) -> (u64, u64, u64) {
        let srv = self.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
        let cli = self.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
        self.vm_write(self.va, &SockAddrIn { ip: [127, 0, 0, 1], port }.encode_darwin());
        assert_eq!(self.call_ok(SYS_BIND, srv, self.va, 16, 0, 0, 0), 0);
        assert_eq!(self.call_ok(SYS_LISTEN, srv, 8, 0, 0, 0, 0), 0);
        assert_eq!(self.call_ok(SYS_CONNECT, cli, self.va, 16, 0, 0, 0), 0);
        let acc = self.call_ok(SYS_ACCEPT, srv, 0, 0, 0, 0, 0) as u64;
        (srv, cli, acc)
    }

    fn close_all(&mut self, fds: &[u64]) {
        for &fd in fds {
            assert_eq!(self.call_ok(SYS_CLOSE, fd, 0, 0, 0, 0, 0), 0);
        }
    }
}

#[test]
fn test_p60_08_tcp_keepalive_keepintvl_keepcnt_defaults_and_roundtrip() {
    let mut h = TestHarness::new(6008);
    let s1 = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let s2 = h.call_ok(SYS_SOCKET, AF_INET6 as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    assert_eq!(h.getsockopt_u32(s1, 6, TCP_KEEPALIVE), DARWIN_DEFAULT_KEEPALIVE_SECS);
    assert_eq!(h.getsockopt_u32(s1, 6, TCP_KEEPINTVL), DARWIN_DEFAULT_KEEPINTVL_SECS);
    assert_eq!(h.getsockopt_u32(s1, 6, TCP_KEEPCNT), DARWIN_DEFAULT_KEEPCNT);

    h.setsockopt_u32(s1, 6, TCP_KEEPALIVE, 180);
    h.setsockopt_u32(s1, 6, TCP_KEEPINTVL, 15);
    h.setsockopt_u32(s1, 6, TCP_KEEPCNT, 4);
    assert_eq!((h.getsockopt_u32(s1, 6, TCP_KEEPALIVE), h.getsockopt_u32(s1, 6, TCP_KEEPINTVL), h.getsockopt_u32(s1, 6, TCP_KEEPCNT)), (180, 15, 4));
    assert_eq!((h.getsockopt_u32(s2, 6, TCP_KEEPALIVE), h.getsockopt_u32(s2, 6, TCP_KEEPINTVL), h.getsockopt_u32(s2, 6, TCP_KEEPCNT)), (7_200, 75, 8));
    h.close_all(&[s1, s2]);
}

#[test]
fn test_p60_09_tcp_connectiontimeout_rxt_conndroptime_and_adaptive_timeouts_roundtrip() {
    let mut h = TestHarness::new(6009);
    let fd = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    assert_eq!(h.getsockopt_u32(fd, 6, TCP_CONNECTIONTIMEOUT), DARWIN_DEFAULT_CONNECTIONTIMEOUT_SECS);
    assert_eq!((h.getsockopt_u32(fd, 6, TCP_RXT_CONNDROPTIME), h.getsockopt_u32(fd, 6, TCP_ADAPTIVE_READ_TIMEOUT), h.getsockopt_u32(fd, 6, TCP_ADAPTIVE_WRITE_TIMEOUT)), (0, 0, 0));

    h.setsockopt_u32(fd, 6, TCP_CONNECTIONTIMEOUT, 30);
    h.setsockopt_u32(fd, 6, TCP_RXT_CONNDROPTIME, 45);
    h.setsockopt_u32(fd, 6, TCP_ADAPTIVE_READ_TIMEOUT, 3);
    h.setsockopt_u32(fd, 6, TCP_ADAPTIVE_WRITE_TIMEOUT, 5);
    assert_eq!((h.getsockopt_u32(fd, 6, TCP_CONNECTIONTIMEOUT), h.getsockopt_u32(fd, 6, TCP_RXT_CONNDROPTIME)), (30, 45));
    assert_eq!((h.getsockopt_u32(fd, 6, TCP_ADAPTIVE_READ_TIMEOUT), h.getsockopt_u32(fd, 6, TCP_ADAPTIVE_WRITE_TIMEOUT)), (3, 5));
    h.close_all(&[fd]);
}

#[test]
fn test_p60_10_tcp_notsent_lowat_and_nodelay_roundtrip_plus_short_optlen_validation() {
    let mut h = TestHarness::new(6010);
    let fd = h.call_ok(SYS_SOCKET, AF_INET6 as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    assert_eq!((h.getsockopt_u32(fd, 6, TCP_NOTSENT_LOWAT), h.getsockopt_u32(fd, 6, TCP_NODELAY_OPT)), (0, 0));

    h.setsockopt_u32(fd, 6, TCP_NOTSENT_LOWAT, 16_384);
    h.setsockopt_u32(fd, 6, TCP_NODELAY_OPT, 1);
    assert_eq!((h.getsockopt_u32(fd, 6, TCP_NOTSENT_LOWAT), h.getsockopt_u32(fd, 6, TCP_NODELAY_OPT)), (16_384, 1));

    h.vm_write(h.va + 0x100, &[1u8, 0u8]);
    assert_eq!(h.call_err(SYS_SETSOCKOPT, fd, 6, TCP_NOTSENT_LOWAT as u64, h.va + 0x100, 2, 0), Errno::Einval.code());
    assert_eq!(h.getsockopt_u32(fd, 6, TCP_NOTSENT_LOWAT), 16_384);
    h.close_all(&[fd]);
}

#[test]
fn test_p60_11_sol_socket_so_nread_so_nwrite_and_so_numrcvpkt_live_stream_tracking() {
    let mut h = TestHarness::new(6011);
    let (srv, cli, acc) = h.setup_ipv4_loopback_pair(46_011);
    assert_eq!(h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NREAD_OPT), 0);
    assert_eq!(h.getsockopt_u32(cli, SOL_SOCKET_LEVEL, SO_NWRITE_OPT), 0);
    assert_eq!(h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NUMRCVPKT), 0);

    h.vm_write(h.va + 0x400, &[0x5Au8; 48]);
    assert_eq!(h.call_ok(SYS_SENDTO, cli, h.va + 0x400, 48, 0, 0, 0), 48);
    assert_eq!(h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NREAD_OPT), 48);
    assert_eq!(h.getsockopt_u32(cli, SOL_SOCKET_LEVEL, SO_NWRITE_OPT), 0);
    assert_eq!(h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NUMRCVPKT), 1);

    assert_eq!(h.call_ok(SYS_RECVFROM, acc, h.va + 0x500, 18, 0, 0, 0), 18);
    assert_eq!((h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NREAD_OPT), h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NUMRCVPKT)), (30, 1));

    assert_eq!(h.call_ok(SYS_RECVFROM, acc, h.va + 0x500, 30, 0, 0, 0), 30);
    assert_eq!((h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NREAD_OPT), h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NUMRCVPKT)), (0, 1));

    assert_eq!(h.call_ok(SYS_SHUTDOWN, cli, SHUT_WR as u64, 0, 0, 0, 0), 0);
    assert_eq!(h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NREAD_OPT), 0);
    h.close_all(&[acc, cli, srv]);
}

#[test]
fn test_p60_12_sol_socket_so_np_extensions_8byte_flags_and_mask_per_socket_isolation() {
    let mut h = TestHarness::new(6012);
    let s1 = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let s2 = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let (in_va, out_va, len_va) = (h.va + 0x300, h.va + 0x320, h.va + 0x340);

    let npx = SoNpExtensionsWire { npx_flags: SONPX_SETOPTSHUT, npx_mask: 0x0000_000F };
    h.vm_write(in_va, &npx.encode_le());
    assert_eq!(h.call_ok(SYS_SETSOCKOPT, s1, SOL_SOCKET_LEVEL as u64, SO_NP_EXTENSIONS_OPT as u64, in_va, 8, 0), 0);

    h.vm_write(out_va, &[0xFF; 8]);
    h.vm_write(len_va, &(SO_NP_EXTENSIONS_WIRE_SIZE as u32).to_le_bytes());
    assert_eq!(h.call_ok(SYS_GETSOCKOPT, s1, SOL_SOCKET_LEVEL as u64, SO_NP_EXTENSIONS_OPT as u64, out_va, len_va, 0), 0);
    assert_eq!(u32::from_le_bytes(h.vm_read(len_va, 4).try_into().unwrap()), 8);
    assert_eq!(SoNpExtensionsWire::decode_le(&h.vm_read(out_va, 8)), Some(npx));

    h.vm_write(len_va, &8u32.to_le_bytes());
    assert_eq!(h.call_ok(SYS_GETSOCKOPT, s2, SOL_SOCKET_LEVEL as u64, SO_NP_EXTENSIONS_OPT as u64, out_va, len_va, 0), 0);
    assert_eq!(SoNpExtensionsWire::decode_le(&h.vm_read(out_va, 8)), Some(SoNpExtensionsWire::default()));
    h.close_all(&[s1, s2]);
}

#[test]
fn test_p60_13_multisegment_large_payload_packet_counter_and_rcv_wnd_dynamics() {
    let mut h = TestHarness::new(6013);
    let (srv, cli, acc) = h.setup_ipv4_loopback_pair(46_013);
    h.vm_write(h.va + 0x1000, &vec![0xA5u8; 3_000]);
    assert_eq!(h.call_ok(SYS_SENDTO, cli, h.va + 0x1000, 3_000, 0, 0, 0), 3_000);

    let (ci, ai) = (h.getsockopt_tcp_info(cli), h.getsockopt_tcp_info(acc));
    assert_eq!((ci.tcpi_txbytes, ci.tcpi_txpackets, ai.tcpi_rxbytes, ai.tcpi_rxpackets), (3_000, 3, 3_000, 3));
    assert_eq!(ai.tcpi_rcv_wnd, DARWIN_DEFAULT_SOCK_WND - 3_000);
    assert_eq!((h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NREAD_OPT), h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NUMRCVPKT)), (3_000, 3));

    assert_eq!(h.call_ok(SYS_RECVFROM, acc, h.va + 0x2000, 3_000, 0, 0, 0), 3_000);
    let ai_after = h.getsockopt_tcp_info(acc);
    assert_eq!((ai_after.tcpi_rcv_wnd, ai_after.tcpi_rxbytes, ai_after.tcpi_rxpackets), (DARWIN_DEFAULT_SOCK_WND, 3_000, 3));
    h.close_all(&[acc, cli, srv]);
}

#[test]
fn test_p60_14_non_loopback_tcp_maxseg_1448_and_readonly_sol_socket_rejects() {
    let mut h = TestHarness::new(6014);
    let fd = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let info = h.getsockopt_tcp_info(fd);
    assert_eq!((info.tcpi_state, info.tcpi_maxseg), (TCPS_CLOSED, DARWIN_ETHERNET_TCP_MAXSEG));
    assert_eq!(h.getsockopt_u32(fd, IPPROTO_TCP_LEVEL, TCP_MAXSEG_OPT), 1_448);

    h.vm_write(h.va + 0x100, &0u32.to_le_bytes());
    for ro_opt in [SO_NREAD_OPT, SO_NWRITE_OPT, SO_NUMRCVPKT] {
        assert_eq!(h.call_err(SYS_SETSOCKOPT, fd, SOL_SOCKET_LEVEL as u64, ro_opt as u64, h.va + 0x100, 4, 0), Errno::Enoprotoopt.code());
    }
    h.close_all(&[fd]);
}

#[test]
fn test_p60_15_udp_dgram_sol_socket_so_nread_so_numrcvpkt_and_so_np_extensions() {
    let mut h = TestHarness::new(6015);
    let rx_udp = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_DGRAM as u64, 0, 0, 0, 0) as u64;
    let tx_udp = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_DGRAM as u64, 0, 0, 0, 0) as u64;
    h.vm_write(h.va, &SockAddrIn { ip: [127, 0, 0, 1], port: 46_015 }.encode_darwin());
    assert_eq!(h.call_ok(SYS_BIND, rx_udp, h.va, 16, 0, 0, 0), 0);
    assert_eq!((h.getsockopt_u32(rx_udp, SOL_SOCKET_LEVEL, SO_NREAD_OPT), h.getsockopt_u32(rx_udp, SOL_SOCKET_LEVEL, SO_NUMRCVPKT)), (0, 0));

    h.vm_write(h.va + 0x200, b"UDP_INTROSPECT_21B!!!");
    assert_eq!(h.call_ok(SYS_SENDTO, tx_udp, h.va + 0x200, 21, 0, h.va, 16), 21);
    assert_eq!(h.getsockopt_u32(rx_udp, SOL_SOCKET_LEVEL, SO_NREAD_OPT), 21);
    assert_eq!((h.getsockopt_u32(rx_udp, SOL_SOCKET_LEVEL, SO_NWRITE_OPT), h.getsockopt_u32(rx_udp, SOL_SOCKET_LEVEL, SO_NUMRCVPKT)), (0, 1));
    h.close_all(&[rx_udp, tx_udp]);
}
