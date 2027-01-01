#![forbid(unsafe_code)]

//! Wave 4 Track 9 — `AF_UNIX` `SOL_LOCAL` peer-credential sockopts (`LOCAL_PEERCRED`,
//! `LOCAL_PEERPID`, `LOCAL_PEEREPID`, `LOCAL_PEERUUID`, `LOCAL_PEEREUUID`, `LOCAL_PEERTOKEN`)
//! and Darwin 25 `SOL_SOCKET` option round-trip tests.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_GETSOCKOPT, SYS_SETSOCKOPT, SYS_SOCKET, SYS_SOCKETPAIR};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_net::{
    LOCAL_PEERCRED, LOCAL_PEEREPID, LOCAL_PEEREUUID, LOCAL_PEERPID, LOCAL_PEERTOKEN,
    LOCAL_PEERUUID, SOCK_STREAM, SOL_LOCAL, SOL_SOCKET_DARWIN, SO_DELEGATED, SO_DELEGATED_UUID,
    SO_NECP_CLIENTUUID, SO_NET_SERVICE_TYPE, SO_NP_EXTENSIONS, SO_RANDOMPORT,
    SO_TIMESTAMP_MONOTONIC, SO_TRAFFIC_CLASS,
};

const AF_UNIX_DARWIN: u64 = 1;

struct Harness {
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
    stats: SyscallStats,
}

impl Harness {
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
        Self {
            router,
            proc,
            va,
            stats: SyscallStats::default(),
        }
    }

    fn bsd(
        &mut self,
        num: u32,
        a0: u64,
        a1: u64,
        a2: u64,
        a3: u64,
        a4: u64,
        a5: u64,
    ) -> SyscallAction {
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
        self.router.dispatch(&self.proc, &frame, &mut self.stats)
    }

    fn call_ok(
        &mut self,
        num: u32,
        a0: u64,
        a1: u64,
        a2: u64,
        a3: u64,
        a4: u64,
        a5: u64,
    ) -> i64 {
        match self.bsd(num, a0, a1, a2, a3, a4, a5) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("syscall #{num} expected ReturnToUser, got {other:?}"),
        }
    }

    fn call_err(
        &mut self,
        num: u32,
        a0: u64,
        a1: u64,
        a2: u64,
        a3: u64,
        a4: u64,
        a5: u64,
    ) -> u32 {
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

    fn setsockopt_bytes(&mut self, fd: u64, level: i32, opt: i32, data: &[u8]) {
        let val_va = self.va + 0x100;
        self.vm_write(val_va, data);
        assert_eq!(
            self.call_ok(
                SYS_SETSOCKOPT,
                fd,
                level as u64,
                opt as u64,
                val_va,
                data.len() as u64,
                0
            ),
            0
        );
    }

    fn getsockopt_bytes(&mut self, fd: u64, level: i32, opt: i32, cap: usize) -> Vec<u8> {
        let (val_va, len_va) = (self.va + 0x200, self.va + 0x300);
        self.vm_write(val_va, &vec![0xAA; cap]);
        self.vm_write(len_va, &(cap as u32).to_le_bytes());
        assert_eq!(
            self.call_ok(SYS_GETSOCKOPT, fd, level as u64, opt as u64, val_va, len_va, 0),
            0
        );
        let got_len = u32::from_le_bytes(self.vm_read(len_va, 4).try_into().unwrap()) as usize;
        self.vm_read(val_va, got_len)
    }

    fn socketpair_unix(&mut self) -> (u64, u64) {
        let sv_va = self.va + 0x40;
        self.vm_write(sv_va, &[0u8; 8]);
        assert_eq!(
            self.call_ok(SYS_SOCKETPAIR, AF_UNIX_DARWIN, SOCK_STREAM as u64, 0, sv_va, 0, 0),
            0
        );
        let raw = self.vm_read(sv_va, 8);
        let a = i32::from_le_bytes(raw[0..4].try_into().unwrap()) as u64;
        let b = i32::from_le_bytes(raw[4..8].try_into().unwrap()) as u64;
        (a, b)
    }
}

#[test]
fn test_wave4_sol_local_unconnected_unix_returns_enotconn_and_unknown_enoprotoopt() {
    let mut h = Harness::new(4101);
    let fd = h.call_ok(SYS_SOCKET, AF_UNIX_DARWIN, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let (val_va, len_va) = (h.va + 0x200, h.va + 0x300);
    h.vm_write(len_va, &76u32.to_le_bytes());

    for opt in [
        LOCAL_PEERCRED,
        LOCAL_PEERPID,
        LOCAL_PEEREPID,
        LOCAL_PEERUUID,
        LOCAL_PEEREUUID,
        LOCAL_PEERTOKEN,
    ] {
        let err = h.call_err(SYS_GETSOCKOPT, fd, SOL_LOCAL as u64, opt as u64, val_va, len_va, 0);
        assert_eq!(err, Errno::Enotconn as u32, "opt={opt} should return ENOTCONN");
    }
    let bad = h.call_err(SYS_GETSOCKOPT, fd, SOL_LOCAL as u64, 0x7F, val_va, len_va, 0);
    assert_eq!(bad, Errno::Enoprotoopt as u32);
}

#[test]
fn test_wave4_socketpair_local_peercred_pid_and_authentic_audit_token() {
    let mut h = Harness::new(4202);
    h.proc.euid.store(501, Ordering::Release);
    h.proc.egid.store(20, Ordering::Release);
    h.proc.task.update_audit_credentials(502, 501, 21, 20);
    h.proc.task.update_audit_session(501, 100_042);

    let (fd_a, _fd_b) = h.socketpair_unix();

    let xu = h.getsockopt_bytes(fd_a, SOL_LOCAL, LOCAL_PEERCRED, 76);
    assert_eq!(xu.len(), 76);
    assert_eq!(u32::from_le_bytes(xu[0..4].try_into().unwrap()), 0, "XUCRED_VERSION");
    assert_eq!(u32::from_le_bytes(xu[4..8].try_into().unwrap()), 501, "cr_uid");
    assert!(i16::from_le_bytes(xu[8..10].try_into().unwrap()) >= 1, "cr_ngroups");
    assert_eq!(u32::from_le_bytes(xu[12..16].try_into().unwrap()), 20, "cr_groups[0]");

    for opt in [LOCAL_PEERPID, LOCAL_PEEREPID] {
        let pid_b = h.getsockopt_bytes(fd_a, SOL_LOCAL, opt, 4);
        assert_eq!(i32::from_le_bytes(pid_b.try_into().unwrap()), 4202);
    }

    for opt in [LOCAL_PEERUUID, LOCAL_PEEREUUID] {
        let u = h.getsockopt_bytes(fd_a, SOL_LOCAL, opt, 16);
        assert_eq!(u.len(), 16);
    }

    let tok_b = h.getsockopt_bytes(fd_a, SOL_LOCAL, LOCAL_PEERTOKEN, 32);
    assert_eq!(tok_b.len(), 32);
    let expected = h.proc.task.current_audit_token().vals;
    for (i, exp_w) in expected.iter().enumerate() {
        let got_w = u32::from_le_bytes(tok_b[i * 4..i * 4 + 4].try_into().unwrap());
        assert_eq!(got_w, *exp_w, "audit_token word[{i}] mismatch");
    }
    assert_eq!(expected[0], 501, "auid");
    assert_eq!(expected[1], 501, "euid");
    assert_eq!(expected[2], 20, "egid");
    assert_eq!(expected[3], 502, "ruid");
    assert_eq!(expected[4], 21, "rgid");
    assert_eq!(expected[5], 4202, "pid");
    assert_eq!(expected[6], 100_042, "asid");
}

#[test]
fn test_wave4_sol_socket_darwin25_roundtrip_on_unix_socket() {
    let mut h = Harness::new(4303);
    let (fd, _) = h.socketpair_unix();

    for (opt, val) in [
        (SO_TRAFFIC_CLASS, 100u32),
        (SO_NET_SERVICE_TYPE, 3u32),
        (SO_DELEGATED, 777u32),
        (SO_TIMESTAMP_MONOTONIC, 1u32),
        (SO_RANDOMPORT, 1u32),
    ] {
        h.setsockopt_bytes(fd, SOL_SOCKET_DARWIN, opt, &val.to_le_bytes());
        let got = h.getsockopt_bytes(fd, SOL_SOCKET_DARWIN, opt, 4);
        assert_eq!(
            u32::from_le_bytes(got.try_into().unwrap()),
            val,
            "roundtrip mismatch for SOL_SOCKET opt 0x{opt:04x}"
        );
    }

    let uuid1: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let uuid2: [u8; 16] = [16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1];
    h.setsockopt_bytes(fd, SOL_SOCKET_DARWIN, SO_DELEGATED_UUID, &uuid1);
    assert_eq!(h.getsockopt_bytes(fd, SOL_SOCKET_DARWIN, SO_DELEGATED_UUID, 16), uuid1);
    h.setsockopt_bytes(fd, SOL_SOCKET_DARWIN, SO_NECP_CLIENTUUID, &uuid2);
    assert_eq!(h.getsockopt_bytes(fd, SOL_SOCKET_DARWIN, SO_NECP_CLIENTUUID, 16), uuid2);

    let npx: [u8; 8] = [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    h.setsockopt_bytes(fd, SOL_SOCKET_DARWIN, SO_NP_EXTENSIONS, &npx);
    assert_eq!(h.getsockopt_bytes(fd, SOL_SOCKET_DARWIN, SO_NP_EXTENSIONS, 8), npx);
}
