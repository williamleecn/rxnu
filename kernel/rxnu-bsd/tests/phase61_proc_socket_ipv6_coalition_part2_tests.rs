#![forbid(unsafe_code)]

//! Phase LXI (`v60.0.0` GA — `M302`) Integration Tests:
//! Named `AF_UNIX` `unsi_caddr`, `PROC_PIDUNIQIDENTIFIERINFO(17)`, `PROC_PIDCOALITIONINFO(20)`,
//! `PROC_PIDORIGINATORINFO(21)`, and `#545 proc_info_extended_id` (Part 2: `09..16`).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::coalition_persona_consts::{
    COALITION_CREATE_FLAGS_PRIVILEGED, COALITION_CREATE_FLAGS_TYPE_SHIFT, COALITION_ID_KERNEL,
    COALITION_OP_CREATE, COALITION_TYPE_JETSAM,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::fdinfo_ext_consts::PIF_COMPARE_UNIQUEID;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    SYS_ACCEPT, SYS_BIND, SYS_CLOSE, SYS_COALITION, SYS_CONNECT, SYS_LISTEN, SYS_OPEN,
    SYS_PROC_INFO, SYS_PROC_INFO_EXTENDED_ID, SYS_SOCKET,
};
use rxnu_bsd::syscall::proc_info_consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_net::{SockAddrIn6, AF_INET6, SOCK_STREAM};

const USER_STACK_VA: u64 = 0x7FFF_5FBF_E000;
const USER_RSP_VA: u64 = 0x7FFF_5FBF_F000;

struct TestEnv {
    vfs: Arc<RamFs>,
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
    stats: SyscallStats,
}

impl TestEnv {
    fn new(pid: u32, ppid: u32) -> Self {
        let vfs = RamFs::new(false);
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new_with_ppid(pid, ppid, 0, Arc::clone(&vfs), false);
        let va = proc
            .task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(0, true, false, 0x1_0000, 0, VmProt::RW)
            .unwrap();
        let _ = proc
            .task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(USER_STACK_VA, false, true, 8192, 0, VmProt::RW)
            .unwrap();
        Self { vfs, router, proc, va, stats: SyscallStats::default() }
    }

    fn dispatch_for(&mut self, p: &Arc<BsdProcess>, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallAction {
        let f = SyscallFrame {
            raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
            arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
            user_rip: 0x1000_0100, user_rsp: USER_RSP_VA, user_rflags: 0x202,
            rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
        };
        self.router.dispatch(p, &f, &mut self.stats)
    }

    fn ok(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        let p = Arc::clone(&self.proc);
        match self.dispatch_for(&p, num, a0, a1, a2, a3, a4, a5) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("syscall #{num} failed: {other:?}"),
        }
    }

    fn err(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u32 {
        let p = Arc::clone(&self.proc);
        match self.dispatch_for(&p, num, a0, a1, a2, a3, a4, a5) {
            SyscallAction::ReturnBsdError(e) => e,
            other => panic!("syscall #{num} expected error, got {other:?}"),
        }
    }

    fn write_vm(&self, addr: u64, data: &[u8]) {
        self.proc.task.vm.lock().write_user_bytes(addr, data).unwrap();
    }

    fn read_vm(&self, addr: u64, len: usize) -> Vec<u8> {
        self.proc.task.vm.lock().read_user_bytes(addr, len).unwrap()
    }

    fn sock_fdinfo(&mut self, fd: u64) -> Vec<u8> {
        let out_va = self.va + 0x2000;
        self.write_vm(out_va, &[0xCC; SIZEOF_SOCKET_FDINFO]);
        let n = self.ok(
            SYS_PROC_INFO,
            PROC_INFO_CALL_PIDFDINFO as u64,
            self.proc.pid as u64,
            PROC_PIDFDSOCKETINFO as u64,
            fd,
            out_va,
            SIZEOF_SOCKET_FDINFO as u64,
        );
        assert_eq!(n, SIZEOF_SOCKET_FDINFO as i64);
        self.read_vm(out_va, SIZEOF_SOCKET_FDINFO)
    }
}

fn rd_i16(b: &[u8], o: usize) -> i16 { i16::from_le_bytes(b[o..o + 2].try_into().unwrap()) }
fn rd_i32(b: &[u8], o: usize) -> i32 { i32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn rd_u64(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }

#[test]
fn test_p61_09_af_unix_named_listener_client_and_accepted_peer_unsi_caddr() {
    let mut e = TestEnv::new(6109, 1);
    e.vfs.mkdir("/tmp").ok();
    let srv = e.ok(SYS_SOCKET, 1, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let cli = e.ok(SYS_SOCKET, 1, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let path = b"/tmp/p61_m302.sock";
    let mut sun = [0u8; 106];
    sun[0] = (2 + path.len() + 1) as u8;
    sun[1] = 1;
    sun[2..2 + path.len()].copy_from_slice(path);
    e.write_vm(e.va, &sun);

    assert_eq!(e.ok(SYS_BIND, srv, e.va, sun[0] as u64, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_LISTEN, srv, 8, 0, 0, 0, 0), 0);

    let li = e.sock_fdinfo(srv);
    let lp = &li[264..];
    assert_ne!(rd_i16(&li[24..], 168) & SOI_S_ACCEPTCONN, 0);
    assert_eq!(rd_u64(lp, 0), 0);
    assert_eq!(&lp[18..18 + path.len()], path);
    assert!(lp[272..528].iter().all(|&b| b == 0));

    assert_eq!(e.ok(SYS_CONNECT, cli, e.va, sun[0] as u64, 0, 0, 0), 0);
    let acc = e.ok(SYS_ACCEPT, srv, 0, 0, 0, 0, 0) as u64;
    let (ci, ai) = (e.sock_fdinfo(cli), e.sock_fdinfo(acc));
    let (cp, ap) = (&ci[264..], &ai[264..]);
    assert_eq!(rd_u64(cp, 0), rd_u64(&ai[24..], 136));
    assert_eq!(rd_u64(ap, 0), rd_u64(&ci[24..], 136));
    assert_eq!((cp[273], &cp[274..274 + path.len()]), (1, &path[..]));
    assert_eq!((ap[273], &ap[274..274 + path.len()]), (1, &path[..]));
    for fd in [acc, cli, srv] { assert_eq!(e.ok(SYS_CLOSE, fd, 0, 0, 0, 0, 0), 0); }
}

#[test]
fn test_p61_10_socket_fdinfo_buffersize_zero_probe_truncation_and_non_socket_einval() {
    let mut e = TestEnv::new(6110, 1);
    let sfd = e.ok(SYS_SOCKET, AF_INET6 as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    assert_eq!(
        e.ok(SYS_PROC_INFO, PROC_INFO_CALL_PIDFDINFO as u64, 6110, PROC_PIDFDSOCKETINFO as u64, sfd, 0, 0),
        SIZEOF_SOCKET_FDINFO as i64
    );
    assert_eq!(
        e.ok(SYS_PROC_INFO, PROC_INFO_CALL_PIDFDINFO as u64, 6110, PROC_PIDFDSOCKETINFO as u64, sfd, e.va, 64),
        64
    );
    e.vfs.insert_file("/tmp/not_a_sock.txt", b"abc".to_vec()).unwrap();
    e.write_vm(e.va + 128, b"/tmp/not_a_sock.txt\0");
    let ffd = e.ok(SYS_OPEN, e.va + 128, 0, 0, 0, 0, 0) as u64;
    assert_eq!(
        e.err(SYS_PROC_INFO, PROC_INFO_CALL_PIDFDINFO as u64, 6110, PROC_PIDFDSOCKETINFO as u64, ffd, e.va, 792),
        Errno::Einval.code()
    );
    assert_eq!(
        e.err(SYS_PROC_INFO, PROC_INFO_CALL_PIDFDINFO as u64, 6110, PROC_PIDFDSOCKETINFO as u64, 999, e.va, 792),
        Errno::Ebadf.code()
    );
    for fd in [ffd, sfd] { assert_eq!(e.ok(SYS_CLOSE, fd, 0, 0, 0, 0, 0), 0); }
}

#[test]
fn test_p61_11_proc_piduniqidentifierinfo_17_probe_56b_uniqueid_puniqueid_and_audit_idversion() {
    let mut e = TestEnv::new(6111, 1);
    let child = BsdProcess::spawn_new_with_ppid(6112, 6111, 0, Arc::clone(&e.vfs), false);

    assert_eq!(
        e.ok(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 6111, PROC_PIDUNIQIDENTIFIERINFO as u64, 0, 0, 0),
        56
    );
    assert_eq!(
        e.ok(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 6111, PROC_PIDUNIQIDENTIFIERINFO as u64, 0, e.va, 56),
        56
    );
    let p_buf = e.read_vm(e.va, 56);
    assert_ne!(&p_buf[0..16], &[0u8; 16]);
    let p_uid = rd_u64(&p_buf, 16);
    assert_ne!(p_uid, 0);
    assert_eq!(rd_i32(&p_buf, 32), e.proc.task.current_audit_token().vals[7] as i32);

    assert_eq!(
        e.ok(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 6112, PROC_PIDUNIQIDENTIFIERINFO as u64, 0, e.va + 128, 56),
        56
    );
    let c_buf = e.read_vm(e.va + 128, 56);
    assert_ne!(rd_u64(&c_buf, 16), p_uid);
    assert_eq!(rd_u64(&c_buf, 24), p_uid);
    assert_eq!(rd_i32(&c_buf, 32), child.task.current_audit_token().vals[7] as i32);
}

#[test]
fn test_p61_12_proc_piduniqidentifierinfo_extracts_real_macho64_lc_uuid() {
    let mut e = TestEnv::new(6113, 1);
    let expected_uuid: [u8; 16] = [
        0xDE, 0xAD, 0xBE, 0xEF, 0x26, 0x07, 0x43, 0x25,
        0x9A, 0xBC, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB,
    ];
    let mut macho = vec![0u8; 64];
    macho[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    macho[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
    macho[12..16].copy_from_slice(&2u32.to_le_bytes());
    macho[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds = 1
    macho[20..24].copy_from_slice(&24u32.to_le_bytes()); // sizeofcmds = 24
    macho[32..36].copy_from_slice(&0x1Bu32.to_le_bytes()); // LC_UUID
    macho[36..40].copy_from_slice(&24u32.to_le_bytes()); // cmdsize = 24
    macho[40..56].copy_from_slice(&expected_uuid);

    e.vfs.insert_file("/usr/bin/p61_macho_uuid", macho).unwrap();
    *e.proc.exec_path.lock() = String::from("/usr/bin/p61_macho_uuid");

    assert_eq!(
        e.ok(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 6113, PROC_PIDUNIQIDENTIFIERINFO as u64, 0, e.va, 56),
        56
    );
    assert_eq!(&e.read_vm(e.va, 16), &expected_uuid);
}

#[test]
fn test_p61_13_proc_pidcoalitioninfo_20_default_kernel_and_live_sys_coalition_create() {
    let mut e = TestEnv::new(6114, 1);
    assert_eq!(
        e.ok(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 6114, PROC_PIDCOALITIONINFO as u64, 0, 0, 0),
        24
    );
    assert_eq!(
        e.ok(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 6114, PROC_PIDCOALITIONINFO as u64, 0, e.va, 24),
        24
    );
    let def_raw = e.read_vm(e.va, 24);
    assert_eq!((rd_u64(&def_raw, 0), rd_u64(&def_raw, 8), rd_u64(&def_raw, 16)), (COALITION_ID_KERNEL, COALITION_ID_KERNEL, 0));

    let flags = COALITION_CREATE_FLAGS_PRIVILEGED | (COALITION_TYPE_JETSAM << COALITION_CREATE_FLAGS_TYPE_SHIFT);
    assert_eq!(e.ok(SYS_COALITION, COALITION_OP_CREATE as u64, e.va + 64, flags as u64, 0, 0, 0), 0);
    let created_cid = rd_u64(&e.read_vm(e.va + 64, 8), 0);
    assert!(created_cid >= 2);

    assert_eq!(
        e.ok(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 6114, PROC_PIDCOALITIONINFO as u64, 0, e.va + 128, 24),
        24
    );
    let live_raw = e.read_vm(e.va + 128, 24);
    assert_eq!((rd_u64(&live_raw, 0), rd_u64(&live_raw, 8), rd_u64(&live_raw, 16)), (created_cid, created_cid, 0));
}

#[test]
fn test_p61_14_proc_pidcoalitioninfo_fork_inheritance_and_esrch_on_unknown_pid() {
    let mut e = TestEnv::new(6115, 1);
    assert_eq!(e.ok(SYS_COALITION, COALITION_OP_CREATE as u64, e.va, 1, 0, 0, 0), 0);
    let parent_cid = rd_u64(&e.read_vm(e.va, 8), 0);
    assert_eq!(
        e.ok(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 6115, PROC_PIDCOALITIONINFO as u64, 0, e.va + 32, 24),
        24
    );

    let _child = BsdProcess::spawn_new_with_ppid(6116, 6115, 0, Arc::clone(&e.vfs), false);
    e.vfs.coalition_persona.inherit_on_fork(6115, 6116);
    assert_eq!(
        e.ok(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 6116, PROC_PIDCOALITIONINFO as u64, 0, e.va + 64, 24),
        24
    );
    let child_raw = e.read_vm(e.va + 64, 24);
    assert_eq!((rd_u64(&child_raw, 0), rd_u64(&child_raw, 8)), (parent_cid, parent_cid));

    assert_eq!(
        e.err(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 999_999, PROC_PIDCOALITIONINFO as u64, 0, e.va + 96, 24),
        Errno::Esrch.code()
    );
}

#[test]
fn test_p61_15_proc_pidoriginatorinfo_21_probe_36b_pid_zero_self_and_uuid_parity() {
    let mut e = TestEnv::new(6117, 1);
    assert_eq!(
        e.ok(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 6117, PROC_PIDORIGINATORINFO as u64, 0, 0, 0),
        36
    );
    assert_eq!(
        e.ok(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 0, PROC_PIDORIGINATORINFO as u64, 0, e.va, 40),
        36
    );
    let orig = e.read_vm(e.va, 36);
    assert_eq!(rd_i32(&orig, 16), 6117);

    assert_eq!(
        e.ok(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 6117, PROC_PIDUNIQIDENTIFIERINFO as u64, 0, e.va + 64, 56),
        56
    );
    assert_eq!(&orig[0..16], &e.read_vm(e.va + 64, 16)[..]);
}

#[test]
fn test_p61_16_proc_info_extended_id_545_interoperability_with_uniqidentifier_and_ipv6_socket() {
    let mut e = TestEnv::new(6118, 1);
    let s6 = e.ok(SYS_SOCKET, AF_INET6 as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    e.write_vm(e.va, &SockAddrIn6::loopback(47_118).encode_darwin());
    assert_eq!(e.ok(SYS_BIND, s6, e.va, 28, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_LISTEN, s6, 4, 0, 0, 0, 0), 0);

    assert_eq!(
        e.ok(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 6118, PROC_PIDUNIQIDENTIFIERINFO as u64, 0, e.va + 64, 56),
        56
    );
    let uniq_id = rd_u64(&e.read_vm(e.va + 64, 56), 16);

    let out_va = e.va + 0x1000;
    e.write_vm(USER_RSP_VA + 8, &out_va.to_le_bytes());
    e.write_vm(USER_RSP_VA + 16, &(SIZEOF_SOCKET_FDINFO as u64).to_le_bytes());
    assert_eq!(
        e.ok(
            SYS_PROC_INFO_EXTENDED_ID,
            PROC_INFO_CALL_PIDFDINFO as u64,
            6118,
            PROC_PIDFDSOCKETINFO as u64,
            PIF_COMPARE_UNIQUEID as u64,
            uniq_id,
            s6,
        ),
        SIZEOF_SOCKET_FDINFO as i64
    );
    let info = e.read_vm(out_va, SIZEOF_SOCKET_FDINFO);
    assert_eq!((info[264 + 24], rd_i32(&info[264..], 80)), (INI_IPV6, TSI_S_LISTEN));
    assert_eq!(e.ok(SYS_CLOSE, s6, 0, 0, 0, 0, 0), 0);
}
