#![forbid(unsafe_code)]

//! Wave 19 Track 2 — Darwin 25 (`xnu-12377.121.6/bsd/sys/socket_private.h`)
//! Private `SOL_SOCKET` Options & `setsockopt`/`getsockopt` Parity Integration Tests.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::net_tracker_qos::{
    is_darwin_private_sockopt, is_valid_flush_tc, SO_APPLICATION_ID, SO_AWDL_UNRESTRICTED,
    SO_CFIL_SOCK_ID, SO_CONNECTION_IDLE, SO_DEFUNCTIT, SO_DEFUNCTOK, SO_DELEGATED,
    SO_DELEGATED_UUID, SO_EXECPATH, SO_EXTENDED_BK_IDLE, SO_FALLBACK_MODE, SO_FLOW_DIVERT_TOKEN,
    SO_FLUSH, SO_INTCOPROC_ALLOW, SO_ISDEFUNCT, SO_MARK_APPROVED_APP_DOMAIN, SO_MARK_CELLFALLBACK,
    SO_MARK_CELLFALLBACK_UUID, SO_MARK_DOMAIN_INFO_SILENT, SO_MARK_KNOWN_TRACKER,
    SO_MARK_KNOWN_TRACKER_NON_APP_INITIATED, SO_MARK_WAKE_PKT, SO_MAX_PACING_RATE,
    SO_MPKL_SEND_INFO, SO_NECP_ATTRIBUTES, SO_NECP_CLIENTUUID, SO_NECP_LISTENUUID,
    SO_NET_SERVICE_TYPE, SO_NOAPNFALLBK, SO_NOWAKEFROMSLEEP, SO_OPPORTUNISTIC, SO_OPTION_UNUSED_0,
    SO_PRIVILEGED_TRAFFIC_CLASS, SO_QOSMARKING_POLICY_OVERRIDE, SO_QOS_MARKING_POLICY_OVERRIDE,
    SO_RECV_ANYIF, SO_RECV_TRAFFIC_CLASS, SO_RECV_WAKE_PKT, SO_RESTRICTIONS,
    SO_RESTRICT_DENY_CELLULAR, SO_RESTRICT_DENY_CONSTRAINED, SO_RESTRICT_DENY_EXPENSIVE,
    SO_RESTRICT_DENY_IN, SO_RESTRICT_DENY_OUT, SO_RESTRICT_VALID_MASK, SO_STATISTICS_EVENT,
    SO_TC_ALL, SO_TC_MAX, SO_TC_UNSPEC, SO_TIMESTAMP_CONTINUOUS, SO_TRAFFIC_CLASS_DBG,
    SO_TRAFFIC_MGT_BACKGROUND, SO_WANT_KEV_SOCKET_CLOSED,
};
use rxnu_bsd::net_tracker_qos_consts::{
    SOL_SOCKET, SO_TC_BE, SO_TC_BK_SYS, SO_TC_CTL, SO_TC_VO,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_GETSOCKOPT, SYS_SETSOCKOPT, SYS_SOCKET};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const AF_INET_DARWIN: u64 = 2;
const SOCK_STREAM_DARWIN: u64 = 1;

fn bsd(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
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
    }
}

fn call_ok(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> i64 {
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn call_err(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> u32 {
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnBsdError(c) => c,
        other => panic!("expected ReturnBsdError, got {:?}", other),
    }
}

fn new_env(pid: u32, euid: u32) -> (Arc<RamFs>, Arc<XnuSyscallRouter>, Arc<BsdProcess>) {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let vfs = RamFs::new(true);
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let proc = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs), false);
    proc.euid.store(euid, Ordering::Release);
    (vfs, router, proc)
}

fn vm_alloc(proc: &BsdProcess, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, size, 0, VmProt::RW)
        .unwrap()
}

fn vm_write(proc: &BsdProcess, va: u64, data: &[u8]) {
    proc.task.vm.lock().write_user_bytes(va, data).unwrap();
}

fn vm_read(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    proc.task.vm.lock().read_user_bytes(va, len).unwrap()
}

fn open_tcp_sock(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, st: &mut SyscallStats) -> i32 {
    call_ok(r, p, bsd(SYS_SOCKET, AF_INET_DARWIN, SOCK_STREAM_DARWIN, 0, 0, 0, 0), st) as i32
}

fn setsockopt_raw(
    r: &XnuSyscallRouter,
    p: &Arc<BsdProcess>,
    st: &mut SyscallStats,
    sc: u64,
    fd: i32,
    optname: i32,
    bytes: &[u8],
) -> Result<(), u32> {
    vm_write(p, sc, bytes);
    let f = bsd(
        SYS_SETSOCKOPT,
        fd as u64,
        SOL_SOCKET as u32 as u64,
        optname as u32 as u64,
        sc,
        bytes.len() as u64,
        0,
    );
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnToUser(0) => Ok(()),
        SyscallAction::ReturnBsdError(e) => Err(e),
        other => panic!("unexpected setsockopt result: {:?}", other),
    }
}

fn getsockopt_raw(
    r: &XnuSyscallRouter,
    p: &Arc<BsdProcess>,
    st: &mut SyscallStats,
    sc: u64,
    fd: i32,
    optname: i32,
    buf_len: u32,
) -> Result<Vec<u8>, u32> {
    vm_write(p, sc + 0x100, &buf_len.to_le_bytes());
    let f = bsd(
        SYS_GETSOCKOPT,
        fd as u64,
        SOL_SOCKET as u32 as u64,
        optname as u32 as u64,
        sc + 0x200,
        sc + 0x100,
        0,
    );
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnToUser(0) => {
            let n = u32::from_le_bytes(vm_read(p, sc + 0x100, 4).try_into().unwrap()) as usize;
            Ok(vm_read(p, sc + 0x200, n))
        }
        SyscallAction::ReturnBsdError(e) => Err(e),
        other => panic!("unexpected getsockopt result: {:?}", other),
    }
}

fn getsockopt_i32(
    r: &XnuSyscallRouter,
    p: &Arc<BsdProcess>,
    st: &mut SyscallStats,
    sc: u64,
    fd: i32,
    optname: i32,
) -> i32 {
    let b = getsockopt_raw(r, p, st, sc, fd, optname, 4).expect("getsockopt_i32 ok");
    assert_eq!(b.len(), 4);
    i32::from_le_bytes(b.try_into().unwrap())
}

#[test]
fn test_w19_t2_01_socket_private_darwin25_constants_exact_match() {
    assert_eq!(SOL_SOCKET, 0xFFFF);
    assert_eq!(SO_NOWAKEFROMSLEEP, 0x10000);
    assert_eq!(SO_NOAPNFALLBK, 0x20000);
    assert_eq!(SO_TIMESTAMP_CONTINUOUS, 0x40000);

    assert_eq!(SO_RESTRICTIONS, 0x1081);
    assert_eq!(SO_RESTRICT_DENY_IN, 0x1);
    assert_eq!(SO_RESTRICT_DENY_OUT, 0x2);
    assert_eq!(SO_RESTRICT_DENY_CELLULAR, 0x4);
    assert_eq!(SO_RESTRICT_DENY_EXPENSIVE, 0x8);
    assert_eq!(SO_RESTRICT_DENY_CONSTRAINED, 0x10);
    assert_eq!(SO_RESTRICT_VALID_MASK, 0x1F);

    assert_eq!(SO_EXECPATH, 0x1085);
    assert_eq!(SO_RECV_TRAFFIC_CLASS, 0x1087);
    assert_eq!(SO_TRAFFIC_CLASS_DBG, 0x1088);
    assert_eq!(SO_OPTION_UNUSED_0, 0x1089);
    assert_eq!(SO_PRIVILEGED_TRAFFIC_CLASS, 0x1090);
    assert_eq!(SO_DEFUNCTIT, 0x1091);
    assert_eq!(SO_DEFUNCTOK, 0x1100);
    assert_eq!(SO_ISDEFUNCT, 0x1101);
    assert_eq!(SO_OPPORTUNISTIC, 0x1102);
    assert_eq!(SO_FLUSH, 0x1103);
    assert_eq!(SO_RECV_ANYIF, 0x1104);
    assert_eq!(SO_TRAFFIC_MGT_BACKGROUND, 0x1105);
    assert_eq!(SO_FLOW_DIVERT_TOKEN, 0x1106);
    assert_eq!(SO_DELEGATED, 0x1107);
    assert_eq!(SO_DELEGATED_UUID, 0x1108);
    assert_eq!(SO_NECP_ATTRIBUTES, 0x1109);
    assert_eq!(SO_CFIL_SOCK_ID, 0x1110);
    assert_eq!(SO_NECP_CLIENTUUID, 0x1111);
    assert_eq!(SO_AWDL_UNRESTRICTED, 0x1113);
    assert_eq!(SO_EXTENDED_BK_IDLE, 0x1114);
    assert_eq!(SO_MARK_CELLFALLBACK, 0x1115);
    assert_eq!(SO_NET_SERVICE_TYPE, 0x1116);
    assert_eq!(SO_QOSMARKING_POLICY_OVERRIDE, 0x1117);
    assert_eq!(SO_QOS_MARKING_POLICY_OVERRIDE, 0x1117);
    assert_eq!(SO_INTCOPROC_ALLOW, 0x1118);
    assert_eq!(SO_NECP_LISTENUUID, 0x1120);
    assert_eq!(SO_MPKL_SEND_INFO, 0x1122);
    assert_eq!(SO_STATISTICS_EVENT, 0x1123);
    assert_eq!(SO_WANT_KEV_SOCKET_CLOSED, 0x1124);
    assert_eq!(SO_MARK_KNOWN_TRACKER, 0x1125);
    assert_eq!(SO_MARK_KNOWN_TRACKER_NON_APP_INITIATED, 0x1126);
    assert_eq!(SO_MARK_WAKE_PKT, 0x1127);
    assert_eq!(SO_RECV_WAKE_PKT, 0x1128);
    assert_eq!(SO_MARK_APPROVED_APP_DOMAIN, 0x1129);
    assert_eq!(SO_FALLBACK_MODE, 0x1130);
    assert_eq!(SO_MARK_CELLFALLBACK_UUID, 0x1132);
    assert_eq!(SO_APPLICATION_ID, 0x1133);
    assert_eq!(SO_MARK_DOMAIN_INFO_SILENT, 0x1135);
    assert_eq!(SO_MAX_PACING_RATE, 0x1136);
    assert_eq!(SO_CONNECTION_IDLE, 0x1137);

    assert_eq!(SO_TC_MAX, 10);
    assert_eq!(SO_TC_UNSPEC, -1);
    assert_eq!(SO_TC_ALL, -1);
    assert!(is_darwin_private_sockopt(SO_NOWAKEFROMSLEEP));
    assert!(!is_darwin_private_sockopt(0x0004));
}

#[test]
fn test_w19_t2_02_boolean_flag_roundtrips_and_zero_lock_default() {
    let (vfs, router, proc) = new_env(1902, 501);
    let mut st = SyscallStats::default();
    let sc = vm_alloc(&proc, 4096);
    let fd = open_tcp_sock(&router, &proc, &mut st);

    let bool_opts = [
        SO_NOWAKEFROMSLEEP,
        SO_NOAPNFALLBK,
        SO_TIMESTAMP_CONTINUOUS,
        SO_RECV_TRAFFIC_CLASS,
        SO_RECV_ANYIF,
        SO_TRAFFIC_MGT_BACKGROUND,
        SO_AWDL_UNRESTRICTED,
        SO_EXTENDED_BK_IDLE,
        SO_MARK_CELLFALLBACK,
        SO_INTCOPROC_ALLOW,
    ];

    // Before any setsockopt, all boolean flags default to 0 via 0-lock fast-path.
    assert_eq!(vfs.net_tracker_qos.private_socket_count(), 0);
    for opt in bool_opts {
        assert_eq!(getsockopt_i32(&router, &proc, &mut st, sc, fd, opt), 0);
    }
    assert_eq!(vfs.net_tracker_qos.private_socket_count(), 0);

    // Enable each flag and verify roundtrip to 1.
    for opt in bool_opts {
        setsockopt_raw(&router, &proc, &mut st, sc, fd, opt, &1i32.to_le_bytes()).unwrap();
        assert_eq!(getsockopt_i32(&router, &proc, &mut st, sc, fd, opt), 1);
    }
    assert_eq!(vfs.net_tracker_qos.private_socket_count(), 1);

    // Disable each flag and verify roundtrip back to 0.
    for opt in bool_opts {
        setsockopt_raw(&router, &proc, &mut st, sc, fd, opt, &0i32.to_le_bytes()).unwrap();
        assert_eq!(getsockopt_i32(&router, &proc, &mut st, sc, fd, opt), 0);
    }
}

#[test]
fn test_w19_t2_03_privileged_traffic_class_eperm_vs_root() {
    let (_vfs, router, proc) = new_env(1903, 501);
    let mut st = SyscallStats::default();
    let sc = vm_alloc(&proc, 4096);
    let fd = open_tcp_sock(&router, &proc, &mut st);

    // Unprivileged process gets EPERM on setsockopt(SO_PRIVILEGED_TRAFFIC_CLASS).
    assert_eq!(
        setsockopt_raw(&router, &proc, &mut st, sc, fd, SO_PRIVILEGED_TRAFFIC_CLASS, &1i32.to_le_bytes()),
        Err(Errno::Eperm.code())
    );
    assert_eq!(
        getsockopt_i32(&router, &proc, &mut st, sc, fd, SO_PRIVILEGED_TRAFFIC_CLASS),
        0
    );

    // Root succeeds and roundtrips.
    proc.euid.store(0, Ordering::Release);
    setsockopt_raw(&router, &proc, &mut st, sc, fd, SO_PRIVILEGED_TRAFFIC_CLASS, &1i32.to_le_bytes()).unwrap();
    assert_eq!(
        getsockopt_i32(&router, &proc, &mut st, sc, fd, SO_PRIVILEGED_TRAFFIC_CLASS),
        1
    );
    setsockopt_raw(&router, &proc, &mut st, sc, fd, SO_PRIVILEGED_TRAFFIC_CLASS, &0i32.to_le_bytes()).unwrap();
    assert_eq!(
        getsockopt_i32(&router, &proc, &mut st, sc, fd, SO_PRIVILEGED_TRAFFIC_CLASS),
        0
    );
}

#[test]
fn test_w19_t2_04_defunct_lifecycle_and_readonly_isdefunct() {
    let (_vfs, router, proc) = new_env(1904, 501);
    let mut st = SyscallStats::default();
    let sc = vm_alloc(&proc, 4096);
    let fd = open_tcp_sock(&router, &proc, &mut st);

    // Defaults: SO_DEFUNCTOK = 1, SO_ISDEFUNCT = 0.
    assert_eq!(getsockopt_i32(&router, &proc, &mut st, sc, fd, SO_DEFUNCTOK), 1);
    assert_eq!(getsockopt_i32(&router, &proc, &mut st, sc, fd, SO_ISDEFUNCT), 0);

    // SO_ISDEFUNCT is read-only.
    assert_eq!(
        setsockopt_raw(&router, &proc, &mut st, sc, fd, SO_ISDEFUNCT, &1i32.to_le_bytes()),
        Err(Errno::Einval.code())
    );

    // Unprivileged cannot clear SO_DEFUNCTOK or call SO_DEFUNCTIT.
    assert_eq!(
        setsockopt_raw(&router, &proc, &mut st, sc, fd, SO_DEFUNCTOK, &0i32.to_le_bytes()),
        Err(Errno::Eperm.code())
    );
    assert_eq!(
        setsockopt_raw(&router, &proc, &mut st, sc, fd, SO_DEFUNCTIT, &1i32.to_le_bytes()),
        Err(Errno::Eperm.code())
    );

    // Root clears SO_DEFUNCTOK -> SO_DEFUNCTIT is blocked with EPERM.
    proc.euid.store(0, Ordering::Release);
    setsockopt_raw(&router, &proc, &mut st, sc, fd, SO_DEFUNCTOK, &0i32.to_le_bytes()).unwrap();
    assert_eq!(getsockopt_i32(&router, &proc, &mut st, sc, fd, SO_DEFUNCTOK), 0);
    assert_eq!(
        setsockopt_raw(&router, &proc, &mut st, sc, fd, SO_DEFUNCTIT, &1i32.to_le_bytes()),
        Err(Errno::Eperm.code())
    );

    // Any process may re-enable SO_DEFUNCTOK.
    proc.euid.store(501, Ordering::Release);
    setsockopt_raw(&router, &proc, &mut st, sc, fd, SO_DEFUNCTOK, &1i32.to_le_bytes()).unwrap();
    assert_eq!(getsockopt_i32(&router, &proc, &mut st, sc, fd, SO_DEFUNCTOK), 1);

    // Root marks socket defunct -> SO_ISDEFUNCT = 1, further SO_DEFUNCTOK returns EBADF.
    proc.euid.store(0, Ordering::Release);
    setsockopt_raw(&router, &proc, &mut st, sc, fd, SO_DEFUNCTIT, &1i32.to_le_bytes()).unwrap();
    assert_eq!(getsockopt_i32(&router, &proc, &mut st, sc, fd, SO_ISDEFUNCT), 1);
    assert_eq!(
        setsockopt_raw(&router, &proc, &mut st, sc, fd, SO_DEFUNCTOK, &1i32.to_le_bytes()),
        Err(Errno::Ebadf.code())
    );
}

#[test]
fn test_w19_t2_05_restrictions_delegated_and_uuid_validation() {
    let (_vfs, router, proc) = new_env(1905, 501);
    let mut st = SyscallStats::default();
    let sc = vm_alloc(&proc, 4096);
    let fd = open_tcp_sock(&router, &proc, &mut st);

    let mask = SO_RESTRICT_DENY_IN | SO_RESTRICT_DENY_CELLULAR | SO_RESTRICT_DENY_CONSTRAINED;
    setsockopt_raw(&router, &proc, &mut st, sc, fd, SO_RESTRICTIONS, &mask.to_le_bytes()).unwrap();
    assert_eq!(
        getsockopt_i32(&router, &proc, &mut st, sc, fd, SO_RESTRICTIONS) as u32,
        mask
    );
    assert_eq!(
        setsockopt_raw(&router, &proc, &mut st, sc, fd, SO_RESTRICTIONS, &0x20u32.to_le_bytes()),
        Err(Errno::Einval.code())
    );

    let pid: i32 = 4242;
    setsockopt_raw(&router, &proc, &mut st, sc, fd, SO_DELEGATED, &pid.to_le_bytes()).unwrap();
    assert_eq!(getsockopt_i32(&router, &proc, &mut st, sc, fd, SO_DELEGATED), pid);

    let uuid: [u8; 16] = [
        0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,
        0xCC,
    ];
    setsockopt_raw(&router, &proc, &mut st, sc, fd, SO_DELEGATED_UUID, &uuid).unwrap();
    let got_uuid = getsockopt_raw(&router, &proc, &mut st, sc, fd, SO_DELEGATED_UUID, 16).unwrap();
    assert_eq!(got_uuid.as_slice(), &uuid);
    assert_eq!(
        setsockopt_raw(&router, &proc, &mut st, sc, fd, SO_DELEGATED_UUID, &uuid[..8]),
        Err(Errno::Einval.code())
    );
}

#[test]
fn test_w19_t2_06_so_flush_traffic_class_validation() {
    let (_vfs, router, proc) = new_env(1906, 501);
    let mut st = SyscallStats::default();
    let sc = vm_alloc(&proc, 4096);
    let fd = open_tcp_sock(&router, &proc, &mut st);

    for tc in [SO_TC_ALL, 0, 1, 9, SO_TC_BE as i32, SO_TC_BK_SYS as i32, SO_TC_VO as i32, SO_TC_CTL as i32] {
        assert!(is_valid_flush_tc(tc));
        setsockopt_raw(&router, &proc, &mut st, sc, fd, SO_FLUSH, &tc.to_le_bytes()).unwrap();
    }

    for bad_tc in [-2, -100, SO_TC_MAX, 11, 999, 1000] {
        assert!(!is_valid_flush_tc(bad_tc));
        assert_eq!(
            setsockopt_raw(&router, &proc, &mut st, sc, fd, SO_FLUSH, &bad_tc.to_le_bytes()),
            Err(Errno::Einval.code())
        );
    }

    // SO_FLUSH is write-only (getsockopt returns EINVAL per uipc_socket.c).
    let err = call_err(
        &router,
        &proc,
        bsd(SYS_GETSOCKOPT, fd as u64, SOL_SOCKET as u32 as u64, SO_FLUSH as u32 as u64, sc + 0x200, sc + 0x100, 0),
        &mut st,
    );
    assert_eq!(err, Errno::Einval.code());
}

#[test]
fn test_w19_t2_07_multi_socket_isolation_and_telemetry_summary() {
    let (vfs, router, proc) = new_env(1907, 0);
    let mut st = SyscallStats::default();
    let sc = vm_alloc(&proc, 4096);
    let fd_a = open_tcp_sock(&router, &proc, &mut st);
    let fd_b = open_tcp_sock(&router, &proc, &mut st);

    setsockopt_raw(&router, &proc, &mut st, sc, fd_a, SO_NOWAKEFROMSLEEP, &1i32.to_le_bytes()).unwrap();
    setsockopt_raw(&router, &proc, &mut st, sc, fd_b, SO_AWDL_UNRESTRICTED, &1i32.to_le_bytes()).unwrap();

    assert_eq!(getsockopt_i32(&router, &proc, &mut st, sc, fd_a, SO_NOWAKEFROMSLEEP), 1);
    assert_eq!(getsockopt_i32(&router, &proc, &mut st, sc, fd_a, SO_AWDL_UNRESTRICTED), 0);
    assert_eq!(getsockopt_i32(&router, &proc, &mut st, sc, fd_b, SO_NOWAKEFROMSLEEP), 0);
    assert_eq!(getsockopt_i32(&router, &proc, &mut st, sc, fd_b, SO_AWDL_UNRESTRICTED), 1);

    let summary = vfs.net_tracker_qos.telemetry_summary();
    assert!(summary.contains("priv_socks=2"), "unexpected summary: {summary}");
}
