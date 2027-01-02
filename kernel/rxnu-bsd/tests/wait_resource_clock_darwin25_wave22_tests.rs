//! Wave 22 Track 6 (Phase 131) — Darwin 25 `bsd/sys/{wait.h, resource.h, time.h}` Complete
//! `W*`/`P_*`/Wait-Status Helpers, `PRIO_*`/`RUSAGE_*`/`RLIMIT_*`/`IOPOL_*`, `ITIMER_*`, &
//! `CLOCK_*` Constants Parity & Live Syscall Roundtrips.

#![forbid(unsafe_code)]

use rio_kit::IoRegistry;
use rxnu_bsd::adjtime_sigsuspend_consts::{
    is_valid_darwin_clock_id, CLOCK_MONOTONIC, CLOCK_MONOTONIC_RAW, CLOCK_MONOTONIC_RAW_APPROX,
    CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME, CLOCK_THREAD_CPUTIME_ID, CLOCK_UPTIME_RAW,
    CLOCK_UPTIME_RAW_APPROX, DST_AUST, DST_CAN, DST_EET, DST_MET, DST_NONE, DST_USA, DST_WET,
    ITIMER_PROF, ITIMER_REAL, ITIMER_VIRTUAL, TIMEVAL_TO_TIMESPEC_NSEC_SCALE,
};
use rxnu_bsd::iopolicysys_consts::{IOPOL_CMD_GET, IOPOL_CMD_SET, SYS_IOPOLICYSYS};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::rlimit_ledger_consts::{
    w_exitcode, w_status, w_stopcode, wcoredump, wexitstatus, wifcontinued, wifexited,
    wifsignaled, wifstopped, wstopsig, wtermsig, CPUMON_MAKE_FATAL, IOPOL_APPLICATION,
    IOPOL_DEFAULT, IOPOL_IMPORTANT, IOPOL_NORMAL, IOPOL_PASSIVE, IOPOL_SCOPE_DARWIN_BG,
    IOPOL_SCOPE_PROCESS, IOPOL_SCOPE_THREAD, IOPOL_STANDARD, IOPOL_THROTTLE, IOPOL_TYPE_DISK,
    IOPOL_TYPE_VFS_ALLOW_LOW_SPACE_WRITES, IOPOL_TYPE_VFS_ALTLINK, IOPOL_TYPE_VFS_ATIME_UPDATES,
    IOPOL_TYPE_VFS_DISALLOW_RW_FOR_O_EVTONLY, IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS,
    IOPOL_TYPE_VFS_IGNORE_CONTENT_PROTECTION, IOPOL_TYPE_VFS_IGNORE_PERMISSIONS,
    IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_TYPE_VFS_NOCACHE_WRITE_FS_BLKSIZE,
    IOPOL_TYPE_VFS_SKIP_MTIME_UPDATE, IOPOL_TYPE_VFS_STATFS_NO_DATA_VOLUME,
    IOPOL_TYPE_VFS_SUPPORT_LONG_PATHS, IOPOL_TYPE_VFS_TRIGGER_RESOLVE, IOPOL_UTILITY, PRIO_DARWIN_BG,
    PRIO_DARWIN_CARPLAY_MODE, PRIO_DARWIN_GAME_MODE, PRIO_DARWIN_GPU, PRIO_DARWIN_NONUI,
    PRIO_DARWIN_PROCESS, PRIO_DARWIN_ROLE, PRIO_DARWIN_RUNAWAY_MITIGATION, PRIO_DARWIN_THREAD,
    PRIO_MAX, PRIO_MIN, PRIO_PGRP, PRIO_PROCESS, PRIO_USER, P_ALL, P_PGID, P_PID, RLIMIT_AS,
    RLIMIT_NOFILE, RLIMIT_RSS, RLIM_INFINITY, RLIM_SAVED_CUR, RLIM_SAVED_MAX, RUSAGE_CHILDREN,
    RUSAGE_INFO_V0, RUSAGE_INFO_V1, RUSAGE_INFO_V2, RUSAGE_INFO_V3, RUSAGE_INFO_V4, RUSAGE_INFO_V5,
    RUSAGE_INFO_V6, RUSAGE_SELF, WAIT_ANY, WAIT_MYPGRP, WCONTINUED, WCOREFLAG, WEXITED, WNOHANG,
    WNOWAIT, WSTOPPED, WUNTRACED, W_STOPPED_DARWIN,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

fn make_bsd_frame(num: u32, a0: u64, a1: u64, a2: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_0800,
        user_rsp: 0x7FFF_5FBF_E000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn expect_ret(act: SyscallAction, expected: i64) {
    match act {
        SyscallAction::ReturnToUser(v) => assert_eq!(v, expected),
        other => panic!("expected ReturnToUser({}), got {:?}", expected, other),
    }
}

fn setup_router_and_proc(pid: u32, uid: u32) -> (Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(pid, uid, vfs, false);
    let scratch = proc
        .task
        .vm
        .lock()
        .alloc_user_rw_buffer(0x4000)
        .expect("alloc scratch");
    (router, proc, scratch)
}

#[test]
fn test_wait_h_constants_and_idtype_parity() {
    assert_eq!(P_ALL, 0);
    assert_eq!(P_PID, 1);
    assert_eq!(P_PGID, 2);

    assert_eq!(WNOHANG, 0x0000_0001);
    assert_eq!(WUNTRACED, 0x0000_0002);
    assert_eq!(WEXITED, 0x0000_0004);
    assert_eq!(WSTOPPED, 0x0000_0008);
    assert_eq!(WCONTINUED, 0x0000_0010);
    assert_eq!(WNOWAIT, 0x0000_0020);

    assert_eq!(WAIT_ANY, -1);
    assert_eq!(WAIT_MYPGRP, 0);
    assert_eq!(WCOREFLAG, 0o200);
    assert_eq!(W_STOPPED_DARWIN, 0o177);
}

#[test]
fn test_wait_h_status_decode_and_encode_helpers() {
    // Normal exits: 0, 42, 255
    for code in [0, 42, 255] {
        let st = w_exitcode(code, 0);
        assert_eq!(w_status(st), 0);
        assert!(wifexited(st));
        assert_eq!(wexitstatus(st), code);
        assert!(!wifsignaled(st));
        assert!(!wifstopped(st));
        assert!(!wifcontinued(st));
        assert!(!wcoredump(st));
    }

    // Terminated by SIGKILL (9) without core dump
    let killed = w_exitcode(0, 9);
    assert!(!wifexited(killed));
    assert!(wifsignaled(killed));
    assert_eq!(wtermsig(killed), 9);
    assert!(!wcoredump(killed));
    assert!(!wifstopped(killed));
    assert!(!wifcontinued(killed));

    // Terminated by SIGSEGV (11) with core dump bit set
    let coredumped = w_exitcode(0, 11 | WCOREFLAG);
    assert!(wifsignaled(coredumped));
    assert_eq!(wtermsig(coredumped), 11);
    assert!(wcoredump(coredumped));
    assert!(!wifexited(coredumped));

    // Stopped by SIGSTOP (17) and SIGTSTP (18)
    for sig in [17, 18] {
        let stopped = w_stopcode(sig);
        assert_eq!(w_status(stopped), W_STOPPED_DARWIN);
        assert!(wifstopped(stopped));
        assert_eq!(wstopsig(stopped), sig);
        assert!(!wifcontinued(stopped));
        assert!(!wifexited(stopped));
        assert!(!wifsignaled(stopped));
    }

    // Continued (Darwin SIGCONT = 0x13 = 19)
    let cont = w_stopcode(0x13);
    assert_eq!(w_status(cont), W_STOPPED_DARWIN);
    assert!(wifcontinued(cont));
    assert!(!wifstopped(cont));
    assert!(!wifexited(cont));
    assert!(!wifsignaled(cont));
}

#[test]
fn test_resource_h_prio_rusage_rlimit_constants() {
    assert_eq!(PRIO_MIN, -20);
    assert_eq!(PRIO_MAX, 20);
    assert_eq!(PRIO_PROCESS, 0);
    assert_eq!(PRIO_PGRP, 1);
    assert_eq!(PRIO_USER, 2);
    assert_eq!(PRIO_DARWIN_THREAD, 3);
    assert_eq!(PRIO_DARWIN_PROCESS, 4);
    assert_eq!(PRIO_DARWIN_GPU, 5);
    assert_eq!(PRIO_DARWIN_ROLE, 6);
    assert_eq!(PRIO_DARWIN_GAME_MODE, 7);
    assert_eq!(PRIO_DARWIN_CARPLAY_MODE, 8);
    assert_eq!(PRIO_DARWIN_RUNAWAY_MITIGATION, 9);
    assert_eq!(PRIO_DARWIN_BG, 0x1000);
    assert_eq!(PRIO_DARWIN_NONUI, 0x1001);

    assert_eq!(RUSAGE_SELF, 0);
    assert_eq!(RUSAGE_CHILDREN, -1);
    assert_eq!(
        [
            RUSAGE_INFO_V0,
            RUSAGE_INFO_V1,
            RUSAGE_INFO_V2,
            RUSAGE_INFO_V3,
            RUSAGE_INFO_V4,
            RUSAGE_INFO_V5,
            RUSAGE_INFO_V6
        ],
        [0, 1, 2, 3, 4, 5, 6]
    );

    assert_eq!(RLIMIT_RSS, RLIMIT_AS as i32);
    assert_eq!(RLIM_SAVED_MAX, RLIM_INFINITY);
    assert_eq!(RLIM_SAVED_CUR, RLIM_INFINITY);
    assert_eq!(CPUMON_MAKE_FATAL, 0x1000);
}

#[test]
fn test_resource_h_iopol_constants_parity() {
    assert_eq!(IOPOL_TYPE_DISK, 0);
    assert_eq!(IOPOL_TYPE_VFS_ATIME_UPDATES, 2);
    assert_eq!(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, 3);
    assert_eq!(IOPOL_TYPE_VFS_STATFS_NO_DATA_VOLUME, 4);
    assert_eq!(IOPOL_TYPE_VFS_TRIGGER_RESOLVE, 5);
    assert_eq!(IOPOL_TYPE_VFS_IGNORE_CONTENT_PROTECTION, 6);
    assert_eq!(IOPOL_TYPE_VFS_IGNORE_PERMISSIONS, 7);
    assert_eq!(IOPOL_TYPE_VFS_SKIP_MTIME_UPDATE, 8);
    assert_eq!(IOPOL_TYPE_VFS_ALLOW_LOW_SPACE_WRITES, 9);
    assert_eq!(IOPOL_TYPE_VFS_DISALLOW_RW_FOR_O_EVTONLY, 10);
    assert_eq!(IOPOL_TYPE_VFS_ALTLINK, 11);
    assert_eq!(IOPOL_TYPE_VFS_NOCACHE_WRITE_FS_BLKSIZE, 12);
    assert_eq!(IOPOL_TYPE_VFS_SUPPORT_LONG_PATHS, 13);
    assert_eq!(IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS, 14);

    assert_eq!(IOPOL_SCOPE_PROCESS, 0);
    assert_eq!(IOPOL_SCOPE_THREAD, 1);
    assert_eq!(IOPOL_SCOPE_DARWIN_BG, 2);

    assert_eq!(IOPOL_DEFAULT, 0);
    assert_eq!(IOPOL_IMPORTANT, 1);
    assert_eq!(IOPOL_PASSIVE, 2);
    assert_eq!(IOPOL_THROTTLE, 3);
    assert_eq!(IOPOL_UTILITY, 4);
    assert_eq!(IOPOL_STANDARD, 5);
    assert_eq!(IOPOL_APPLICATION, IOPOL_STANDARD);
    assert_eq!(IOPOL_NORMAL, IOPOL_IMPORTANT);
}

#[test]
fn test_time_h_itimer_dst_and_clock_id_parity() {
    assert_eq!(ITIMER_REAL, 0);
    assert_eq!(ITIMER_VIRTUAL, 1);
    assert_eq!(ITIMER_PROF, 2);

    assert_eq!(
        [
            DST_NONE, DST_USA, DST_AUST, DST_WET, DST_MET, DST_EET, DST_CAN
        ],
        [0, 1, 2, 3, 4, 5, 6]
    );

    assert_eq!(CLOCK_REALTIME, 0);
    assert_eq!(CLOCK_MONOTONIC_RAW, 4);
    assert_eq!(CLOCK_MONOTONIC_RAW_APPROX, 5);
    assert_eq!(CLOCK_MONOTONIC, 6);
    assert_eq!(CLOCK_UPTIME_RAW, 8);
    assert_eq!(CLOCK_UPTIME_RAW_APPROX, 9);
    assert_eq!(CLOCK_PROCESS_CPUTIME_ID, 12);
    assert_eq!(CLOCK_THREAD_CPUTIME_ID, 16);
    assert_eq!(TIMEVAL_TO_TIMESPEC_NSEC_SCALE, 1_000);

    for clk in [
        CLOCK_REALTIME,
        CLOCK_MONOTONIC_RAW,
        CLOCK_MONOTONIC_RAW_APPROX,
        CLOCK_MONOTONIC,
        CLOCK_UPTIME_RAW,
        CLOCK_UPTIME_RAW_APPROX,
        CLOCK_PROCESS_CPUTIME_ID,
        CLOCK_THREAD_CPUTIME_ID,
    ] {
        assert!(is_valid_darwin_clock_id(clk));
    }
    for bad in [-1, 1, 2, 3, 7, 10, 11, 13, 15, 17, 99] {
        assert!(!is_valid_darwin_clock_id(bad));
    }
}

#[test]
fn test_live_getrlimit_setrlimit_roundtrip() {
    let (router, proc, scratch) = setup_router_and_proc(1310, 501);
    let mut stats = SyscallStats::default();

    // Set RLIMIT_NOFILE soft=256, hard=1024 via #195 setrlimit
    let mut set_buf = [0u8; 16];
    set_buf[0..8].copy_from_slice(&256u64.to_le_bytes());
    set_buf[8..16].copy_from_slice(&1024u64.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(scratch, &set_buf).unwrap();
    let act = router.dispatch(&proc, &make_bsd_frame(195, RLIMIT_NOFILE as u64, scratch, 0), &mut stats);
    expect_ret(act, 0);

    // Read back via #194 getrlimit
    proc.task.vm.lock().write_user_bytes(scratch, &[0u8; 16]).unwrap();
    let act = router.dispatch(&proc, &make_bsd_frame(194, RLIMIT_NOFILE as u64, scratch, 0), &mut stats);
    expect_ret(act, 0);
    let out = proc.task.vm.lock().read_user_bytes(scratch, 16).unwrap();
    assert_eq!(u64::from_le_bytes(out[0..8].try_into().unwrap()), 256);
    assert_eq!(u64::from_le_bytes(out[8..16].try_into().unwrap()), 1024);

    // Query RLIMIT_RSS (alias for RLIMIT_AS)
    proc.task.vm.lock().write_user_bytes(scratch, &[0u8; 16]).unwrap();
    let act = router.dispatch(&proc, &make_bsd_frame(194, RLIMIT_RSS as u64, scratch, 0), &mut stats);
    expect_ret(act, 0);
    let rss_out = proc.task.vm.lock().read_user_bytes(scratch, 16).unwrap();
    assert_eq!(u64::from_le_bytes(rss_out[8..16].try_into().unwrap()), RLIM_SAVED_MAX);
}

#[test]
fn test_live_iopolicysys_set_get_roundtrip() {
    let (router, proc, scratch) = setup_router_and_proc(1311, 501);
    let mut stats = SyscallStats::default();

    // _iopol_param_t { iop_scope, iop_iotype, iop_policy, iop_pad }
    let mut param = [0u8; 16];
    param[0..4].copy_from_slice(&IOPOL_SCOPE_PROCESS.to_le_bytes());
    param[4..8].copy_from_slice(&IOPOL_TYPE_DISK.to_le_bytes());
    param[8..12].copy_from_slice(&IOPOL_THROTTLE.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(scratch, &param).unwrap();
    let act = router.dispatch(
        &proc,
        &make_bsd_frame(SYS_IOPOLICYSYS, IOPOL_CMD_SET as u64, scratch, 0),
        &mut stats,
    );
    expect_ret(act, 0);

    // Read back with policy field zeroed
    let mut query = [0u8; 16];
    query[0..4].copy_from_slice(&IOPOL_SCOPE_PROCESS.to_le_bytes());
    query[4..8].copy_from_slice(&IOPOL_TYPE_DISK.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(scratch, &query).unwrap();
    let act = router.dispatch(
        &proc,
        &make_bsd_frame(SYS_IOPOLICYSYS, IOPOL_CMD_GET as u64, scratch, 0),
        &mut stats,
    );
    expect_ret(act, 0);
    let out = proc.task.vm.lock().read_user_bytes(scratch, 16).unwrap();
    assert_eq!(i32::from_le_bytes(out[8..12].try_into().unwrap()), IOPOL_THROTTLE);
}
