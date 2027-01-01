//! Wave 18 Track 2 — Darwin 25 (`xnu-12377.121.6/bsd/sys/kern_memorystatus.h`)
//! Complete `JETSAM_PRIORITY_*`, `MEMORYSTATUS_CMD_*`, `MEMORYSTATUS_FLAGS_*`,
//! `KEV_MEMORYSTATUS_*`, and `#440 memorystatus_control` / `#453 memorystatus_get_level`
//! Integration Tests.

#![forbid(unsafe_code)]

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::rlimit_ledger_consts::SIZEOF_MEMORYSTATUS_PRIORITY_PROPERTIES;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vm_footprint_jetsam_consts::*;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

#[allow(clippy::too_many_arguments)]
fn make_bsd_frame(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0400,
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

fn expect_ret(act: SyscallAction, expected: i64) {
    match act {
        SyscallAction::ReturnToUser(v) => assert_eq!(v, expected),
        other => panic!("expected ReturnToUser({}), got {:?}", expected, other),
    }
}

fn expect_err(act: SyscallAction, code: u32) {
    match act {
        SyscallAction::ReturnBsdError(c) => assert_eq!(c, code),
        other => panic!("expected ReturnBsdError({}), got {:?}", code, other),
    }
}

fn setup_router_and_proc(pid: u32, uid: u32) -> (Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let vfs = RamFs::new(false);
    let _ = vfs.mkdir("/tmp");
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
fn test_w18_jetsam_priority_bands_darwin25_exact() {
    assert_eq!(JETSAM_PRIORITY_REVISION, 2);
    assert_eq!(JETSAM_PRIORITY_IDLE_HEAD, -2);
    assert_eq!(JETSAM_PRIORITY_IDLE, 0);
    assert_eq!(JETSAM_PRIORITY_ENTITLED_MAX, 9);
    assert_eq!(JETSAM_PRIORITY_IDLE_DEFERRED, 10);
    assert_eq!(JETSAM_PRIORITY_AGING_BAND1, JETSAM_PRIORITY_IDLE_DEFERRED);
    assert_eq!(JETSAM_PRIORITY_AGING_BAND1_STUCK, 15);
    assert_eq!(JETSAM_PRIORITY_BACKGROUND_OPPORTUNISTIC, 20);
    assert_eq!(
        JETSAM_PRIORITY_AGING_BAND2,
        JETSAM_PRIORITY_BACKGROUND_OPPORTUNISTIC
    );
    assert_eq!(JETSAM_PRIORITY_BACKGROUND, 30);
    assert_eq!(JETSAM_PRIORITY_MAIL, 40);
    assert_eq!(JETSAM_PRIORITY_ELEVATED_INACTIVE, JETSAM_PRIORITY_MAIL);
    assert_eq!(JETSAM_PRIORITY_PHONE, 50);
    assert_eq!(JETSAM_PRIORITY_FREEZER, 75);
    assert_eq!(JETSAM_PRIORITY_UI_SUPPORT, 80);
    assert_eq!(JETSAM_PRIORITY_FOREGROUND_SUPPORT, 90);
    assert_eq!(JETSAM_PRIORITY_FOREGROUND, 100);
    assert_eq!(JETSAM_PRIORITY_AUDIO_AND_ACCESSORY, 120);
    assert_eq!(JETSAM_PRIORITY_CONDUCTOR, 130);
    assert_eq!(JETSAM_PRIORITY_DRIVER_APPLE, 150);
    assert_eq!(JETSAM_PRIORITY_HOME, 160);
    assert_eq!(JETSAM_PRIORITY_EXECUTIVE, 170);
    assert_eq!(JETSAM_PRIORITY_IMPORTANT, 180);
    assert_eq!(JETSAM_PRIORITY_DEFAULT, 180);
    assert_eq!(DEFAULT_JETSAM_PRIORITY, 180);
    assert_eq!(JETSAM_PRIORITY_CRITICAL, 190);
    assert_eq!(JETSAM_PRIORITY_TELEPHONY, 190);
    assert_eq!(JETSAM_PRIORITY_MAX, 210);
    assert_eq!(JETSAM_PRIORITY_INTERNAL, 999);

    assert!(is_valid_jetsam_priority(JETSAM_PRIORITY_IDLE_HEAD));
    assert!(is_valid_jetsam_priority(JETSAM_PRIORITY_MAX));
    assert!(!is_valid_jetsam_priority(JETSAM_PRIORITY_IDLE_HEAD - 1));
    assert!(!is_valid_jetsam_priority(JETSAM_PRIORITY_MAX + 1));
    assert!(!is_valid_jetsam_priority(JETSAM_PRIORITY_INTERNAL));
}

#[test]
fn test_w18_kev_memorystatus_notes_states_and_reasons() {
    assert_eq!(MEMORYSTATUS_ENTITLEMENT, "com.apple.private.memorystatus");
    assert_eq!(MEMORYSTATUS_BUFFERSIZE_MAX, 65_536);
    assert_eq!(MEMORYSTATUS_MPE_VERSION_1, 1);

    assert_eq!(KEV_MEMORYSTATUS_SUBCLASS, 3);
    assert_eq!(kMemorystatusLevelNote, 1);
    assert_eq!(kMemorystatusSnapshotNote, 2);
    assert_eq!(kMemorystatusFreezeNote, 3);
    assert_eq!(kMemorystatusPressureNote, 4);

    assert_eq!(kMemorystatusLevelAny, -1);
    assert_eq!(kMemorystatusLevelNormal, 0);
    assert_eq!(kMemorystatusLevelWarning, 1);
    assert_eq!(kMemorystatusLevelUrgent, 2);
    assert_eq!(kMemorystatusLevelCritical, 3);

    assert_eq!(kMemorystatusSuspended, 0x001);
    assert_eq!(kMemorystatusFrozen, 0x002);
    assert_eq!(kMemorystatusWasThawed, 0x004);
    assert_eq!(kMemorystatusTracked, 0x008);
    assert_eq!(kMemorystatusSupportsIdleExit, 0x010);
    assert_eq!(kMemorystatusDirty, 0x020);
    assert_eq!(kMemorystatusAssertion, 0x040);
    assert_eq!(kMemorystatusActive, 0x080);
    assert_eq!(kMemorystatusRelaunchLow, 0x100);
    assert_eq!(kMemorystatusRelaunchMed, 0x200);
    assert_eq!(kMemorystatusRelaunchHigh, 0x400);

    assert_eq!(JETSAM_REASON_INVALID, 0);
    assert_eq!(JETSAM_REASON_MEMORY_HIGHWATER, 2);
    assert_eq!(JETSAM_REASON_MEMORY_PERPROCESSLIMIT, 7);
    assert_eq!(JETSAM_REASON_MEMORY_IDLE_EXIT, 9);
    assert_eq!(JETSAM_REASON_MEMORY_CONCLAVELIMIT, 16);
    assert_eq!(JETSAM_REASON_MEMORY_LONGIDLE_EXIT, 17);
    assert_eq!(JETSAM_REASON_MEMORYSTATUS_MAX, 17);
    assert_eq!(JETSAM_REASON_CPULIMIT, 100);
}

#[test]
fn test_w18_memorystatus_cmds_and_flags_darwin25_exact() {
    assert_eq!(MEMORYSTATUS_CMD_GET_PRIORITY_LIST, 1);
    assert_eq!(MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES, 2);
    assert_eq!(MEMORYSTATUS_CMD_GET_JETSAM_SNAPSHOT, 3);
    assert_eq!(MEMORYSTATUS_CMD_GET_PRESSURE_STATUS, 4);
    assert_eq!(MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK, 5);
    assert_eq!(MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT, 6);
    assert_eq!(MEMORYSTATUS_CMD_SET_MEMLIMIT_PROPERTIES, 7);
    assert_eq!(MEMORYSTATUS_CMD_GET_MEMLIMIT_PROPERTIES, 8);
    assert_eq!(MEMORYSTATUS_CMD_PRIVILEGED_LISTENER_ENABLE, 9);
    assert_eq!(MEMORYSTATUS_CMD_PRIVILEGED_LISTENER_DISABLE, 10);
    assert_eq!(MEMORYSTATUS_CMD_AGGRESSIVE_JETSAM_LENIENT_MODE_ENABLE, 11);
    assert_eq!(MEMORYSTATUS_CMD_AGGRESSIVE_JETSAM_LENIENT_MODE_DISABLE, 12);
    assert_eq!(MEMORYSTATUS_CMD_GET_MEMLIMIT_EXCESS, 13);
    assert_eq!(MEMORYSTATUS_CMD_ELEVATED_INACTIVEJETSAMPRIORITY_ENABLE, 14);
    assert_eq!(MEMORYSTATUS_CMD_ELEVATED_INACTIVEJETSAMPRIORITY_DISABLE, 15);
    assert_eq!(MEMORYSTATUS_CMD_SET_PROCESS_IS_MANAGED, 16);
    assert_eq!(MEMORYSTATUS_CMD_GET_PROCESS_IS_MANAGED, 17);
    assert_eq!(MEMORYSTATUS_CMD_SET_PROCESS_IS_FREEZABLE, 18);
    assert_eq!(MEMORYSTATUS_CMD_GET_PROCESS_IS_FREEZABLE, 19);
    assert_eq!(MEMORYSTATUS_CMD_FREEZER_CONTROL, 20);
    assert_eq!(MEMORYSTATUS_CMD_GET_AGGRESSIVE_JETSAM_LENIENT_MODE, 21);
    assert_eq!(MEMORYSTATUS_CMD_INCREASE_JETSAM_TASK_LIMIT, 22);
    assert_eq!(MEMORYSTATUS_CMD_SET_TESTING_PID, 23);
    assert_eq!(MEMORYSTATUS_CMD_GET_PROCESS_IS_FROZEN, 24);
    assert_eq!(MEMORYSTATUS_CMD_MARK_PROCESS_COALITION_SWAPPABLE, 25);
    assert_eq!(MEMORYSTATUS_CMD_GET_PROCESS_COALITION_IS_SWAPPABLE, 26);
    assert_eq!(MEMORYSTATUS_CMD_CONVERT_MEMLIMIT_MB, 28);
    assert_eq!(MEMORYSTATUS_CMD_SET_DIAG_LIMIT, 30);
    assert_eq!(MEMORYSTATUS_CMD_GET_DIAG_LIMIT, 31);
    assert_eq!(MEMORYSTATUS_CMD_GET_JETSAM_ZPRINT_NAMES, 32);
    assert_eq!(MEMORYSTATUS_CMD_GET_JETSAM_ZPRINT_INFO, 33);
    assert_eq!(MEMORYSTATUS_CMD_GET_JETSAM_ZPRINT_MEMINFO, 34);
    assert_eq!(MEMORYSTATUS_CMD_GET_PRIORITY_LIST_V2, 35);
    assert_eq!(MEMORYSTATUS_CMD_REARM_MEMLIMIT, 36);
    assert_eq!(MEMORYSTATUS_CMD_GET_KILL_COUNTS, 37);
    assert_eq!(MEMORYSTATUS_CMD_GET_CONCLAVE_LIMIT, 38);
    assert_eq!(MEMORYSTATUS_CMD_GRP_SET_PROPERTIES, 100);
    assert_eq!(MEMORYSTATUS_CMD_TEST_JETSAM, 1000);
    assert_eq!(MEMORYSTATUS_CMD_TEST_JETSAM_SORT, 1001);

    assert_eq!(MEMORYSTATUS_FLAGS_SNAPSHOT_ON_DEMAND, 0x1);
    assert_eq!(MEMORYSTATUS_FLAGS_SNAPSHOT_AT_BOOT, 0x2);
    assert_eq!(MEMORYSTATUS_FLAGS_SNAPSHOT_COPY, 0x4);
    assert_eq!(MEMORYSTATUS_FLAGS_GRP_SET_PRIORITY, 0x8);
    assert_eq!(MEMORYSTATUS_FLAGS_GRP_SET_PROBABILITY, 0x10);
    assert_eq!(MEMORYSTATUS_FLAGS_SET_TESTING_PID, 0x20);
    assert_eq!(MEMORYSTATUS_FLAGS_UNSET_TESTING_PID, 0x40);
    assert_eq!(MEMORYSTATUS_FLAGS_SET_IMP_TESTING_PID, 0x80);
    assert_eq!(MEMORYSTATUS_FLAGS_SNAPSHOT_FREEZER, 0x80);
    assert_eq!(MEMORYSTATUS_FLAGS_GRP_SET_FREEZE_PRIORITY, 0x100);
    assert_eq!(MEMORYSTATUS_FLAGS_GRP_SET_DEMOTE_PRIORITY, 0x200);
    assert_eq!(MEMORYSTATUS_FLAGS_REARM_ACTIVE, 0x400);
    assert_eq!(MEMORYSTATUS_FLAGS_REARM_INACTIVE, 0x800);
    assert_eq!(MEMORYSTATUS_SNAPSHOT_ON_DEMAND, 0x1);
    assert_eq!(MEMORYSTATUS_SNAPSHOT_AT_BOOT, 0x2);
    assert_eq!(MEMORYSTATUS_SNAPSHOT_COPY, 0x4);
    assert_eq!(MEMORYSTATUS_SET_PRIORITY_ASSERTION, 0x1);
    assert_eq!(MEMORYSTATUS_MEMLIMIT_ATTR_FATAL, 0x1);
    assert_eq!(MEMORYSTATUS_GET_KILL_COUNTS_CLEAR, 0x1);
}

#[test]
fn test_w18_memorystatus_440_priority_range_validation_and_alias() {
    let (router, proc, scratch) = setup_router_and_proc(1801, 0);
    let mut stats = SyscallStats::default();

    // Out-of-range low priority (-3) -> EINVAL
    let mut props = [0u8; SIZEOF_MEMORYSTATUS_PRIORITY_PROPERTIES];
    props[0..4].copy_from_slice(&(-3i32).to_le_bytes());
    proc.task.vm.lock().write_user_bytes(scratch, &props).unwrap();
    expect_err(
        router.dispatch(
            &proc,
            &make_bsd_frame(
                440,
                MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES as u64,
                proc.pid as u64,
                0,
                scratch,
                SIZEOF_MEMORYSTATUS_PRIORITY_PROPERTIES as u64,
                0,
            ),
            &mut stats,
        ),
        Errno::Einval.code(),
    );

    // Out-of-range high priority (211) -> EINVAL
    props[0..4].copy_from_slice(&211i32.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(scratch, &props).unwrap();
    expect_err(
        router.dispatch(
            &proc,
            &make_bsd_frame(
                440,
                MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES as u64,
                proc.pid as u64,
                0,
                scratch,
                SIZEOF_MEMORYSTATUS_PRIORITY_PROPERTIES as u64,
                0,
            ),
            &mut stats,
        ),
        Errno::Einval.code(),
    );

    // -1 alias normalizes to JETSAM_PRIORITY_DEFAULT (180)
    props[0..4].copy_from_slice(&(-1i32).to_le_bytes());
    props[8..16].copy_from_slice(&0xABCD_1234u64.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(scratch, &props).unwrap();
    expect_ret(
        router.dispatch(
            &proc,
            &make_bsd_frame(
                440,
                MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES as u64,
                proc.pid as u64,
                0,
                scratch,
                SIZEOF_MEMORYSTATUS_PRIORITY_PROPERTIES as u64,
                0,
            ),
            &mut stats,
        ),
        0,
    );
    expect_ret(
        router.dispatch(
            &proc,
            &make_bsd_frame(
                440,
                MEMORYSTATUS_CMD_GET_PRIORITY_LIST_V2 as u64,
                proc.pid as u64,
                0,
                scratch + 128,
                24,
                0,
            ),
            &mut stats,
        ),
        24,
    );
    let entry = proc.task.vm.lock().read_user_bytes(scratch + 128, 24).unwrap();
    assert_eq!(
        i32::from_le_bytes(entry[4..8].try_into().unwrap()),
        JETSAM_PRIORITY_DEFAULT
    );
    assert_eq!(
        u64::from_le_bytes(entry[8..16].try_into().unwrap()),
        0xABCD_1234u64
    );
}

#[test]
fn test_w18_memorystatus_440_memlimit_roundtrip_and_eperm() {
    let (router, proc, scratch) = setup_router_and_proc(1802, 501);
    let mut stats = SyscallStats::default();

    // Non-root cannot mutate another PID's memlimit -> EPERM
    let mut lim = [0u8; SIZEOF_MEMORYSTATUS_MEMLIMIT_PROPERTIES];
    lim[0..4].copy_from_slice(&512i32.to_le_bytes());
    lim[8..12].copy_from_slice(&512i32.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(scratch, &lim).unwrap();
    expect_err(
        router.dispatch(
            &proc,
            &make_bsd_frame(
                440,
                MEMORYSTATUS_CMD_SET_MEMLIMIT_PROPERTIES as u64,
                9999,
                0,
                scratch,
                SIZEOF_MEMORYSTATUS_MEMLIMIT_PROPERTIES as u64,
                0,
            ),
            &mut stats,
        ),
        Errno::Eperm.code(),
    );

    // Self SET -> GET -> INCREASE -> GET -> EXCESS -> REARM
    expect_ret(
        router.dispatch(
            &proc,
            &make_bsd_frame(
                440,
                MEMORYSTATUS_CMD_SET_MEMLIMIT_PROPERTIES as u64,
                proc.pid as u64,
                0,
                scratch,
                SIZEOF_MEMORYSTATUS_MEMLIMIT_PROPERTIES as u64,
                0,
            ),
            &mut stats,
        ),
        0,
    );
    expect_ret(
        router.dispatch(
            &proc,
            &make_bsd_frame(
                440,
                MEMORYSTATUS_CMD_INCREASE_JETSAM_TASK_LIMIT as u64,
                proc.pid as u64,
                128,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );
    expect_ret(
        router.dispatch(
            &proc,
            &make_bsd_frame(
                440,
                MEMORYSTATUS_CMD_GET_MEMLIMIT_PROPERTIES as u64,
                proc.pid as u64,
                0,
                scratch + 64,
                16,
                0,
            ),
            &mut stats,
        ),
        0,
    );
    let out = proc.task.vm.lock().read_user_bytes(scratch + 64, 16).unwrap();
    assert_eq!(i32::from_le_bytes(out[0..4].try_into().unwrap()), 640);
    assert_eq!(i32::from_le_bytes(out[8..12].try_into().unwrap()), 640);

    expect_ret(
        router.dispatch(
            &proc,
            &make_bsd_frame(
                440,
                MEMORYSTATUS_CMD_GET_MEMLIMIT_EXCESS as u64,
                proc.pid as u64,
                0,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );
    expect_ret(
        router.dispatch(
            &proc,
            &make_bsd_frame(
                440,
                MEMORYSTATUS_CMD_REARM_MEMLIMIT as u64,
                proc.pid as u64,
                MEMORYSTATUS_FLAGS_REARM_ACTIVE as u64,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );
}

#[test]
fn test_w18_memorystatus_440_convert_pressure_and_queries() {
    let (router, proc, _scratch) = setup_router_and_proc(1803, 0);
    let mut stats = SyscallStats::default();

    expect_ret(
        router.dispatch(
            &proc,
            &make_bsd_frame(440, MEMORYSTATUS_CMD_GET_PRESSURE_STATUS as u64, 0, 0, 0, 0, 0),
            &mut stats,
        ),
        1,
    );
    expect_ret(
        router.dispatch(
            &proc,
            &make_bsd_frame(
                440,
                MEMORYSTATUS_CMD_CONVERT_MEMLIMIT_MB as u64,
                proc.pid as u64,
                (-1i32) as u32 as u64,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        2048,
    );
    expect_ret(
        router.dispatch(
            &proc,
            &make_bsd_frame(
                440,
                MEMORYSTATUS_CMD_CONVERT_MEMLIMIT_MB as u64,
                proc.pid as u64,
                0,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        2048,
    );
    expect_ret(
        router.dispatch(
            &proc,
            &make_bsd_frame(
                440,
                MEMORYSTATUS_CMD_CONVERT_MEMLIMIT_MB as u64,
                proc.pid as u64,
                768,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        768,
    );
    expect_err(
        router.dispatch(
            &proc,
            &make_bsd_frame(
                440,
                MEMORYSTATUS_CMD_CONVERT_MEMLIMIT_MB as u64,
                proc.pid as u64,
                (-5i32) as u32 as u64,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        Errno::Einval.code(),
    );

    for cmd in [
        MEMORYSTATUS_CMD_GET_PROCESS_IS_MANAGED,
        MEMORYSTATUS_CMD_GET_PROCESS_IS_FREEZABLE,
        MEMORYSTATUS_CMD_GET_AGGRESSIVE_JETSAM_LENIENT_MODE,
        MEMORYSTATUS_CMD_GET_PROCESS_IS_FROZEN,
        MEMORYSTATUS_CMD_GET_PROCESS_COALITION_IS_SWAPPABLE,
    ] {
        expect_ret(
            router.dispatch(
                &proc,
                &make_bsd_frame(440, cmd as u64, proc.pid as u64, 0, 0, 0, 0),
                &mut stats,
            ),
            0,
        );
    }
}

#[test]
fn test_w18_memorystatus_453_get_level_and_efault() {
    let (router, proc, scratch) = setup_router_and_proc(1804, 0);
    let mut stats = SyscallStats::default();

    expect_err(
        router.dispatch(&proc, &make_bsd_frame(453, 0, 0, 0, 0, 0, 0), &mut stats),
        Errno::Efault.code(),
    );
    expect_ret(
        router.dispatch(&proc, &make_bsd_frame(453, scratch, 0, 0, 0, 0, 0), &mut stats),
        0,
    );
    let pct = u32::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(scratch, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert!((5..=95).contains(&pct));
}
