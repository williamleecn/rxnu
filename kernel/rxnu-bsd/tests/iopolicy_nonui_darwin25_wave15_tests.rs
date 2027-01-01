#![forbid(unsafe_code)]

//! Wave 15 Track 1 — Darwin 25 `iopolicysys` (`#322`) `IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS = 14`,
//! 16-Shard 64B-Aligned `IrqRwLock` `IoPolicySysSubsystem`, & `PRIO_DARWIN_NONUI = 0x1001`
//! Integration Tests (`xnu-12377.121.6/bsd/sys/resource.h` parity).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::thread;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::iopolicysys::{
    default_iopol_policy, is_valid_entitled_reserve_access_policy, is_valid_iopol_iotype,
    IoPolParamWire, IoPolicySysSubsystem, IOPOL_APPLICATION, IOPOL_ATIME_UPDATES_DEFAULT,
    IOPOL_ATIME_UPDATES_OFF, IOPOL_CMD_GET, IOPOL_CMD_SET, IOPOL_DEFAULT, IOPOL_IMPORTANT,
    IOPOL_MATERIALIZE_DATALESS_FILES_BASIC_MASK, IOPOL_MATERIALIZE_DATALESS_FILES_DEFAULT,
    IOPOL_MATERIALIZE_DATALESS_FILES_OFF, IOPOL_MATERIALIZE_DATALESS_FILES_ON,
    IOPOL_MATERIALIZE_DATALESS_FILES_ORIG, IOPOL_NORMAL, IOPOL_SCOPE_DARWIN_BG,
    IOPOL_SCOPE_PROCESS, IOPOL_SCOPE_THREAD, IOPOL_SHARD_COUNT, IOPOL_STANDARD, IOPOL_THROTTLE,
    IOPOL_TYPE_DISK, IOPOL_TYPE_VFS_ALLOW_LOW_SPACE_WRITES, IOPOL_TYPE_VFS_ATIME_UPDATES,
    IOPOL_TYPE_VFS_DISALLOW_RW_FOR_O_EVTONLY, IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS,
    IOPOL_TYPE_VFS_IGNORE_CONTENT_PROTECTION, IOPOL_TYPE_VFS_IGNORE_PERMISSIONS,
    IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_TYPE_VFS_SKIP_MTIME_UPDATE,
    IOPOL_TYPE_VFS_STATFS_NO_DATA_VOLUME, IOPOL_TYPE_VFS_TRIGGER_RESOLVE,
    IOPOL_VFS_ALLOW_LOW_SPACE_WRITES_OFF, IOPOL_VFS_ALLOW_LOW_SPACE_WRITES_ON,
    IOPOL_VFS_CONTENT_PROTECTION_DEFAULT, IOPOL_VFS_CONTENT_PROTECTION_IGNORE,
    IOPOL_VFS_DISALLOW_RW_FOR_O_EVTONLY_DEFAULT, IOPOL_VFS_DISALLOW_RW_FOR_O_EVTONLY_ON,
    IOPOL_VFS_ENTITLED_RESERVE_ACCESS_OFF, IOPOL_VFS_ENTITLED_RESERVE_ACCESS_ON,
    IOPOL_VFS_IGNORE_PERMISSIONS_OFF, IOPOL_VFS_IGNORE_PERMISSIONS_ON,
    IOPOL_VFS_NOCACHE_WRITE_FS_BLKSIZE_DEFAULT, IOPOL_VFS_NOCACHE_WRITE_FS_BLKSIZE_ON,
    IOPOL_VFS_SKIP_MTIME_UPDATE_IGNORE, IOPOL_VFS_SKIP_MTIME_UPDATE_OFF,
    IOPOL_VFS_SKIP_MTIME_UPDATE_ON, IOPOL_VFS_STATFS_FORCE_NO_DATA_VOLUME,
    IOPOL_VFS_STATFS_NO_DATA_VOLUME_DEFAULT, IOPOL_VFS_TRIGGER_RESOLVE_DEFAULT,
    IOPOL_VFS_TRIGGER_RESOLVE_OFF, PROC_POLICY_ACTION_ENABLE, PROC_POLICY_BACKGROUND,
    PROC_POLICY_SCOPE_PROCESS,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_GETPRIORITY, SYS_SETPRIORITY};
use rxnu_bsd::syscall::rlimit_rusage_p66::{
    cleanup_darwin_nonui, darwin_nonui_active_count, get_darwin_nonui, set_darwin_nonui,
    PRIO_DARWIN_NONUI,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn frame3(num: u32, a0: u64, a1: u64, a2: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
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

struct TestEnv {
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
}

impl TestEnv {
    fn new(pid: u32, uid: u32) -> Self {
        let vfs = RamFs::new(false);
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new(pid, uid, Arc::clone(&vfs), false);
        let va = proc
            .task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(0x3F00_0000, false, true, 0x4000, 0, VmProt::RW)
            .unwrap();
        Self { router, proc, va }
    }

    fn ok3(&self, num: u32, a0: u64, a1: u64, a2: u64) -> i64 {
        let mut st = SyscallStats::default();
        match self.router.dispatch(&self.proc, &frame3(num, a0, a1, a2), &mut st) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("expected ReturnToUser, got {:?}", other),
        }
    }

    fn err3(&self, num: u32, a0: u64, a1: u64, a2: u64) -> u32 {
        let mut st = SyscallStats::default();
        match self.router.dispatch(&self.proc, &frame3(num, a0, a1, a2), &mut st) {
            SyscallAction::ReturnBsdError(c) => c,
            other => panic!("expected ReturnBsdError, got {:?}", other),
        }
    }
}

#[test]
fn w15_t1_01_darwin25_iopol_constants_and_predicates() {
    assert_eq!(IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS, 14);
    assert_eq!(IOPOL_VFS_ENTITLED_RESERVE_ACCESS_OFF, 0);
    assert_eq!(IOPOL_VFS_ENTITLED_RESERVE_ACCESS_ON, 1);
    assert_eq!(IOPOL_SHARD_COUNT, 16);
    assert_eq!((IOPOL_APPLICATION, IOPOL_NORMAL), (IOPOL_STANDARD, IOPOL_IMPORTANT));
    assert_eq!((IOPOL_ATIME_UPDATES_DEFAULT, IOPOL_ATIME_UPDATES_OFF), (0, 1));
    assert_eq!(
        (
            IOPOL_MATERIALIZE_DATALESS_FILES_DEFAULT,
            IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
            IOPOL_MATERIALIZE_DATALESS_FILES_ON,
            IOPOL_MATERIALIZE_DATALESS_FILES_ORIG,
            IOPOL_MATERIALIZE_DATALESS_FILES_BASIC_MASK,
        ),
        (0, 1, 2, 4, 3)
    );
    assert_eq!(
        (
            IOPOL_VFS_STATFS_NO_DATA_VOLUME_DEFAULT,
            IOPOL_VFS_STATFS_FORCE_NO_DATA_VOLUME,
        ),
        (0, 1)
    );
    assert_eq!((IOPOL_VFS_TRIGGER_RESOLVE_DEFAULT, IOPOL_VFS_TRIGGER_RESOLVE_OFF), (0, 1));
    assert_eq!((IOPOL_VFS_CONTENT_PROTECTION_DEFAULT, IOPOL_VFS_CONTENT_PROTECTION_IGNORE), (0, 1));
    assert_eq!((IOPOL_VFS_IGNORE_PERMISSIONS_OFF, IOPOL_VFS_IGNORE_PERMISSIONS_ON), (0, 1));
    assert_eq!(
        (
            IOPOL_VFS_SKIP_MTIME_UPDATE_OFF,
            IOPOL_VFS_SKIP_MTIME_UPDATE_ON,
            IOPOL_VFS_SKIP_MTIME_UPDATE_IGNORE,
        ),
        (0, 1, 2)
    );
    assert_eq!(
        (IOPOL_VFS_ALLOW_LOW_SPACE_WRITES_OFF, IOPOL_VFS_ALLOW_LOW_SPACE_WRITES_ON),
        (0, 1)
    );
    assert_eq!(
        (
            IOPOL_VFS_DISALLOW_RW_FOR_O_EVTONLY_DEFAULT,
            IOPOL_VFS_DISALLOW_RW_FOR_O_EVTONLY_ON,
        ),
        (0, 1)
    );
    assert_eq!(
        (IOPOL_VFS_NOCACHE_WRITE_FS_BLKSIZE_DEFAULT, IOPOL_VFS_NOCACHE_WRITE_FS_BLKSIZE_ON),
        (0, 1)
    );
    assert_eq!(PRIO_DARWIN_NONUI, 0x1001);

    for valid in [
        IOPOL_TYPE_DISK,
        IOPOL_TYPE_VFS_ATIME_UPDATES,
        IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
        IOPOL_TYPE_VFS_STATFS_NO_DATA_VOLUME,
        IOPOL_TYPE_VFS_TRIGGER_RESOLVE,
        IOPOL_TYPE_VFS_IGNORE_CONTENT_PROTECTION,
        IOPOL_TYPE_VFS_IGNORE_PERMISSIONS,
        IOPOL_TYPE_VFS_SKIP_MTIME_UPDATE,
        IOPOL_TYPE_VFS_ALLOW_LOW_SPACE_WRITES,
        IOPOL_TYPE_VFS_DISALLOW_RW_FOR_O_EVTONLY,
        IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS,
    ] {
        assert!(is_valid_iopol_iotype(valid), "expected valid iotype {valid}");
    }
    for invalid in [-1, 1, 11, 12, 13, 15, 99] {
        assert!(!is_valid_iopol_iotype(invalid), "expected invalid iotype {invalid}");
    }

    assert!(is_valid_entitled_reserve_access_policy(0));
    assert!(is_valid_entitled_reserve_access_policy(1));
    assert!(!is_valid_entitled_reserve_access_policy(-1));
    assert!(!is_valid_entitled_reserve_access_policy(2));
    assert_eq!(
        default_iopol_policy(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS),
        IOPOL_VFS_ENTITLED_RESERVE_ACCESS_OFF
    );
    assert_eq!(default_iopol_policy(IOPOL_SCOPE_DARWIN_BG, IOPOL_TYPE_DISK), IOPOL_THROTTLE);
    assert_eq!(default_iopol_policy(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK), IOPOL_DEFAULT);
}

#[test]
fn w15_t1_02_entitled_reserve_access_get_set_scopes_and_validation() {
    let sub = IoPolicySysSubsystem::new();
    let (pid, tid_a, tid_b) = (15001u32, 0xA001u64, 0xA002u64);

    // 0-lock defaults
    let proc_get = IoPolParamWire::new(
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS,
        0,
    );
    let thr_get = IoPolParamWire::new(
        IOPOL_SCOPE_THREAD,
        IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS,
        0,
    );
    assert_eq!(sub.active_iopol_entries(), 0);
    assert_eq!(
        sub.iopolicysys_raw(pid, tid_a, IOPOL_CMD_GET, proc_get),
        Ok(IOPOL_VFS_ENTITLED_RESERVE_ACCESS_OFF)
    );
    assert_eq!(
        sub.iopolicysys_raw(pid, tid_a, IOPOL_CMD_GET, thr_get),
        Ok(IOPOL_VFS_ENTITLED_RESERVE_ACCESS_OFF)
    );

    // Process scope ON/OFF roundtrip
    let proc_on = IoPolParamWire::new(
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS,
        IOPOL_VFS_ENTITLED_RESERVE_ACCESS_ON,
    );
    let proc_off = IoPolParamWire::new(
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS,
        IOPOL_VFS_ENTITLED_RESERVE_ACCESS_OFF,
    );
    assert_eq!(
        sub.iopolicysys_raw(pid, tid_a, IOPOL_CMD_SET, proc_on),
        Ok(IOPOL_VFS_ENTITLED_RESERVE_ACCESS_ON)
    );
    assert_eq!(
        sub.iopolicysys_raw(pid, tid_b, IOPOL_CMD_GET, proc_get),
        Ok(IOPOL_VFS_ENTITLED_RESERVE_ACCESS_ON)
    );
    assert_eq!(sub.throttled_scopes_count(), 0);

    // Thread scope isolation
    let thr_on = IoPolParamWire::new(
        IOPOL_SCOPE_THREAD,
        IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS,
        IOPOL_VFS_ENTITLED_RESERVE_ACCESS_ON,
    );
    assert_eq!(
        sub.iopolicysys_raw(pid, tid_a, IOPOL_CMD_SET, thr_on),
        Ok(IOPOL_VFS_ENTITLED_RESERVE_ACCESS_ON)
    );
    assert_eq!(
        sub.iopolicysys_raw(pid, tid_a, IOPOL_CMD_GET, thr_get),
        Ok(IOPOL_VFS_ENTITLED_RESERVE_ACCESS_ON)
    );
    assert_eq!(
        sub.iopolicysys_raw(pid, tid_b, IOPOL_CMD_GET, thr_get),
        Ok(IOPOL_VFS_ENTITLED_RESERVE_ACCESS_OFF)
    );

    // Reject DARWIN_BG scope and policy != 0/1 with EINVAL
    for (cmd, bad) in [
        (
            IOPOL_CMD_GET,
            IoPolParamWire::new(
                IOPOL_SCOPE_DARWIN_BG,
                IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS,
                0,
            ),
        ),
        (
            IOPOL_CMD_SET,
            IoPolParamWire::new(
                IOPOL_SCOPE_DARWIN_BG,
                IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS,
                IOPOL_VFS_ENTITLED_RESERVE_ACCESS_ON,
            ),
        ),
        (
            IOPOL_CMD_SET,
            IoPolParamWire::new(
                IOPOL_SCOPE_PROCESS,
                IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS,
                -1,
            ),
        ),
        (
            IOPOL_CMD_SET,
            IoPolParamWire::new(
                IOPOL_SCOPE_PROCESS,
                IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS,
                2,
            ),
        ),
        (
            IOPOL_CMD_SET,
            IoPolParamWire::new(
                IOPOL_SCOPE_THREAD,
                IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS,
                IOPOL_THROTTLE,
            ),
        ),
    ] {
        assert_eq!(
            sub.iopolicysys_raw(pid, tid_a, cmd, bad),
            Err(Errno::Einval),
            "expected EINVAL for cmd={cmd} param={bad:?}"
        );
    }

    assert_eq!(
        sub.iopolicysys_raw(pid, tid_a, IOPOL_CMD_SET, proc_off),
        Ok(IOPOL_VFS_ENTITLED_RESERVE_ACCESS_OFF)
    );
    assert_eq!(
        sub.iopolicysys_raw(pid, tid_a, IOPOL_CMD_GET, proc_get),
        Ok(IOPOL_VFS_ENTITLED_RESERVE_ACCESS_OFF)
    );
}

#[test]
fn w15_t1_03_zero_lock_fastpath_accounting_and_exit_cleanup() {
    let sub = IoPolicySysSubsystem::new();
    let (pid_a, pid_b) = (15010u32, 15011u32);

    assert_eq!(sub.active_iopol_entries(), 0);
    assert_eq!(sub.active_proc_policy_entries(), 0);
    assert_eq!(sub.throttled_scopes_count(), 0);

    let thr = IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, IOPOL_THROTTLE);
    let std_p = IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, IOPOL_STANDARD);
    let era_on = IoPolParamWire::new(
        IOPOL_SCOPE_THREAD,
        IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS,
        IOPOL_VFS_ENTITLED_RESERVE_ACCESS_ON,
    );

    assert_eq!(sub.iopolicysys_raw(pid_a, 1, IOPOL_CMD_SET, thr), Ok(IOPOL_THROTTLE));
    assert_eq!(sub.iopolicysys_raw(pid_a, 2, IOPOL_CMD_SET, era_on), Ok(1));
    assert_eq!(sub.iopolicysys_raw(pid_b, 3, IOPOL_CMD_SET, thr), Ok(IOPOL_THROTTLE));
    assert_eq!(sub.active_iopol_entries(), 3);
    assert_eq!(sub.throttled_scopes_count(), 2);

    // Overwriting existing entry must not inflate active_iopol_entries
    assert_eq!(sub.iopolicysys_raw(pid_a, 1, IOPOL_CMD_SET, std_p), Ok(IOPOL_STANDARD));
    assert_eq!(sub.active_iopol_entries(), 3);
    assert_eq!(sub.throttled_scopes_count(), 1);

    assert_eq!(
        sub.process_policy_raw(
            0,
            pid_a,
            PROC_POLICY_SCOPE_PROCESS,
            PROC_POLICY_ACTION_ENABLE,
            PROC_POLICY_BACKGROUND,
            0,
            pid_a,
        ),
        Ok(1)
    );
    assert_eq!(sub.active_proc_policy_entries(), 1);

    sub.on_process_exit(pid_a);
    assert_eq!(sub.active_iopol_entries(), 1);
    assert_eq!(sub.active_proc_policy_entries(), 0);
    assert_eq!(sub.throttled_scopes_count(), 1);

    sub.on_process_exit(pid_b);
    assert_eq!(sub.active_iopol_entries(), 0);
    assert_eq!(sub.active_proc_policy_entries(), 0);
    assert_eq!(sub.throttled_scopes_count(), 0);

    // Exiting again on empty state is a safe 0-lock no-op
    sub.on_process_exit(pid_a);
    assert_eq!(sub.active_iopol_entries(), 0);
}

#[test]
fn w15_t1_04_prio_darwin_nonui_syscall_roundtrip_and_errors() {
    let env = TestEnv::new(15050, 501);
    let pid = env.proc.pid;

    assert_eq!(
        env.ok3(SYS_GETPRIORITY, PRIO_DARWIN_NONUI as u64, 0, 0),
        0
    );
    assert_eq!(
        env.ok3(SYS_SETPRIORITY, PRIO_DARWIN_NONUI as u64, 0, 1),
        0
    );
    assert_eq!(
        env.ok3(SYS_GETPRIORITY, PRIO_DARWIN_NONUI as u64, 0, 0),
        1
    );
    assert_eq!(
        env.ok3(SYS_GETPRIORITY, PRIO_DARWIN_NONUI as u64, pid as u64, 0),
        1
    );

    // Invalid prio values rejected with EINVAL
    for bad_prio in [-1i32, 2, 42] {
        assert_eq!(
            env.err3(
                SYS_SETPRIORITY,
                PRIO_DARWIN_NONUI as u64,
                0,
                bad_prio as i64 as u64
            ),
            Errno::Einval as u32
        );
    }

    // Negative who rejected with EINVAL; nonexistent PID > 0 rejected with ESRCH
    assert_eq!(
        env.err3(SYS_GETPRIORITY, PRIO_DARWIN_NONUI as u64, (-1i32) as i64 as u64, 0),
        Errno::Einval as u32
    );
    assert_eq!(
        env.err3(SYS_SETPRIORITY, PRIO_DARWIN_NONUI as u64, (-5i32) as i64 as u64, 1),
        Errno::Einval as u32
    );
    assert_eq!(
        env.err3(SYS_GETPRIORITY, PRIO_DARWIN_NONUI as u64, 999_991, 0),
        Errno::Esrch as u32
    );
    assert_eq!(
        env.err3(SYS_SETPRIORITY, PRIO_DARWIN_NONUI as u64, 999_991, 1),
        Errno::Esrch as u32
    );

    // Clear back to 0 and verify exit cleanup helper
    assert_eq!(
        env.ok3(SYS_SETPRIORITY, PRIO_DARWIN_NONUI as u64, 0, 0),
        0
    );
    assert_eq!(get_darwin_nonui(pid), 0);
    set_darwin_nonui(pid, 1).unwrap();
    assert!(darwin_nonui_active_count() >= 1);
    cleanup_darwin_nonui(pid);
    assert_eq!(get_darwin_nonui(pid), 0);
}

#[test]
fn w15_t1_05_multi_pid_16_shard_concurrency() {
    let sub = Arc::new(IoPolicySysSubsystem::new());
    let mut shards_hit = BTreeSet::new();
    for pid in 15100u32..15164u32 {
        shards_hit.insert(IoPolicySysSubsystem::shard_for_pid(pid));
    }
    assert_eq!(shards_hit.len(), IOPOL_SHARD_COUNT);

    let mut handles = Vec::new();
    for worker in 0u32..8 {
        let s = Arc::clone(&sub);
        handles.push(thread::spawn(move || {
            for offset in 0u32..8 {
                let pid = 15100 + worker * 8 + offset;
                let tid = 0x5000 + pid as u64;
                let set_era = IoPolParamWire::new(
                    IOPOL_SCOPE_PROCESS,
                    IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS,
                    IOPOL_VFS_ENTITLED_RESERVE_ACCESS_ON,
                );
                let get_era = IoPolParamWire::new(
                    IOPOL_SCOPE_PROCESS,
                    IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS,
                    0,
                );
                let set_thr =
                    IoPolParamWire::new(IOPOL_SCOPE_THREAD, IOPOL_TYPE_DISK, IOPOL_THROTTLE);
                assert_eq!(
                    s.iopolicysys_raw(pid, tid, IOPOL_CMD_SET, set_era),
                    Ok(IOPOL_VFS_ENTITLED_RESERVE_ACCESS_ON)
                );
                assert_eq!(
                    s.iopolicysys_raw(pid, tid, IOPOL_CMD_SET, set_thr),
                    Ok(IOPOL_THROTTLE)
                );
                assert_eq!(
                    s.iopolicysys_raw(pid, tid, IOPOL_CMD_GET, get_era),
                    Ok(IOPOL_VFS_ENTITLED_RESERVE_ACCESS_ON)
                );
                assert_eq!(set_darwin_nonui(pid, 1), Ok(()));
                assert_eq!(get_darwin_nonui(pid), 1);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(sub.active_iopol_entries(), 128);
    assert_eq!(sub.throttled_scopes_count(), 64);

    for pid in 15100u32..15164u32 {
        sub.on_process_exit(pid);
        cleanup_darwin_nonui(pid);
        assert_eq!(get_darwin_nonui(pid), 0);
    }
    assert_eq!(sub.active_iopol_entries(), 0);
    assert_eq!(sub.throttled_scopes_count(), 0);
}

#[test]
fn w15_t1_06_iopolicysys_wire_handler_entitled_reserve_access() {
    let env = TestEnv::new(15200, 0);
    let sub = IoPolicySysSubsystem::new();
    let set_bytes = IoPolParamWire::new(
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS,
        IOPOL_VFS_ENTITLED_RESERVE_ACCESS_ON,
    )
    .encode();
    let arg_va = env.va + 0x100;
    env.proc
        .task
        .vm
        .lock()
        .write_user_bytes(arg_va, &set_bytes)
        .unwrap();

    let set_frame = frame3(322, IOPOL_CMD_SET as u64, arg_va, 0);
    assert_eq!(sub.handle_sys_iopolicysys(&env.proc, &set_frame), Ok(0));

    let get_bytes = IoPolParamWire::new(
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS,
        0,
    )
    .encode();
    env.proc
        .task
        .vm
        .lock()
        .write_user_bytes(arg_va, &get_bytes)
        .unwrap();

    let get_frame = frame3(322, IOPOL_CMD_GET as u64, arg_va, 0);
    assert_eq!(sub.handle_sys_iopolicysys(&env.proc, &get_frame), Ok(0));

    let out = env
        .proc
        .task
        .vm
        .lock()
        .read_user_bytes(arg_va, 16)
        .unwrap();
    let decoded = IoPolParamWire::decode(&out).unwrap();
    assert_eq!(decoded.iop_policy, IOPOL_VFS_ENTITLED_RESERVE_ACCESS_ON);
}
