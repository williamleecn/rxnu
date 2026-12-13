//! Stage M105 (`v20.0.0` Major Milestone GA) — External Host Integration Tests for Darwin
//! `#519 register_uexc_handler` User-Space Fast Exception Trampolines, `#433..#436`
//! (`pid_suspend` / `pid_resume` / `pid_hibernate` / `pid_shutdown_sockets`) App-Nap Freeze
//! Lifecycle, `sysctl [1, 186]` (`release=v20.0.0 milestones=105 vtd_domains=21`), and
//! End-to-End `Phase21Hub` (`M101..M105`) Atomic Process-Exit Lifecycle Integration.

#![forbid(unsafe_code)]

use rxnu_bsd::errno::Errno;
use rxnu_bsd::kauth_acl_ext::{
    uid_to_darwin_guid, KauthAce, KauthFileSec, KAUTH_ACE_DENY, KAUTH_ACE_PERMIT,
    KAUTH_VNODE_READ_DATA, KAUTH_VNODE_WRITE_DATA,
};
use rxnu_bsd::phase21_hub::Phase21Hub;
use rxnu_bsd::pid_freeze_uexc::{
    PidFreezeState, PidFreezeUexcSubsystem, UexcRegistration, DEFAULT_HIBERNATE_EVICTED_PAGES,
    KERN_PID_FREEZE_UEXC_SUMMARY_OID, MAX_NESTED_SUSPEND_COUNT, PID_KERNEL_TASK, PID_LAUNCHD,
    SHUTDOWN_SOCKET_LEVEL_DISCONNECT_ALL, SHUTDOWN_SOCKET_LEVEL_DISCONNECT_SVC, SUPERUSER_EUID,
    SYS_PID_HIBERNATE, SYS_PID_RESUME, SYS_PID_SHUTDOWN_SOCKETS, SYS_PID_SUSPEND,
    SYS_REGISTER_UEXC_HANDLER, USER_MAX_CANONICAL_VA, USER_MIN_TRAMPOLINE_VA,
};
use rxnu_bsd::pvpanic::{
    PVPANIC_DIAG_NONFATAL_FLAG, PVPANIC_EVENT_CRASH_LOADED, PVPANIC_EVENT_PANICKED,
    PVPANIC_VTD_DOMAIN_ID,
};
use rxnu_bsd::sysv_sem::{SemOpDesc, IPC_CREAT, IPC_PRIVATE, SEM_UNDO};
use rxnu_bsd::vm_pressure_inherit::{
    VmInheritPolicy, MCL_CURRENT, MCL_FUTURE, VM_INHERIT_NONE, VM_PRESSURE_LEVEL_WARN,
};

const NON_ROOT_EUID: u32 = 501;
const VALID_HANDLER_VA: u64 = 0x0000_0001_0040_2000;
const VALID_STACK_VA: u64 = 0x0000_7000_0008_0000;

#[test]
fn test_m105_01_register_uexc_valid_canonical_trampoline_and_query() {
    assert_eq!(SYS_PID_SUSPEND, 433);
    assert_eq!(SYS_PID_RESUME, 434);
    assert_eq!(SYS_PID_HIBERNATE, 435);
    assert_eq!(SYS_PID_SHUTDOWN_SOCKETS, 436);
    assert_eq!(SYS_REGISTER_UEXC_HANDLER, 519);
    assert_eq!(KERN_PID_FREEZE_UEXC_SUMMARY_OID, 186);

    let subsys = PidFreezeUexcSubsystem::new();
    assert_eq!(subsys.query_uexc(10501), None);

    let reg = subsys.register_uexc_raw(10501, VALID_HANDLER_VA, VALID_STACK_VA).unwrap();
    let expected = UexcRegistration { handler_va: VALID_HANDLER_VA, stack_va: VALID_STACK_VA };
    assert_eq!(reg, Some(expected));
    assert_eq!(subsys.query_uexc(10501), Some(expected));
    assert_eq!(subsys.query_uexc(10599), None);

    let edge = subsys
        .register_uexc_raw(10502, USER_MIN_TRAMPOLINE_VA, USER_MAX_CANONICAL_VA)
        .unwrap();
    let expected_edge = UexcRegistration {
        handler_va: USER_MIN_TRAMPOLINE_VA,
        stack_va: USER_MAX_CANONICAL_VA,
    };
    assert_eq!(edge, Some(expected_edge));
    assert_eq!(subsys.query_uexc(10502), Some(expected_edge));
}

#[test]
fn test_m105_02_register_uexc_rejects_kernel_va_null_page_misaligned_stack_and_half_zero() {
    let subsys = PidFreezeUexcSubsystem::new();
    let pid = 10510;

    for (bad_handler, bad_stack) in [
        (0x0000_8000_0000_0000, VALID_STACK_VA),
        (VALID_HANDLER_VA, 0x0000_8000_0000_0000),
        (0xFFFF_8000_0000_1000, VALID_STACK_VA),
        (VALID_HANDLER_VA, USER_MAX_CANONICAL_VA + 0x10),
        (0x0FF0, VALID_STACK_VA),
        (VALID_HANDLER_VA, 0x0800),
        (VALID_HANDLER_VA, 0x7000_0000_0008),
        (VALID_HANDLER_VA, 0x7000_0000_0001),
        (VALID_HANDLER_VA, 0),
        (0, VALID_STACK_VA),
    ] {
        assert_eq!(subsys.register_uexc_raw(pid, bad_handler, bad_stack), Err(Errno::Einval));
    }
    assert_eq!(subsys.query_uexc(pid), None);
}

#[test]
fn test_m105_03_register_uexc_zero_pair_clean_unregistration() {
    let subsys = PidFreezeUexcSubsystem::new();
    let (pid_a, pid_b) = (10520, 10521);

    subsys.register_uexc_raw(pid_a, VALID_HANDLER_VA, VALID_STACK_VA).unwrap();
    subsys.register_uexc_raw(pid_b, VALID_HANDLER_VA + 0x1000, VALID_STACK_VA + 0x2000).unwrap();
    assert!(subsys.query_uexc(pid_a).is_some());

    assert_eq!(subsys.register_uexc_raw(pid_a, 0, 0), Ok(None));
    assert_eq!(subsys.query_uexc(pid_a), None);
    assert_eq!(subsys.register_uexc_raw(pid_a, 0, 0), Ok(None));
    assert_eq!(
        subsys.query_uexc(pid_b),
        Some(UexcRegistration {
            handler_va: VALID_HANDLER_VA + 0x1000,
            stack_va: VALID_STACK_VA + 0x2000,
        })
    );
}

#[test]
fn test_m105_04_pid_suspend_blocks_kernel_task_launchd_non_root_and_negative_pid() {
    let subsys = PidFreezeUexcSubsystem::new();

    assert_eq!(subsys.pid_suspend_raw(SUPERUSER_EUID, PID_KERNEL_TASK), Err(Errno::Eperm));
    assert_eq!(subsys.pid_suspend_raw(SUPERUSER_EUID, PID_LAUNCHD), Err(Errno::Eperm));
    assert_eq!(subsys.pid_suspend_raw(NON_ROOT_EUID, 2048), Err(Errno::Eperm));
    assert_eq!(subsys.pid_suspend_raw(SUPERUSER_EUID, -1), Err(Errno::Esrch));
    assert_eq!(subsys.pid_suspend_raw(SUPERUSER_EUID, i32::MIN), Err(Errno::Esrch));

    for protected_or_unmodified in [0u32, 1u32, 2048u32] {
        assert_eq!(subsys.query_pid_state(protected_or_unmodified), (PidFreezeState::Awake, 0));
    }
}

#[test]
fn test_m105_05_nested_pid_suspend_and_resume_reference_counting() {
    let subsys = PidFreezeUexcSubsystem::new();
    let pid = 3100i32;

    assert_eq!(subsys.pid_suspend_raw(SUPERUSER_EUID, pid), Ok(1));
    assert_eq!(subsys.query_pid_state(pid as u32), (PidFreezeState::Suspended, 1));

    assert_eq!(subsys.pid_suspend_raw(SUPERUSER_EUID, pid), Ok(2));
    assert_eq!(subsys.query_pid_state(pid as u32), (PidFreezeState::Suspended, 2));

    assert_eq!(subsys.pid_resume_raw(SUPERUSER_EUID, pid), Ok(1));
    assert_eq!(subsys.query_pid_state(pid as u32), (PidFreezeState::Suspended, 1));

    assert_eq!(subsys.pid_resume_raw(SUPERUSER_EUID, pid), Ok(0));
    assert_eq!(subsys.query_pid_state(pid as u32), (PidFreezeState::Awake, 0));

    assert_eq!(subsys.pid_resume_raw(SUPERUSER_EUID, pid), Err(Errno::Einval));
    assert_eq!(subsys.pid_resume_raw(NON_ROOT_EUID, pid), Err(Errno::Eperm));

    for depth in 1..=MAX_NESTED_SUSPEND_COUNT {
        assert_eq!(subsys.pid_suspend_raw(SUPERUSER_EUID, 3101), Ok(depth));
    }
    assert_eq!(subsys.pid_suspend_raw(SUPERUSER_EUID, 3101), Err(Errno::Einval));
}

#[test]
fn test_m105_06_pid_hibernate_state_machine_and_evicted_page_accounting() {
    let subsys = PidFreezeUexcSubsystem::new();
    let pid = 4200i32;

    assert_eq!(subsys.pid_hibernate_raw(SUPERUSER_EUID, pid, 96), Err(Errno::Einval));
    assert_eq!(subsys.pid_hibernate_raw(NON_ROOT_EUID, pid, 96), Err(Errno::Eperm));
    assert_eq!(subsys.pid_hibernate_raw(SUPERUSER_EUID, PID_LAUNCHD, 96), Err(Errno::Eperm));

    assert_eq!(subsys.pid_suspend_raw(SUPERUSER_EUID, pid), Ok(1));
    assert_eq!(subsys.pid_suspend_raw(SUPERUSER_EUID, pid), Ok(2));
    assert_eq!(subsys.pid_hibernate_raw(SUPERUSER_EUID, pid, 96), Ok(96));
    assert_eq!(subsys.query_pid_state(pid as u32), (PidFreezeState::Hibernated, 2));

    assert_eq!(subsys.pid_resume_raw(SUPERUSER_EUID, pid), Ok(1));
    assert_eq!(subsys.query_pid_state(pid as u32), (PidFreezeState::Hibernated, 1));
    assert_eq!(subsys.pid_resume_raw(SUPERUSER_EUID, pid), Ok(0));
    assert_eq!(subsys.query_pid_state(pid as u32), (PidFreezeState::Awake, 0));

    assert_eq!(subsys.pid_suspend_raw(SUPERUSER_EUID, 4201), Ok(1));
    assert_eq!(
        subsys.pid_hibernate_raw(SUPERUSER_EUID, 4201, 0),
        Ok(DEFAULT_HIBERNATE_EVICTED_PAGES)
    );
    assert!(subsys.format_summary().contains("evicted_pages=128"));
}

#[test]
fn test_m105_07_pid_shutdown_sockets_level_validation() {
    let subsys = PidFreezeUexcSubsystem::new();
    let pid = 5300i32;

    assert_eq!(
        subsys.pid_shutdown_sockets_raw(SUPERUSER_EUID, pid, SHUTDOWN_SOCKET_LEVEL_DISCONNECT_SVC),
        Ok(1)
    );
    assert_eq!(
        subsys.pid_shutdown_sockets_raw(SUPERUSER_EUID, pid, SHUTDOWN_SOCKET_LEVEL_DISCONNECT_ALL),
        Ok(2)
    );

    for bad_level in [0, 3, -1, i32::MAX] {
        assert_eq!(subsys.pid_shutdown_sockets_raw(SUPERUSER_EUID, pid, bad_level), Err(Errno::Einval));
    }
    assert_eq!(
        subsys.pid_shutdown_sockets_raw(NON_ROOT_EUID, pid, SHUTDOWN_SOCKET_LEVEL_DISCONNECT_SVC),
        Err(Errno::Eperm)
    );
    assert_eq!(
        subsys.pid_shutdown_sockets_raw(SUPERUSER_EUID, PID_LAUNCHD, SHUTDOWN_SOCKET_LEVEL_DISCONNECT_ALL),
        Err(Errno::Eperm)
    );
}

#[test]
fn test_m105_08_on_process_exit_cleans_up_uexc_and_frozen_pid_slots() {
    let subsys = PidFreezeUexcSubsystem::new();
    let (pid_susp, pid_hib, pid_survivor) = (6100u32, 6101u32, 6102u32);

    for p in [pid_susp, pid_hib, pid_survivor] {
        subsys.register_uexc_raw(p, VALID_HANDLER_VA, VALID_STACK_VA).unwrap();
        subsys.pid_suspend_raw(SUPERUSER_EUID, p as i32).unwrap();
    }
    subsys.pid_hibernate_raw(SUPERUSER_EUID, pid_hib as i32, 64).unwrap();

    subsys.on_process_exit(pid_susp);
    subsys.on_process_exit(pid_hib);

    assert_eq!(subsys.query_uexc(pid_susp), None);
    assert_eq!(subsys.query_pid_state(pid_susp), (PidFreezeState::Awake, 0));
    assert_eq!(subsys.query_uexc(pid_hib), None);
    assert_eq!(subsys.query_pid_state(pid_hib), (PidFreezeState::Awake, 0));

    assert!(subsys.query_uexc(pid_survivor).is_some());
    assert_eq!(subsys.query_pid_state(pid_survivor), (PidFreezeState::Suspended, 1));
}

#[test]
fn test_m105_09_format_summary_v20_milestone_and_exact_counters() {
    let subsys = PidFreezeUexcSubsystem::new();
    assert_eq!(
        subsys.format_summary(),
        "release=v20.0.0 milestones=105 vtd_domains=21 uexc_handlers=0 suspended_pids=0 hibernated_pids=0 suspend_ops=0 resume_ops=0 hibernate_ops=0 evicted_pages=0 socket_shutdowns=0"
    );

    subsys.register_uexc_raw(7001, VALID_HANDLER_VA, VALID_STACK_VA).unwrap();
    subsys.register_uexc_raw(7002, VALID_HANDLER_VA + 0x1000, VALID_STACK_VA + 0x1000).unwrap();

    subsys.pid_suspend_raw(SUPERUSER_EUID, 7001).unwrap();
    subsys.pid_suspend_raw(SUPERUSER_EUID, 7002).unwrap();
    subsys.pid_suspend_raw(SUPERUSER_EUID, 7002).unwrap();
    subsys.pid_resume_raw(SUPERUSER_EUID, 7002).unwrap();
    subsys.pid_suspend_raw(SUPERUSER_EUID, 7003).unwrap();
    subsys.pid_hibernate_raw(SUPERUSER_EUID, 7003, 80).unwrap();
    subsys.pid_shutdown_sockets_raw(SUPERUSER_EUID, 7001, SHUTDOWN_SOCKET_LEVEL_DISCONNECT_SVC).unwrap();
    subsys.pid_shutdown_sockets_raw(SUPERUSER_EUID, 7003, SHUTDOWN_SOCKET_LEVEL_DISCONNECT_ALL).unwrap();

    let expected = "release=v20.0.0 milestones=105 vtd_domains=21 uexc_handlers=2 suspended_pids=2 hibernated_pids=1 suspend_ops=4 resume_ops=1 hibernate_ops=1 evicted_pages=80 socket_shutdowns=2";
    assert_eq!(subsys.format_summary(), expected);
    assert_eq!(subsys.telemetry_summary(), expected);
}

#[test]
fn test_m105_10_phase21_hub_end_to_end_integration_and_atomic_process_exit() {
    let hub = Phase21Hub::new();
    let pid = 8805u32;

    // 1. M101 `sysv_sem`: seed `semval = 5`, acquire `-3` with `SEM_UNDO` (`semval -> 2`).
    let semid = hub.sysv_sem.semget_raw(0, 0, IPC_PRIVATE, 1, IPC_CREAT | 0o600).unwrap();
    hub.sysv_sem.semctl_setval(0, 0, semid, 0, 5, 1_735_689_700).unwrap();
    let acquire = [SemOpDesc { sem_num: 0, sem_op: -3, sem_flg: SEM_UNDO }];
    hub.sysv_sem.semop_raw(pid, 0, 0, semid, &acquire, 1_735_689_701).unwrap();
    assert_eq!(hub.sysv_sem.semctl_getval(0, 0, semid, 0), Ok(2));
    assert_eq!(hub.sysv_sem.undo_ops_count(), 1);

    // 2. M102 `kauth_acl_ext`: attach Darwin `KauthFileSec` ACL and evaluate PERMIT / DENY ACEs.
    let fsec = KauthFileSec::from_uid_gid(
        0,
        0,
        0,
        vec![
            KauthAce::new(uid_to_darwin_guid(501), KAUTH_ACE_PERMIT, KAUTH_VNODE_READ_DATA),
            KauthAce::new(uid_to_darwin_guid(502), KAUTH_ACE_DENY, KAUTH_VNODE_WRITE_DATA),
        ],
    );
    hub.kauth_acl_ext.set_path_security("/tmp/m105_v20_acl", 0, 0, 0o600, Some(fsec));
    assert_eq!(hub.kauth_acl_ext.acl_nodes_count(), 1);
    assert_eq!(
        hub.kauth_acl_ext.evaluate_access("/tmp/m105_v20_acl", 501, 20, KAUTH_VNODE_READ_DATA, None),
        Ok(())
    );
    assert_eq!(
        hub.kauth_acl_ext.evaluate_access("/tmp/m105_v20_acl", 502, 20, KAUTH_VNODE_WRITE_DATA, None),
        Err(Errno::Eacces)
    );

    // 3. M103 `vm_pressure_inherit`: `VM_INHERIT_NONE`, `mlockall` (64 wired pages), & pressure ring.
    hub.vm_pressure_inherit.minherit_raw(pid, 0x1000_0000, 0x2000, VM_INHERIT_NONE).unwrap();
    assert_eq!(hub.vm_pressure_inherit.query_region_policy(pid, 0x1000_0000), VmInheritPolicy::None);
    assert_eq!(hub.vm_pressure_inherit.mlockall_raw(pid, MCL_CURRENT | MCL_FUTURE, 64, 1024), Ok(64));
    hub.vm_pressure_inherit.record_reclaim_event(100, 48, VM_PRESSURE_LEVEL_WARN);
    assert_eq!(
        hub.vm_pressure_inherit.vm_pressure_monitor_raw(false, 10, 105),
        Ok((VM_PRESSURE_LEVEL_WARN, 48))
    );

    // 4. M104 `pvpanic`: VT-d Domain 21 non-fatal `CRASH_LOADED` handshake + diagnostic crumb ring.
    hub.pvpanic.attach_pci_presence(
        true,
        PVPANIC_EVENT_PANICKED | PVPANIC_EVENT_CRASH_LOADED,
        PVPANIC_VTD_DOMAIN_ID,
    );
    let armed = hub.pvpanic.arm_crash_loaded();
    assert_eq!(armed & PVPANIC_EVENT_PANICKED, 0);
    assert_eq!(hub.pvpanic.stage_crumb(pid, [0xA5; 16], PVPANIC_DIAG_NONFATAL_FLAG, b"m105-v20-ga"), 1);
    assert_eq!(hub.pvpanic.telemetry_snapshot().vtd_domain, 21);

    // 5. M105 `pid_freeze_uexc`: register `uexc` trampoline, suspend, and hibernate `pid`.
    hub.pid_freeze_uexc.register_uexc_raw(pid, VALID_HANDLER_VA, VALID_STACK_VA).unwrap();
    hub.pid_freeze_uexc.pid_suspend_raw(SUPERUSER_EUID, pid as i32).unwrap();
    hub.pid_freeze_uexc.pid_hibernate_raw(SUPERUSER_EUID, pid as i32, 64).unwrap();

    // Atomic `Phase21Hub::on_process_exit(pid)` rolls back SEM_UNDO, unwires mlockall, & clears uexc/freeze.
    hub.on_process_exit(pid);

    assert_eq!(hub.sysv_sem.semctl_getval(0, 0, semid, 0), Ok(5));
    assert_eq!(hub.sysv_sem.exit_rollbacks_count(), 1);
    assert_eq!(hub.vm_pressure_inherit.wired_pages_count(), 0);
    assert_eq!(hub.vm_pressure_inherit.mlockall_procs_count(), 0);
    assert_eq!(hub.vm_pressure_inherit.inherit_none_regions_count(), 0);
    assert_eq!(hub.vm_pressure_inherit.lookup_mlockall_entry(pid), None);
    assert_eq!(hub.pid_freeze_uexc.query_uexc(pid), None);
    assert_eq!(hub.pid_freeze_uexc.query_pid_state(pid), (PidFreezeState::Awake, 0));
}
