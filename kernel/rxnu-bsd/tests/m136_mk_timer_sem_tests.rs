//! Stage M136 (`v26.1.0`, Phase XXVIII) — External Host Integration Tests for Darwin Mach
//! `mk_timer` (`Trap #91..#95` `IKOT_TIMER` Critical/Leeway Deadline Port Delivery), Stateful
//! `semaphore` (`MIG 3418/3419`, `Trap #33..#39`), `lock_set` (`MIG 3426/3427`,
//! `MIG 617000..617005` Ownership Handoff), `Trap #61 thread_switch`, `MkTimerSemCtlWire` (24B)
//! `sysctl [1, 217]` Codec, and `on_process_exit` Reclamation.

#![forbid(unsafe_code)]

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mk_timer_sem::*;

#[test]
fn test_m136_01_mk_timer_sem_constants_traps_and_mig_identifiers() {
    assert_eq!(KERN_MK_TIMER_SEM_SUMMARY_OID, 217);
    assert_eq!(CTL_KERN_MK_TIMER_SEM_SUMMARY, 217);
    assert_eq!(IKOT_TIMER, 8);

    assert_eq!(TRAP_SEMAPHORE_SIGNAL, 33);
    assert_eq!(TRAP_SEMAPHORE_SIGNAL_ALL, 34);
    assert_eq!(TRAP_SEMAPHORE_SIGNAL_THREAD, 35);
    assert_eq!(TRAP_SEMAPHORE_WAIT, 36);
    assert_eq!(TRAP_SEMAPHORE_WAIT_SIGNAL, 37);
    assert_eq!(TRAP_SEMAPHORE_TIMEDWAIT, 38);
    assert_eq!(TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL, 39);
    assert_eq!(TRAP_THREAD_SWITCH, 61);

    assert_eq!(TRAP_MK_TIMER_CREATE, 91);
    assert_eq!(TRAP_MK_TIMER_DESTROY, 92);
    assert_eq!(TRAP_MK_TIMER_ARM, 93);
    assert_eq!(TRAP_MK_TIMER_CANCEL, 94);
    assert_eq!(TRAP_MK_TIMER_ARM_LEEWAY, 95);

    assert_eq!((MK_TIMER_NORMAL, MK_TIMER_CRITICAL), (0, 1));
    assert_eq!(
        (SYNC_POLICY_FIFO, SYNC_POLICY_FIXED_PRIORITY, SYNC_POLICY_REVERSED),
        (0, 1, 2)
    );
    assert_eq!((SWITCH_OPTION_NONE, SWITCH_OPTION_DEPRESS, SWITCH_OPTION_WAIT), (0, 1, 2));
    assert_eq!((MIG_SEMAPHORE_CREATE, MIG_SEMAPHORE_DESTROY), (3418, 3419));
    assert_eq!((MIG_LOCK_SET_CREATE, MIG_LOCK_SET_DESTROY), (3426, 3427));
    assert_eq!(
        (
            MIG_LOCK_SET_SUBSYSTEM_BASE,
            MIG_LOCK_ACQUIRE,
            MIG_LOCK_RELEASE,
            MIG_LOCK_TRY,
            MIG_LOCK_MAKE_STABLE,
            MIG_LOCK_HANDOFF,
            MIG_LOCK_HANDOFF_ACCEPT,
        ),
        (617_000, 617_000, 617_001, 617_002, 617_003, 617_004, 617_005)
    );
    assert_eq!(
        (LOCK_SET_MIN_LOCKS, LOCK_SET_MAX_LOCKS, MK_TIMER_SEM_INITIAL_ID, MK_TIMER_SEM_CTL_WIRE_LEN),
        (1, 64, 1, 24)
    );
    assert_eq!(
        (
            MKSEM_OP_TIMER_CREATE_ARM_LEEWAY,
            MKSEM_OP_TIMER_FIRE_OR_CANCEL,
            MKSEM_OP_SEM_LIFECYCLE,
            MKSEM_OP_LOCKSET_HANDOFF,
        ),
        (1, 2, 3, 4)
    );
}

#[test]
fn test_m136_02_mk_timer_sem_ctl_wire_24b_codec() {
    assert_eq!(
        (MkTimerSemCtlWire::WIRE_LEN, core::mem::size_of::<MkTimerSemCtlWire>()),
        (24, 24)
    );

    let wire = MkTimerSemCtlWire::new(
        MKSEM_OP_TIMER_CREATE_ARM_LEEWAY,
        0x1020,
        MK_TIMER_CRITICAL as u32,
        250_000,
        0x0001_2345_6789_ABCD,
    );
    let raw = wire.encode();
    assert_eq!(raw.len(), 24);
    assert_eq!(MkTimerSemCtlWire::decode(&raw), Some(wire));
    assert_eq!(
        MkTimerSemCtlWire::decode(&MkTimerSemCtlWire::default().encode()),
        Some(MkTimerSemCtlWire::default())
    );
    assert_eq!(MkTimerSemCtlWire::decode(&raw[..23]), None);
    assert_eq!(MkTimerSemCtlWire::decode(&[]), None);
}

#[test]
fn test_m136_03_mk_timer_create_arm_leeway_normal_critical_and_invalid_flags() {
    let sub = MkTimerSemSubsystem::new();
    let (pid_a, pid_b) = (13610u32, 13611u32);

    assert_eq!(sub.timer_create_raw(pid_a, 0), Err(Errno::Einval));
    assert_eq!(sub.active_timers_count(), 0);

    let t1 = sub.timer_create_raw(pid_a, 0x301).unwrap();
    let t2 = sub.timer_create_raw(pid_b, 0x302).unwrap();
    assert_eq!((t1, t2), (1, 2));
    assert_eq!(sub.inspect_timer(t1), Some((pid_a, 0x301, false, MK_TIMER_NORMAL, 0, 0)));
    assert_eq!((sub.active_timers_count(), sub.timers_created_count()), (2, 2));

    // Reject wrong owner PID, unknown timer ID, invalid flags (`(flags & !1) != 0`), and `deadline_ns == 0`.
    assert_eq!(sub.timer_arm_leeway_raw(pid_b, t1, MK_TIMER_NORMAL, 1_000_000, 0), Err(Errno::Enoent));
    assert_eq!(sub.timer_arm_leeway_raw(pid_a, 999, MK_TIMER_NORMAL, 1_000_000, 0), Err(Errno::Enoent));
    assert_eq!(sub.timer_arm_leeway_raw(pid_a, t1, 2, 1_000_000, 5_000), Err(Errno::Einval));
    assert_eq!(sub.timer_arm_leeway_raw(pid_a, t1, 0x8000_0000, 1_000_000, 5_000), Err(Errno::Einval));
    assert_eq!(sub.timer_arm_leeway_raw(pid_a, t1, MK_TIMER_CRITICAL, 0, 5_000), Err(Errno::Einval));

    // Arm `t1` with `MK_TIMER_NORMAL` and `t2` with `MK_TIMER_CRITICAL`.
    assert_eq!(sub.timer_arm_leeway_raw(pid_a, t1, MK_TIMER_NORMAL, 5_000_000, 50_000), Ok(()));
    assert_eq!(sub.inspect_timer(t1), Some((pid_a, 0x301, true, MK_TIMER_NORMAL, 5_000_000, 50_000)));
    assert_eq!((sub.timers_armed_count(), sub.critical_arms_count()), (1, 0));

    assert_eq!(sub.timer_arm_leeway_raw(pid_b, t2, MK_TIMER_CRITICAL, 9_500_000, 10_000), Ok(()));
    assert_eq!(sub.inspect_timer(t2), Some((pid_b, 0x302, true, MK_TIMER_CRITICAL, 9_500_000, 10_000)));
    assert_eq!((sub.timers_armed_count(), sub.critical_arms_count()), (2, 1));

    // Re-arming via `timer_arm_raw` resets flags to `MK_TIMER_NORMAL` and `leeway_ns` to `0`.
    assert_eq!(sub.timer_arm_raw(pid_b, t2, 12_000_000), Ok(()));
    assert_eq!(sub.inspect_timer(t2), Some((pid_b, 0x302, true, MK_TIMER_NORMAL, 12_000_000, 0)));
    assert_eq!((sub.timers_armed_count(), sub.critical_arms_count()), (3, 1));
}

#[test]
fn test_m136_04_mk_timer_cancel_returns_previous_deadline_and_destroy_ownership() {
    let sub = MkTimerSemSubsystem::new();
    let (pid_a, pid_b) = (13620u32, 13621u32);

    let tid = sub.timer_create_raw(pid_a, 0x401).unwrap();
    assert_eq!(sub.timer_cancel_raw(pid_a, tid), Ok(0));
    assert_eq!(sub.timers_canceled_count(), 1);

    sub.timer_arm_leeway_raw(pid_a, tid, MK_TIMER_CRITICAL, 77_700_000, 2_500).unwrap();

    assert_eq!(sub.timer_cancel_raw(pid_b, tid), Err(Errno::Enoent));
    assert_eq!(sub.timer_destroy_raw(pid_b, tid), Err(Errno::Enoent));

    assert_eq!(sub.timer_cancel_raw(pid_a, tid), Ok(77_700_000));
    assert_eq!(sub.inspect_timer(tid), Some((pid_a, 0x401, false, MK_TIMER_NORMAL, 0, 0)));
    assert_eq!(sub.timer_cancel_raw(pid_a, tid), Ok(0));
    assert_eq!(sub.timers_canceled_count(), 3);

    assert_eq!(sub.timer_destroy_raw(pid_a, tid), Ok(()));
    assert_eq!(sub.inspect_timer(tid), None);
    assert_eq!(sub.timer_destroy_raw(pid_a, tid), Err(Errno::Enoent));
    assert_eq!(sub.active_timers_count(), 0);
}

#[test]
fn test_m136_05_semaphore_create_signal_trywait_and_destroy_lifecycle() {
    let sub = MkTimerSemSubsystem::new();
    let (pid_a, pid_b) = (13630u32, 13631u32);

    assert_eq!(sub.semaphore_create_raw(pid_a, SYNC_POLICY_REVERSED, 0), Err(Errno::Einval));
    assert_eq!(sub.semaphore_create_raw(pid_a, -1, 0), Err(Errno::Einval));
    assert_eq!(sub.semaphore_create_raw(pid_a, SYNC_POLICY_FIFO, -1), Err(Errno::Einval));
    assert_eq!(sub.semaphore_signal_raw(99), Err(Errno::Enoent));
    assert_eq!(sub.semaphore_trywait_raw(99), Err(Errno::Enoent));

    let s1 = sub.semaphore_create_raw(pid_a, SYNC_POLICY_FIFO, 0).unwrap();
    let s2 = sub.semaphore_create_raw(pid_b, SYNC_POLICY_FIXED_PRIORITY, 2).unwrap();
    assert_eq!((s1, s2), (1, 2));
    assert_eq!(sub.inspect_semaphore(s1), Some((pid_a, SYNC_POLICY_FIFO, 0)));
    assert_eq!(sub.inspect_semaphore(s2), Some((pid_b, SYNC_POLICY_FIXED_PRIORITY, 2)));
    assert_eq!((sub.active_semaphores_count(), sub.sems_created_count()), (2, 2));

    // `trywait` on count `0` returns `Ok(false)` without incrementing `sem_ops`.
    assert_eq!(sub.semaphore_trywait_raw(s1), Ok(false));
    assert_eq!(sub.sem_ops_count(), 0);

    assert_eq!(sub.semaphore_signal_raw(s1), Ok(1));
    assert_eq!(sub.semaphore_signal_raw(s1), Ok(2));
    assert_eq!(sub.semaphore_trywait_raw(s1), Ok(true));
    assert_eq!(sub.semaphore_trywait_raw(s1), Ok(true));
    assert_eq!(sub.semaphore_trywait_raw(s1), Ok(false));
    assert_eq!(sub.inspect_semaphore(s1), Some((pid_a, SYNC_POLICY_FIFO, 0)));
    assert_eq!(sub.sem_ops_count(), 4);

    assert_eq!(sub.semaphore_destroy_raw(pid_b, s1), Err(Errno::Enoent));
    assert_eq!(sub.semaphore_destroy_raw(pid_a, s1), Ok(()));
    assert_eq!(sub.inspect_semaphore(s1), None);
    assert_eq!(sub.semaphore_destroy_raw(pid_a, s1), Err(Errno::Enoent));
    assert_eq!(sub.active_semaphores_count(), 1);
}

#[test]
fn test_m136_06_lock_set_create_acquire_handoff_destroy_and_thread_switch() {
    let sub = MkTimerSemSubsystem::new();
    let (pid_a, pid_b) = (13640u32, 13641u32);

    assert_eq!(sub.lock_set_create_raw(pid_a, 0), Err(Errno::Einval));
    assert_eq!(sub.lock_set_create_raw(pid_a, LOCK_SET_MAX_LOCKS + 1), Err(Errno::Einval));

    let ls = sub.lock_set_create_raw(pid_a, 4).unwrap();
    assert_eq!(ls, 1);
    assert_eq!(sub.inspect_lock_owner(ls, 0), Some((pid_a, 4, pid_a, 0)));
    assert_eq!(sub.inspect_lock_owner(ls, 4), None);
    assert_eq!((sub.active_lock_sets_count(), sub.lock_sets_created_count()), (1, 1));

    assert_eq!(sub.lock_acquire_handoff_raw(pid_a, 999, 0, 0xAA01), Err(Errno::Enoent));
    assert_eq!(sub.lock_acquire_handoff_raw(pid_a, ls, 4, 0xAA01), Err(Errno::Einval));
    assert_eq!(sub.lock_acquire_handoff_raw(pid_a, ls, 0, 0), Err(Errno::Einval));

    assert_eq!(sub.lock_acquire_handoff_raw(pid_a, ls, 2, 0xAA01), Ok(()));
    assert_eq!(sub.inspect_lock_owner(ls, 2), Some((pid_a, 4, pid_a, 0xAA01)));
    assert_eq!(sub.lock_acquire_handoff_raw(pid_b, ls, 2, 0xBB02), Ok(()));
    assert_eq!(sub.inspect_lock_owner(ls, 2), Some((pid_a, 4, pid_b, 0xBB02)));
    assert_eq!(sub.lock_handoffs_count(), 2);

    for opt in [SWITCH_OPTION_NONE, SWITCH_OPTION_DEPRESS, SWITCH_OPTION_WAIT] {
        assert_eq!(sub.thread_switch_raw(0, opt, 10), Ok(()));
    }
    assert_eq!(sub.thread_switch_raw(0, 99, 0), Err(Errno::Einval));
    assert_eq!(sub.thread_switches_count(), 3);

    assert_eq!(sub.lock_set_destroy_raw(pid_b, ls), Err(Errno::Enoent));
    assert_eq!(sub.lock_set_destroy_raw(pid_a, ls), Ok(()));
    assert_eq!(sub.inspect_lock_owner(ls, 0), None);
    assert_eq!(sub.active_lock_sets_count(), 0);
}

#[test]
fn test_m136_07_apply_sysctl_ctl_wire_end_to_end_dispatch() {
    let sub = MkTimerSemSubsystem::default();
    let pid = 13650u32;

    assert_eq!(sub.apply_sysctl_ctl_wire(pid, &[0u8; 23]), Err(Errno::Einval));
    assert_eq!(
        sub.apply_sysctl_ctl_wire(pid, &MkTimerSemCtlWire::new(99, 0, 0, 0, 0).encode()),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.apply_sysctl_ctl_wire(
            pid,
            &MkTimerSemCtlWire::new(MKSEM_OP_TIMER_CREATE_ARM_LEEWAY, 1, 2, 0, 1_000).encode()
        ),
        Err(Errno::Einval)
    );

    let w_arm = MkTimerSemCtlWire::new(
        MKSEM_OP_TIMER_CREATE_ARM_LEEWAY,
        0x77,
        MK_TIMER_CRITICAL as u32,
        15_000,
        50_000_000,
    );
    assert_eq!(sub.apply_sysctl_ctl_wire(pid, &w_arm.encode()), Ok(()));
    assert_eq!(sub.inspect_timer(1), Some((pid, 0x77, true, MK_TIMER_CRITICAL, 50_000_000, 15_000)));

    let w_cancel = MkTimerSemCtlWire::new(MKSEM_OP_TIMER_FIRE_OR_CANCEL, 0, 0, 0, 0);
    assert_eq!(sub.apply_sysctl_ctl_wire(pid, &w_cancel.encode()), Ok(()));
    assert_eq!(sub.inspect_timer(1), Some((pid, 0x77, false, MK_TIMER_NORMAL, 0, 0)));

    let w_sem = MkTimerSemCtlWire::new(MKSEM_OP_SEM_LIFECYCLE, 0, SYNC_POLICY_FIFO as u32, 1, 0);
    assert_eq!(sub.apply_sysctl_ctl_wire(pid, &w_sem.encode()), Ok(()));
    assert_eq!(sub.inspect_semaphore(1), Some((pid, SYNC_POLICY_FIFO, 1)));
    assert_eq!(sub.sem_ops_count(), 2);

    let w_sem_missing = MkTimerSemCtlWire::new(MKSEM_OP_SEM_LIFECYCLE, 999, 0, 0, 0);
    assert_eq!(sub.apply_sysctl_ctl_wire(pid, &w_sem_missing.encode()), Err(Errno::Enoent));

    let w_ls_create = MkTimerSemCtlWire::new(MKSEM_OP_LOCKSET_HANDOFF, 0, 8, 3, 0xABCD);
    assert_eq!(sub.apply_sysctl_ctl_wire(pid, &w_ls_create.encode()), Ok(()));
    assert_eq!(sub.inspect_lock_owner(1, 3), Some((pid, 8, pid, 0xABCD)));

    let w_ls_handoff = MkTimerSemCtlWire::new(MKSEM_OP_LOCKSET_HANDOFF, 1, 3, 0, 0xDCBA);
    assert_eq!(sub.apply_sysctl_ctl_wire(pid, &w_ls_handoff.encode()), Ok(()));
    assert_eq!(sub.inspect_lock_owner(1, 3), Some((pid, 8, pid, 0xDCBA)));
    assert_eq!(sub.lock_handoffs_count(), 2);
}

#[test]
fn test_m136_08_on_process_exit_reclaims_timers_semaphores_and_lock_sets() {
    let sub = MkTimerSemSubsystem::new();
    let (pid_exit, pid_keep) = (13680u32, 13681u32);

    let t_exit = sub.timer_create_raw(pid_exit, 0x11).unwrap();
    let t_keep = sub.timer_create_raw(pid_keep, 0x22).unwrap();
    let s_exit = sub.semaphore_create_raw(pid_exit, SYNC_POLICY_FIFO, 1).unwrap();
    let s_keep = sub.semaphore_create_raw(pid_keep, SYNC_POLICY_FIXED_PRIORITY, 3).unwrap();
    let l_exit = sub.lock_set_create_raw(pid_exit, 2).unwrap();
    let l_keep = sub.lock_set_create_raw(pid_keep, 4).unwrap();
    assert_eq!(
        (sub.active_timers_count(), sub.active_semaphores_count(), sub.active_lock_sets_count()),
        (2, 2, 2)
    );

    sub.on_process_exit(pid_exit);

    assert_eq!(sub.inspect_timer(t_exit), None);
    assert!(sub.inspect_timer(t_keep).is_some());
    assert_eq!(sub.inspect_semaphore(s_exit), None);
    assert_eq!(sub.inspect_semaphore(s_keep), Some((pid_keep, SYNC_POLICY_FIXED_PRIORITY, 3)));
    assert_eq!(sub.inspect_lock_owner(l_exit, 0), None);
    assert_eq!(sub.inspect_lock_owner(l_keep, 0), Some((pid_keep, 4, pid_keep, 0)));
    assert_eq!(
        (sub.active_timers_count(), sub.active_semaphores_count(), sub.active_lock_sets_count()),
        (1, 1, 1)
    );
}

#[test]
fn test_m136_09_format_summary_and_telemetry_summary_exact_output() {
    let sub = MkTimerSemSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "active_timers=0 active_sems=0 active_locksets=0 timers_armed=0 critical_arms=0 sem_ops=0 lock_handoffs=0"
    );

    let pid = 13690u32;
    let tid = sub.timer_create_raw(pid, 0x55).unwrap();
    sub.timer_arm_leeway_raw(pid, tid, MK_TIMER_NORMAL, 1_000_000, 10_000).unwrap();
    sub.timer_arm_leeway_raw(pid, tid, MK_TIMER_CRITICAL, 2_000_000, 5_000).unwrap();

    let sid = sub.semaphore_create_raw(pid, SYNC_POLICY_FIFO, 0).unwrap();
    sub.semaphore_signal_raw(sid).unwrap();
    assert_eq!(sub.semaphore_trywait_raw(sid), Ok(true));

    let lsid = sub.lock_set_create_raw(pid, 4).unwrap();
    sub.lock_acquire_handoff_raw(pid, lsid, 1, 0x9001).unwrap();

    let expected =
        "active_timers=1 active_sems=1 active_locksets=1 timers_armed=2 critical_arms=1 sem_ops=2 lock_handoffs=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}
