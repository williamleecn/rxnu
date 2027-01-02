#![forbid(unsafe_code)]

use rxnu_bsd::coalition_fcntl_triage_sfi_darwin25::*;

#[test]
fn coalition_flags_roundtrip() {
    let mut flags = COALITION_CREATE_FLAGS_PRIVILEGED | COALITION_CREATE_FLAGS_EFFICIENT;
    flags = coalition_create_flags_set_type(flags, COALITION_TYPE_JETSAM);
    flags = coalition_create_flags_set_role(flags, COALITION_ROLE_INTERACTIVE);
    assert_eq!(coalition_create_flags_get_type(flags), COALITION_TYPE_JETSAM);
    assert_eq!(coalition_create_flags_get_role(flags), COALITION_ROLE_INTERACTIVE);
    assert_eq!(flags & !COALITION_CREATE_FLAGS_MASK, 0);
}

#[test]
fn coalition_lifecycle_and_usage_rollup() {
    let mut mgr = CoalitionManager::new();
    let flags = coalition_create_flags_set_role(
        coalition_create_flags_set_type(COALITION_CREATE_FLAGS_EFFICIENT, COALITION_TYPE_RESOURCE),
        COALITION_ROLE_BACKGROUND,
    );
    let cid = mgr.create(flags).expect("create coalition");
    assert_eq!(mgr.set_name(cid, "com.apple.test.coalition"), Ok(()));
    assert_eq!(mgr.set_logical_writes_limit(cid, 64 * 1024 * 1024), Ok(()));
    assert_eq!(mgr.add_task(cid, 101, COALITION_TASKROLE_LEADER), Ok(()));
    assert_eq!(mgr.add_task(cid, 102, COALITION_TASKROLE_XPC), Ok(()));
    assert_eq!(mgr.pid_list(cid).unwrap(), vec![101, 102]);

    assert_eq!(mgr.reap(cid), Err(CoalitionError::NotTerminated));
    assert_eq!(mgr.terminate(cid), Ok(()));
    assert_eq!(mgr.add_task(cid, 103, COALITION_TASKROLE_EXT), Err(CoalitionError::AlreadyTerminated));
    assert_eq!(mgr.reap(cid), Err(CoalitionError::HasActiveTasks));

    let mut u1 = CoalitionResourceUsage::default();
    u1.cpu_time = 500;
    u1.byteswritten = 4096;
    u1.cpu_time_eqos[2] = 250;
    u1.energy = 10_000;
    mgr.record_task_exit(cid, 101, &u1).unwrap();

    let mut u2 = CoalitionResourceUsage::default();
    u2.cpu_time = 700;
    u2.bytesread = 8192;
    u2.cpu_time_eqos[2] = 150;
    u2.gpu_energy_nj = 3000;
    mgr.record_task_exit(cid, 102, &u2).unwrap();

    let final_usage = mgr.reap(cid).expect("reap terminated empty coalition");
    assert_eq!(final_usage.tasks_started, 2);
    assert_eq!(final_usage.tasks_exited, 2);
    assert_eq!(final_usage.cpu_time, 1200);
    assert_eq!(final_usage.bytesread, 8192);
    assert_eq!(final_usage.byteswritten, 4096);
    assert_eq!(final_usage.cpu_time_eqos[2], 400);
    assert_eq!(final_usage.energy, 10_000);
    assert_eq!(final_usage.gpu_energy_nj, 3000);
    assert_eq!(mgr.get(cid).unwrap().state, CoalitionState::Reaped);
}

#[test]
fn coalition_validation_and_kernel_protection() {
    let mut mgr = CoalitionManager::new();
    assert_eq!(mgr.terminate(COALITION_ID_KERNEL), Err(CoalitionError::KernelCoalitionImmutable));
    assert_eq!(mgr.reap(COALITION_ID_KERNEL), Err(CoalitionError::KernelCoalitionImmutable));
    assert_eq!(mgr.create(0x1000_0000), Err(CoalitionError::InvalidFlags));
    assert_eq!(
        mgr.create(coalition_create_flags_set_type(0, 3)),
        Err(CoalitionError::InvalidType)
    );
    assert_eq!(
        mgr.create(coalition_create_flags_set_role(0, COALITION_NUM_ROLES)),
        Err(CoalitionError::InvalidRole)
    );
}

#[test]
fn ofd_byte_range_lock_conflict_split_and_unlock() {
    let mut table = OfdLockTable::new();
    let w1 = OfdByteLock {
        ofd_id: 1,
        pid: 10,
        start: 0,
        len: 100,
        lock_type: OfdLockType::Write,
    };
    assert_eq!(table.set_lock(w1), Ok(()));

    let r2 = OfdByteLock {
        ofd_id: 2,
        pid: 20,
        start: 50,
        len: 10,
        lock_type: OfdLockType::Read,
    };
    assert_eq!(table.get_lock(r2), Some(w1));
    assert_eq!(table.set_lock(r2), Err(w1));

    // Punch a hole in the middle of w1: splits [0,100) into [0,20) and [40,100).
    let hole = OfdByteLock {
        ofd_id: 1,
        pid: 10,
        start: 20,
        len: 20,
        lock_type: OfdLockType::Unlock,
    };
    assert_eq!(table.set_lock(hole), Ok(()));
    assert_eq!(table.len(), 2);

    // Now OFD 2 can take a write lock in [20, 40).
    let w2 = OfdByteLock {
        ofd_id: 2,
        pid: 20,
        start: 20,
        len: 20,
        lock_type: OfdLockType::Write,
    };
    assert_eq!(table.set_lock(w2), Ok(()));
    assert_eq!(table.len(), 3);
}

#[test]
fn ofd_shared_reads_and_eof_range() {
    let mut table = OfdLockTable::new();
    let r1 = OfdByteLock {
        ofd_id: 1,
        pid: 10,
        start: 100,
        len: 0, // to EOF
        lock_type: OfdLockType::Read,
    };
    let r2 = OfdByteLock {
        ofd_id: 2,
        pid: 20,
        start: 500,
        len: 100,
        lock_type: OfdLockType::Read,
    };
    assert_eq!(table.set_lock(r1), Ok(()));
    assert_eq!(table.set_lock(r2), Ok(()));

    let w3 = OfdByteLock {
        ofd_id: 3,
        pid: 30,
        start: 1000,
        len: 10,
        lock_type: OfdLockType::Write,
    };
    assert_eq!(table.get_lock(w3), Some(r1));
}

#[test]
fn kdebug_triage_eventid_and_subsystems() {
    let eid = kdbg_triage_eventid(KDBG_TRIAGE_SUBSYS_APFS, 0x05, 0x123);
    assert_eq!(kdbg_triage_extract_class(eid), KDBG_TRIAGE_SUBSYS_APFS);
    assert_eq!((eid & KDBG_TRIAGE_RESERVED_MASK) >> KDBG_TRIAGE_RESERVED_OFFSET, 0x05);
    assert_eq!(kdbg_triage_extract_code(eid), 0x123);
    assert_eq!(kdbg_triage_subsys_name(KDBG_TRIAGE_SUBSYS_VM), Some("VM"));
    assert_eq!(kdbg_triage_subsys_name(KDBG_TRIAGE_SUBSYS_VM_SANITIZE), Some("VM_SANITIZE"));
    assert_eq!(kdbg_triage_subsys_name(KDBG_TRIAGE_SUBSYS_MAX + 1), None);
    assert_eq!(SYSCALL_REJECTION_IS_ALLOW_MASK, 0x40);
    assert_eq!(SYSCALL_REJECTION_SELECTOR_MASK, 0x7f);
}

#[test]
fn sfi_window_clamping_and_duty_cycle() {
    let mut sfi = SfiController::new();
    assert_eq!(sfi.set_window_usec(100), MIN_SFI_WINDOW_USEC);
    assert_eq!(sfi.window_usec(), MIN_SFI_WINDOW_USEC);

    assert_eq!(sfi.set_window_usec(10_000), 10_000);
    assert!(sfi.set_class_offtime(SFI_CLASS_DARWIN_BG, 7_500));
    assert_eq!(sfi.duty_cycle_bps(SFI_CLASS_DARWIN_BG), Some(2_500));

    // Cannot throttle OPTED_OUT or exceed window.
    assert!(!sfi.set_class_offtime(SFI_CLASS_OPTED_OUT, 1_000));
    assert!(!sfi.set_class_offtime(SFI_CLASS_APP_NAP, 10_000));
    assert!(!sfi.set_class_offtime(MAX_SFI_CLASS_ID, 1_000));
    assert_eq!(sfi.duty_cycle_bps(SFI_CLASS_OPTED_OUT), Some(10_000));
}

#[test]
fn fcntl_private_constants_match_xnu() {
    assert_eq!(F_GETPROTECTIONCLASS, 63);
    assert_eq!(F_SETPROTECTIONCLASS, 64);
    assert_eq!(F_OFD_SETLK, 90);
    assert_eq!(F_OFD_SETLKW, 91);
    assert_eq!(F_OFD_GETLK, 92);
    assert_eq!(F_OFD_GETLKPID, 94);
    assert_eq!(F_SETCONFINED, 95);
    assert_eq!(F_GETCONFINED, 96);
    assert_eq!(F_CHECK_LV, 98);
    assert_eq!(F_SPECULATIVE_READ, 101);
    assert_eq!(F_GETSIGSINFO, 105);
    assert_eq!(F_ASSERT_BG_ACCESS, 108);
    assert_eq!(F_RELEASE_BG_ACCESS, 109);
    assert_eq!(F_ATTRIBUTION_TAG, 111);
    assert_eq!(FD_CLOFORK, 2);
}
