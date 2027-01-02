//! Wave 24 Track 2 (Phase 141): Darwin 25 (`xnu-12377.121.6`) core MIG `.defs` parity tests.

use rxnu_mig_iokit::*;

#[test]
fn notify_defs_and_simpleroutine_flags_match_xnu25() {
    assert_eq!(MACH_NOTIFY_FIRST, 64);
    assert_eq!(MACH_NOTIFY_PORT_DELETED, 65);
    assert_eq!(MACH_NOTIFY_SEND_POSSIBLE, 66);
    assert_eq!(MACH_NOTIFY_PORT_DESTROYED, 69);
    assert_eq!(MACH_NOTIFY_NO_SENDERS, 70);
    assert_eq!(MACH_NOTIFY_SEND_ONCE, 71);
    assert_eq!(MACH_NOTIFY_DEAD_NAME, 72);
    assert_eq!(MACH_NOTIFY_LAST, 77);

    for id in [65, 66, 69, 70, 71, 72] {
        assert!(is_mig_simpleroutine_notify(id));
        assert!(mig_core_routine_name(id).is_some());
    }
    for skip_or_non_notify in [64, 67, 68, 73, 77, 2401, 3200] {
        assert!(!is_mig_simpleroutine_notify(skip_or_non_notify));
    }
    assert_eq!(mig_core_routine_name(67), None);
    assert_eq!(mig_core_routine_name(68), None);
}

#[test]
fn exc_and_mach_exc_defs_match_xnu25() {
    assert_eq!(MIG_EXCEPTION_RAISE, 2401);
    assert_eq!(MIG_EXCEPTION_RAISE_STATE, 2402);
    assert_eq!(MIG_EXCEPTION_RAISE_STATE_IDENTITY, 2403);
    assert_eq!(MIG_MACH_EXCEPTION_RAISE, 2405);
    assert_eq!(MIG_MACH_EXCEPTION_RAISE_STATE, 2406);
    assert_eq!(MIG_MACH_EXCEPTION_RAISE_STATE_IDENTITY, 2407);
    assert_eq!(MIG_MACH_EXCEPTION_RAISE_IDENTITY_PROTECTED, 2408);
    assert_eq!(MIG_MACH_EXCEPTION_RAISE_BACKTRACE, 2409);
    assert_eq!(MIG_MACH_EXCEPTION_RAISE_STATE_IDENTITY_PROTECTED, 2410);

    assert_eq!(
        mig_core_routine_name(MIG_MACH_EXCEPTION_RAISE_STATE_IDENTITY_PROTECTED),
        Some("mach_exception_raise_state_identity_protected")
    );
    assert_eq!(mig_core_routine_name(2404), None);
}

#[test]
fn mach_port_defs_skip_counts_match_xnu25() {
    assert_eq!(MIG_MACH_PORT_NAMES_XNU25, 3200);
    assert_eq!(MIG_MACH_PORT_TYPE_XNU25, 3201);
    assert_eq!(mig_core_routine_name(3202), None); // skip; (mach_port_rename)
    assert_eq!(MIG_MACH_PORT_ALLOCATE_NAME_XNU25, 3203);
    assert_eq!(MIG_MACH_PORT_ALLOCATE_XNU25, 3204);
    assert_eq!(MIG_MACH_PORT_PEEK_XNU25, 3209);
    assert_eq!(MIG_MACH_PORT_GET_SET_STATUS, 3211);
    assert_eq!(MIG_MACH_PORT_REQUEST_NOTIFICATION_XNU25, 3213);
    assert_eq!(MIG_MACH_PORT_GET_ATTRIBUTES_XNU25, 3217);
    assert_eq!(MIG_MACH_PORT_DNREQUEST_INFO, 3224);
    assert_eq!(mig_core_routine_name(3225), None); // skip;
    assert_eq!(MIG_MACH_PORT_KOBJECT, 3230);
    assert_eq!(MIG_MACH_PORT_CONSTRUCT_XNU25, 3231);
    assert_eq!(MIG_MACH_PORT_DESTRUCT_XNU25, 3232);
    assert_eq!(MIG_MACH_PORT_GUARD_XNU25, 3233);
    assert_eq!(MIG_MACH_PORT_UNGUARD_XNU25, 3234);
    assert_eq!(MIG_MACH_PORT_GUARD_WITH_FLAGS, 3237);
    assert_eq!(MIG_MACH_PORT_SWAP_GUARD, 3238);
    assert_eq!(MIG_MACH_PORT_IS_CONNECTION_FOR_SERVICE, 3240);
    assert_eq!(MIG_MACH_PORT_GET_SERVICE_PORT_INFO, 3241);
    assert_eq!(MIG_MACH_PORT_ASSERT_ATTRIBUTES, 3242);
    assert_eq!(
        mig_core_routine_name(MIG_MACH_PORT_ASSERT_ATTRIBUTES),
        Some("mach_port_assert_attributes")
    );
}

#[test]
fn task_defs_skip_counts_match_xnu25() {
    assert_eq!(mig_core_routine_name(3400), None); // skip; (task_create)
    assert_eq!(MIG_TASK_TERMINATE_XNU25, 3401);
    assert_eq!(MIG_TASK_THREADS_XNU25, 3402);
    assert_eq!(MIG_MACH_PORTS_REGISTER3, 3403);
    assert_eq!(MIG_MACH_PORTS_LOOKUP3, 3404);
    assert_eq!(MIG_TASK_INFO_XNU25, 3405);
    assert_eq!(MIG_TASK_GET_SPECIAL_PORT_XNU25, 3409);
    assert_eq!(MIG_TASK_SET_SPECIAL_PORT_XNU25, 3410);
    assert_eq!(MIG_THREAD_CREATE_XNU25, 3411);
    assert_eq!(MIG_THREAD_CREATE_RUNNING_XNU25, 3412);
    assert_eq!(MIG_TASK_SWAP_EXCEPTION_PORTS_XNU25, 3415);
    assert_eq!(mig_core_routine_name(3416), None);
    assert_eq!(mig_core_routine_name(3417), None);
    assert_eq!(MIG_SEMAPHORE_CREATE_XNU25, 3418);
    assert_eq!(MIG_TASK_POLICY_GET_XNU25, 3421);
    for skipped in 3422..=3432 {
        assert_eq!(mig_core_routine_name(skipped), None);
    }
    assert_eq!(MIG_TASK_GET_STATE, 3433);
    assert_eq!(MIG_TASK_INSPECT_XNU25, 3451);
    assert_eq!(mig_core_routine_name(3454), None);
    assert_eq!(MIG_TASK_IS_SELF_XNU25, 3455);
    assert_eq!(MIG_TASK_DYLD_PROCESS_INFO_NOTIFY_REGISTER, 3456);
    assert_eq!(MIG_TASK_REGISTER_HARDENED_EXCEPTION_HANDLER, 3465);
    assert_eq!(
        mig_core_routine_name(MIG_TASK_REGISTER_HARDENED_EXCEPTION_HANDLER),
        Some("task_register_hardened_exception_handler")
    );
}

#[test]
fn thread_act_defs_skip_counts_match_xnu25() {
    assert_eq!(MIG_THREAD_TERMINATE_XNU25, 3600);
    assert_eq!(MIG_ACT_GET_STATE, 3601);
    assert_eq!(MIG_ACT_SET_STATE, 3602);
    assert_eq!(MIG_THREAD_GET_STATE_XNU25, 3603);
    assert_eq!(MIG_THREAD_SET_STATE_XNU25, 3604);
    assert_eq!(MIG_THREAD_DEPRESS_ABORT, 3609);
    assert_eq!(MIG_THREAD_INFO_XNU25, 3612);
    assert_eq!(MIG_THREAD_SWAP_EXCEPTION_PORTS, 3615);
    assert_eq!(MIG_THREAD_POLICY_GET_XNU25, 3618);
    for skipped in 3619..=3623 {
        assert_eq!(mig_core_routine_name(skipped), None);
    }
    assert_eq!(MIG_THREAD_SET_POLICY_XNU25, 3624);
    assert_eq!(MIG_THREAD_CONVERT_THREAD_STATE_XNU25, 3628);
    assert_eq!(mig_core_routine_name(3629), None);
    assert_eq!(MIG_THREAD_GET_EXCEPTION_PORTS_INFO, 3630);
    assert_eq!(MIG_THREAD_ADOPT_EXCEPTION_HANDLER, 3631);
    assert_eq!(MIG_THREAD_SUSPEND2, 3632);
    assert_eq!(MIG_THREAD_RESUME2, 3633);
}

#[test]
fn vm_map_and_mach_vm_defs_skip_counts_match_xnu25() {
    assert_eq!(MIG_VM_REGION_XNU25, 3800);
    for skipped in 3801..=3803 {
        assert_eq!(mig_core_routine_name(skipped), None);
    }
    assert_eq!(MIG_VM_INHERIT_XNU25, 3804);
    assert_eq!(MIG_VM_MAP_XNU25, 3812);
    assert_eq!(mig_core_routine_name(3820), None);
    assert_eq!(MIG_VM_REGION_RECURSE_XNU25, 3821);
    assert_eq!(MIG_VM_MAP_64_XNU25, 3826);
    for skipped in 3827..=3829 {
        assert_eq!(mig_core_routine_name(skipped), None);
    }
    assert_eq!(MIG_VM_PURGABLE_CONTROL_XNU25, 3830);
    assert_eq!(MIG_VM_REALLOCATE_XNU25, 3833);

    assert_eq!(MIG_MACH_VM_ALLOCATE_XNU25, 4800);
    assert_eq!(MIG_MACH_VM_MAP_XNU25, 4811);
    assert_eq!(MIG_MACH_VM_REGION_XNU25, 4816);
    assert_eq!(MIG_MACH_MAKE_MEMORY_ENTRY_XNU25, 4817);
    assert_eq!(MIG_MACH_VM_REMAP_NEW_XNU25, 4821);
    assert_eq!(MIG_MACH_VM_DEFERRED_RECLAMATION_BUFFER_ALLOCATE_XNU25, 4822);
    assert_eq!(MIG_MACH_VM_DEFERRED_RECLAMATION_BUFFER_FLUSH_XNU25, 4823);
    assert_eq!(mig_core_routine_name(4824), None);
    assert_eq!(MIG_MACH_VM_RANGE_CREATE_XNU25, 4825);
    assert_eq!(MIG_MACH_VM_DEFERRED_RECLAMATION_BUFFER_RESIZE_XNU25, 4826);
    assert_eq!(MIG_MACH_VM_UPDATE_POINTERS_WITH_REMOTE_TAGS_XNU25, 4827);
    assert_eq!(MIG_MACH_VM_DEFERRED_RECLAMATION_BUFFER_QUERY_XNU25, 4828);
    assert_eq!(MIG_MACH_VM_REALLOCATE_XNU25, 4829);
}

#[test]
fn mig_reply_id_and_subsystem_names_cover_notify_and_exc() {
    assert_eq!(mig_reply_id(MIG_MACH_VM_ALLOCATE_XNU25), 4900);
    assert_eq!(mig_reply_id(MIG_TASK_TERMINATE_XNU25), 3501);
    assert_eq!(mig_reply_id(MIG_MACH_EXCEPTION_RAISE), 2505);

    assert_eq!(mig_subsystem_name(MACH_NOTIFY_FIRST), "notify");
    assert_eq!(mig_subsystem_name(MACH_NOTIFY_DEAD_NAME), "notify");
    assert_eq!(mig_subsystem_name(127), "notify");
    assert_eq!(mig_subsystem_name(2400), "exc");
    assert_eq!(mig_subsystem_name(MIG_EXCEPTION_RAISE), "exc");
    assert_eq!(mig_subsystem_name(MIG_MACH_EXCEPTION_RAISE_STATE_IDENTITY_PROTECTED), "exc");
    assert_eq!(mig_subsystem_name(2499), "exc");
    assert_eq!(mig_subsystem_name(MIG_MACH_PORT_BASE), "mach_port");
    assert_eq!(mig_subsystem_name(MIG_TASK_BASE), "task");
    assert_eq!(mig_subsystem_name(MIG_THREAD_ACT_BASE), "thread_act");
    assert_eq!(mig_subsystem_name(MIG_VM_MAP_BASE), "vm_map");
    assert_eq!(mig_subsystem_name(MIG_MACH_VM_BASE), "mach_vm");
}
