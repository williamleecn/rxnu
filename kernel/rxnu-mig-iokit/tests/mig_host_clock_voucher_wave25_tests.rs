//! Wave 25 Track 1 (Phase 147): Darwin 25 (`xnu-12377.121.6`) host, clock,
//! processor, processor_set, voucher, and eventlink MIG `.defs` parity tests.

use rxnu_mig_iokit::*;

#[test]
fn mach_host_defs_skip_counts_match_xnu25() {
    assert_eq!(MIG_MACH_HOST_BASE, 200);
    assert_eq!(MIG_HOST_INFO_XNU25, 200);
    assert_eq!(MIG_HOST_KERNEL_VERSION_XNU25, 201);
    assert_eq!(MIG_HOST_PAGE_SIZE_XNU25, 202);
    assert_eq!(MIG_MACH_MEMORY_OBJECT_MEMORY_ENTRY, 203);
    assert_eq!(MIG_HOST_PROCESSOR_INFO_XNU25, 204);
    assert_eq!(MIG_HOST_GET_IO_MAIN_XNU25, 205);
    assert_eq!(MIG_HOST_GET_CLOCK_SERVICE_XNU25, 206);
    assert_eq!(MIG_KMOD_GET_INFO, 207);
    assert_eq!(mig_host_voucher_routine_name(208), None);
    assert_eq!(MIG_HOST_VIRTUAL_PHYSICAL_TABLE_INFO, 209);
    for skipped in 210..=212 {
        assert_eq!(mig_host_voucher_routine_name(skipped), None);
    }
    assert_eq!(MIG_PROCESSOR_SET_DEFAULT_XNU25, 213);
    assert_eq!(mig_host_voucher_routine_name(214), None);
    assert_eq!(MIG_MACH_MEMORY_OBJECT_MEMORY_ENTRY_64, 215);
    assert_eq!(MIG_HOST_STATISTICS_FROM_USER, 216);
    assert_eq!(MIG_HOST_REQUEST_NOTIFICATION_XNU25, 217);
    assert_eq!(MIG_HOST_LOCKGROUP_INFO, 218);
    assert_eq!(MIG_HOST_STATISTICS64_FROM_USER, 219);
    assert_eq!(MIG_MACH_ZONE_INFO, 220);
    assert_eq!(mig_host_voucher_routine_name(221), None);
    assert_eq!(MIG_KERNELRPC_HOST_CREATE_MACH_VOUCHER, 222);
    assert_eq!(mig_host_voucher_routine_name(223), None);
    assert_eq!(mig_host_voucher_routine_name(224), None);
    assert_eq!(MIG_HOST_SET_ATM_DIAGNOSTIC_FLAG_XNU25, 225);
    assert_eq!(mig_host_voucher_routine_name(226), None);
    assert_eq!(MIG_MACH_MEMORY_INFO_XNU25, 227);
    assert_eq!(MIG_HOST_SET_MULTIUSER_CONFIG_FLAGS, 228);
    assert_eq!(mig_host_voucher_routine_name(229), None);
    assert_eq!(mig_host_voucher_routine_name(230), None);
    assert_eq!(MIG_MACH_ZONE_INFO_FOR_ZONE, 231);
    for skipped in 232..=234 {
        assert_eq!(mig_host_voucher_routine_name(skipped), None);
    }
    assert_eq!(MIG_MACH_MEMORY_INFO_REDACTED, 235);
    assert_eq!(
        mig_host_voucher_routine_name(MIG_MACH_MEMORY_INFO_REDACTED),
        Some("mach_memory_info_redacted")
    );
}

#[test]
fn host_priv_defs_skip_counts_match_xnu25() {
    assert_eq!(MIG_HOST_PRIV_BASE, 400);
    assert_eq!(MIG_HOST_GET_BOOT_INFO_XNU25, 400);
    assert_eq!(MIG_HOST_REBOOT_XNU25, 401);
    assert_eq!(MIG_HOST_PRIV_STATISTICS, 402);
    assert_eq!(MIG_HOST_DEFAULT_MEMORY_MANAGER, 403);
    assert_eq!(MIG_VM_WIRE, 404);
    assert_eq!(MIG_THREAD_WIRE, 405);
    assert_eq!(mig_host_voucher_routine_name(406), None);
    assert_eq!(MIG_HOST_PROCESSORS_XNU25, 407);
    for skipped in 408..=411 {
        assert_eq!(mig_host_voucher_routine_name(skipped), None);
    }
    assert_eq!(MIG_HOST_GET_SPECIAL_PORT_XNU25, 412);
    assert_eq!(MIG_HOST_SET_SPECIAL_PORT, 413);
    assert_eq!(MIG_HOST_SET_EXCEPTION_PORTS, 414);
    assert_eq!(MIG_HOST_GET_EXCEPTION_PORTS, 415);
    assert_eq!(MIG_HOST_SWAP_EXCEPTION_PORTS, 416);
    assert_eq!(mig_host_voucher_routine_name(417), None);
    assert_eq!(MIG_MACH_VM_WIRE_EXTERNAL_XNU25, 418);
    assert_eq!(MIG_HOST_PROCESSOR_SETS_XNU25, 419);
    assert_eq!(MIG_HOST_PROCESSOR_SET_PRIV_XNU25, 420);
    assert_eq!(mig_host_voucher_routine_name(421), None);
    assert_eq!(mig_host_voucher_routine_name(422), None);
    assert_eq!(MIG_HOST_SET_UND_SERVER, 423);
    assert_eq!(MIG_HOST_GET_UND_SERVER, 424);
    assert_eq!(MIG_KEXT_REQUEST, 425);
    assert_eq!(
        mig_host_voucher_routine_name(MIG_KEXT_REQUEST),
        Some("kext_request")
    );
    // Legacy compatibility constant remains preserved
    assert_eq!(MIG_MACH_VM_WIRE_EXTERNAL, 416);
    assert_eq!(MIG_HOST_GET_CLOCK_CONTROL, 408);
}

#[test]
fn clock_clock_priv_and_clock_reply_defs_match_xnu25() {
    assert_eq!(MIG_CLOCK_BASE, 1000);
    assert_eq!(MIG_CLOCK_GET_TIME_XNU25, 1000);
    assert_eq!(MIG_CLOCK_GET_ATTRIBUTES_XNU25, 1001);
    assert_eq!(MIG_CLOCK_ALARM, 1002);
    assert_eq!(
        mig_host_voucher_routine_name(MIG_CLOCK_ALARM),
        Some("clock_alarm")
    );

    assert_eq!(MIG_CLOCK_PRIV_BASE, 1200);
    assert_eq!(MIG_CLOCK_SET_TIME, 1200);
    assert_eq!(MIG_CLOCK_SET_ATTRIBUTES, 1201);
    assert_eq!(
        mig_host_voucher_routine_name(MIG_CLOCK_SET_TIME),
        Some("clock_set_time")
    );
    assert_eq!(
        mig_host_voucher_routine_name(MIG_CLOCK_SET_ATTRIBUTES),
        Some("clock_set_attributes")
    );

    assert_eq!(MIG_CLOCK_REPLY_BASE, 3125107);
    assert_eq!(MIG_CLOCK_ALARM_REPLY, 3125107);
    assert_eq!(
        mig_host_voucher_routine_name(MIG_CLOCK_ALARM_REPLY),
        Some("clock_alarm_reply")
    );
}

#[test]
fn processor_and_processor_set_defs_match_xnu25() {
    assert_eq!(MIG_PROCESSOR_BASE, 3000);
    assert_eq!(MIG_PROCESSOR_START_FROM_USER, 3000);
    assert_eq!(MIG_PROCESSOR_EXIT_FROM_USER, 3001);
    assert_eq!(MIG_PROCESSOR_INFO, 3002);
    assert_eq!(MIG_PROCESSOR_CONTROL, 3003);
    assert_eq!(MIG_PROCESSOR_ASSIGN, 3004);
    assert_eq!(MIG_PROCESSOR_GET_ASSIGNMENT, 3005);
    assert_eq!(
        mig_host_voucher_routine_name(MIG_PROCESSOR_CONTROL),
        Some("processor_control")
    );

    assert_eq!(MIG_PROCESSOR_SET_BASE, 4000);
    assert_eq!(MIG_PROCESSOR_SET_STATISTICS_XNU25, 4000);
    for skipped in 4001..=4004 {
        assert_eq!(mig_host_voucher_routine_name(skipped), None);
    }
    assert_eq!(MIG_PROCESSOR_SET_TASKS_XNU25, 4005);
    for skipped in 4006..=4008 {
        assert_eq!(mig_host_voucher_routine_name(skipped), None);
    }
    assert_eq!(MIG_PROCESSOR_SET_INFO_XNU25, 4009);
    assert_eq!(MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR_XNU25, 4010);
    assert_eq!(
        mig_host_voucher_routine_name(MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR_XNU25),
        Some("processor_set_tasks_with_flavor")
    );
    // Legacy compatibility constant remains preserved
    assert_eq!(MIG_PROCESSOR_SET_THREADS, 4006);
}

#[test]
fn mach_voucher_and_attr_control_defs_match_xnu25() {
    assert_eq!(MIG_MACH_VOUCHER_BASE, 5400);
    assert_eq!(MIG_MACH_VOUCHER_EXTRACT_ATTR_CONTENT_XNU25, 5400);
    assert_eq!(MIG_KERNELRPC_MACH_VOUCHER_EXTRACT_ATTR_RECIPE, 5401);
    assert_eq!(MIG_MACH_VOUCHER_EXTRACT_ALL_ATTR_RECIPES_XNU25, 5402);
    assert_eq!(MIG_MACH_VOUCHER_ATTR_COMMAND_XNU25, 5403);
    assert_eq!(MIG_MACH_VOUCHER_DEBUG_INFO_XNU25, 5404);
    assert_eq!(
        mig_host_voucher_routine_name(MIG_KERNELRPC_MACH_VOUCHER_EXTRACT_ATTR_RECIPE),
        Some("_kernelrpc_mach_voucher_extract_attr_recipe")
    );
    assert_eq!(
        mig_host_voucher_routine_name(MIG_MACH_VOUCHER_DEBUG_INFO_XNU25),
        Some("mach_voucher_debug_info")
    );

    assert_eq!(MIG_MACH_VOUCHER_ATTR_CONTROL_BASE, 5600);
    assert_eq!(mig_host_voucher_routine_name(5600), None); // skip;
    assert_eq!(mig_host_voucher_routine_name(5601), None); // skip;
}

#[test]
fn mach_eventlink_defs_match_xnu25() {
    assert_eq!(MIG_MACH_EVENTLINK_BASE, 716200);
    assert_eq!(MIG_MACH_EVENTLINK_CREATE, 716200);
    assert_eq!(MIG_MACH_EVENTLINK_DESTROY, 716201);
    assert_eq!(MIG_MACH_EVENTLINK_ASSOCIATE, 716202);
    assert_eq!(MIG_MACH_EVENTLINK_DISASSOCIATE, 716203);
    assert_eq!(
        mig_host_voucher_routine_name(MIG_MACH_EVENTLINK_CREATE),
        Some("mach_eventlink_create")
    );
    assert_eq!(
        mig_host_voucher_routine_name(MIG_MACH_EVENTLINK_DISASSOCIATE),
        Some("mach_eventlink_disassociate")
    );
    assert_eq!(mig_host_voucher_routine_name(716204), None);
}

#[test]
fn mig_subsystem_name_covers_wave25_ranges() {
    assert_eq!(mig_subsystem_name(MIG_MACH_HOST_BASE), "mach_host");
    assert_eq!(mig_subsystem_name(MIG_HOST_PRIV_BASE), "host_priv");
    assert_eq!(mig_subsystem_name(MIG_CLOCK_BASE), "clock");
    assert_eq!(mig_subsystem_name(MIG_CLOCK_PRIV_BASE), "clock_priv");
    assert_eq!(mig_subsystem_name(MIG_PROCESSOR_BASE), "processor");
    assert_eq!(mig_subsystem_name(MIG_PROCESSOR_SET_BASE), "processor_set");
    assert_eq!(mig_subsystem_name(MIG_MACH_VOUCHER_BASE), "mach_voucher");
    assert_eq!(
        mig_subsystem_name(MIG_MACH_VOUCHER_ATTR_CONTROL_BASE),
        "mach_voucher_attr_control"
    );
    assert_eq!(
        mig_subsystem_name(MIG_MACH_EVENTLINK_BASE),
        "mach_eventlink"
    );
    assert_eq!(mig_subsystem_name(MIG_CLOCK_ALARM_REPLY), "clock_reply");
}

#[test]
fn mig_host_voucher_reply_ids_and_unknown_ids() {
    assert_eq!(mig_reply_id(MIG_HOST_INFO_XNU25), 300);
    assert_eq!(mig_reply_id(MIG_HOST_GET_BOOT_INFO_XNU25), 500);
    assert_eq!(mig_reply_id(MIG_CLOCK_GET_TIME_XNU25), 1100);
    assert_eq!(mig_reply_id(MIG_PROCESSOR_INFO), 3102);
    assert_eq!(mig_reply_id(MIG_MACH_VOUCHER_DEBUG_INFO_XNU25), 5504);
    assert_eq!(mig_reply_id(MIG_MACH_EVENTLINK_CREATE), 716300);
    assert_eq!(mig_host_voucher_routine_name(0), None);
    assert_eq!(mig_host_voucher_routine_name(99999), None);
}
