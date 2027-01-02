#![forbid(unsafe_code)]

//! Wave 31 Track 1 (Phase 189): Darwin 25 (`xnu-12377.121.6`) remaining 11
//! `osfmk/mach/*.defs` subsystem IDs, routine/reply IDs, `simpleroutine` metadata,
//! and fixed-size `no_std` wire codec tests.

use rxnu_mig_iokit::mach_defs_remaining_darwin25::*;

#[test]
fn mach_eventlink_defs_ids_and_replies() {
    assert_eq!(MIG_MACH_EVENTLINK_SUBSYSTEM_BASE, 716_200);
    let cases = [
        (MIG_MACH_EVENTLINK_CREATE_ID, 716_200, "mach_eventlink_create", 716_300),
        (MIG_MACH_EVENTLINK_DESTROY_ID, 716_201, "mach_eventlink_destroy", 716_301),
        (MIG_MACH_EVENTLINK_ASSOCIATE_ID, 716_202, "mach_eventlink_associate", 716_302),
        (
            MIG_MACH_EVENTLINK_DISASSOCIATE_ID,
            716_203,
            "mach_eventlink_disassociate",
            716_303,
        ),
    ];
    for (id, expected_id, expected_name, expected_reply) in cases {
        assert_eq!(id, expected_id);
        assert_eq!(
            classify_remaining_mach_mig_routine(id),
            Some(("mach_eventlink", expected_name, false))
        );
        assert_eq!(mig_reply_id_for_remaining(id), Some(expected_reply));
    }
    assert_eq!(classify_remaining_mach_mig_routine(716_204), None);
    assert_eq!(mig_reply_id_for_remaining(716_204), None);
}

#[test]
fn memory_entry_defs_ids_and_replies() {
    assert_eq!(MIG_MEMORY_ENTRY_SUBSYSTEM_BASE, 4_900);
    let cases = [
        (
            MIG_MACH_MEMORY_ENTRY_PURGABLE_CONTROL_ID,
            4_900,
            "mach_memory_entry_purgable_control",
            MIG_MACH_MEMORY_ENTRY_PURGABLE_CONTROL_REPLY_ID,
            5_000,
        ),
        (
            MIG_MACH_MEMORY_ENTRY_ACCESS_TRACKING_ID,
            4_901,
            "mach_memory_entry_access_tracking",
            MIG_MACH_MEMORY_ENTRY_ACCESS_TRACKING_REPLY_ID,
            5_001,
        ),
        (
            MIG_MACH_MEMORY_ENTRY_OWNERSHIP_FROM_USER_ID,
            4_902,
            "mach_memory_entry_ownership_from_user",
            MIG_MACH_MEMORY_ENTRY_OWNERSHIP_FROM_USER_REPLY_ID,
            5_002,
        ),
        (
            MIG_MACH_MEMORY_ENTRY_GET_PAGE_COUNTS_ID,
            4_903,
            "mach_memory_entry_get_page_counts",
            MIG_MACH_MEMORY_ENTRY_GET_PAGE_COUNTS_REPLY_ID,
            5_003,
        ),
    ];
    for (id, expected_id, name, reply_const, expected_reply) in cases {
        assert_eq!(id, expected_id);
        assert_eq!(reply_const, expected_reply);
        assert_eq!(
            classify_remaining_mach_mig_routine(id),
            Some(("memory_entry", name, false))
        );
        assert_eq!(mig_reply_id_for_remaining(id), Some(expected_reply));
    }
    assert_eq!(classify_remaining_mach_mig_routine(4_904), None);
}

#[test]
fn task_restartable_defs_ids_and_replies() {
    assert_eq!(MIG_TASK_RESTARTABLE_SUBSYSTEM_BASE, 8_000);
    assert_eq!(MIG_TASK_RESTARTABLE_RANGES_REGISTER_ID, 8_000);
    assert_eq!(MIG_TASK_RESTARTABLE_RANGES_SYNCHRONIZE_ID, 8_001);
    assert_eq!(MIG_TASK_RESTARTABLE_RANGES_REGISTER_REPLY_ID, 8_100);
    assert_eq!(MIG_TASK_RESTARTABLE_RANGES_SYNCHRONIZE_REPLY_ID, 8_101);
    assert_eq!(
        classify_remaining_mach_mig_routine(8_000),
        Some(("task_restartable", "task_restartable_ranges_register", false))
    );
    assert_eq!(
        classify_remaining_mach_mig_routine(8_001),
        Some(("task_restartable", "task_restartable_ranges_synchronize", false))
    );
    assert_eq!(mig_reply_id_for_remaining(8_000), Some(8_100));
    assert_eq!(mig_reply_id_for_remaining(8_001), Some(8_101));
    assert_eq!(classify_remaining_mach_mig_routine(8_002), None);
}

#[test]
fn semaphore_defs_ids_and_replies() {
    assert_eq!(MIG_SEMAPHORE_SUBSYSTEM_BASE, 617_200);
    let cases = [
        (MIG_SEMAPHORE_SIGNAL_ID, 617_200, "semaphore_signal", 617_300),
        (MIG_SEMAPHORE_SIGNAL_ALL_ID, 617_201, "semaphore_signal_all", 617_301),
        (MIG_SEMAPHORE_WAIT_ID, 617_202, "semaphore_wait", 617_302),
        (MIG_SEMAPHORE_SIGNAL_THREAD_ID, 617_203, "semaphore_signal_thread", 617_303),
        (MIG_SEMAPHORE_TIMEDWAIT_ID, 617_204, "semaphore_timedwait", 617_304),
        (MIG_SEMAPHORE_WAIT_SIGNAL_ID, 617_205, "semaphore_wait_signal", 617_305),
        (
            MIG_SEMAPHORE_TIMEDWAIT_SIGNAL_ID,
            617_206,
            "semaphore_timedwait_signal",
            617_306,
        ),
    ];
    for (id, expected_id, name, expected_reply) in cases {
        assert_eq!(id, expected_id);
        assert_eq!(
            classify_remaining_mach_mig_routine(id),
            Some(("semaphore", name, false))
        );
        assert_eq!(mig_reply_id_for_remaining(id), Some(expected_reply));
    }
    assert_eq!(classify_remaining_mach_mig_routine(617_207), None);
}

#[test]
fn task_access_and_upl_defs_ids_and_replies() {
    assert_eq!(MIG_TASK_ACCESS_SUBSYSTEM_BASE, 27_000);
    assert_eq!(
        classify_remaining_mach_mig_routine(MIG_CHECK_TASK_ACCESS_ID),
        Some(("task_access", "check_task_access", false))
    );
    assert_eq!(
        classify_remaining_mach_mig_routine(MIG_FIND_CODE_SIGNATURE_ID),
        Some(("task_access", "find_code_signature", false))
    );
    assert_eq!(
        classify_remaining_mach_mig_routine(MIG_CHECK_TASK_ACCESS_WITH_FLAVOR_ID),
        Some(("task_access", "check_task_access_with_flavor", false))
    );
    assert_eq!(mig_reply_id_for_remaining(27_000), Some(27_100));
    assert_eq!(mig_reply_id_for_remaining(27_001), Some(27_101));
    assert_eq!(mig_reply_id_for_remaining(27_002), Some(27_102));
    assert_eq!(classify_remaining_mach_mig_routine(27_003), None);

    assert_eq!(MIG_UPL_SUBSYSTEM_BASE, 2_050);
    let upl_cases = [
        (MIG_UPL_ABORT_ID, 2_050, "upl_abort", 2_150),
        (MIG_UPL_ABORT_RANGE_ID, 2_051, "upl_abort_range", 2_151),
        (MIG_UPL_COMMIT_ID, 2_052, "upl_commit", 2_152),
        (MIG_UPL_COMMIT_RANGE_ID, 2_053, "upl_commit_range", 2_153),
    ];
    for (id, expected_id, name, expected_reply) in upl_cases {
        assert_eq!(id, expected_id);
        assert_eq!(
            classify_remaining_mach_mig_routine(id),
            Some(("upl", name, false))
        );
        assert_eq!(mig_reply_id_for_remaining(id), Some(expected_reply));
    }
    assert_eq!(classify_remaining_mach_mig_routine(2_054), None);
}

#[test]
fn ledger_host_security_and_clock_priv_defs() {
    assert_eq!(MIG_LEDGER_SUBSYSTEM_BASE, 5_000);
    assert_eq!(MIG_LEDGER_ROUTINE_COUNT, 0);
    assert_eq!(classify_remaining_mach_mig_routine(5_000), None);
    assert_eq!(mig_reply_id_for_remaining(5_000), None);

    assert_eq!(MIG_HOST_SECURITY_SUBSYSTEM_BASE, 600);
    assert_eq!(
        classify_remaining_mach_mig_routine(MIG_HOST_SECURITY_CREATE_TASK_TOKEN_ID),
        Some(("host_security", "host_security_create_task_token", false))
    );
    assert_eq!(
        classify_remaining_mach_mig_routine(MIG_HOST_SECURITY_SET_TASK_TOKEN_ID),
        Some(("host_security", "host_security_set_task_token", false))
    );
    assert_eq!(mig_reply_id_for_remaining(600), Some(700));
    assert_eq!(mig_reply_id_for_remaining(601), Some(701));
    assert_eq!(classify_remaining_mach_mig_routine(602), None);

    assert_eq!(MIG_CLOCK_PRIV_SUBSYSTEM_BASE, 1_200);
    assert_eq!(
        classify_remaining_mach_mig_routine(MIG_CLOCK_PRIV_SET_TIME_ID),
        Some(("clock_priv", "clock_set_time", false))
    );
    assert_eq!(
        classify_remaining_mach_mig_routine(MIG_CLOCK_PRIV_SET_ATTRIBUTES_ID),
        Some(("clock_priv", "clock_set_attributes", false))
    );
    assert_eq!(mig_reply_id_for_remaining(1_200), Some(1_300));
    assert_eq!(mig_reply_id_for_remaining(1_201), Some(1_301));
    assert_eq!(classify_remaining_mach_mig_routine(1_202), None);
}

#[test]
fn resource_notify_simpleroutines_have_no_reply_ids() {
    assert_eq!(MIG_RESOURCE_NOTIFY_SUBSYSTEM_BASE, 827_800);
    let cases = [
        (MIG_RESOURCE_NOTIFY_CPU_USAGE_VIOLATION_ID, 827_800, "cpu_usage_violation"),
        (MIG_RESOURCE_NOTIFY_CPU_WAKES_VIOLATION_ID, 827_801, "cpu_wakes_violation"),
        (MIG_RESOURCE_NOTIFY_DISK_WRITES_VIOLATION_ID, 827_802, "disk_writes_violation"),
        (MIG_RESOURCE_NOTIFY_PORT_SPACE_VIOLATION_ID, 827_803, "port_space_violation"),
        (
            MIG_RESOURCE_NOTIFY_FILE_DESCRIPTORS_VIOLATION_ID,
            827_804,
            "file_descriptors_violation",
        ),
        (
            MIG_RESOURCE_NOTIFY_KQWORKLOOPS_VIOLATION_ID,
            827_805,
            "kqworkloops_violation",
        ),
    ];
    for (id, expected_id, name) in cases {
        assert_eq!(id, expected_id);
        assert_eq!(
            classify_remaining_mach_mig_routine(id),
            Some(("resource_notify", name, true))
        );
        assert_eq!(mig_reply_id_for_remaining(id), None);
    }
    assert_eq!(classify_remaining_mach_mig_routine(827_806), None);
}

#[test]
fn vfs_nspace_defs_ids_and_replies() {
    assert_eq!(MIG_VFS_NSPACE_SUBSYSTEM_BASE, 867_800);
    let cases = [
        (MIG_NSPACE_HANDLE_ID, 867_800, "nspace_handle", 867_900),
        (MIG_NSPACE_RESOLVE_CANCEL_ID, 867_801, "nspace_resolve_cancel", 867_901),
        (MIG_NSPACE_RESOLVE_PATH_ID, 867_802, "nspace_resolve_path", 867_902),
        (MIG_VFS_RESOLVE_FILE_ID, 867_803, "vfs_resolve_file", 867_903),
        (MIG_VFS_RESOLVE_DIR_ID, 867_804, "vfs_resolve_dir", 867_904),
        (
            MIG_VFS_RESOLVE_FILE_WITH_AUDIT_TOKEN_ID,
            867_805,
            "vfs_resolve_file_with_audit_token",
            867_905,
        ),
        (
            MIG_VFS_RESOLVE_DIR_WITH_AUDIT_TOKEN_ID,
            867_806,
            "vfs_resolve_dir_with_audit_token",
            867_906,
        ),
        (
            MIG_VFS_RESOLVE_REPARENT_WITH_AUDIT_TOKEN_ID,
            867_807,
            "vfs_resolve_reparent_with_audit_token",
            867_907,
        ),
    ];
    for (id, expected_id, name, expected_reply) in cases {
        assert_eq!(id, expected_id);
        assert_eq!(
            classify_remaining_mach_mig_routine(id),
            Some(("vfs_nspace", name, false))
        );
        assert_eq!(mig_reply_id_for_remaining(id), Some(expected_reply));
    }
    assert_eq!(classify_remaining_mach_mig_routine(867_808), None);
}

#[test]
fn mach_eventlink_create_req_wire_roundtrip() {
    let ndr = [0, 0, 0, 1, 0, 0, 0, 0];
    let req = MachEventlinkCreateReqWire { ndr, option: 0x1 };
    let mut buf = [0u8; MachEventlinkCreateReqWire::WIRE_LEN];
    assert_eq!(req.encode(&mut buf), Ok(12));
    assert_eq!(MachEventlinkCreateReqWire::decode(&buf), Ok(req));

    let mut short = [0u8; 11];
    assert_eq!(req.encode(&mut short), Err(RemainingMigWireError::BufferTooShort));
    assert_eq!(
        MachEventlinkCreateReqWire::decode(&short),
        Err(RemainingMigWireError::BufferTooShort)
    );
}

#[test]
fn task_restartable_ranges_register_hdr_wire_validation() {
    let ndr = [0, 0, 0, 1, 0, 0, 0, 0];
    let hdr = TaskRestartableRangesRegisterHdrWire { ndr, ranges_cnt: 4 };
    let mut buf = [0u8; TaskRestartableRangesRegisterHdrWire::WIRE_LEN];
    assert_eq!(hdr.encode(&mut buf), Ok(12));
    let decoded = TaskRestartableRangesRegisterHdrWire::decode(&buf).expect("decode valid header");
    assert_eq!(decoded, hdr);
    assert_eq!(decoded.expected_body_len(), Some(12 + 4 * 16));

    let max_hdr = TaskRestartableRangesRegisterHdrWire {
        ndr,
        ranges_cnt: TASK_RESTARTABLE_MAX_RANGES as u32,
    };
    assert_eq!(max_hdr.encode(&mut buf), Ok(12));
    assert_eq!(max_hdr.expected_body_len(), Some(12 + 64 * 16));

    let over = TaskRestartableRangesRegisterHdrWire {
        ndr,
        ranges_cnt: (TASK_RESTARTABLE_MAX_RANGES as u32) + 1,
    };
    assert_eq!(
        over.encode(&mut buf),
        Err(RemainingMigWireError::RangeCountExceeded)
    );
    assert_eq!(over.expected_body_len(), None);
    buf[8..12].copy_from_slice(&65u32.to_le_bytes());
    assert_eq!(
        TaskRestartableRangesRegisterHdrWire::decode(&buf),
        Err(RemainingMigWireError::RangeCountExceeded)
    );
}

#[test]
fn memory_entry_access_req_wire_roundtrip() {
    let ndr = [0, 0, 0, 1, 0, 0, 0, 0];
    let req = MemoryEntryAccessReqWire {
        ndr,
        access_tracking: -1,
    };
    let mut buf = [0u8; MemoryEntryAccessReqWire::WIRE_LEN];
    assert_eq!(req.encode(&mut buf), Ok(12));
    assert_eq!(MemoryEntryAccessReqWire::decode(&buf), Ok(req));

    let mut short = [0u8; 8];
    assert_eq!(req.encode(&mut short), Err(RemainingMigWireError::BufferTooShort));
    assert_eq!(
        MemoryEntryAccessReqWire::decode(&short),
        Err(RemainingMigWireError::BufferTooShort)
    );
}
