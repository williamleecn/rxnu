#![forbid(unsafe_code)]

use rxnu_mach::vm::consts::*;

#[test]
fn ledger_constants_and_feature_validation() {
    assert_eq!(LEDGER_INFO, 0);
    assert_eq!(LEDGER_ENTRY_INFO, 1);
    assert_eq!(LEDGER_TEMPLATE_INFO, 2);
    assert_eq!(LEDGER_LIMIT, 3);
    assert_eq!(LEDGER_ENTRY_INFO_V2, 4);
    assert_eq!(LEDGER_MAX_CMD, LEDGER_ENTRY_INFO_V2);
    assert_eq!(LEDGER_NAME_MAX, 32);
    assert_eq!(LEDGER_HEADER_SIZE, 32);
    assert_eq!(LEDGER_ENTRY_SMALL_SIZE, 16);
    assert_eq!(LEDGER_ENTRY_SIZE, 48);
    assert_eq!(LEDGER_SCALABLE_MAX, 64);
    assert_eq!(ITEM_THREADS, 0);
    assert_eq!(ITEM_TASKS, 1);
    assert_eq!(ITEM_VM, 2);
    assert_eq!(LEDGER_N_ITEMS, 3);
    assert_eq!(LEDGER_UNLIMITED, 0);

    assert!(is_valid_ledger_cmd(LEDGER_INFO));
    assert!(is_valid_ledger_cmd(LEDGER_ENTRY_INFO_V2));
    assert!(!is_valid_ledger_cmd(-1));
    assert!(!is_valid_ledger_cmd(LEDGER_MAX_CMD + 1));

    assert_eq!(
        LFEAT_LIMIT_MASK,
        LFEAT_REFILL | LFEAT_CALLBACK | LFEAT_DIAG
    );
    assert_eq!(
        LFEAT_LARGE_MASK,
        LFEAT_DEBIT | LFEAT_MAXIMUM | LFEAT_LIMIT_MASK
    );
    assert!(is_valid_ledger_features(LFEAT_NONE));
    assert!(is_valid_ledger_features(LFEAT_SCALABLE | LFEAT_ASSERT_POSITIVE));
    assert!(is_valid_ledger_features(LFEAT_DEBIT | LFEAT_REFILL | LFEAT_CALLBACK));
    assert!(!is_valid_ledger_features(LFEAT_SCALABLE | LFEAT_REFILL));
    assert!(!is_valid_ledger_features(LFEAT_MAXIMUM | LFEAT_REFILL));
    assert!(!is_valid_ledger_features(0x0000_0001));
}

#[test]
fn ledger_entry_info_wire_roundtrips() {
    assert_eq!(core::mem::size_of::<LedgerEntryInfoWire>(), 48);
    assert_eq!(core::mem::size_of::<LedgerEntryInfoV2Wire>(), 88);

    let v1 = LedgerEntryInfoWire {
        lei_balance: -4096,
        lei_credit: 1024,
        lei_debit: 5120,
        lei_limit: 16_384,
        lei_refill_period: 1_000_000_000,
        lei_last_refill: 999_999,
    };
    let bytes1 = v1.to_le_bytes();
    assert_eq!(bytes1.len(), LedgerEntryInfoWire::WIRE_SIZE);
    assert_eq!(LedgerEntryInfoWire::from_le_bytes(bytes1), v1);

    let v2 = LedgerEntryInfoV2Wire {
        lei_balance: 8192,
        lei_credit: 12_288,
        lei_debit: 4096,
        lei_limit: u64::MAX,
        lei_refill_period: 60_000_000_000,
        lei_last_refill: 123_456,
        lei_lifetime_max: 65_536,
        lei_reserved: [1, 2, 3, 4],
    };
    let bytes2 = v2.to_le_bytes();
    assert_eq!(bytes2.len(), LedgerEntryInfoV2Wire::WIRE_SIZE);
    assert_eq!(LedgerEntryInfoV2Wire::from_le_bytes(bytes2), v2);
}

#[test]
fn coalition_constants_flags_and_validators() {
    assert_eq!(COALITION_TYPE_RESOURCE, 0);
    assert_eq!(COALITION_TYPE_JETSAM, 1);
    assert_eq!(COALITION_TYPE_MAX, 1);
    assert_eq!(COALITION_NUM_TYPES, 2);
    assert_eq!(COALITION_ROLE_INTERACTIVE, 4);
    assert_eq!(COALITION_NUM_ROLES, 5);
    assert_eq!(COALITION_TASKROLE_NONE, -1);
    assert_eq!(COALITION_TASKROLE_EXT, 3);
    assert_eq!(COALITION_ROLEMASK_ALLROLES, 0xF);
    assert_eq!(COALITION_INFO_RESOURCE_USAGE, 1);
    assert_eq!(COALITION_INFO_SET_NAME, 2);
    assert_eq!(COALITION_INFO_SET_EFFICIENCY, 3);
    assert_eq!(COALITION_INFO_GET_DEBUG_INFO, 4);
    assert_eq!(COALITION_INFO_PID_LIST, 5);
    assert_eq!(COALITION_MAX_LOGICAL_WRITES_LIMIT, 1u64 << 24);
    assert_eq!(COALITION_LEDGER_MONITOR_INTERVAL_SECS, 86_400);
    assert_eq!(COALITION_CREATE_FLAGS_MASK, 0xFF3);
    assert_eq!(CGE_SELF | CGE_BILLED | CGE_OTHERS, 0x7);

    let mut flags = COALITION_CREATE_FLAGS_PRIVILEGED | COALITION_CREATE_FLAGS_EFFICIENT;
    flags = coalition_create_flags_set_type(flags, COALITION_TYPE_JETSAM as u32);
    flags = coalition_create_flags_set_role(flags, COALITION_ROLE_INTERACTIVE as u32);
    assert_eq!(coalition_create_flags_get_type(flags), 1);
    assert_eq!(coalition_create_flags_get_role(flags), 4);
    assert_eq!(flags & !COALITION_CREATE_FLAGS_MASK, 0);

    assert!(is_valid_coalition_type(COALITION_TYPE_RESOURCE));
    assert!(is_valid_coalition_type(COALITION_TYPE_JETSAM));
    assert!(!is_valid_coalition_type(2));
    assert!(is_valid_coalition_role(COALITION_ROLE_UNDEF));
    assert!(!is_valid_coalition_role(COALITION_NUM_ROLES));
    assert!(is_valid_coalition_taskrole(COALITION_TASKROLE_NONE));
    assert!(!is_valid_coalition_taskrole(COALITION_NUM_TASKROLES));
    assert!(is_valid_coalition_sort(COALITION_SORT_USER_DEC));
    assert!(!is_valid_coalition_sort(COALITION_NUM_SORT));
}

#[test]
fn coalition_debug_and_procinfo_wire_roundtrips() {
    assert_eq!(core::mem::size_of::<CoalInfoDebugInfoWire>(), 32);
    assert_eq!(core::mem::size_of::<ProcInfoCoalInfoWire>(), 16);

    let dbg = CoalInfoDebugInfoWire {
        thread_group_id: 42,
        thread_group_recommendation: 2,
        thread_group_flags: THREAD_GROUP_FLAGS_APPLICATION | THREAD_GROUP_FLAGS_UI_APP,
        focal_task_count: 3,
        nonfocal_task_count: 7,
        game_task_count: 1,
        carplay_task_count: 0,
    };
    assert_eq!(CoalInfoDebugInfoWire::from_le_bytes(dbg.to_le_bytes()), dbg);

    let pinfo = ProcInfoCoalInfoWire {
        coalition_id: 0x0102_0304_0506_0708,
        coalition_type: COALITION_TYPE_JETSAM as u32,
        coalition_tasks: 12,
    };
    assert_eq!(
        ProcInfoCoalInfoWire::from_le_bytes(pinfo.to_le_bytes()),
        pinfo
    );
}

#[test]
fn turnstile_constants_and_ctsid_codec() {
    assert_eq!(TURNSTILE_MAX_HOP_DEFAULT, 10);
    assert_eq!(TURNSTILE_STATE_THREAD, 0x1);
    assert_eq!(TURNSTILE_STATE_FREELIST, 0x2);
    assert_eq!(TURNSTILE_STATE_HASHTABLE, 0x4);
    assert_eq!(TURNSTILE_STATE_PROPRIETOR, 0x8);
    assert_eq!(TURNSTILE_NONE, 0);
    assert_eq!(TURNSTILE_EPOCH_USER, 10);
    assert_eq!(TURNSTILE_TOTAL_TYPES, 11);
    assert_eq!(TURNSTILE_INHERITOR_THREAD, 0x4);
    assert_eq!(TURNSTILE_INHERITOR_TURNSTILE, 0x8);
    assert_eq!(TURNSTILE_INHERITOR_WORKQ, 0x40);
    assert_eq!(TURNSTILE_UPDATE_BOOST, 0x80);
    assert_eq!(CTSID_BITS, 20);
    assert_eq!(CTSID_MASK, 0x000F_FFFF);
    assert_eq!(CTSID_MAX, 0x000F_FFFE);

    assert!(is_valid_turnstile_type(TURNSTILE_NONE));
    assert!(is_valid_turnstile_type(TURNSTILE_EPOCH_USER));
    assert!(!is_valid_turnstile_type(TURNSTILE_TOTAL_TYPES));

    let packed = encode_ctsid(CTSID_MAX, 0xA5A0_0000).expect("valid ctsid");
    assert_eq!(decode_ctsid(packed), CTSID_MAX);
    assert_eq!(packed & !CTSID_MASK, 0xA5A0_0000);
    assert_eq!(encode_ctsid(CTSID_MASK, 0), None);
}

#[test]
fn thread_group_and_sfi_class_invariants() {
    assert_eq!(THREAD_GROUP_MAXNAME, 32);
    assert_eq!(THREAD_GROUP_SYSTEM, 0);
    assert_eq!(THREAD_GROUP_BACKGROUND, 1);
    assert_eq!(THREAD_GROUP_VM, 3);
    assert_eq!(THREAD_GROUP_IO_STORAGE, 4);
    assert_eq!(THREAD_GROUP_PERF_CONTROLLER, 5);
    assert_eq!(THREAD_GROUP_CELLULAR, 6);
    assert_eq!(THREAD_GROUP_INVALID, u64::MAX);
    assert_eq!(THREAD_GROUP_FLAGS_EXCLUSIVE & THREAD_GROUP_FLAGS_SHARED, 0);
    assert_eq!(
        THREAD_GROUP_FLAGS_EXCLUSIVE & !THREAD_GROUP_EXCLUSIVE_FLAGS_MASK,
        0
    );

    assert!(is_valid_thread_group_flags(THREAD_GROUP_FLAGS_DEFAULT));
    assert!(is_valid_thread_group_flags(
        THREAD_GROUP_FLAGS_CRITICAL | THREAD_GROUP_FLAGS_STRICT_TIMERS
    ));
    assert!(!is_valid_thread_group_flags(
        THREAD_GROUP_FLAGS_EFFICIENT | THREAD_GROUP_FLAGS_APPLICATION
    ));
    assert!(!is_valid_thread_group_flags(0x2000));

    assert_eq!(SFI_CLASS_UNSPECIFIED, 0x00);
    assert_eq!(SFI_CLASS_MANAGED, SFI_CLASS_MANAGED_FOCAL);
    assert_eq!(SFI_CLASS_DEFAULT, SFI_CLASS_DEFAULT_FOCAL);
    assert_eq!(SFI_CLASS_RUNAWAY_MITIGATION, 0x11);
    assert_eq!(MAX_SFI_CLASS_ID, 0x12);
    assert_eq!(MIN_SFI_WINDOW_USEC, 500);
    assert!(is_valid_sfi_class(SFI_CLASS_UNSPECIFIED));
    assert!(is_valid_sfi_class(SFI_CLASS_RUNAWAY_MITIGATION));
    assert!(!is_valid_sfi_class(MAX_SFI_CLASS_ID));
}

#[test]
fn corpse_and_vm_compressor_constants_and_helpers() {
    assert_eq!(CORPSEINFO_ALLOCATION_SIZE, 49_152);
    assert_eq!(BTINFO_ALLOCATION_SIZE, 20_480);
    assert_eq!(DEFAULT_TOTAL_CORPSES_ALLOWED, 5);
    assert_eq!(TOTAL_USER_FAULTS_ALLOWED, 1);
    assert_eq!(CORPSE_CRASHINFO_HAS_REF, 0x1);
    assert_eq!(CORPSE_CRASHINFO_USER_FAULT, 0x2);

    assert_eq!(C_SEG_OFFSET_BITS, 16);
    assert_eq!(C_SLOT_MAX_INDEX, 1024);
    assert_eq!(C_STATE_MAX, 10);
    assert_eq!(C_SWAPOUT_REASON_MAX, 5);
    assert_eq!(AVAILABLE_NON_COMPRESSED_MIN, 20_000);
    assert_eq!(HIBERNATE_FLUSHING_SECS_TO_COMPLETE, 120);
    assert_eq!(
        C_SEG_OFFSET_BITS + C_SLOT_C_SIZE_BITS_X86_64 + C_SLOT_PACKED_PTR_BITS_X86_64,
        64
    );

    assert!(is_valid_c_state(C_IS_EMPTY));
    assert!(is_valid_c_state(C_ON_SWAPIO_Q));
    assert!(!is_valid_c_state(C_STATE_MAX + 1));
    assert!(is_valid_c_swapout_reason(C_SWAPOUT_NONE));
    assert!(is_valid_c_swapout_reason(C_SWAPOUT_DARKWAKE));
    assert!(!is_valid_c_swapout_reason(C_SWAPOUT_REASON_MAX + 1));

    assert_eq!(c_seg_round_to_alignment(0), 0);
    assert_eq!(c_seg_round_to_alignment(1), 4);
    assert_eq!(c_seg_round_to_alignment(4), 4);
    assert_eq!(c_seg_round_to_alignment(5), 8);
}
