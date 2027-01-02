#![forbid(unsafe_code)]

use rxnu_mach::affinity_btlog_cpc_darwin25::{
    compact_id_slab_capacity, compact_id_slab_index, cpc_is_event_allowed, unwind_fp_chain_checked,
    AffinityPlacementHint, AffinitySetRegistry, BlockHint, BtlogRecordRing, CompactIdTable,
    ASYNC_FRAME_MASK, BTCTL_ASYNC_ADDR_OFFSET, BTF_KERN_INTERRUPTED, BTF_NONE, BTI_64_BIT,
    BTI_TRUNCATED, BTLOG_HASH, BTLOG_LOG, BTLOG_MAX_DEPTH, BTP_KERN_OFFSET_32, BTREF_GET_NEW_ONLY,
    BTREF_GET_NOWAIT, BTREF_GET_PERMANENT, BTREF_NULL, COMPACT_ID_COUNT_BASE, COMPACT_ID_MAX,
    COMPACT_ID_SHIFT_BASE, COMPACT_ID_SLAB_COUNT, CPC_CF_PC_PRECISE, CPC_CS_GUARDED, CPC_CS_KERNEL,
    CPC_CS_USER, CPC_EF_NONE, CPC_EF_NO_KERNEL, CPC_EF_NO_USER, CPC_EVENT_INVALID, CPC_FEVT_CYCLES,
    CPC_FEVT_INSTRUCTIONS, CPC_HW_COUNT, CPC_HW_CPMU, CPC_HW_UPMU, CPC_MAX_CALLS, CPC_MAX_CYCLICS,
    CPC_SET_ALLOW_ANY_EVENT, CPC_SET_BASE, THREAD_AFFINITY_TAG_NULL,
};

#[test]
fn affinity_registry_grouping_dup_and_null_clear() {
    let mut reg = AffinitySetRegistry::new();
    assert!(reg.is_supported());
    assert_eq!(THREAD_AFFINITY_TAG_NULL, 0);

    let hint_a = AffinityPlacementHint {
        pset_id: 1,
        l2_group: 2,
        llc_group: 0,
    };
    let hint_b = AffinityPlacementHint {
        pset_id: 2,
        l2_group: 4,
        llc_group: 1,
    };

    reg.set_affinity(10, 42, hint_a);
    reg.set_affinity(11, 42, hint_b);
    reg.dup_affinity(10, 12);
    assert_eq!(reg.get_affinity(10), 42);
    assert_eq!(reg.get_affinity(11), 42);
    assert_eq!(reg.get_affinity(12), 42);

    let info = reg.set_info(42).expect("set 42 exists");
    assert_eq!(info.aset_tag, 42);
    assert_eq!(info.aset_thread_count, 3);
    assert_eq!(info.placement, hint_a);
    assert_eq!(reg.threads_in_tag(42).len(), 3);

    reg.set_affinity(11, THREAD_AFFINITY_TAG_NULL, hint_b);
    assert_eq!(reg.get_affinity(11), THREAD_AFFINITY_TAG_NULL);
    assert_eq!(reg.set_info(42).unwrap().aset_thread_count, 2);

    reg.terminate_thread(10);
    reg.terminate_thread(12);
    assert!(reg.set_info(42).is_none());
}

#[test]
fn backtrace_unwind_checks_bounds_monotonicity_cycles_and_async() {
    assert_eq!(BTF_NONE, 0);
    assert_eq!(BTF_KERN_INTERRUPTED, 1);
    assert_eq!(BTCTL_ASYNC_ADDR_OFFSET, 1);
    assert_eq!(BTP_KERN_OFFSET_32, 1);
    assert_eq!(ASYNC_FRAME_MASK, 1u64 << 60);

    // Valid synchronous chain growing upward within [0x1000, 0x2000).
    let res = unwind_fp_chain_checked(0x1000, 0x1000, 0x2000, 8, |fp| match fp {
        0x1000 => Some((0x1020, 0xAAAA_0001)),
        0x1020 => Some((0x1040, 0xAAAA_0002)),
        0x1040 => Some((0, 0xAAAA_0003)),
        _ => None,
    });
    assert!(!res.cycle_or_invalid);
    assert_eq!(res.info_flags, BTI_64_BIT);
    assert_eq!(res.async_start_index, None);
    assert_eq!(res.frames, vec![0xAAAA_0001, 0xAAAA_0002, 0xAAAA_0003]);

    // Non-monotonic synchronous frame pointer rejected.
    let bad = unwind_fp_chain_checked(0x1040, 0x1000, 0x2000, 8, |fp| match fp {
        0x1040 => Some((0x1020, 0xBBBB_0001)),
        _ => None,
    });
    assert!(bad.cycle_or_invalid);

    // Swift-async hop with ASYNC_FRAME_MASK bit 60 and cycle rejection.
    let async_fp = 0x8000_0000_0100 | ASYNC_FRAME_MASK;
    let async_res = unwind_fp_chain_checked(0x1000, 0x1000, 0x2000, 8, |fp| match fp {
        0x1000 => Some((async_fp, 0x1111)),
        0x8000_0000_0100 => Some((0x8000_0000_0080 | ASYNC_FRAME_MASK, 0x2222)),
        0x8000_0000_0080 => Some((0, 0x3333)),
        _ => None,
    });
    assert!(!async_res.cycle_or_invalid);
    assert_eq!(async_res.async_start_index, Some(1));
    assert_eq!(async_res.frames, vec![0x1111, 0x2222, 0x3333]);

    // Truncation sets BTI_TRUNCATED.
    let trunc = unwind_fp_chain_checked(0x1000, 0x1000, 0x2000, 1, |fp| match fp {
        0x1000 => Some((0x1020, 0x1111)),
        _ => None,
    });
    assert_eq!(trunc.info_flags, BTI_64_BIT | BTI_TRUNCATED);
}

#[test]
fn btlog_ring_xor_recording_and_leak_detection() {
    assert_eq!(BTLOG_MAX_DEPTH, 15);
    assert_eq!(BTREF_NULL, 0);
    assert_eq!(BTREF_GET_PERMANENT, 0x0001);
    assert_eq!(BTREF_GET_NOWAIT, 0x0002);
    assert_eq!(BTREF_GET_NEW_ONLY, 0x0004);
    assert_eq!(BTLOG_LOG, 1);
    assert_eq!(BTLOG_HASH, 2);

    let key = 0xDEAD_BEEF_CAFE_BABEu64;
    let mut ring = BtlogRecordRing::new(4, key);
    assert!(ring.is_empty());

    ring.record(0x1000, 1, 0xAA);
    ring.record(0x2000, 1, 0xBB);
    ring.record(0x3000, 1, 0xAA);
    ring.record(0x2000, 0, 0xBB); // freed
    ring.record(0x4000, 1, 0xCC); // wraps ring (capacity 4)

    assert_eq!(ring.len(), 4);
    let recs = ring.iter_records();
    assert_eq!(recs[0].elem_addr_xor, 0x2000 ^ key);
    assert_eq!(recs[3].elem_addr_xor, 0x4000 ^ key);

    let leaks = ring.active_leaks();
    assert_eq!(leaks.len(), 3);
    assert_eq!(ring.guess_top_leak_site(), Some((0xAA, 2)));
}

#[test]
fn compact_id_slab_math_and_reuse() {
    assert_eq!(COMPACT_ID_SHIFT_BASE, 10);
    assert_eq!(COMPACT_ID_COUNT_BASE, 1024);
    assert_eq!(COMPACT_ID_SLAB_COUNT, 12);
    assert_eq!(COMPACT_ID_MAX, 2_097_151);

    assert_eq!(compact_id_slab_index(0), 0);
    assert_eq!(compact_id_slab_index(1023), 0);
    assert_eq!(compact_id_slab_index(1024), 1);
    assert_eq!(compact_id_slab_index(2047), 1);
    assert_eq!(compact_id_slab_index(2048), 2);
    assert_eq!(compact_id_slab_index(COMPACT_ID_MAX), 11);

    assert_eq!(compact_id_slab_capacity(0), 1024);
    assert_eq!(compact_id_slab_capacity(1), 1024);
    assert_eq!(compact_id_slab_capacity(2), 2048);

    let mut table: CompactIdTable<&str> = CompactIdTable::new(1500);
    let id0 = table.alloc("zero").unwrap();
    let id1 = table.alloc("one").unwrap();
    assert_eq!(id0, 0);
    assert_eq!(id1, 1);
    assert_eq!(table.get(id0), Some(&"zero"));

    assert_eq!(table.release(id0), Some("zero"));
    assert_eq!(table.get(id0), None);
    let reused = table.alloc("reused").unwrap();
    assert_eq!(reused, id0);
    assert_eq!(table.get(reused), Some(&"reused"));
}

#[test]
fn block_hint_roundtrip_verbatim_values() {
    assert_eq!(BlockHint::None as u16, 0x00);
    assert_eq!(BlockHint::KernelMutex as u16, 0x01);
    assert_eq!(BlockHint::ParkedWorkQueue as u16, 0x0f);
    assert_eq!(BlockHint::WorkloopSyncWait as u16, 0x10);
    assert_eq!(BlockHint::Compressor as u16, 0x14);
    assert_eq!(BlockHint::ExclaveCore as u16, 0x1e);
    assert_eq!(BlockHint::VMEntryKUnwireEvent as u16, 0x22);

    for raw in 0..=BlockHint::MAX_RAW {
        let hint = BlockHint::from_raw(raw).expect("valid block hint");
        assert_eq!(hint as u16, raw);
    }
    assert_eq!(BlockHint::from_raw(BlockHint::MAX_RAW + 1), None);
}

#[test]
fn cpc_security_policy_allowlist_and_flags() {
    assert_eq!(CPC_MAX_CALLS, 8);
    assert_eq!(CPC_MAX_CYCLICS, 32);
    assert_eq!(CPC_HW_CPMU, 0);
    assert_eq!(CPC_HW_UPMU, 1);
    assert_eq!(CPC_HW_COUNT, 2);
    assert_eq!(CPC_FEVT_CYCLES, 0);
    assert_eq!(CPC_FEVT_INSTRUCTIONS, 1);
    assert_eq!(CPC_CF_PC_PRECISE, 1);
    assert_eq!(CPC_CS_KERNEL, 0);
    assert_eq!(CPC_CS_USER, 1);
    assert_eq!(CPC_CS_GUARDED, 2);
    assert_eq!(CPC_EVENT_INVALID, u32::MAX);

    let allowlist = [(CPC_HW_CPMU, 0x02u16), (CPC_HW_UPMU, 0x10u16)];
    assert!(cpc_is_event_allowed(
        CPC_HW_CPMU,
        0x02,
        CPC_EF_NONE,
        CPC_SET_BASE,
        true,
        &allowlist,
    ));
    // Disallowed in secure mode even with CPC_SET_ALLOW_ANY_EVENT.
    assert!(!cpc_is_event_allowed(
        CPC_HW_CPMU,
        0x99,
        CPC_EF_NONE,
        CPC_SET_ALLOW_ANY_EVENT,
        true,
        &allowlist,
    ));
    // Allowed in insecure mode with CPC_SET_ALLOW_ANY_EVENT.
    assert!(cpc_is_event_allowed(
        CPC_HW_CPMU,
        0x99,
        CPC_EF_NONE,
        CPC_SET_ALLOW_ANY_EVENT,
        false,
        &allowlist,
    ));
    // Invalid hardware unit or excluding both kernel and user contexts.
    assert!(!cpc_is_event_allowed(
        CPC_HW_COUNT,
        0x02,
        CPC_EF_NONE,
        CPC_SET_ALLOW_ANY_EVENT,
        false,
        &allowlist,
    ));
    assert!(!cpc_is_event_allowed(
        CPC_HW_CPMU,
        0x02,
        CPC_EF_NO_KERNEL | CPC_EF_NO_USER,
        CPC_SET_BASE,
        true,
        &allowlist,
    ));
}
