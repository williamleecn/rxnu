#![forbid(unsafe_code)]

use rxnu_mach::exclaves_kpc_iotrace_darwin25::{
    ConclaveState, ExclaveSharedMemSegment, ExclavesController, ExtPaniclogHandle,
    ExtPaniclogRegistry, IoTraceEntry, IoTraceRing, IoTraceType, KpcShadowState,
    CONCLAVE_SERVICE_MAX, EXCLAVES_BOOT_RANK_FIRST, EXCLAVES_BOOT_RANK_LAST,
    EXCLAVES_BOOT_RANK_SECOND, EXCLAVES_DOMAIN_DARWIN, EXCLAVES_DOMAIN_KERNEL,
    EXCLAVES_FORWARDING_RESOURCE_ID_BASE, EXCLAVES_INVALID_ID, EXCLAVES_MEMORY_MAX_REQUEST,
    EXCLAVES_MEMORY_PAGEKIND_CONCLAVE, EXCLAVES_MEMORY_PAGEKIND_ROOTDOMAIN,
    EXCLAVES_MEMORY_PAGE_FLAGS_MTE_TAGGED, EXCLAVES_RESOURCE_NAME_MAX,
    EXT_PANICLOG_FLAGS_ADD_SEPARATE_KEY, EXT_PANICLOG_OPTIONS_ADD_SEPARATE_KEY,
    EXT_PANICLOG_OPTIONS_WITH_BUFFER, EXT_PANICLOG_VERSION, KPC_ALL_CLASSES, KPC_ALL_CPUS,
    KPC_CLASS_CONFIGURABLE_MASK, KPC_CLASS_FIXED_MASK, KPC_CLASS_POWER_MASK,
    KPC_CLASS_RAWPMU_MASK, KPC_MAX_COUNTERS, MAX_DATA_ID_SIZE, MAX_EXT_PANICLOG_SIZE,
    MAX_IOTRACE_BTFRAMES,
};

#[test]
fn exclaves_boot_rank_and_conclave_lifecycle() {
    let mut ctl = ExclavesController::new();
    assert_eq!(ctl.boot_rank(), EXCLAVES_BOOT_RANK_FIRST);
    assert!(ctl.advance_boot_rank(EXCLAVES_BOOT_RANK_SECOND));
    assert!(!ctl.advance_boot_rank(EXCLAVES_BOOT_RANK_FIRST));
    assert!(ctl.advance_boot_rank(EXCLAVES_BOOT_RANK_LAST));

    assert_eq!(ctl.conclave_state(), ConclaveState::None);
    assert!(!ctl.transition_conclave(ConclaveState::Running));
    assert!(ctl.transition_conclave(ConclaveState::Attached));
    assert!(ctl.transition_conclave(ConclaveState::Running));
    assert!(ctl.transition_conclave(ConclaveState::Suspended));
    assert!(ctl.transition_conclave(ConclaveState::Running));
    assert!(ctl.transition_conclave(ConclaveState::Stopped));
    assert!(!ctl.transition_conclave(ConclaveState::Running));
}

#[test]
fn exclaves_shared_memory_resource_and_upcalls() {
    assert_eq!(EXCLAVES_FORWARDING_RESOURCE_ID_BASE, 1u64 << 48);
    assert_eq!(CONCLAVE_SERVICE_MAX, 768);
    assert_eq!(EXCLAVES_RESOURCE_NAME_MAX, 128);

    let mut ctl = ExclavesController::new();
    let id = ctl.register_resource(EXCLAVES_DOMAIN_KERNEL, "com.apple.service.test");
    assert_eq!(ctl.lookup_resource(EXCLAVES_DOMAIN_KERNEL, "com.apple.service.test"), id);
    assert_eq!(ctl.lookup_resource(EXCLAVES_DOMAIN_DARWIN, "missing"), EXCLAVES_INVALID_ID);

    let valid_seg = ExclaveSharedMemSegment {
        segment_id: 1,
        page_kind: EXCLAVES_MEMORY_PAGEKIND_CONCLAVE,
        page_flags: EXCLAVES_MEMORY_PAGE_FLAGS_MTE_TAGGED,
        base_pfn: 0x100,
        page_count: 4,
        prot_read: true,
        prot_write: true,
    };
    assert!(ctl.map_shared_segment(valid_seg));
    let too_big = ExclaveSharedMemSegment {
        segment_id: 2,
        page_kind: EXCLAVES_MEMORY_PAGEKIND_ROOTDOMAIN,
        page_count: (EXCLAVES_MEMORY_MAX_REQUEST + 1) as u32,
        ..valid_seg
    };
    assert!(!ctl.map_shared_segment(too_big));
    assert!(ctl.unmap_shared_segment(1).is_some());

    ctl.register_upcall("memory.alloc");
    assert!(ctl.invoke_upcall("memory.alloc"));
    assert_eq!(ctl.upcall_count("memory.alloc"), Some(1));
    assert!(!ctl.invoke_upcall("unknown"));
}

#[test]
fn kpc_class_masks_and_shadow_reload() {
    assert_eq!(KPC_CLASS_FIXED_MASK, 1);
    assert_eq!(KPC_CLASS_CONFIGURABLE_MASK, 2);
    assert_eq!(KPC_CLASS_POWER_MASK, 4);
    assert_eq!(KPC_CLASS_RAWPMU_MASK, 8);
    assert_eq!(KPC_ALL_CLASSES, 0xF);
    assert_eq!(KPC_ALL_CPUS, 1u32 << 31);
    assert_eq!(KPC_MAX_COUNTERS, 8);

    let mut kpc = KpcShadowState::new();
    assert!(!kpc.set_counting(1 << 10));
    assert!(kpc.set_counting(KPC_CLASS_FIXED_MASK | KPC_CLASS_CONFIGURABLE_MASK));
    assert!(kpc.set_period(0, 100));
    assert!(!kpc.record_delta(0, 60));
    assert!(kpc.record_delta(0, 50)); // 110 >= 100 -> reload, rem 10
    assert_eq!(kpc.counters[0], 10);
    assert_eq!(kpc.reloads[0], 1);
    assert!(!kpc.set_period(KPC_MAX_COUNTERS, 10));
}

#[test]
fn iotrace_ring_wraparound_and_disable() {
    assert_eq!(MAX_IOTRACE_BTFRAMES, 16);
    let mut ring = IoTraceRing::new(3);
    for i in 0..5u64 {
        let e = IoTraceEntry {
            iotype: IoTraceType::IoWrite,
            size: 4,
            vaddr: 0xFFFF_0000 + i * 4,
            paddr: 0x1000 + i * 4,
            val: i,
            start_time_abs: 100 + i,
            duration: 5,
        };
        assert!(ring.record(e));
    }
    assert_eq!(ring.len(), 3);
    let vals: Vec<u64> = ring.iter_entries().into_iter().map(|e| e.val).collect();
    assert_eq!(vals, vec![2, 3, 4]);

    ring.disable();
    assert!(!ring.is_enabled());
    assert!(!ring.record(IoTraceEntry {
        iotype: IoTraceType::PortIoRead,
        size: 1,
        vaddr: 0,
        paddr: 0x3f8,
        val: 0,
        start_time_abs: 200,
        duration: 1,
    }));
}

#[test]
fn ext_paniclog_uuid_buffer_encoding() {
    assert_eq!(EXT_PANICLOG_VERSION, 2);
    assert_eq!(MAX_DATA_ID_SIZE, 32);
    assert_eq!(MAX_EXT_PANICLOG_SIZE, 32 * 1024);

    let uuid = [0x11u8; 16];
    let mut h = ExtPaniclogHandle::new(
        uuid,
        "rxnu.telemetry",
        16,
        EXT_PANICLOG_OPTIONS_WITH_BUFFER | EXT_PANICLOG_OPTIONS_ADD_SEPARATE_KEY,
    );
    assert_eq!(h.flags, EXT_PANICLOG_FLAGS_ADD_SEPARATE_KEY);
    assert_eq!(h.write(b"0123456789ABCDEFGH"), 16);
    let wire = h.encode_wire();
    assert_eq!(&wire[0..16], &uuid);
    assert_eq!(u32::from_le_bytes(wire[16..20].try_into().unwrap()), 16);
    assert_eq!(
        u32::from_le_bytes(wire[20..24].try_into().unwrap()),
        EXT_PANICLOG_FLAGS_ADD_SEPARATE_KEY
    );
    assert_eq!(&wire[24..], b"0123456789ABCDEF");
}

#[test]
fn ext_paniclog_registry_and_inactive_guard() {
    let mut reg = ExtPaniclogRegistry::new();
    let uuid = [0x22u8; 16];
    let mut h = ExtPaniclogHandle::new(uuid, "inactive.test", 64, 0);
    h.active = false;
    assert_eq!(h.write(b"ignored"), 0);
    assert!(reg.register(h));
    assert_eq!(reg.len(), 1);
    assert!(reg.get(&uuid).unwrap().data.is_empty());
}

#[test]
fn ext_paniclog_data_id_truncation() {
    let long_id = "k".repeat(MAX_DATA_ID_SIZE + 20);
    let h = ExtPaniclogHandle::new([0x33u8; 16], &long_id, 64, 0);
    assert_eq!(h.data_id.len(), MAX_DATA_ID_SIZE);
}
