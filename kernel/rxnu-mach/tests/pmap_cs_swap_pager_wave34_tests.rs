#![forbid(unsafe_code)]
//! Wave 34 Track 2 integration tests: pmap_cs, memory_object, swapfile & vm_analytics.

use rxnu_mach::pmap_cs_swap_pager_darwin25::*;

#[test]
fn pmap_cs_trust_levels_and_cd_slot_lookup() {
    assert!(PmapCsTrustLevel::Untrusted < PMAP_CS_LOWEST_ACCEPTABLE_TRUST);
    assert!(PmapCsTrustLevel::LocalSigning >= PMAP_CS_LOWEST_ACCEPTABLE_TRUST);
    assert!(PmapCsTrustLevel::InLoadedTrustCache >= PMAP_CS_LOWEST_PLATFORM_BINARY_TRUST);
    assert_eq!(PMAP_CS_ACCELERATION_BUFFER_MAGIC, 0x1337);
    assert_eq!(PMAP_CS_LOCAL_SIGNING_KEY_SIZE, 97);

    let region = PmapCsRegionEntry {
        trust_level: PmapCsTrustLevel::InLoadedTrustCache,
        flags: PMAP_CS_REGION_WX_EXCLUDED | PMAP_CS_REGION_REQUIRE_TRUST_CACHE,
        page_size: 4096,
        code_limit: 16 * 4096,
        cd_slot_base: 100,
    };
    assert_eq!(region.cd_slot_for_offset(0), Ok(100));
    assert_eq!(region.cd_slot_for_offset(3 * 4096), Ok(103));
    assert_eq!(region.cd_slot_for_offset(512), Err(PmapCsError::MisalignedOffset));
    assert_eq!(region.cd_slot_for_offset(16 * 4096), Err(PmapCsError::OutOfRange));
}

#[test]
fn pmap_cs_wx_and_jit_enforcement() {
    let strict = PmapCsRegionEntry {
        trust_level: PmapCsTrustLevel::AppStore,
        flags: PMAP_CS_REGION_WX_EXCLUDED | PMAP_CS_REGION_REQUIRE_TRUST_CACHE,
        page_size: 4096,
        code_limit: 8192,
        cd_slot_base: 0,
    };
    assert_eq!(strict.verify_access(VM_PROT_READ | VM_PROT_WRITE), Ok(()));
    assert_eq!(
        strict.verify_access(VM_PROT_READ | VM_PROT_EXECUTE),
        Err(PmapCsError::TrustCacheRequired)
    );
    assert_eq!(
        strict.verify_access(VM_PROT_WRITE | VM_PROT_EXECUTE),
        Err(PmapCsError::TrustCacheRequired)
    );

    let untrusted = PmapCsRegionEntry {
        trust_level: PmapCsTrustLevel::Untrusted,
        flags: PMAP_CS_REGION_JIT_ALLOWED,
        page_size: 4096,
        code_limit: 4096,
        cd_slot_base: 0,
    };
    assert_eq!(
        untrusted.verify_access(VM_PROT_READ | VM_PROT_EXECUTE),
        Err(PmapCsError::UntrustedLevel)
    );

    let jit = PmapCsRegionEntry {
        trust_level: PmapCsTrustLevel::OopJit,
        flags: PMAP_CS_REGION_JIT_ALLOWED,
        page_size: 4096,
        code_limit: 4096,
        cd_slot_base: 0,
    };
    assert_eq!(jit.verify_access(VM_PROT_WRITE | VM_PROT_EXECUTE), Ok(()));
}

#[test]
fn memory_object_constants_and_cluster_transitions() {
    assert_eq!(MEMORY_OBJECT_COPY_NONE, 0);
    assert_eq!(MEMORY_OBJECT_COPY_CALL, 1);
    assert_eq!(MEMORY_OBJECT_COPY_DELAY, 2);
    assert_eq!(MEMORY_OBJECT_COPY_TEMPORARY, 3);
    assert_eq!(MEMORY_OBJECT_COPY_SYMMETRIC, 4);
    assert_eq!(MEMORY_OBJECT_RETURN_NONE, 0);
    assert_eq!(MEMORY_OBJECT_RETURN_DIRTY, 1);
    assert_eq!(MEMORY_OBJECT_RETURN_ALL, 2);
    assert_eq!(MEMORY_OBJECT_RETURN_ANYTHING, 3);
    assert_eq!(MEMORY_OBJECT_DATA_FLUSH, 0x01);
    assert_eq!(MEMORY_OBJECT_DATA_NO_CHANGE, 0x02);
    assert_eq!(MEMORY_OBJECT_DATA_PURGE, 0x04);

    use MemoryObjectClusterState::*;
    assert!(validate_cluster_transition(Absent, Clean, MEMORY_OBJECT_RETURN_DIRTY, 0));
    assert!(validate_cluster_transition(Clean, Dirty, MEMORY_OBJECT_RETURN_DIRTY, 0));
    assert!(!validate_cluster_transition(
        Clean,
        Dirty,
        MEMORY_OBJECT_RETURN_DIRTY,
        MEMORY_OBJECT_DATA_NO_CHANGE
    ));
    assert!(!validate_cluster_transition(Dirty, PagingOut, MEMORY_OBJECT_RETURN_NONE, 0));
    assert!(validate_cluster_transition(Dirty, PagingOut, MEMORY_OBJECT_RETURN_DIRTY, 0));
    assert!(validate_cluster_transition(
        Clean,
        Purged,
        MEMORY_OBJECT_RETURN_ALL,
        MEMORY_OBJECT_DATA_PURGE
    ));
    assert!(!validate_cluster_transition(Clean, Purged, MEMORY_OBJECT_RETURN_ALL, 0));
    assert!(!validate_cluster_transition(Clean, Clean, 99, 0));
}

#[test]
fn swapfile_constants_and_offset_bitpacker() {
    assert_eq!(SWAP_FILE_PREFIX, "/private/var/vm/swapfile");
    assert_eq!(SWAP_FILE_PREFIX_OSX, "/System/Volumes/VM/swapfile");
    assert_eq!(MIN_SWAP_FILE_SIZE, 64 * 1024 * 1024);
    assert_eq!(MAX_SWAP_FILE_SIZE, 128 * 1024 * 1024);
    assert_eq!(SWAP_SLOT_MASK, 0x1_FFFF_FFFF);
    assert_eq!(SWAP_DEVICE_SHIFT, 33);

    let packed = pack_swap_offset(7, 0x1234_5678).unwrap();
    assert_eq!(unpack_swap_offset(packed), (7, 0x1234_5678));
    let max_packed = pack_swap_offset(0x7FFF_FFFF, SWAP_SLOT_MASK).unwrap();
    assert_eq!(unpack_swap_offset(max_packed), (0x7FFF_FFFF, SWAP_SLOT_MASK));
    assert_eq!(pack_swap_offset(0, SWAP_SLOT_MASK + 1), None);
}

#[test]
fn swapfile_slot_bitmap_alloc_free_and_exhaustion() {
    let mut bm = SwapFileSlotBitmap::new(130);
    assert_eq!(bm.total_slots(), 130);
    assert_eq!(bm.free_slots(), 130);

    for expected in 0..130 {
        assert_eq!(bm.alloc_slot(), Some(expected));
    }
    assert_eq!(bm.free_slots(), 0);
    assert_eq!(bm.alloc_slot(), None);

    assert!(bm.free_slot(65));
    assert!(!bm.free_slot(65)); // double free rejected
    assert!(!bm.free_slot(130)); // OOB rejected
    assert_eq!(bm.used_slots(), 129);
    assert_eq!(bm.alloc_slot(), Some(65));
}

#[test]
fn vm_analytics_report_wire_roundtrip_and_rejection() {
    let report = VmAnalyticsReportWire {
        uptime_secs: 86_400,
        total_swap_bytes: 2 * 1024 * 1024 * 1024,
        free_swap_bytes: 1536 * 1024 * 1024,
        compressed_pages: 123_456,
        decompressed_pages: 45_678,
        swapouts: 900,
        swapins: 400,
        cs_violations: 3,
    };
    let raw = report.encode();
    assert_eq!(raw.len(), VM_ANALYTICS_WIRE_SIZE);
    assert_eq!(VmAnalyticsReportWire::decode(&raw), Some(report));

    let mut bad = raw;
    bad[0] ^= 0xFF;
    assert_eq!(VmAnalyticsReportWire::decode(&bad), None);
    assert_eq!(VmAnalyticsReportWire::decode(&raw[..16]), None);
}
