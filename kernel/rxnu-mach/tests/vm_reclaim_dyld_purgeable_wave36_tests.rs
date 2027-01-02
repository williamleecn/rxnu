#![forbid(unsafe_code)]

use rxnu_mach::vm_reclaim_dyld_purgeable_darwin25::{
    apply_dyld_pager_v2_rebase_chain, DyldFixupError, DyldPagerLinkInfoHeader,
    VmPurgeableQueueManager, VmReclaimEntryWire, VmReclaimRingModel, VmSanitizeChecker,
    VmSanitizeCheckerCount, VmSanitizeMethod, DYLD_VM_END_MWL, MWL_INFO_VERS,
    MWL_MAX_REGION_COUNT, NUM_VOLATILE_GROUPS, PURGEABLE_Q_TYPE_FIFO, PURGEABLE_Q_TYPE_LIFO,
    PURGEABLE_Q_TYPE_MAX, PURGEABLE_Q_TYPE_OBSOLETE, VM_RECLAIM_BUSY, VM_RECLAIM_DEALLOCATE,
    VM_RECLAIM_DEALLOCATED, VM_RECLAIM_FREE, VM_RECLAIM_FREED, VM_RECLAIM_ID_NULL,
    VM_RECLAIM_REGION_SIZE_MAX, VM_RECLAIM_UNRECLAIMED,
};

#[test]
fn vm_reclaim_constants_and_ring_drain() {
    assert_eq!(VM_RECLAIM_FREE, 1);
    assert_eq!(VM_RECLAIM_DEALLOCATE, 2);
    assert_eq!(VM_RECLAIM_UNRECLAIMED, 1);
    assert_eq!(VM_RECLAIM_FREED, 2);
    assert_eq!(VM_RECLAIM_DEALLOCATED, 3);
    assert_eq!(VM_RECLAIM_BUSY, 4);
    assert_eq!(VM_RECLAIM_ID_NULL, u64::MAX);
    assert_eq!(VM_RECLAIM_REGION_SIZE_MAX, u32::MAX as u64);

    let mut ring = VmReclaimRingModel::new(4, 2);
    assert!(!ring.above_watermark());
    let id0 = ring.push(VmReclaimEntryWire::new(0x1000, 4096, VM_RECLAIM_FREE)).unwrap();
    let id1 = ring.push(VmReclaimEntryWire::new(0x2000, 8192, VM_RECLAIM_DEALLOCATE)).unwrap();
    assert_eq!((id0, id1), (0, 1));
    assert!(ring.above_watermark());

    // Invalid behavior rejected.
    assert_eq!(ring.push(VmReclaimEntryWire::new(0x3000, 4096, 99)), None);

    // Cancel id0 before drain -> only id1 is reclaimed.
    assert!(ring.try_cancel(id0));
    let drained = ring.drain(4);
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].address, 0x2000);
    assert_eq!(ring.bytes_reclaimed(), 8192);
    assert_eq!(ring.indices().head, 2);
    assert_eq!(ring.indices().busy, 2);
    assert!(!ring.try_cancel(id1));
}

#[test]
fn dyld_pager_header_validation_and_constants() {
    assert_eq!(MWL_INFO_VERS, 7);
    assert_eq!(MWL_MAX_REGION_COUNT, 5);
    assert_eq!(DYLD_VM_END_MWL, u64::MAX);

    let hdr = DyldPagerLinkInfoHeader {
        mwli_version: MWL_INFO_VERS,
        mwli_page_size: 0x1000,
        mwli_pointer_format: 2,
        mwli_binds_offset: 48,
        mwli_binds_count: 1,
        mwli_chains_offset: 64,
        mwli_chains_size: 128,
        mwli_slide: 0x10000,
        mwli_image_address: 0x1_0000_0000,
    };
    assert!(hdr.is_valid());
    let mut bad = hdr;
    bad.mwli_version = 6;
    assert!(!bad.is_valid());
}

#[test]
fn dyld_pager_v2_rebase_and_bind_chain_4k_page() {
    let mut page = [0u8; 4096];
    // Entry 0 at offset 0: rebase target=0x200, next=2 (stride=8 -> offset 16)
    let e0: u64 = (2u64 << 51) | 0x200;
    // Entry 1 at offset 16: bind ordinal=0, next=0 (terminate)
    let e1: u64 = (1u64 << 63) | 0;
    page[0..8].copy_from_slice(&e0.to_le_bytes());
    page[16..24].copy_from_slice(&e1.to_le_bytes());

    let binds = [0xDEAD_BEEF_0000_1234u64];
    let applied = apply_dyld_pager_v2_rebase_chain(
        &mut page,
        0,
        8,
        0x1_0000_0000,
        0x4000,
        &binds,
    )
    .expect("valid chain");
    assert_eq!(applied, 2);

    let v0 = u64::from_le_bytes(page[0..8].try_into().unwrap());
    let v1 = u64::from_le_bytes(page[16..24].try_into().unwrap());
    assert_eq!(v0, 0x1_0000_4200);
    assert_eq!(v1, binds[0]);
}

#[test]
fn dyld_pager_chain_rejects_bad_stride_oob_and_missing_bind() {
    let mut page = [0u8; 64];
    assert_eq!(
        apply_dyld_pager_v2_rebase_chain(&mut page, 0, 5, 0, 0, &[]),
        Err(DyldFixupError::UnalignedOffset)
    );
    assert_eq!(
        apply_dyld_pager_v2_rebase_chain(&mut page, 60, 4, 0, 0, &[]),
        Err(DyldFixupError::StartOutOfBounds)
    );
    let bind_missing: u64 = (1u64 << 63) | 3;
    page[0..8].copy_from_slice(&bind_missing.to_le_bytes());
    assert_eq!(
        apply_dyld_pager_v2_rebase_chain(&mut page, 0, 8, 0, 0, &[0x1234]),
        Err(DyldFixupError::BindOutOfRange)
    );
}

#[test]
fn purgeable_fifo_and_lifo_volatile_groups() {
    assert_eq!(PURGEABLE_Q_TYPE_OBSOLETE, 0);
    assert_eq!(PURGEABLE_Q_TYPE_FIFO, 1);
    assert_eq!(PURGEABLE_Q_TYPE_LIFO, 2);
    assert_eq!(PURGEABLE_Q_TYPE_MAX, 3);
    assert_eq!(NUM_VOLATILE_GROUPS, 8);

    let mut fifo = VmPurgeableQueueManager::new(PURGEABLE_Q_TYPE_FIFO);
    assert!(fifo.add_volatile(2, 100));
    assert!(fifo.add_volatile(2, 101));
    assert!(fifo.add_volatile(0, 200));
    assert!(!fifo.add_volatile(NUM_VOLATILE_GROUPS, 999));
    assert_eq!(fifo.token_count(), 3);
    assert_eq!(fifo.purge_next(), Some((0, 200)));
    assert_eq!(fifo.purge_next(), Some((2, 100)));
    assert_eq!(fifo.purge_next(), Some((2, 101)));
    assert_eq!(fifo.purge_next(), None);

    let mut lifo = VmPurgeableQueueManager::new(PURGEABLE_Q_TYPE_LIFO);
    assert!(lifo.add_volatile(1, 10));
    assert!(lifo.add_volatile(1, 11));
    assert_eq!(lifo.purge_next(), Some((1, 11)));
    assert_eq!(lifo.purge_next(), Some((1, 10)));
}

#[test]
fn vm_sanitize_telemetry_enums_match_xnu() {
    assert_eq!(VmSanitizeMethod::MachMakeMemoryEntry as u64, 1);
    assert_eq!(VmSanitizeMethod::MapWithLinkingNp as u64, 12);
    assert_eq!(VmSanitizeMethod::MachVmDeferredReclamationBufferInit as u64, 45);
    assert_eq!(VmSanitizeMethod::VmMapReallocate as u64, 49);
    assert_eq!(VmSanitizeChecker::AddrSize as u64, 1);
    assert_eq!(VmSanitizeChecker::ProtCurMax as u64, 2);
    assert_eq!(VmSanitizeCheckerCount::Count1 as u64, 1);
    assert_eq!(VmSanitizeCheckerCount::Count5 as u64, 5);
}
