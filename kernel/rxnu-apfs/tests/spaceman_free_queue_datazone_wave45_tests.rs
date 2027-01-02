#![forbid(unsafe_code)]

use rxnu_apfs::spaceman_free_queue_datazone_spec::{
    AllocationClass, AllocationZoneBoundaries, FreeQueueDataZoneError, FreeQueueKind,
    SpacemanDataZoneInfoPhys, SpacemanFreeQueue, SpacemanFreeQueueHeader, SpacemanFreeQueueKey,
    SpacemanFreeQueueSet, SpacemanFreeQueueVal, SD_MAIN, SD_TIER2, SFQ_IP, SFQ_MAIN, SFQ_TIER2,
};

#[test]
fn free_queue_wire_roundtrip_and_zero_val_means_one_block() {
    let key = SpacemanFreeQueueKey {
        sfqk_xid: 0x0123_4567_89AB_CDEF,
        sfqk_paddr: 0x0000_0000_0040_1200,
    };
    let decoded_key = SpacemanFreeQueueKey::decode_le(&key.encode_le()).unwrap();
    assert_eq!(decoded_key, key);

    let ghost_val = SpacemanFreeQueueVal(0);
    assert_eq!(ghost_val.effective_blocks(), 1);
    assert_eq!(
        SpacemanFreeQueueVal::decode_le(&ghost_val.encode_le()).unwrap(),
        ghost_val
    );
    assert_eq!(SpacemanFreeQueueVal(16).effective_blocks(), 16);

    let hdr = SpacemanFreeQueueHeader {
        sfq_count: 128,
        sfq_tree_oid: 0x405,
        sfq_oldest_xid: 42,
        sfq_tree_node_limit: 512,
        sfq_pad16: 0,
        sfq_pad32: 0,
        sfq_reserved: 0,
    };
    assert_eq!(
        SpacemanFreeQueueHeader::decode_le(&hdr.encode_le()).unwrap(),
        hdr
    );
}

#[test]
fn free_queue_coalesces_adjacent_same_xid_and_rejects_overlap() {
    let mut fq = SpacemanFreeQueue::new(FreeQueueKind::Main, 1001, 256);
    fq.enqueue_free_range(10, 100, 4).unwrap();
    fq.enqueue_free_range(10, 108, 6).unwrap();
    assert_eq!(fq.entry_count(), 2);

    // Bridge the gap [104..108) -> merges all three into [100..114).
    fq.enqueue_free_range(10, 104, 4).unwrap();
    assert_eq!(fq.entry_count(), 1);
    assert_eq!(fq.total_queued_blocks(), 14);
    let items: Vec<_> = fq.iter().collect();
    assert_eq!(
        items,
        vec![(
            SpacemanFreeQueueKey {
                sfqk_xid: 10,
                sfqk_paddr: 100
            },
            14
        )]
    );

    // Different xid at adjacent paddr must NOT coalesce.
    fq.enqueue_free_range(11, 114, 2).unwrap();
    assert_eq!(fq.entry_count(), 2);
    assert_eq!(fq.oldest_unreclaimed_xid(), Some(10));

    // Overlapping range in same xid must fail.
    assert_eq!(
        fq.enqueue_free_range(10, 112, 3),
        Err(FreeQueueDataZoneError::Overlap)
    );
}

#[test]
fn deferred_drain_respects_oldest_pinned_xid() {
    let mut fq = SpacemanFreeQueue::new(FreeQueueKind::Main, 1002, 256);
    fq.enqueue_free_range(5, 50, 2).unwrap();
    fq.enqueue_free_range(8, 80, 3).unwrap();
    fq.enqueue_free_range(12, 120, 4).unwrap();
    fq.enqueue_free_range(15, 150, 5).unwrap();

    let drained = fq.drain_reclaimable(8);
    assert_eq!(drained.len(), 2);
    assert_eq!(drained[0].xid, 5);
    assert_eq!(drained[0].block_count, 2);
    assert_eq!(drained[1].xid, 8);
    assert_eq!(drained[1].block_count, 3);

    // Transactions 12 and 15 must remain pinned/queued.
    assert_eq!(fq.oldest_unreclaimed_xid(), Some(12));
    assert_eq!(fq.total_queued_blocks(), 9);
    assert_eq!(fq.header().sfq_oldest_xid, 12);
    assert_eq!(fq.header().sfq_count, 9);

    // Draining up to 11 yields nothing.
    assert!(fq.drain_reclaimable(11).is_empty());
    assert_eq!(fq.entry_count(), 2);
}

#[test]
fn free_queue_set_supports_ip_main_and_tier2() {
    let mut set = SpacemanFreeQueueSet::new([10, 20, 30], 128);
    set.get_mut(SFQ_IP).unwrap().enqueue_free_range(1, 2, 1).unwrap();
    set.get_mut(SFQ_MAIN).unwrap().enqueue_free_range(2, 40, 8).unwrap();
    set.get_mut(SFQ_TIER2).unwrap().enqueue_free_range(3, 500, 16).unwrap();

    assert_eq!(set.queues[SFQ_IP].kind(), FreeQueueKind::InternalPool);
    assert_eq!(set.queues[SFQ_MAIN].kind(), FreeQueueKind::Main);
    assert_eq!(set.queues[SFQ_TIER2].kind(), FreeQueueKind::Tier2);
    assert_eq!(set.get_mut(3).unwrap_err(), FreeQueueDataZoneError::InvalidQueueIndex);
}

#[test]
fn datazone_enforces_metadata_vs_file_data_separation() {
    let mut dz = SpacemanDataZoneInfoPhys::new(1024, 64, 192, 4096, 128, 384).unwrap();

    // Valid metadata inside SD_MAIN [64..192) and file data outside.
    assert!(dz.validate_allocation(SD_MAIN, AllocationClass::Metadata, 64, 32).is_ok());
    assert!(dz.validate_allocation(SD_MAIN, AllocationClass::FileData, 192, 100).is_ok());
    assert!(dz.validate_allocation(SD_MAIN, AllocationClass::FileData, 16, 48).is_ok());

    // Metadata outside zone or straddling boundary must fail.
    assert_eq!(
        dz.validate_allocation(SD_MAIN, AllocationClass::Metadata, 180, 20),
        Err(FreeQueueDataZoneError::MetadataOutsideZone)
    );
    // File data overlapping metadata zone must fail.
    assert_eq!(
        dz.validate_allocation(SD_MAIN, AllocationClass::FileData, 190, 10),
        Err(FreeQueueDataZoneError::FileDataInMetadataZone)
    );

    // Rotate zone boundaries and verify history ring.
    dz.sdi_zones[SD_TIER2].rotate_boundaries(256, 512, 4096).unwrap();
    assert_eq!(
        dz.sdi_zones[SD_TIER2].az_previous_boundaries[0],
        AllocationZoneBoundaries {
            az_zone_start: 128,
            az_zone_end: 384
        }
    );
    assert_eq!(dz.sdi_zones[SD_TIER2].az_previous_boundary_index, 1);
    assert!(dz.validate_allocation(SD_TIER2, AllocationClass::Metadata, 256, 64).is_ok());
    assert_eq!(
        dz.validate_allocation(SD_TIER2, AllocationClass::FileData, 300, 8),
        Err(FreeQueueDataZoneError::FileDataInMetadataZone)
    );
}
