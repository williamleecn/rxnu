#![forbid(unsafe_code)]

use rxnu_hfsplus::badblocks_startup_extent_spill_spec::{
    kHFSBadBlockFileID, kHFSStartupFileID, validate_startup_file_extents, BadBlockExtentPlanError,
    BadBlockRemapper, ForkExtentPlanner, HFSPlusExtentRecordWire, HFS_EXTENT_DATA_FORK,
    HFS_EXTENT_RESOURCE_FORK, HFS_VOL_SPARED_BLOCKS_MASK,
};

#[test]
fn special_cnids_and_startup_file_validation() {
    assert_eq!(kHFSBadBlockFileID, 5);
    assert_eq!(kHFSStartupFileID, 7);

    let mut rec = HFSPlusExtentRecordWire::default();
    rec.extents[0] = (100, 16);
    rec.extents[1] = (140, 8);
    assert_eq!(validate_startup_file_extents(&rec, 512).unwrap(), 24);

    // Overlapping StartupFile extents must fail.
    rec.extents[2] = (110, 4);
    assert_eq!(
        validate_startup_file_extents(&rec, 512),
        Err(BadBlockExtentPlanError::OverlappingExtent)
    );

    // Out-of-bounds StartupFile extent must fail.
    let mut oob = HFSPlusExtentRecordWire::default();
    oob.extents[0] = (500, 20);
    assert_eq!(
        validate_startup_file_extents(&oob, 512),
        Err(BadBlockExtentPlanError::OutOfBounds)
    );
}

#[test]
fn bad_block_remapper_marks_bitmap_and_prevents_reuse() {
    let mut remapper = BadBlockRemapper::new(64);
    remapper.mark_bad_extent(2, 3).unwrap();
    remapper.mark_bad_extent(5, 2).unwrap(); // contiguous with [2..5) -> coalesces to (2, 5)

    assert_ne!(remapper.volume_attributes & HFS_VOL_SPARED_BLOCKS_MASK, 0);
    assert_eq!(remapper.bad_block_file.file_id, kHFSBadBlockFileID);
    assert_eq!(remapper.bad_block_file.total_extent_count(), 1);
    assert_eq!(remapper.bad_block_file.total_blocks(), 5);
    for b in 2..7 {
        assert!(remapper.is_bad_block(b));
        assert!(remapper.is_allocated(b));
    }

    // Allocating 6 blocks from block 0 skips bad range [2..7).
    let runs = remapper.allocate_non_bad_runs(6).unwrap();
    assert_eq!(runs, vec![(0, 2), (7, 4)]);

    // Even if someone passes a bad block to free_runs, it stays allocated/bad.
    remapper.free_runs(&[(0, 11)]);
    assert!(!remapper.is_allocated(0));
    assert!(remapper.is_bad_block(3));
    assert!(remapper.is_allocated(3));

    // Appending a checked run overlapping a bad block must fail.
    let mut planner = ForkExtentPlanner::new(42, HFS_EXTENT_DATA_FORK).unwrap();
    assert_eq!(
        remapper.append_checked_run(&mut planner, 4, 4),
        Err(BadBlockExtentPlanError::ContainsBadBlock)
    );
}

#[test]
fn fork_planner_coalesces_and_spills_past_8_inline_extents() {
    let mut planner = ForkExtentPlanner::new(100, HFS_EXTENT_DATA_FORK).unwrap();

    // Fill 8 non-contiguous inline slots with 2 blocks each (16 blocks total).
    for i in 0u32..8 {
        planner.append_run(10 + i * 10, 2).unwrap();
    }
    assert_eq!(planner.overflow_record_count(), 0);
    assert_eq!(planner.total_extent_count(), 8);
    assert_eq!(planner.total_blocks(), 16);

    // Contiguous append to the 8th inline extent coalesces instead of spilling!
    planner.append_run(82, 3).unwrap();
    assert_eq!(planner.overflow_record_count(), 0);
    assert_eq!(planner.total_blocks(), 19);

    // Non-contiguous 9th extent spills into ExtentsOverflowFile keyed at startBlock=19.
    planner.append_run(200, 4).unwrap();
    assert_eq!(planner.overflow_record_count(), 1);
    assert_eq!(planner.total_extent_count(), 9);
    assert_eq!(planner.total_blocks(), 23);

    let first_overflow_key = *planner.overflow_records.keys().next().unwrap();
    assert_eq!(first_overflow_key.file_id, 100);
    assert_eq!(first_overflow_key.fork_type, HFS_EXTENT_DATA_FORK);
    assert_eq!(first_overflow_key.start_block, 19);

    // Resolve blocks seamlessly across inline and overflow.
    assert_eq!(planner.resolve_logical_block(0), Some(10));
    assert_eq!(planner.resolve_logical_block(18), Some(84));
    assert_eq!(planner.resolve_logical_block(19), Some(200));
    assert_eq!(planner.resolve_logical_block(22), Some(203));
    assert_eq!(planner.resolve_logical_block(23), None);
}

#[test]
fn fork_planner_spills_to_multiple_overflow_records_and_truncates_in_reverse() {
    let mut planner = ForkExtentPlanner::new(200, HFS_EXTENT_RESOURCE_FORK).unwrap();

    // 8 inline + 10 overflow runs = 18 non-contiguous runs -> 2 overflow records (8 + 2).
    for i in 0u32..18 {
        planner.append_run(1000 + i * 20, 2).unwrap();
    }
    assert_eq!(planner.total_extent_count(), 18);
    assert_eq!(planner.overflow_record_count(), 2);
    assert_eq!(planner.total_blocks(), 36);

    // Truncate from 36 down to 20: drops second overflow record (4 blocks) and 6 slots + part of first.
    let freed = planner.truncate_to_blocks(20);
    let freed_blocks: u32 = freed.iter().map(|&(_, c)| c).sum();
    assert_eq!(freed_blocks, 16);
    assert_eq!(planner.total_blocks(), 20);
    assert_eq!(planner.overflow_record_count(), 1);
    assert_eq!(planner.resolve_logical_block(19), Some(1000 + 9 * 20 + 1));
    assert_eq!(planner.resolve_logical_block(20), None);

    // Truncate down to 16: reclaims remaining overflow record completely.
    let freed2 = planner.truncate_to_blocks(16);
    let freed2_blocks: u32 = freed2.iter().map(|&(_, c)| c).sum();
    assert_eq!(freed2_blocks, 4);
    assert_eq!(planner.overflow_record_count(), 0);
    assert_eq!(planner.total_extent_count(), 8);

    // Truncate to 0: empties inline record cleanly.
    let freed3 = planner.truncate_to_blocks(0);
    let freed3_blocks: u32 = freed3.iter().map(|&(_, c)| c).sum();
    assert_eq!(freed3_blocks, 16);
    assert_eq!(planner.total_extent_count(), 0);
}

#[test]
fn fork_planner_rejects_invalid_fork_type_and_bad_alloc_no_space_rollback() {
    assert_eq!(
        ForkExtentPlanner::new(10, 0x42).unwrap_err(),
        BadBlockExtentPlanError::InvalidForkType
    );

    let mut remapper = BadBlockRemapper::new(8);
    remapper.mark_bad_extent(4, 2).unwrap();
    // Only 6 free blocks remain; asking for 7 fails and leaves blocks 0..4 free.
    assert_eq!(
        remapper.allocate_non_bad_runs(7),
        Err(BadBlockExtentPlanError::NoSpace)
    );
    assert!(!remapper.is_allocated(0));
    assert!(!remapper.is_allocated(3));
    assert!(remapper.is_bad_block(4));
}
