#![forbid(unsafe_code)]

use rxnu_hfsplus::alloc_bitmap_spec::{
    hfsplus_bitmap_count_free_blocks, hfsplus_bitmap_find_free_extent,
    hfsplus_bitmap_is_block_used, hfsplus_bitmap_set_extent, K_HFS_ALLOCATION_FILE_ID,
};

#[test]
fn test_allocation_file_id_constant() {
    assert_eq!(K_HFS_ALLOCATION_FILE_ID, 6);
}

#[test]
fn test_hfsplus_msb_first_bit_ordering() {
    // TN1150 MSB-first: block 0 == 0x80, block 7 == 0x01.
    let mut bmap = [0u8; 2];
    bmap[0] = 0x80; // only block 0 used
    assert_eq!(hfsplus_bitmap_is_block_used(&bmap, 0), Some(true));
    assert_eq!(hfsplus_bitmap_is_block_used(&bmap, 1), Some(false));
    assert_eq!(hfsplus_bitmap_is_block_used(&bmap, 7), Some(false));

    bmap[0] = 0x01; // only block 7 used
    assert_eq!(hfsplus_bitmap_is_block_used(&bmap, 0), Some(false));
    assert_eq!(hfsplus_bitmap_is_block_used(&bmap, 7), Some(true));

    bmap[1] = 0xA0; // blocks 8 (0x80) and 10 (0x20) used
    assert_eq!(hfsplus_bitmap_is_block_used(&bmap, 8), Some(true));
    assert_eq!(hfsplus_bitmap_is_block_used(&bmap, 9), Some(false));
    assert_eq!(hfsplus_bitmap_is_block_used(&bmap, 10), Some(true));
    assert_eq!(hfsplus_bitmap_is_block_used(&bmap, 16), None);
}

#[test]
fn test_hfsplus_set_extent_mark_and_free() {
    let mut bmap = [0u8; 4]; // 32 blocks
    assert!(hfsplus_bitmap_set_extent(&mut bmap, 0, 1, true));
    assert_eq!(bmap[0], 0x80);

    // Cross-byte extent [6..11).
    assert!(hfsplus_bitmap_set_extent(&mut bmap, 6, 5, true));
    assert_eq!(bmap[0], 0b1000_0011);
    assert_eq!(bmap[1], 0b1110_0000);

    // Out-of-bounds must return false without mutating.
    let snap = bmap;
    assert!(!hfsplus_bitmap_set_extent(&mut bmap, 30, 4, true));
    assert_eq!(bmap, snap);

    // Zero-length extent is a no-op returning true.
    assert!(hfsplus_bitmap_set_extent(&mut bmap, 0, 0, true));
    assert_eq!(bmap, snap);

    // Freeing [6..11) clears those exact MSB-first bits.
    assert!(hfsplus_bitmap_set_extent(&mut bmap, 6, 5, false));
    assert_eq!(bmap[0], 0x80);
    assert_eq!(bmap[1], 0x00);
}

#[test]
fn test_hfsplus_count_free_blocks_partial_byte() {
    // 0b1010_0000 => blocks 0 and 2 used; blocks 1, 3, 4 free in first 5 blocks.
    let bmap = [0b1010_0000u8, 0b1111_0000u8];
    assert_eq!(hfsplus_bitmap_count_free_blocks(&bmap, 5), Some(3));
    assert_eq!(hfsplus_bitmap_count_free_blocks(&bmap, 8), Some(6));
    assert_eq!(hfsplus_bitmap_count_free_blocks(&bmap, 12), Some(6));
    assert_eq!(hfsplus_bitmap_count_free_blocks(&bmap, 16), Some(10));
    assert_eq!(hfsplus_bitmap_count_free_blocks(&bmap, 17), None);
}

#[test]
fn test_hfsplus_rover_search_and_wraparound() {
    let mut bmap = [0xFFu8; 4]; // 32 blocks, all used
    // Free [2..7) (len 5) and [20..24) (len 4).
    assert!(hfsplus_bitmap_set_extent(&mut bmap, 2, 5, false));
    assert!(hfsplus_bitmap_set_extent(&mut bmap, 20, 4, false));

    // Searching from 10 hits [20..24) first.
    assert_eq!(hfsplus_bitmap_find_free_extent(&bmap, 32, 10, 3), Some((20, 4)));
    // Searching from 25 wraps around to [2..7).
    assert_eq!(hfsplus_bitmap_find_free_extent(&bmap, 32, 25, 4), Some((2, 5)));
    // Searching from 10 for 5 blocks skips [20..24) (too small) and wraps to [2..7).
    assert_eq!(hfsplus_bitmap_find_free_extent(&bmap, 32, 10, 5), Some((2, 5)));
    // No 6-block contiguous extent exists.
    assert_eq!(hfsplus_bitmap_find_free_extent(&bmap, 32, 0, 6), None);
}

#[test]
fn test_hfsplus_rover_does_not_wrap_single_extent_across_end() {
    let mut bmap = [0xFFu8; 2]; // 16 blocks, all used
    // Free tail [14..16) (len 2) and head [0..3) (len 3).
    assert!(hfsplus_bitmap_set_extent(&mut bmap, 14, 2, false));
    assert!(hfsplus_bitmap_set_extent(&mut bmap, 0, 3, false));

    // Even though 2 + 3 = 5, contiguous extents cannot wrap across total_blocks -> 0.
    assert_eq!(hfsplus_bitmap_find_free_extent(&bmap, 16, 12, 4), None);
    // Asking for 3 wraps cleanly to head [0..3).
    assert_eq!(hfsplus_bitmap_find_free_extent(&bmap, 16, 12, 3), Some((0, 3)));
    // Out-of-bounds start_search wraps to 0.
    assert_eq!(hfsplus_bitmap_find_free_extent(&bmap, 16, 99, 2), Some((0, 3)));
}
