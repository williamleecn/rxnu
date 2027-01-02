#![forbid(unsafe_code)]

use rxnu_apfs::spaceman_bitmap_spec::{
    apfs_bitmap_count_free, apfs_bitmap_find_contiguous_free, apfs_bitmap_is_allocated,
    apfs_bitmap_set_range, ChunkInfoBlockHdrWire, ChunkInfoWire, SpacemanFreeQueueKeyWire,
    SpacemanSpecError, CHUNK_INFO_BLOCK_HDR_WIRE_SIZE, CHUNK_INFO_WIRE_SIZE, OBJECT_TYPE_SPACEMAN,
    OBJECT_TYPE_SPACEMAN_BITMAP, OBJECT_TYPE_SPACEMAN_CAB, OBJECT_TYPE_SPACEMAN_CIB,
    OBJECT_TYPE_SPACEMAN_FREE_QUEUE, OBJ_PHYS_HEADER_SIZE, SFQ_COUNT, SFQ_IP, SFQ_MAIN, SFQ_TIER2,
    SM_DATAZONE_MAIN, SM_DATAZONE_TIER2, SM_FLAG_VERSIONED, SPACEMAN_FREE_QUEUE_KEY_WIRE_SIZE,
};

#[test]
fn test_spaceman_constants() {
    assert_eq!(OBJECT_TYPE_SPACEMAN, 0x05);
    assert_eq!(OBJECT_TYPE_SPACEMAN_CAB, 0x06);
    assert_eq!(OBJECT_TYPE_SPACEMAN_CIB, 0x07);
    assert_eq!(OBJECT_TYPE_SPACEMAN_BITMAP, 0x08);
    assert_eq!(OBJECT_TYPE_SPACEMAN_FREE_QUEUE, 0x09);
    assert_eq!(SM_FLAG_VERSIONED, 0x0000_0001);
    assert_eq!(SM_DATAZONE_MAIN, 0);
    assert_eq!(SM_DATAZONE_TIER2, 1);
    assert_eq!(SFQ_IP, 0);
    assert_eq!(SFQ_MAIN, 1);
    assert_eq!(SFQ_TIER2, 2);
    assert_eq!(SFQ_COUNT, 3);
}

#[test]
fn test_chunk_info_wire_roundtrip_and_truncation() {
    let ci = ChunkInfoWire {
        ci_xid: 0x0102_0304_0506_0708,
        ci_addr: 0x0000_0000_0002_0000,
        ci_block_count: 32_768,
        ci_free_count: 12_345,
        ci_bitmap_addr: 0x0000_0000_0000_0555,
    };
    let wire = ci.encode_le();
    assert_eq!(wire.len(), CHUNK_INFO_WIRE_SIZE);
    assert_eq!(wire.len(), 32);
    assert_eq!(ChunkInfoWire::decode_le(&wire), Ok(ci));
    assert_eq!(
        ChunkInfoWire::decode_le(&wire[..CHUNK_INFO_WIRE_SIZE - 1]),
        Err(SpacemanSpecError::Truncated)
    );
}

#[test]
fn test_chunk_info_block_hdr_wire_roundtrip_and_truncation() {
    let mut cib_o = [0u8; OBJ_PHYS_HEADER_SIZE];
    cib_o[0] = 0xAA;
    cib_o[31] = 0x55;
    let hdr = ChunkInfoBlockHdrWire {
        cib_o,
        cib_index: 7,
        cib_chunk_info_count: 126,
    };
    let wire = hdr.encode_le();
    assert_eq!(wire.len(), CHUNK_INFO_BLOCK_HDR_WIRE_SIZE);
    assert_eq!(wire.len(), 40);
    assert_eq!(ChunkInfoBlockHdrWire::decode_le(&wire), Ok(hdr));
    assert_eq!(
        ChunkInfoBlockHdrWire::decode_le(&wire[..CHUNK_INFO_BLOCK_HDR_WIRE_SIZE - 1]),
        Err(SpacemanSpecError::Truncated)
    );
}

#[test]
fn test_spaceman_free_queue_key_wire_roundtrip_and_truncation() {
    let key = SpacemanFreeQueueKeyWire {
        sfqk_xid: 42,
        sfqk_paddr: 0x1234_5678_9ABC_DEF0,
    };
    let wire = key.encode_le();
    assert_eq!(wire.len(), SPACEMAN_FREE_QUEUE_KEY_WIRE_SIZE);
    assert_eq!(wire.len(), 16);
    assert_eq!(SpacemanFreeQueueKeyWire::decode_le(&wire), Ok(key));
    assert_eq!(
        SpacemanFreeQueueKeyWire::decode_le(&wire[..SPACEMAN_FREE_QUEUE_KEY_WIRE_SIZE - 1]),
        Err(SpacemanSpecError::Truncated)
    );
}

#[test]
fn test_apfs_bitmap_le_bit_order_and_count() {
    // 0x05 = 0b0000_0101 => bits 0 and 2 allocated (LE LSB-first).
    let bmap = [0x05u8, 0x02u8];
    assert_eq!(apfs_bitmap_is_allocated(&bmap, 0), Some(true));
    assert_eq!(apfs_bitmap_is_allocated(&bmap, 1), Some(false));
    assert_eq!(apfs_bitmap_is_allocated(&bmap, 2), Some(true));
    assert_eq!(apfs_bitmap_is_allocated(&bmap, 8), Some(false));
    assert_eq!(apfs_bitmap_is_allocated(&bmap, 9), Some(true));
    assert_eq!(apfs_bitmap_is_allocated(&bmap, 16), None);

    // First 12 bits: allocated are {0, 2, 9} => 9 free.
    assert_eq!(apfs_bitmap_count_free(&bmap, 12), Some(9));
    // First 16 bits: 16 - 3 = 13 free.
    assert_eq!(apfs_bitmap_count_free(&bmap, 16), Some(13));
    // Buffer too short for 17 bits.
    assert_eq!(apfs_bitmap_count_free(&bmap, 17), None);
}

#[test]
fn test_apfs_bitmap_find_and_set_range() {
    let mut bmap = [0u8; 4]; // 32 bits
    assert!(apfs_bitmap_set_range(&mut bmap, 0, 5, true));
    assert!(apfs_bitmap_set_range(&mut bmap, 7, 3, true));
    // Free gap [5..7) is only 2 blocks; first 4-block run starts at 10.
    assert_eq!(apfs_bitmap_find_contiguous_free(&bmap, 32, 2), Some(5));
    assert_eq!(apfs_bitmap_find_contiguous_free(&bmap, 32, 4), Some(10));
    assert_eq!(apfs_bitmap_find_contiguous_free(&bmap, 32, 0), None);
    assert_eq!(apfs_bitmap_find_contiguous_free(&bmap, 32, 25), None);

    // Out-of-bounds set_range returns false without mutating.
    let snap = bmap;
    assert!(!apfs_bitmap_set_range(&mut bmap, 30, 5, true));
    assert_eq!(bmap, snap);

    // Freeing [0..5) restores contiguous run at 0.
    assert!(apfs_bitmap_set_range(&mut bmap, 0, 5, false));
    assert_eq!(apfs_bitmap_find_contiguous_free(&bmap, 32, 7), Some(0));
    assert_eq!(apfs_bitmap_count_free(&bmap, 32), Some(29));
}
