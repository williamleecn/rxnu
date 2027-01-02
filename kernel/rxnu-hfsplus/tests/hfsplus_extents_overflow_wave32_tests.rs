#![forbid(unsafe_code)]

use rxnu_hfsplus::extents_overflow_spec::{
    resolve_fork_logical_block, ExtentsOverflowSpecError, HFSPlusExtentKeyWire,
    HFSPlusExtentRecordWire, HFS_EXTENT_DATA_FORK, HFS_EXTENT_RESOURCE_FORK,
    HFS_PLUS_EXTENT_KEY_LENGTH, HFS_PLUS_EXTENT_KEY_WIRE_SIZE, HFS_PLUS_EXTENT_RECORD_WIRE_SIZE,
    K_HFS_EXTENTS_FILE_ID,
};

#[test]
fn test_extents_overflow_constants() {
    assert_eq!(K_HFS_EXTENTS_FILE_ID, 3);
    assert_eq!(HFS_EXTENT_DATA_FORK, 0x00);
    assert_eq!(HFS_EXTENT_RESOURCE_FORK, 0xFF);
    assert_eq!(HFS_PLUS_EXTENT_KEY_LENGTH, 10);
    assert_eq!(HFS_PLUS_EXTENT_KEY_WIRE_SIZE, 12);
    assert_eq!(HFS_PLUS_EXTENT_RECORD_WIRE_SIZE, 64);
}

#[test]
fn test_extent_key_wire_roundtrip_and_errors() {
    let key = HFSPlusExtentKeyWire {
        fork_type: HFS_EXTENT_RESOURCE_FORK,
        file_id: 0x0001_0203,
        start_block: 0x0000_0456,
    };
    let wire = key.encode_be();
    assert_eq!(wire.len(), 12);
    assert_eq!(u16::from_be_bytes([wire[0], wire[1]]), 10);
    assert_eq!(wire[2], 0xFF);
    assert_eq!(wire[3], 0x00);
    assert_eq!(HFSPlusExtentKeyWire::decode_be(&wire), Ok(key));

    // Truncated input
    assert_eq!(
        HFSPlusExtentKeyWire::decode_be(&wire[..11]),
        Err(ExtentsOverflowSpecError::Truncated)
    );

    // Invalid keyLength
    let mut bad = wire;
    bad[1] = 12;
    assert_eq!(
        HFSPlusExtentKeyWire::decode_be(&bad),
        Err(ExtentsOverflowSpecError::InvalidKeyLength)
    );
}

#[test]
fn test_extent_key_tn1150_ordering() {
    // Canonical order: (fileID, forkType, startBlock).
    let k1 = HFSPlusExtentKeyWire {
        fork_type: HFS_EXTENT_RESOURCE_FORK,
        file_id: 10,
        start_block: 500,
    };
    let k2 = HFSPlusExtentKeyWire {
        fork_type: HFS_EXTENT_DATA_FORK,
        file_id: 11,
        start_block: 0,
    };
    let k3 = HFSPlusExtentKeyWire {
        fork_type: HFS_EXTENT_DATA_FORK,
        file_id: 11,
        start_block: 16,
    };
    let k4 = HFSPlusExtentKeyWire {
        fork_type: HFS_EXTENT_RESOURCE_FORK,
        file_id: 11,
        start_block: 0,
    };
    let mut keys = [k4, k2, k1, k3];
    keys.sort();
    assert_eq!(keys, [k1, k2, k3, k4]);
}

#[test]
fn test_extent_record_wire_roundtrip_and_total() {
    let rec = HFSPlusExtentRecordWire {
        extents: [
            (100, 4),
            (200, 8),
            (300, 2),
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
        ],
    };
    let wire = rec.encode_be();
    assert_eq!(wire.len(), 64);
    assert_eq!(HFSPlusExtentRecordWire::decode_be(&wire), Ok(rec));
    assert_eq!(rec.total_blocks(), 14);
    assert_eq!(
        HFSPlusExtentRecordWire::decode_be(&wire[..63]),
        Err(ExtentsOverflowSpecError::Truncated)
    );
}

#[test]
fn test_resolve_fork_logical_block_inline_and_overflow() {
    let inline = HFSPlusExtentRecordWire {
        extents: [
            (10, 2),
            (20, 2),
            (30, 2),
            (40, 2),
            (50, 2),
            (60, 2),
            (70, 2),
            (80, 2),
        ],
    };
    // Total inline blocks: 16 (logical 0..16).
    let overflow1 = HFSPlusExtentRecordWire {
        extents: [
            (500, 4),
            (600, 6),
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
        ],
    };
    let overflow2 = HFSPlusExtentRecordWire {
        extents: [
            (900, 5),
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
        ],
    };
    let overflows = [(16u32, overflow1), (26u32, overflow2)];

    assert_eq!(resolve_fork_logical_block(&inline, &overflows, 0), Some(10));
    assert_eq!(resolve_fork_logical_block(&inline, &overflows, 3), Some(21));
    assert_eq!(resolve_fork_logical_block(&inline, &overflows, 15), Some(81));
    assert_eq!(resolve_fork_logical_block(&inline, &overflows, 16), Some(500));
    assert_eq!(resolve_fork_logical_block(&inline, &overflows, 20), Some(600));
    assert_eq!(resolve_fork_logical_block(&inline, &overflows, 25), Some(605));
    assert_eq!(resolve_fork_logical_block(&inline, &overflows, 26), Some(900));
    assert_eq!(resolve_fork_logical_block(&inline, &overflows, 30), Some(904));
    assert_eq!(resolve_fork_logical_block(&inline, &overflows, 31), None);
}

#[test]
fn test_resolve_fork_stops_at_zero_descriptor() {
    let inline = HFSPlusExtentRecordWire {
        extents: [
            (100, 3),
            (0, 0),
            (999, 5), // unreachable after terminator
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
        ],
    };
    assert_eq!(resolve_fork_logical_block(&inline, &[], 2), Some(102));
    assert_eq!(resolve_fork_logical_block(&inline, &[], 3), None);
}
