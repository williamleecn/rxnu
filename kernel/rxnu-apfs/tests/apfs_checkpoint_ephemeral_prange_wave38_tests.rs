#![forbid(unsafe_code)]

use rxnu_apfs::checkpoint_ephemeral_prange_spec::*;

#[test]
fn test_prange_wire_roundtrip_and_geometry_helpers() {
    let r1 = PrangeWire::new(100, 10);
    let r2 = PrangeWire::new(105, 10);
    let r3 = PrangeWire::new(110, 5);
    let r_sub = PrangeWire::new(102, 4);

    assert_eq!(PrangeWire::decode_le(&r1.encode_le()), Ok(r1));
    assert_eq!(r1.end_paddr(), Ok(110));
    assert_eq!(r1.contains_block(100), Ok(true));
    assert_eq!(r1.contains_block(109), Ok(true));
    assert_eq!(r1.contains_block(110), Ok(false));
    assert_eq!(r1.contains_range(&r_sub), Ok(true));
    assert_eq!(r1.contains_range(&r2), Ok(false));
    assert_eq!(r1.overlaps(&r2), Ok(true));
    assert_eq!(r1.overlaps(&r3), Ok(false));
    assert_eq!(PrangeWire::total_blocks(&[r1, r2, r3]), Ok(25));
}

#[test]
fn test_prange_overflow_detection() {
    let overflow = PrangeWire::new(u64::MAX - 2, 10);
    assert_eq!(overflow.end_paddr(), Err(CheckpointSpecError::RangeOverflow));
    assert_eq!(
        PrangeWire::total_blocks(&[PrangeWire::new(0, u64::MAX), PrangeWire::new(1, 1)]),
        Err(CheckpointSpecError::RangeOverflow)
    );
}

#[test]
fn test_checkpoint_mapping_and_signed_map_block_roundtrip() {
    let m1 = CheckpointMappingWire {
        cpm_type: 0x8000_0005,
        cpm_subtype: 0,
        cpm_size: 4096,
        cpm_pad: 0,
        cpm_fs_oid: 0,
        cpm_oid: 0x400,
        cpm_paddr: 12,
    };
    let m2 = CheckpointMappingWire {
        cpm_type: 0x8000_0011,
        cpm_subtype: 0,
        cpm_size: 4096,
        cpm_pad: 0,
        cpm_fs_oid: 0x1000,
        cpm_oid: 0x401,
        cpm_paddr: 13,
    };
    assert_eq!(CheckpointMappingWire::decode_le(&m1.encode_le()), Ok(m1));

    let map = CheckpointMapPhysWire::new(9, 42, true, vec![m1, m2]);
    let blk = map.encode_signed_block(APFS_BLOCK_SIZE).expect("sign block");
    let decoded = CheckpointMapPhysWire::decode_verified_block(&blk).expect("verify block");
    assert_eq!(decoded, map);
    assert!(decoded.is_last());

    let mut tampered = blk.clone();
    tampered[CHECKPOINT_MAP_PHYS_HDR_SIZE] ^= 0x01;
    assert!(matches!(
        CheckpointMapPhysWire::decode_verified_block(&tampered),
        Err(CheckpointSpecError::ChecksumMismatch { .. })
    ));
}

#[test]
fn test_walk_xp_desc_ring_wraps_and_resolves_ephemeral_oids() {
    let m_a = CheckpointMappingWire {
        cpm_type: 0x8000_0005,
        cpm_subtype: 0,
        cpm_size: 4096,
        cpm_pad: 0,
        cpm_fs_oid: 0,
        cpm_oid: 0x500,
        cpm_paddr: 88,
    };
    let m_b = CheckpointMappingWire {
        cpm_type: 0x8000_0011,
        cpm_subtype: 0,
        cpm_size: 4096,
        cpm_pad: 0,
        cpm_fs_oid: 7,
        cpm_oid: 0x501,
        cpm_paddr: 99,
    };

    let blk0 = CheckpointMapPhysWire::new(1, 100, false, vec![m_a])
        .encode_signed_block(APFS_BLOCK_SIZE)
        .expect("blk0");
    let blk1 = CheckpointMapPhysWire::new(2, 100, true, vec![m_b])
        .encode_signed_block(APFS_BLOCK_SIZE)
        .expect("blk1");
    let stale_blk = CheckpointMapPhysWire::new(3, 99, true, vec![])
        .encode_signed_block(APFS_BLOCK_SIZE)
        .expect("stale");

    // Ring base=10, len=3; start at offset 2 -> reads 12 (stale), wraps to 10 (blk0), 11 (blk1).
    let mappings = walk_xp_desc_ring(10, 3, 2, 100, |paddr| match paddr {
        10 => Ok(blk0.clone()),
        11 => Ok(blk1.clone()),
        12 => Ok(stale_blk.clone()),
        _ => Err(CheckpointSpecError::BufferTooShort),
    })
    .expect("walk ok");

    assert_eq!(mappings.len(), 2);
    assert_eq!(resolve_ephemeral_oid(&mappings, None, 0x500), Ok(88));
    assert_eq!(resolve_ephemeral_oid(&mappings, Some(7), 0x501), Ok(99));
    assert_eq!(
        resolve_ephemeral_oid(&mappings, Some(99), 0x501),
        Err(CheckpointSpecError::OidNotFound(0x501))
    );
}

#[test]
fn test_walk_xp_desc_ring_requires_last_flag_and_nonzero_len() {
    assert_eq!(
        walk_xp_desc_ring(0, 0, 0, 1, |_| Err(CheckpointSpecError::BufferTooShort)),
        Err(CheckpointSpecError::InvalidRingLength)
    );
    let incomplete = CheckpointMapPhysWire::new(1, 50, false, vec![])
        .encode_signed_block(APFS_BLOCK_SIZE)
        .expect("incomplete");
    let res = walk_xp_desc_ring(20, 1, 0, 50, |_| Ok(incomplete.clone()));
    assert_eq!(res, Err(CheckpointSpecError::MissingLastFlag));
}
