#![forbid(unsafe_code)]

use rxnu_apfs::nx_reaper_efi_fusion_spec::{
    classify_fusion_paddr, ApfsPrangeWire, FusionMtRecordWire, FusionTier, FusionWbcPhysWire,
    NxEfiJumpstartWire, NxReaperPhysWire, ReaperEfiFusionError, APFS_REAP_PHASE_DONE,
    APFS_REAP_PHASE_START, FUSION_MT_DIRTY, FUSION_MT_TENANT, FUSION_TIER2_DEVICE_BYTE_ADDR,
    NRLE_CALL, NRLE_CLEANUP, NRLE_COMPLETION, NRLE_REAP_ID_RECORD, NRLE_VALID, NR_BHM_FLAG,
    NR_CONTINUE, NX_EFI_JUMPSTART_MAGIC, NX_EFI_JUMPSTART_VERSION, OBJECT_TYPE_EFI_JUMPSTART,
    OBJECT_TYPE_FUSION_MIDDLE_TREE, OBJECT_TYPE_FUSION_WBC, OBJECT_TYPE_NX_REAPER,
};

#[test]
fn test_reaper_efi_fusion_constants() {
    assert_eq!(NX_EFI_JUMPSTART_MAGIC, 0x5244_534A);
    assert_eq!(NX_EFI_JUMPSTART_VERSION, 1);
    assert_eq!(OBJECT_TYPE_NX_REAPER, 0x11);
    assert_eq!(OBJECT_TYPE_EFI_JUMPSTART, 0x14);
    assert_eq!(OBJECT_TYPE_FUSION_MIDDLE_TREE, 0x15);
    assert_eq!(OBJECT_TYPE_FUSION_WBC, 0x16);
    assert_eq!(NR_BHM_FLAG, 0x1);
    assert_eq!(NR_CONTINUE, 0x2);
    assert_eq!(NRLE_VALID, 0x1);
    assert_eq!(NRLE_REAP_ID_RECORD, 0x2);
    assert_eq!(NRLE_CALL, 0x4);
    assert_eq!(NRLE_COMPLETION, 0x8);
    assert_eq!(NRLE_CLEANUP, 0x10);
    assert_eq!(APFS_REAP_PHASE_START, 1);
    assert_eq!(APFS_REAP_PHASE_DONE, 4);
    assert_eq!(FUSION_TIER2_DEVICE_BYTE_ADDR, 0x4000_0000_0000_0000);
    assert_eq!(FUSION_MT_DIRTY, 0x1);
    assert_eq!(FUSION_MT_TENANT, 0x2);
}

#[test]
fn test_efi_jumpstart_signed_roundtrip_and_reassembly() {
    let efi = NxEfiJumpstartWire {
        o_oid: 100,
        o_xid: 1,
        o_type: 0x4000_0014,
        o_subtype: 0,
        magic: NX_EFI_JUMPSTART_MAGIC,
        version: NX_EFI_JUMPSTART_VERSION,
        efi_file_len: 10_000,
        reserved: [0u8; 16],
        extents: vec![
            ApfsPrangeWire {
                start_paddr: 10,
                block_count: 2,
            },
            ApfsPrangeWire {
                start_paddr: 50,
                block_count: 2,
            },
        ],
    };
    let wire = efi.encode_signed_le();
    let decoded = NxEfiJumpstartWire::decode_verified_le(&wire).expect("decode efi");
    assert_eq!(decoded, efi);

    // 2 * 4096 = 8192 bytes from block 10, remaining 1808 bytes from block 50.
    let plan = decoded.reassembly_plan(4096).expect("reassembly plan");
    assert_eq!(plan, vec![(10 * 4096, 8192), (50 * 4096, 1808)]);

    // Insufficient extents must error.
    let short = NxEfiJumpstartWire {
        efi_file_len: 20_000,
        ..efi
    };
    assert_eq!(
        short.reassembly_plan(4096),
        Err(ReaperEfiFusionError::InsufficientExtents)
    );

    // Corrupt checksum rejected.
    let mut bad = wire;
    bad[40] ^= 0x01;
    assert_eq!(
        NxEfiJumpstartWire::decode_verified_le(&bad),
        Err(ReaperEfiFusionError::BadChecksum)
    );
}

#[test]
fn test_reaper_phys_wire_roundtrip_and_checksum() {
    let reaper = NxReaperPhysWire {
        o_oid: 1025,
        o_xid: 3,
        o_type: 0x8000_0011,
        o_subtype: 0,
        nr_next_reap_id: 10,
        nr_completed_id: 9,
        nr_head: 200,
        nr_tail: 201,
        nr_flags: NR_BHM_FLAG | NR_CONTINUE,
        nr_rlcount: 2,
        nr_type: 0x0D,
        nr_size: 4096,
        nr_fs_oid: 1026,
        nr_oid: 500,
        nr_xid: 2,
        nr_nrle_flags: NRLE_VALID | NRLE_CLEANUP,
        nr_state_buffer_size: 3984,
    };
    let wire = reaper.encode_signed_le();
    assert!(NxReaperPhysWire::verify_checksum(&wire));
    assert_eq!(NxReaperPhysWire::decode_verified_le(&wire), Ok(reaper));

    let mut corrupt = wire;
    corrupt[64] ^= 0x02;
    assert_eq!(
        NxReaperPhysWire::decode_verified_le(&corrupt),
        Err(ReaperEfiFusionError::BadChecksum)
    );
}

#[test]
fn test_fusion_wbc_phys_wire_roundtrip() {
    let wbc = FusionWbcPhysWire {
        o_oid: 300,
        o_xid: 7,
        o_type: 0x8000_0016,
        o_subtype: 0,
        fwp_version: 1,
        fwp_list_head_oid: 301,
        fwp_list_tail_oid: 305,
        fwp_stable_head_offset: 0,
        fwp_stable_tail_offset: 4096,
        fwp_list_blocks_count: 16,
        fwp_reserved: 0,
    };
    let wire = wbc.encode_signed_le();
    assert!(FusionWbcPhysWire::verify_checksum(&wire));
    assert_eq!(FusionWbcPhysWire::decode_verified_le(&wire), Ok(wbc));
}

#[test]
fn test_fusion_mt_record_and_tier_classifier() {
    assert_eq!(classify_fusion_paddr(0x0000_1000), FusionTier::MainSsd);
    assert_eq!(
        classify_fusion_paddr(FUSION_TIER2_DEVICE_BYTE_ADDR | 0x2000),
        FusionTier::Tier2Hdd
    );

    let rec = FusionMtRecordWire {
        key_paddr: FUSION_TIER2_DEVICE_BYTE_ADDR | 0x100,
        key_length: 4,
        key_pad: 0,
        val_lba: 8192,
        val_length: 4,
        val_flags: FUSION_MT_DIRTY | FUSION_MT_TENANT,
    };
    let wire = rec.encode_le();
    assert_eq!(FusionMtRecordWire::decode_le(&wire), Ok(rec));
    assert_eq!(
        FusionMtRecordWire::decode_le(&wire[..31]),
        Err(ReaperEfiFusionError::Truncated)
    );
}
