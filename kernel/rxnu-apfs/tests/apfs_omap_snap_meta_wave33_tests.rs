#![forbid(unsafe_code)]

use rxnu_apfs::omap_snap_meta_spec::{
    resolve_omap_for_xid, ApfsOmapKeyWire, ApfsOmapPhysWire, ApfsOmapSnapshotWire,
    ApfsOmapValWire, ApfsSnapMetaKeyWire, ApfsSnapMetaValWire, OmapSpecError,
    APFS_TYPE_SNAP_METADATA, OBJECT_TYPE_OMAP, OMAP_CRYPTO_GENERATION_TRACKING, OMAP_DECRYPTING,
    OMAP_ENCRYPTING, OMAP_KEYROLLING, OMAP_KEY_WIRE_SIZE, OMAP_MANUALLY_MANAGED,
    OMAP_PHYS_WIRE_SIZE, OMAP_SNAPSHOT_DELETED, OMAP_SNAPSHOT_REVERTED, OMAP_SNAPSHOT_WIRE_SIZE,
    OMAP_VALID_FLAGS, OMAP_VAL_CRYPTO_GENERATION, OMAP_VAL_DELETED, OMAP_VAL_ENCRYPTED,
    OMAP_VAL_NOHEADER, OMAP_VAL_SAVED, OMAP_VAL_WIRE_SIZE, SNAP_META_KEY_WIRE_SIZE,
};

#[test]
fn test_omap_constants_and_flags() {
    assert_eq!(OBJECT_TYPE_OMAP, 0x0B);
    assert_eq!(OMAP_MANUALLY_MANAGED, 0x01);
    assert_eq!(OMAP_ENCRYPTING, 0x02);
    assert_eq!(OMAP_DECRYPTING, 0x04);
    assert_eq!(OMAP_KEYROLLING, 0x08);
    assert_eq!(OMAP_CRYPTO_GENERATION_TRACKING, 0x10);
    assert_eq!(OMAP_VALID_FLAGS, 0x1F);

    assert_eq!(OMAP_VAL_DELETED, 0x01);
    assert_eq!(OMAP_VAL_SAVED, 0x02);
    assert_eq!(OMAP_VAL_ENCRYPTED, 0x04);
    assert_eq!(OMAP_VAL_NOHEADER, 0x08);
    assert_eq!(OMAP_VAL_CRYPTO_GENERATION, 0x10);

    assert_eq!(OMAP_SNAPSHOT_DELETED, 0x01);
    assert_eq!(OMAP_SNAPSHOT_REVERTED, 0x02);
    assert_eq!(APFS_TYPE_SNAP_METADATA, 1);
}

#[test]
fn test_omap_phys_wire_roundtrip_and_fletcher64() {
    let om = ApfsOmapPhysWire {
        o_cksum: 0,
        o_oid: 1024,
        o_xid: 5,
        o_type: 0x4000_000B,
        o_subtype: 0,
        om_flags: OMAP_MANUALLY_MANAGED,
        om_snap_count: 2,
        om_tree_type: 0x4000_0002,
        om_snapshot_tree_type: 0x4000_0002,
        om_tree_oid: 2048,
        om_snapshot_tree_oid: 2049,
        om_most_recent_snap: 4,
        om_pending_revert_min: 0,
        om_pending_revert_max: 0,
    };
    let signed = om.encode_signed_le();
    assert_eq!(signed.len(), OMAP_PHYS_WIRE_SIZE);
    assert_eq!(signed.len(), 88);
    assert!(ApfsOmapPhysWire::verify_checksum(&signed));

    let decoded = ApfsOmapPhysWire::decode_le(&signed).expect("decode omap_phys");
    assert_eq!(decoded.om_tree_oid, 2048);
    assert_eq!(decoded.om_snapshot_tree_oid, 2049);
    assert_eq!(decoded.om_most_recent_snap, 4);

    let mut corrupt = signed;
    corrupt[40] ^= 0x01;
    assert!(!ApfsOmapPhysWire::verify_checksum(&corrupt));
    assert_eq!(
        ApfsOmapPhysWire::decode_le(&signed[..87]),
        Err(OmapSpecError::Truncated)
    );
}

#[test]
fn test_omap_key_val_snapshot_wire_roundtrip() {
    let k = ApfsOmapKeyWire {
        ok_oid: 0x100,
        ok_xid: 42,
    };
    let kw = k.encode_le();
    assert_eq!(kw.len(), OMAP_KEY_WIRE_SIZE);
    assert_eq!(ApfsOmapKeyWire::decode_le(&kw), Ok(k));

    let v = ApfsOmapValWire {
        ov_flags: OMAP_VAL_SAVED | OMAP_VAL_ENCRYPTED,
        ov_size: 4096,
        ov_paddr: 0x2000,
    };
    let vw = v.encode_le();
    assert_eq!(vw.len(), OMAP_VAL_WIRE_SIZE);
    assert_eq!(ApfsOmapValWire::decode_le(&vw), Ok(v));

    let s = ApfsOmapSnapshotWire {
        oms_flags: OMAP_SNAPSHOT_REVERTED,
        oms_pad: 0,
        oms_oid: 0x300,
    };
    let sw = s.encode_le();
    assert_eq!(sw.len(), OMAP_SNAPSHOT_WIRE_SIZE);
    assert_eq!(ApfsOmapSnapshotWire::decode_le(&sw), Ok(s));
}

#[test]
fn test_resolve_omap_for_xid_and_deleted_tombstone() {
    let v1 = ApfsOmapValWire {
        ov_flags: OMAP_VAL_SAVED,
        ov_size: 4096,
        ov_paddr: 100,
    };
    let v2 = ApfsOmapValWire {
        ov_flags: 0,
        ov_size: 4096,
        ov_paddr: 200,
    };
    let v_del = ApfsOmapValWire {
        ov_flags: OMAP_VAL_DELETED,
        ov_size: 0,
        ov_paddr: 0,
    };
    let entries = [
        (ApfsOmapKeyWire { ok_oid: 7, ok_xid: 10 }, v1),
        (ApfsOmapKeyWire { ok_oid: 7, ok_xid: 20 }, v2),
        (ApfsOmapKeyWire { ok_oid: 7, ok_xid: 30 }, v_del),
    ];

    assert_eq!(resolve_omap_for_xid(&entries, 7, 9), None);
    assert_eq!(resolve_omap_for_xid(&entries, 7, 10), Some(v1));
    assert_eq!(resolve_omap_for_xid(&entries, 7, 15), Some(v1));
    assert_eq!(resolve_omap_for_xid(&entries, 7, 25), Some(v2));
    // At xid >= 30, tombstone hides the OID.
    assert_eq!(resolve_omap_for_xid(&entries, 7, 30), None);
    assert_eq!(resolve_omap_for_xid(&entries, 7, 99), None);
}

#[test]
fn test_snap_metadata_key_and_val_roundtrip() {
    let key = ApfsSnapMetaKeyWire { snap_xid: 1234 };
    let kw = key.encode_le();
    assert_eq!(kw.len(), SNAP_META_KEY_WIRE_SIZE);
    assert_eq!(ApfsSnapMetaKeyWire::decode_le(&kw), Ok(key));

    let bad_key = (3u64 << 60 | 1234).to_le_bytes();
    assert_eq!(
        ApfsSnapMetaKeyWire::decode_le(&bad_key),
        Err(OmapSpecError::InvalidKeyType)
    );

    let val = ApfsSnapMetaValWire {
        extentref_tree_oid: 500,
        sblock_oid: 501,
        create_time: 1_700_000_000,
        change_time: 1_700_000_100,
        inum: 42,
        extentref_tree_type: 0x4000_0002,
        flags: 0x01,
        name: String::from("com.apple.os.update-TEST"),
    };
    let encoded = val.encode_le().expect("encode snap meta val");
    assert_eq!(encoded.last(), Some(&0u8));
    let decoded = ApfsSnapMetaValWire::decode_le(&encoded).expect("decode snap meta val");
    assert_eq!(decoded, val);
    assert_eq!(
        ApfsSnapMetaValWire::decode_le(&encoded[..49]),
        Err(OmapSpecError::Truncated)
    );
}
