use core::cmp::Ordering;
use rxnu_hfsplus::attr_btree_spec::{
    AttrBTreeSpecError, HfsPlusAttrInlineRecord, HfsPlusAttrKey, HFS_ATTR_MAX_NAME_CHARS,
    HFS_PLUS_ATTR_INLINE_HEADER_LEN, HFS_PLUS_ATTR_KEY_HEADER_LEN, HFS_PLUS_ATTR_MIN_NODE_SIZE,
    K_HFS_PLUS_ATTR_EXTENTS, K_HFS_PLUS_ATTR_FORK_DATA, K_HFS_PLUS_ATTR_INLINE_DATA,
};

#[test]
fn hfsplus_attr_constants_match_spec() {
    assert_eq!(HFS_PLUS_ATTR_MIN_NODE_SIZE, 4096);
    assert_eq!(K_HFS_PLUS_ATTR_INLINE_DATA, 0x10);
    assert_eq!(K_HFS_PLUS_ATTR_FORK_DATA, 0x20);
    assert_eq!(K_HFS_PLUS_ATTR_EXTENTS, 0x30);
    assert_eq!(HFS_ATTR_MAX_NAME_CHARS, 127);
    assert_eq!(HFS_PLUS_ATTR_KEY_HEADER_LEN, 14);
    assert_eq!(HFS_PLUS_ATTR_INLINE_HEADER_LEN, 16);
}

#[test]
fn attr_key_be_roundtrip_and_key_length() {
    let key = HfsPlusAttrKey::from_utf8_name(42, 0, "com.apple.decmpfs").unwrap();
    assert_eq!(key.key_length(), 12 + ("com.apple.decmpfs".len() as u16) * 2);
    let wire = key.encode_be().unwrap();
    assert_eq!(wire.len(), 2 + key.key_length() as usize);
    assert_eq!(&wire[2..4], &[0, 0]);
    let (decoded, consumed) = HfsPlusAttrKey::decode_be(&wire).unwrap();
    assert_eq!(consumed, wire.len());
    assert_eq!(decoded, key);
}

#[test]
fn attr_key_ordering_uses_file_id_then_utf16_then_start_block() {
    let k1 = HfsPlusAttrKey::from_utf8_name(10, 0, "com.apple.a").unwrap();
    let k2 = HfsPlusAttrKey::from_utf8_name(10, 5, "com.apple.a").unwrap();
    let k3 = HfsPlusAttrKey::from_utf8_name(10, 0, "com.apple.b").unwrap();
    let k4 = HfsPlusAttrKey::from_utf8_name(11, 0, "com.apple.a").unwrap();

    assert_eq!(k1.cmp_hfs_attr_key(&k2), Ordering::Less);
    assert_eq!(k2.cmp_hfs_attr_key(&k3), Ordering::Less);
    assert_eq!(k3.cmp_hfs_attr_key(&k4), Ordering::Less);
    assert_eq!(k2.cmp_hfs_attr_key(&k2), Ordering::Equal);
}

#[test]
fn attr_key_rejects_long_names_and_bad_key_length() {
    let too_long = "a".repeat(HFS_ATTR_MAX_NAME_CHARS + 1);
    assert_eq!(
        HfsPlusAttrKey::from_utf8_name(1, 0, &too_long),
        Err(AttrBTreeSpecError::NameTooLong)
    );

    let key = HfsPlusAttrKey::from_utf8_name(7, 0, "x").unwrap();
    let mut wire = key.encode_be().unwrap();
    wire[1] = wire[1].wrapping_add(2);
    assert_eq!(
        HfsPlusAttrKey::decode_be(&wire),
        Err(AttrBTreeSpecError::InvalidKeyLength)
    );
}

#[test]
fn inline_attr_record_be_roundtrip_and_type_check() {
    let payload = b"decmpfs-inline-payload".to_vec();
    let rec = HfsPlusAttrInlineRecord::new(payload.clone());
    assert_eq!(rec.record_type, K_HFS_PLUS_ATTR_INLINE_DATA);
    let wire = rec.encode_be().unwrap();
    assert_eq!(wire.len(), HFS_PLUS_ATTR_INLINE_HEADER_LEN + payload.len());
    let (decoded, consumed) = HfsPlusAttrInlineRecord::decode_be(&wire).unwrap();
    assert_eq!(consumed, wire.len());
    assert_eq!(decoded, rec);

    let mut bad_type = wire;
    bad_type[3] = K_HFS_PLUS_ATTR_FORK_DATA as u8;
    assert_eq!(
        HfsPlusAttrInlineRecord::decode_be(&bad_type),
        Err(AttrBTreeSpecError::InvalidRecordType)
    );
    assert_eq!(
        HfsPlusAttrInlineRecord::decode_be(&bad_type[..8]),
        Err(AttrBTreeSpecError::Truncated)
    );
}
