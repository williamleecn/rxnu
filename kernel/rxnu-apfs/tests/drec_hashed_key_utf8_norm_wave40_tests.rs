#![forbid(unsafe_code)]

use core::cmp::Ordering;
use rxnu_apfs::drec_hashed_key_utf8_norm_spec::*;

#[test]
fn test_nfd_hangul_and_latin_hash_equivalence() {
    // NFC 'café' vs NFD 'cafe\u{0301}' produce identical 22-bit CRC-32C hash
    let h_nfc = compute_drec_hash22_nfd("café", false);
    let h_nfd = compute_drec_hash22_nfd("cafe\u{0301}", false);
    assert_eq!(h_nfc, h_nfd);
    assert_eq!(h_nfc, apfs_drec_hash22("café", false));

    // Case-insensitive folds 'CAFÉ' to 'café'
    assert_eq!(
        compute_drec_hash22_nfd("CAFÉ", true),
        compute_drec_hash22_nfd("café", true)
    );
    assert_ne!(
        compute_drec_hash22_nfd("CAFÉ", false),
        compute_drec_hash22_nfd("café", false)
    );

    // Hangul syllable '가' (U+AC00) -> L=0x1100, V=0x1161
    assert_eq!(normalize_utf8_nfd_scalars("가", false), vec![0x1100, 0x1161]);
    assert_eq!(
        compute_drec_hash22_nfd("한글", false),
        compute_drec_hash22_nfd("\u{1112}\u{1161}\u{11AB}\u{1100}\u{1173}\u{11AF}", false)
    );
}

#[test]
fn test_j_drec_hashed_key_wire_roundtrip_and_errors() {
    let key = JDrecHashedKeyWire::new(2, "LaunchDaemons", true).expect("new key");
    assert_eq!(key.name_len_with_nul(), ("LaunchDaemons".len() + 1) as u32);
    assert_eq!(key.hash_22bit(), compute_drec_hash22_nfd("LaunchDaemons", true));

    let enc = key.encode_le().expect("encode");
    let dec = JDrecHashedKeyWire::decode_le(&enc).expect("decode");
    assert_eq!(dec, key);

    let mut bad_type = enc.clone();
    bad_type[7] = 0x30; // type 3 instead of 9
    assert_eq!(
        JDrecHashedKeyWire::decode_le(&bad_type),
        Err(DrecSpecError::InvalidRecordType {
            expected: APFS_TYPE_DIR_REC,
            got: 3,
        })
    );
    let mut bad_nul = enc;
    *bad_nul.last_mut().unwrap() = b'x';
    assert_eq!(
        JDrecHashedKeyWire::decode_le(&bad_nul),
        Err(DrecSpecError::MissingNulTerminator)
    );
}

#[test]
fn test_j_drec_val_wire_roundtrip_with_xfields() {
    let val = JDrecValWire {
        file_id: 12345,
        date_added: 1_700_000_000_000_000_000,
        flags: DT_REG,
        xfields: vec![0x01, 0x00, 0x04, 0x00, 0xAA, 0xBB, 0xCC, 0xDD],
    };
    assert_eq!(val.entry_type(), DT_REG);
    let enc = val.encode_le();
    assert_eq!(JDrecValWire::decode_le(&enc), Ok(val));
    assert_eq!(
        JDrecValWire::decode_le(&[0u8; 10]),
        Err(DrecSpecError::BufferTooShort)
    );
}

#[test]
fn test_drec_btree_ordering_parent_then_hash_then_norm() {
    let k_parent1 = JDrecHashedKeyWire::new(1, "z", false).unwrap();
    let k_parent2 = JDrecHashedKeyWire::new(2, "a", false).unwrap();
    assert_eq!(k_parent1.cmp_btree_order(&k_parent2, false), Ordering::Less);

    let k_a = JDrecHashedKeyWire::new(2, "alpha", true).unwrap();
    let k_a_upper = JDrecHashedKeyWire::new(2, "ALPHA", true).unwrap();
    assert_eq!(k_a.cmp_btree_order(&k_a_upper, true), Ordering::Equal);
}

#[test]
fn test_drec_directory_table_crud_and_duplicate_rejection() {
    let mut tbl = DrecDirectoryTable::new(true);
    let v = JDrecValWire {
        file_id: 77,
        date_added: 100,
        flags: DT_DIR,
        xfields: Vec::new(),
    };
    tbl.insert(2, "Applications", v.clone()).expect("insert");
    assert_eq!(
        tbl.insert(2, "applications", v.clone()),
        Err(DrecSpecError::DuplicateEntry)
    );
    assert!(tbl.lookup(2, "APPLICATIONS").is_some());
    assert_eq!(tbl.len(), 1);
    assert!(tbl.remove(2, "Applications").is_some());
    assert!(tbl.is_empty());
}
