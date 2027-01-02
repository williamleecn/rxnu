#![forbid(unsafe_code)]

use rxnu_apfs::integrity_seal_fext_spec::{
    compute_ssv_merkle_root_sha256, sha256_digest, verify_ssv_seal_against_meta, ApfsHashType,
    FextTreeKeyWire, FextTreeValWire, IntegrityMetaPhysWire, IntegritySpecError, APFS_SEAL_BROKEN,
    FEXT_CRYPTO_ID_IS_TWEAK, FEXT_FLAGS_SHIFT, FEXT_TREE_KEY_WIRE_SIZE, FEXT_TREE_VAL_WIRE_SIZE,
    INTEGRITY_META_HDR_SIZE, INTEGRITY_META_VERSION_1, INTEGRITY_META_VERSION_2,
    OBJECT_TYPE_FEXT_TREE, OBJECT_TYPE_INTEGRITY_META,
};

#[test]
fn test_ssv_constants_and_hash_types() {
    assert_eq!(OBJECT_TYPE_INTEGRITY_META, 0x21);
    assert_eq!(OBJECT_TYPE_FEXT_TREE, 0x22);
    assert_eq!(INTEGRITY_META_VERSION_1, 1);
    assert_eq!(INTEGRITY_META_VERSION_2, 2);
    assert_eq!(APFS_SEAL_BROKEN, 1);

    assert_eq!(ApfsHashType::Invalid.digest_len(), None);
    assert_eq!(ApfsHashType::Sha256.digest_len(), Some(32));
    assert_eq!(ApfsHashType::Sha512_256.digest_len(), Some(32));
    assert_eq!(ApfsHashType::Sha384.digest_len(), Some(48));
    assert_eq!(ApfsHashType::Sha512.digest_len(), Some(64));
}

#[test]
fn test_integrity_meta_signed_roundtrip_and_errors() {
    let digest = sha256_digest(b"abc");
    let meta = IntegrityMetaPhysWire {
        o_oid: 400,
        o_xid: 12,
        o_type: 0x4000_0021,
        o_subtype: 0,
        im_version: INTEGRITY_META_VERSION_2,
        im_flags: 0,
        im_hash_type: ApfsHashType::Sha256,
        im_root_hash_offset: INTEGRITY_META_HDR_SIZE as u32,
        im_broken_xid: 0,
        im_reserved: [0u8; 8],
        root_hash: digest.to_vec(),
    };
    let wire = meta.encode_signed_le().expect("encode integrity meta");
    assert_eq!(wire.len(), INTEGRITY_META_HDR_SIZE + 32);
    let decoded = IntegrityMetaPhysWire::decode_verified_le(&wire).expect("decode integrity meta");
    assert_eq!(decoded, meta);

    let mut corrupt = wire;
    corrupt[70] ^= 0x01;
    assert_eq!(
        IntegrityMetaPhysWire::decode_verified_le(&corrupt),
        Err(IntegritySpecError::BadChecksum)
    );

    let bad_len = IntegrityMetaPhysWire {
        root_hash: vec![0u8; 16],
        ..meta
    };
    assert_eq!(
        bad_len.encode_signed_le(),
        Err(IntegritySpecError::InvalidHashLength)
    );
}

#[test]
fn test_fext_tree_key_val_wire_and_bitfields() {
    let k1 = FextTreeKeyWire {
        private_id: 100,
        logical_addr: 0,
    };
    let k2 = FextTreeKeyWire {
        private_id: 100,
        logical_addr: 4096,
    };
    let kw = k1.encode_le();
    assert_eq!(kw.len(), FEXT_TREE_KEY_WIRE_SIZE);
    assert_eq!(FextTreeKeyWire::decode_le(&kw), Ok(k1));
    assert!(k1 < k2);

    let v = FextTreeValWire {
        len_and_flags: (FEXT_CRYPTO_ID_IS_TWEAK << FEXT_FLAGS_SHIFT) | 16_384,
        phys_block_num: 900,
    };
    let vw = v.encode_le();
    assert_eq!(vw.len(), FEXT_TREE_VAL_WIRE_SIZE);
    let dv = FextTreeValWire::decode_le(&vw).expect("decode fext val");
    assert_eq!(dv.byte_len(), 16_384);
    assert!(dv.is_crypto_id_tweak());
}

#[test]
fn test_sha256_known_vector_abc() {
    // FIPS 180-4 SHA-256("abc")
    let expected: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    assert_eq!(sha256_digest(b"abc"), expected);
}

#[test]
fn test_merkle_root_and_ssv_seal_verification() {
    let leaves = [
        sha256_digest(b"leaf-0"),
        sha256_digest(b"leaf-1"),
        sha256_digest(b"leaf-2"),
    ];
    let root = compute_ssv_merkle_root_sha256(&leaves);
    assert_ne!(root, [0u8; 32]);

    let meta = IntegrityMetaPhysWire {
        o_oid: 401,
        o_xid: 1,
        o_type: 0x4000_0021,
        o_subtype: 0,
        im_version: INTEGRITY_META_VERSION_1,
        im_flags: 0,
        im_hash_type: ApfsHashType::Sha256,
        im_root_hash_offset: INTEGRITY_META_HDR_SIZE as u32,
        im_broken_xid: 0,
        im_reserved: [0u8; 8],
        root_hash: root.to_vec(),
    };
    assert!(verify_ssv_seal_against_meta(&meta, &leaves));

    // Tampered leaf fails verification.
    let mut bad_leaves = leaves;
    bad_leaves[2] = sha256_digest(b"leaf-2-tampered");
    assert!(!verify_ssv_seal_against_meta(&meta, &bad_leaves));

    // Broken seal flag fails verification even when root matches.
    let broken = IntegrityMetaPhysWire {
        im_flags: APFS_SEAL_BROKEN,
        ..meta
    };
    assert!(!verify_ssv_seal_against_meta(&broken, &leaves));
}
