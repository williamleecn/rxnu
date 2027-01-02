#![forbid(unsafe_code)]

use rxnu_apfs::file_crypto_dirstats_finfo_spec::*;
use rxnu_apfs::integrity_seal_fext_spec::sha256_digest;

#[test]
fn test_crypto_key_and_val_wire_roundtrip_and_refcnt() {
    let key = JCryptoKeyWire { obj_id: 0x1234_5678_9AB };
    let encoded_key = key.encode_le();
    assert_eq!(JCryptoKeyWire::decode_le(&encoded_key), Ok(key));

    let bad_key = pack_j_key_obj_id_and_type(1, APFS_TYPE_DIR_STATS).to_le_bytes();
    assert_eq!(
        JCryptoKeyWire::decode_le(&bad_key),
        Err(FileMetaSpecError::InvalidRecordType {
            expected: APFS_TYPE_CRYPTO_STATE,
            got: APFS_TYPE_DIR_STATS,
        })
    );

    let state = WrappedCryptoStateWire::new(
        0x0000_0003,
        PROTECTION_CLASS_C,
        0x0018_0200,
        1,
        vec![0xAA; 48],
    )
    .expect("valid crypto state");
    let mut val = JCryptoValWire { refcnt: 1, state };
    assert_eq!(val.retain(), Ok(2));
    assert_eq!(val.release(), Ok(1));

    let encoded_val = val.encode_le().expect("encode crypto val");
    let decoded_val = JCryptoValWire::decode_le(&encoded_val).expect("decode crypto val");
    assert_eq!(decoded_val, val);

    assert_eq!(val.release(), Ok(0));
    assert_eq!(val.release(), Err(FileMetaSpecError::RefcountUnderflow));
}

#[test]
fn test_crypto_validation_rejects_bad_version_class_and_len() {
    assert_eq!(
        WrappedCryptoStateWire::new(0, 99, 0, 1, vec![1, 2, 3]),
        Err(FileMetaSpecError::InvalidProtectionClass(99))
    );
    assert_eq!(
        WrappedCryptoStateWire::new(0, PROTECTION_CLASS_A, 0, 1, vec![0; 129]),
        Err(FileMetaSpecError::KeyTooLong(129))
    );
    let mut bad_ver = WrappedCryptoStateWire::new(0, PROTECTION_CLASS_D, 0, 1, vec![1])
        .expect("ok")
        .encode_le()
        .expect("encode");
    bad_ver[0..2].copy_from_slice(&4u16.to_le_bytes());
    assert_eq!(
        WrappedCryptoStateWire::decode_le(&bad_ver),
        Err(FileMetaSpecError::InvalidCryptoVersion { major: 4, minor: 0 })
    );
    assert_eq!(
        JCryptoValWire::decode_le(&[0u8; 8]),
        Err(FileMetaSpecError::BufferTooShort)
    );
}

#[test]
fn test_dir_stats_key_val_wire_and_recursive_rollup() {
    let key = JDirStatsKeyWire { obj_id: 42 };
    assert_eq!(JDirStatsKeyWire::decode_le(&key.encode_le()), Ok(key));

    let sub1 = JDirStatsValWire {
        num_children: 3,
        total_size: 12_000,
        chained_key: 0,
        gen_count: 1,
    };
    let sub2 = JDirStatsValWire {
        num_children: 1,
        total_size: 8_000,
        chained_key: 100,
        gen_count: 2,
    };
    let rolled = JDirStatsValWire::rollup_children(&[512, 1024], &[sub1, sub2], 77, 9)
        .expect("rollup ok");
    assert_eq!(rolled.num_children, 2 + (1 + 3) + (1 + 1));
    assert_eq!(rolled.total_size, 512 + 1024 + 12_000 + 8_000);
    assert_eq!(rolled.chained_key, 77);
    assert_eq!(rolled.gen_count, 9);

    let enc = rolled.encode_le();
    assert_eq!(JDirStatsValWire::decode_le(&enc), Ok(rolled));
}

#[test]
fn test_dir_stats_overflow_and_truncation() {
    assert_eq!(
        JDirStatsValWire::decode_le(&[0u8; 31]),
        Err(FileMetaSpecError::BufferTooShort)
    );
    assert_eq!(
        JDirStatsValWire::rollup_children(&[u64::MAX, 1], &[], 0, 0),
        Err(FileMetaSpecError::RollupOverflow)
    );
}

#[test]
fn test_file_info_key_and_data_hash_sha256_verification() {
    let key = JFileInfoKeyWire {
        obj_id: 9001,
        info_type: APFS_FILE_INFO_DATA_HASH,
        lba: 0x0000_0000_0012_3456,
    };
    let enc_key = key.encode_le().expect("encode key");
    assert_eq!(JFileInfoKeyWire::decode_le(&enc_key), Ok(key));

    let bad_lba = JFileInfoKeyWire {
        obj_id: 1,
        info_type: APFS_FILE_INFO_DATA_HASH,
        lba: APFS_FILE_INFO_LBA_MASK + 1,
    };
    assert!(matches!(
        bad_lba.encode_le(),
        Err(FileMetaSpecError::LbaOutOfRange(_))
    ));

    let payload = b"RXNU Wave 37 APFS file_info SHA-256 verification payload";
    let digest = sha256_digest(payload);
    let hash_val = JFileDataHashValWire::new_sha256(payload.len() as u16, digest);
    let enc_val = hash_val.encode_le().expect("encode val");
    let dec_val = JFileDataHashValWire::decode_le(&enc_val).expect("decode val");
    assert_eq!(dec_val, hash_val);
    assert!(dec_val.verify_extent_sha256(payload));

    let mut tampered = payload.to_vec();
    tampered[0] ^= 0xFF;
    assert!(!dec_val.verify_extent_sha256(&tampered));
    assert!(!dec_val.verify_extent_sha256(&payload[..payload.len() - 1]));
}
