#![forbid(unsafe_code)]

use rxnu_apfs::fext_sealed_range_verifier_spec::*;

#[test]
fn test_j_file_extent_key_and_val_wire_roundtrip() {
    let key = JFileExtentKeyWire {
        obj_id: 42,
        logical_addr: 8192,
    };
    let enc_k = key.encode_le().expect("encode key");
    assert_eq!(JFileExtentKeyWire::decode_le(&enc_k), Ok(key));

    let val = JFileExtentValWire::new(16384, FEXT_CRYPTO_ID_IS_TWEAK as u8, 500, 999);
    let enc_v = val.encode_le();
    let dec_v = JFileExtentValWire::decode_le(&enc_v).expect("decode val");
    assert_eq!(dec_v, val);
    assert_eq!(dec_v.byte_len(), 16384);
    assert!(dec_v.is_crypto_id_tweak());
    assert!(!dec_v.is_sparse());
}

#[test]
fn test_resolve_unaligned_range_with_sparse_holes() {
    let exts = vec![
        UnifiedExtentEntry::from_j_file_extent(
            JFileExtentKeyWire { obj_id: 1, logical_addr: 0 },
            JFileExtentValWire::new(4096, 0, 10, 0),
        ),
        // Gap 4096..8192 -> implicit sparse hole
        // Explicit sparse extent 8192..12288 (phys_block_num == 0)
        UnifiedExtentEntry::from_j_file_extent(
            JFileExtentKeyWire { obj_id: 1, logical_addr: 8192 },
            JFileExtentValWire::new(4096, 0, 0, 0),
        ),
        UnifiedExtentEntry::from_j_file_extent(
            JFileExtentKeyWire { obj_id: 1, logical_addr: 12288 },
            JFileExtentValWire::new(4096, 0, 50, 0),
        ),
    ];

    // Read [2048..14336) (len = 12288)
    let slices = resolve_file_byte_range(&exts, 2048, 12288, 4096).expect("resolve");
    assert_eq!(slices.len(), 4);
    assert_eq!(
        slices[0],
        ExtentSlice::Mapped {
            file_offset: 2048,
            len: 2048,
            phys_block_num: 10,
            block_offset: 2048,
            aes_xts_tweak_sector: 10 * 8 + 4,
            uses_crypto_id_tweak: false,
        }
    );
    assert_eq!(slices[1], ExtentSlice::SparseZeroHole { file_offset: 4096, len: 4096 });
    assert_eq!(slices[2], ExtentSlice::SparseZeroHole { file_offset: 8192, len: 4096 });
    assert_eq!(
        slices[3],
        ExtentSlice::Mapped {
            file_offset: 12288,
            len: 2048,
            phys_block_num: 50,
            block_offset: 0,
            aes_xts_tweak_sector: 50 * 8,
            uses_crypto_id_tweak: false,
        }
    );
}

#[test]
fn test_sealed_fext_tree_crypto_id_tweak_resolution() {
    let key = FextTreeKeyWire {
        private_id: 700,
        logical_addr: 0,
    };
    let val = FextTreeValWire {
        len_and_flags: 8192 | ((FEXT_CRYPTO_ID_IS_TWEAK) << FEXT_FLAGS_SHIFT),
        phys_block_num: 90,
    };
    let entry = UnifiedExtentEntry::from_fext_tree(key, val);
    let slices = resolve_file_byte_range(&[entry], 1024, 1024, 4096).expect("resolve");
    assert_eq!(
        slices,
        vec![ExtentSlice::Mapped {
            file_offset: 1024,
            len: 1024,
            phys_block_num: 90,
            block_offset: 1024,
            aes_xts_tweak_sector: 700 + 2, // crypto_id + (1024 / 512)
            uses_crypto_id_tweak: true,
        }]
    );
}

#[test]
fn test_trailing_hole_and_empty_range() {
    let ext = UnifiedExtentEntry::from_j_file_extent(
        JFileExtentKeyWire { obj_id: 1, logical_addr: 0 },
        JFileExtentValWire::new(512, 0, 1, 0),
    );
    let slices = resolve_file_byte_range(&[ext], 0, 1024, 4096).expect("resolve");
    assert_eq!(slices.len(), 2);
    assert_eq!(slices[1], ExtentSlice::SparseZeroHole { file_offset: 512, len: 512 });
    assert_eq!(resolve_file_byte_range(&[ext], 0, 0, 4096), Ok(vec![]));
}

#[test]
fn test_invalid_block_size_and_overflow_rejected() {
    assert_eq!(
        compute_aes_xts_tweak(1, 300, 0, 0, false),
        Err(FextRangeError::InvalidBlockSize(300))
    );
    assert_eq!(
        resolve_file_byte_range(&[], u64::MAX, 10, 4096),
        Err(FextRangeError::RangeOverflow)
    );
}
