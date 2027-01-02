#![forbid(unsafe_code)]

//! Wave 30 Track 5 (Phase 186): Pure Safe Rust `OSSerializeBinary` (`0x0000_00D3`)
//! multi-type encoder and roundtrip introspection tests.

use rxnu_osserialize::{
    decode_binary, encode_osserialize_binary, encode_osserialize_binary_checked,
    inspect_osserialize_binary, is_binary_osserialize_header, OsValue, SerializeError,
    K_OS_SERIALIZE_END_COLLECTION,
};

#[test]
fn encode_osserialize_binary_header_and_end_collection_flag() {
    let val = OsValue::Bool(true);
    let bytes = encode_osserialize_binary(&val);
    assert!(is_binary_osserialize_header(&bytes));
    assert_eq!(bytes.len(), 8);
    let tag = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    assert_ne!(tag & K_OS_SERIALIZE_END_COLLECTION, 0);
    assert_eq!(decode_binary(&bytes).unwrap(), val);
}

#[test]
fn roundtrip_numbers_8_16_32_64_bit_widths() {
    let nums = OsValue::Array(vec![
        OsValue::Number {
            value: 0x7F,
            bit_width: 8,
        },
        OsValue::Number {
            value: 0xBEEF,
            bit_width: 16,
        },
        OsValue::Number {
            value: 0xDEAD_BEEF,
            bit_width: 32,
        },
        OsValue::Number {
            value: 0x0123_4567_89AB_CDEF,
            bit_width: 64,
        },
    ]);
    let encoded = encode_osserialize_binary(&nums);
    let decoded = decode_binary(&encoded).unwrap();
    assert_eq!(decoded, nums);

    let stats = inspect_osserialize_binary(&encoded).unwrap();
    assert_eq!(stats.array_count, 1);
    assert_eq!(stats.number_count, 4);
    assert_eq!(stats.end_collection_count, 2); // root array + final number
}

#[test]
fn roundtrip_booleans_strings_symbols_and_raw_data() {
    let obj = OsValue::Dict(vec![
        ("flag_true".into(), OsValue::Bool(true)),
        ("flag_false".into(), OsValue::Bool(false)),
        ("text".into(), OsValue::Str("Hello, Darwin 25!".into())),
        ("sym".into(), OsValue::Symbol("IOPlatformExpert".into())),
        ("blob_empty".into(), OsValue::Data(vec![])),
        ("blob_1".into(), OsValue::Data(vec![0xAA])),
        ("blob_2".into(), OsValue::Data(vec![0xAA, 0xBB])),
        ("blob_3".into(), OsValue::Data(vec![0xAA, 0xBB, 0xCC])),
        (
            "blob_4".into(),
            OsValue::Data(vec![0xDE, 0xAD, 0xBE, 0xEF]),
        ),
    ]);
    let encoded = encode_osserialize_binary(&obj);
    assert_eq!(encoded.len() & 3, 0);
    let decoded = decode_binary(&encoded).unwrap();
    assert_eq!(decoded, obj);

    let stats = inspect_osserialize_binary(&encoded).unwrap();
    assert_eq!(stats.dict_count, 1);
    assert_eq!(stats.bool_count, 2);
    assert_eq!(stats.string_count, 1);
    assert_eq!(stats.data_count, 5);
    assert_eq!(stats.symbol_count, 10); // 9 dict keys + 1 symbol value
}

#[test]
fn roundtrip_empty_collections_dict_array_set() {
    for empty in [
        OsValue::Dict(vec![]),
        OsValue::Array(vec![]),
        OsValue::Set(vec![]),
    ] {
        let encoded = encode_osserialize_binary(&empty);
        assert_eq!(encoded.len(), 8);
        assert_eq!(decode_binary(&encoded).unwrap(), empty);
    }

    let nested_empties = OsValue::Dict(vec![
        ("empty_dict".into(), OsValue::Dict(vec![])),
        ("empty_array".into(), OsValue::Array(vec![])),
        ("empty_set".into(), OsValue::Set(vec![])),
    ]);
    let encoded = encode_osserialize_binary(&nested_empties);
    assert_eq!(decode_binary(&encoded).unwrap(), nested_empties);
}

#[test]
fn roundtrip_deeply_nested_dict_array_set_tree() {
    let tree = OsValue::Dict(vec![
        (
            "service".into(),
            OsValue::Dict(vec![
                ("label".into(), OsValue::Str("com.apple.rxnu".into())),
                ("keep_alive".into(), OsValue::Bool(true)),
                (
                    "ports".into(),
                    OsValue::Array(vec![OsValue::u32(80), OsValue::u32(443)]),
                ),
            ]),
        ),
        (
            "tags".into(),
            OsValue::Set(vec![
                OsValue::Symbol("kernel".into()),
                OsValue::Symbol("launchd".into()),
                OsValue::Data(vec![1, 2, 3, 4, 5]),
            ]),
        ),
    ]);
    let encoded = encode_osserialize_binary_checked(&tree).unwrap();
    let decoded = decode_binary(&encoded).unwrap();
    assert_eq!(decoded, tree);

    let stats = inspect_osserialize_binary(&encoded).unwrap();
    assert_eq!(stats.dict_count, 2);
    assert_eq!(stats.array_count, 1);
    assert_eq!(stats.set_count, 1);
    assert_eq!(stats.number_count, 2);
    assert_eq!(stats.bool_count, 1);
    assert_eq!(stats.string_count, 1);
    assert_eq!(stats.data_count, 1);
}

#[test]
fn checked_encoder_rejects_embedded_nul_symbol_and_bad_bit_width() {
    assert_eq!(
        encode_osserialize_binary_checked(&OsValue::Symbol("bad\0sym".into())),
        Err(SerializeError::InvalidSymbolNul)
    );
    assert_eq!(
        encode_osserialize_binary_checked(&OsValue::Dict(vec![(
            "bad\0key".into(),
            OsValue::Bool(false)
        )])),
        Err(SerializeError::InvalidSymbolNul)
    );
    assert_eq!(
        encode_osserialize_binary_checked(&OsValue::Number {
            value: 12,
            bit_width: 24
        }),
        Err(SerializeError::InvalidTag)
    );
}
