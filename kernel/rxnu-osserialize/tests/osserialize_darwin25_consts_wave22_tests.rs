use rxnu_osserialize::{
    decode_auto, decode_binary, encode_binary, is_binary_osserialize_header, OsValue, PropMap,
    SerializeError, K_OS_SERIALIZE_ARRAY, K_OS_SERIALIZE_BINARY_SIGNATURE,
    K_OS_SERIALIZE_BOOLEAN, K_OS_SERIALIZE_DATA, K_OS_SERIALIZE_DATA_MASK,
    K_OS_SERIALIZE_DICTIONARY, K_OS_SERIALIZE_END_COLLECTION, K_OS_SERIALIZE_INDEXED,
    K_OS_SERIALIZE_INDEXED_BINARY_SIGNATURE, K_OS_SERIALIZE_NUMBER, K_OS_SERIALIZE_OBJECT,
    K_OS_SERIALIZE_SET, K_OS_SERIALIZE_STRING, K_OS_SERIALIZE_SYMBOL, K_OS_SERIALIZE_TYPE_MASK,
    OS_SERIALIZE_BINARY_SIGNATURE,
};

#[test]
fn darwin25_osserialize_binary_signature_constants_match_xnu() {
    assert_eq!(K_OS_SERIALIZE_BINARY_SIGNATURE, 0x0000_00D3);
    assert_eq!(K_OS_SERIALIZE_INDEXED_BINARY_SIGNATURE, 0x0000_00D4);
    assert_eq!(
        OS_SERIALIZE_BINARY_SIGNATURE,
        K_OS_SERIALIZE_BINARY_SIGNATURE.to_le_bytes()
    );
    assert_eq!(K_OS_SERIALIZE_INDEXED, 0x8000_0000);
    assert_eq!(K_OS_SERIALIZE_END_COLLECTION, 0x8000_0000);
    assert_eq!(K_OS_SERIALIZE_TYPE_MASK, 0x7F00_0000);
    assert_eq!(K_OS_SERIALIZE_DATA_MASK, 0x00FF_FFFF);
}

#[test]
fn darwin25_osserialize_tag_constants_are_disjoint_and_exact() {
    let tags = [
        (K_OS_SERIALIZE_DICTIONARY, 0x0100_0000),
        (K_OS_SERIALIZE_ARRAY, 0x0200_0000),
        (K_OS_SERIALIZE_SET, 0x0300_0000),
        (K_OS_SERIALIZE_NUMBER, 0x0400_0000),
        (K_OS_SERIALIZE_SYMBOL, 0x0800_0000),
        (K_OS_SERIALIZE_STRING, 0x0900_0000),
        (K_OS_SERIALIZE_DATA, 0x0A00_0000),
        (K_OS_SERIALIZE_BOOLEAN, 0x0B00_0000),
        (K_OS_SERIALIZE_OBJECT, 0x0C00_0000),
    ];
    for (i, &(actual, expected)) in tags.iter().enumerate() {
        assert_eq!(actual, expected);
        assert_eq!(actual & K_OS_SERIALIZE_TYPE_MASK, actual);
        assert_eq!(actual & K_OS_SERIALIZE_DATA_MASK, 0);
        assert_eq!(actual & K_OS_SERIALIZE_END_COLLECTION, 0);
        for &(other, _) in &tags[i + 1..] {
            assert_ne!(actual, other);
        }
    }
}

#[test]
fn is_binary_osserialize_header_checks_exact_four_bytes() {
    assert!(is_binary_osserialize_header(&[0xD3, 0x00, 0x00, 0x00]));
    assert!(is_binary_osserialize_header(&[
        0xD3, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x81
    ]));
    assert!(!is_binary_osserialize_header(&[]));
    assert!(!is_binary_osserialize_header(&[0xD3, 0x00, 0x00]));
    assert!(!is_binary_osserialize_header(&[0xD4, 0x00, 0x00, 0x00]));
    assert!(!is_binary_osserialize_header(b"<dict></dict>"));
}

#[test]
fn binary_0xd3_roundtrip_and_typed_dict_helpers() {
    let mut props = PropMap::new();
    props.insert("CFBundleIdentifier", OsValue::string("com.apple.rxnu.test"));
    props.insert("IOMatchCategory", OsValue::sym("RxnuTestDriver"));
    props.insert("IOProbeScore", OsValue::u32(1000));
    props.insert("LoadAddress", OsValue::u64(0xFFFF_FF7F_C000_1000));
    props.insert("Enabled", OsValue::Bool(true));
    props.insert("Debug", OsValue::Bool(false));
    props.insert(
        "RawData",
        OsValue::Data(vec![0xDE, 0xAD, 0xBE, 0xEF, 0x42]),
    );

    let root = props.into_os_value();
    let encoded = encode_binary(&root).expect("encode_binary should succeed");
    assert!(is_binary_osserialize_header(&encoded));
    assert_eq!(encoded.len() & 3, 0);

    let decoded = decode_binary(&encoded).expect("decode_binary should succeed");
    assert_eq!(decoded, root);
    assert_eq!(decoded.dict_get_str("CFBundleIdentifier"), Some("com.apple.rxnu.test"));
    assert_eq!(decoded.dict_get_str("IOMatchCategory"), Some("RxnuTestDriver"));
    assert_eq!(decoded.dict_get_u64("IOProbeScore"), Some(1000));
    assert_eq!(decoded.dict_get_u64("LoadAddress"), Some(0xFFFF_FF7F_C000_1000));
    assert_eq!(decoded.dict_get_bool("Enabled"), Some(true));
    assert_eq!(decoded.dict_get_bool("Debug"), Some(false));
    assert_eq!(decoded.dict_get_str("Enabled"), None);
    assert_eq!(decoded.dict_get_u64("CFBundleIdentifier"), None);
    assert_eq!(decoded.dict_get_bool("IOProbeScore"), None);
    assert_eq!(decoded.dict_get_str("Missing"), None);
}

#[test]
fn typed_dict_helpers_return_none_for_non_dict_values() {
    let values = [
        OsValue::Array(vec![OsValue::u32(1)]),
        OsValue::Set(vec![OsValue::Bool(true)]),
        OsValue::Symbol("sym".to_string()),
        OsValue::Str("str".to_string()),
        OsValue::Data(vec![1, 2, 3]),
        OsValue::u64(42),
        OsValue::Bool(false),
    ];
    for val in &values {
        assert_eq!(val.dict_get_str("k"), None);
        assert_eq!(val.dict_get_u64("k"), None);
        assert_eq!(val.dict_get_bool("k"), None);
    }
}

#[test]
fn decode_auto_roundtrips_nested_collections_and_rejects_bad_header() {
    let nested = OsValue::Dict(vec![
        (
            "items".to_string(),
            OsValue::Array(vec![
                OsValue::Dict(vec![
                    ("id".to_string(), OsValue::u64(7)),
                    ("ok".to_string(), OsValue::Bool(true)),
                ]),
                OsValue::Set(vec![OsValue::sym("alpha"), OsValue::sym("beta")]),
            ]),
        ),
        ("version".to_string(), OsValue::u32(25)),
    ]);

    let encoded = encode_binary(&nested).expect("encode nested");
    assert!(is_binary_osserialize_header(&encoded));
    let decoded = decode_auto(&encoded).expect("decode_auto binary");
    assert_eq!(decoded.dict_get_u64("version"), Some(25));
    assert_eq!(decoded, nested);

    assert_eq!(
        decode_binary(&[0xD4, 0x00, 0x00, 0x00]),
        Err(SerializeError::InvalidSignature)
    );
    assert_eq!(
        decode_binary(&[0xD3, 0x00, 0x00]),
        Err(SerializeError::BufferTooShort)
    );
}
