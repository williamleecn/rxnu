#![forbid(unsafe_code)]

//! Wave 41 Track 6 (Phase 294): `OSSerializeBinary` object back-reference dedup tests.

use rxnu_osserialize::binary_backref_dedup_spec::*;
use rxnu_osserialize::{
    OsValue, K_OS_SERIALIZE_ARRAY, K_OS_SERIALIZE_BINARY_SIGNATURE, K_OS_SERIALIZE_END_COLLECTION,
    K_OS_SERIALIZE_OBJECT,
};

#[test]
fn deduplicates_repeated_dict_keys_and_strings_losslessly() {
    let val = OsValue::Array(vec![
        OsValue::Dict(vec![
            ("IOProviderClass".into(), OsValue::string("IOPCIDevice")),
            ("IOMatchCategory".into(), OsValue::string("IOPCIDevice")),
        ]),
        OsValue::Dict(vec![
            ("IOProviderClass".into(), OsValue::string("IOPCIDevice")),
            ("IOMatchCategory".into(), OsValue::string("IOPCIDevice")),
        ]),
    ]);
    let (wire, stats) = encode_binary_with_backrefs(&val);
    assert!(stats.dedup_hits >= 4);
    let decoded = decode_binary_with_backrefs(&wire).unwrap();
    assert_eq!(decoded, val);
}

#[test]
fn roundtrips_numbers_booleans_data_and_sets() {
    let val = OsValue::Dict(vec![
        ("num".into(), OsValue::u64(0x1234_5678_9ABC_DEF0)),
        ("flag".into(), OsValue::Bool(true)),
        ("blob".into(), OsValue::Data(vec![1, 2, 3, 4, 5])),
        ("set".into(), OsValue::Set(vec![OsValue::sym("a"), OsValue::sym("a")])),
    ]);
    let (wire, stats) = encode_binary_with_backrefs(&val);
    assert_eq!(stats.dedup_hits, 1);
    assert_eq!(decode_binary_with_backrefs(&wire).unwrap(), val);
}

#[test]
fn rejects_self_referential_cycle() {
    let mut wire = Vec::new();
    wire.extend_from_slice(&K_OS_SERIALIZE_BINARY_SIGNATURE.to_le_bytes());
    // Array(1) with id=0 referencing id=0
    wire.extend_from_slice(&(K_OS_SERIALIZE_END_COLLECTION | K_OS_SERIALIZE_ARRAY | 1).to_le_bytes());
    wire.extend_from_slice(&(K_OS_SERIALIZE_END_COLLECTION | K_OS_SERIALIZE_OBJECT | 0).to_le_bytes());
    assert_eq!(decode_binary_with_backrefs(&wire), Err(BackrefError::CycleDetected(0)));
}

#[test]
fn rejects_dangling_object_reference() {
    let mut wire = Vec::new();
    wire.extend_from_slice(&K_OS_SERIALIZE_BINARY_SIGNATURE.to_le_bytes());
    wire.extend_from_slice(&(K_OS_SERIALIZE_END_COLLECTION | K_OS_SERIALIZE_OBJECT | 99).to_le_bytes());
    assert_eq!(decode_binary_with_backrefs(&wire), Err(BackrefError::InvalidObjectRef(99)));
}

#[test]
fn rejects_invalid_signature_and_truncated_stream() {
    assert_eq!(decode_binary_with_backrefs(&[0, 1, 2]), Err(BackrefError::BufferTooShort));
    assert_eq!(
        decode_binary_with_backrefs(&0xDEAD_BEEFu32.to_le_bytes()),
        Err(BackrefError::InvalidSignature(0xDEAD_BEEF))
    );
    assert_eq!(
        decode_binary_with_backrefs(&K_OS_SERIALIZE_BINARY_SIGNATURE.to_le_bytes()),
        Err(BackrefError::TruncatedWord)
    );
}
