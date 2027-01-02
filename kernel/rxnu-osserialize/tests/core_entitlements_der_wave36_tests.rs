#![forbid(unsafe_code)]

//! Wave 36 Track 6 (Phase 244): Apple Darwin 25 `CoreEntitlements` ASN.1 DER (`0xFADE_7172`) tests.

use rxnu_osserialize::core_entitlements_der_ce::*;
use rxnu_osserialize::OsValue;

#[test]
fn der_entitlements_roundtrip_multi_type_and_canonical_sort() {
    let dict = OsValue::Dict(vec![
        ("com.apple.security.sandbox".into(), OsValue::Bool(true)),
        ("com.apple.security.network.client".into(), OsValue::Bool(false)),
        ("application-identifier".into(), OsValue::string("TEAM.com.rxnu.app")),
        ("com.apple.developer.count".into(), OsValue::u64(300)),
        ("com.apple.raw".into(), OsValue::Data(vec![0xAA, 0xBB, 0xCC])),
        (
            "com.apple.array".into(),
            OsValue::Array(vec![OsValue::string("a"), OsValue::string("b")]),
        ),
    ]);
    let blob = encode_der_entitlements_blob(&dict).unwrap();
    assert_eq!(&blob[..4], &CSMAGIC_EMBEDDED_DER_ENTITLEMENTS.to_be_bytes());
    let total_len = u32::from_be_bytes([blob[4], blob[5], blob[6], blob[7]]) as usize;
    assert_eq!(total_len, blob.len());

    let decoded = decode_der_entitlements_blob(&blob).unwrap();
    // Verify keys were canonically sorted lexicographically in DER.
    let keys: Vec<&str> = match &decoded {
        OsValue::Dict(entries) => entries.iter().map(|(k, _)| k.as_str()).collect(),
        _ => panic!("expected dict"),
    };
    let mut expected_keys = keys.clone();
    expected_keys.sort();
    assert_eq!(keys, expected_keys);

    assert_eq!(decoded.dict_get_bool("com.apple.security.sandbox"), Some(true));
    assert_eq!(decoded.dict_get_bool("com.apple.security.network.client"), Some(false));
    assert_eq!(decoded.dict_get_str("application-identifier"), Some("TEAM.com.rxnu.app"));
    assert_eq!(decoded.dict_get_u64("com.apple.developer.count"), Some(300));
    assert_eq!(decoded.dict_get("com.apple.raw"), Some(&OsValue::Data(vec![0xAA, 0xBB, 0xCC])));
}

#[test]
fn query_der_entitlement_bool_finds_present_and_missing_keys() {
    let dict = OsValue::Dict(vec![
        ("get-task-allow".into(), OsValue::Bool(true)),
        ("com.apple.private.skip".into(), OsValue::Bool(false)),
        ("not-a-bool".into(), OsValue::string("yes")),
    ]);
    let blob = encode_der_entitlements_blob(&dict).unwrap();
    assert_eq!(query_der_entitlement_bool(&blob, "get-task-allow"), Some(true));
    assert_eq!(query_der_entitlement_bool(&blob, "com.apple.private.skip"), Some(false));
    assert_eq!(query_der_entitlement_bool(&blob, "not-a-bool"), None);
    assert_eq!(query_der_entitlement_bool(&blob, "missing"), None);
}

#[test]
fn rejects_indefinite_length_and_non_minimal_length() {
    // Indefinite length 0x80 inside APPLICATION [16]
    let mut indef = vec![0xFA, 0xDE, 0x71, 0x72, 0x00, 0x00, 0x00, 0x0C];
    indef.extend_from_slice(&[0x70, 0x80, 0x00, 0x00]);
    assert_eq!(
        decode_der_entitlements_blob(&indef),
        Err(DerCeError::IndefiniteLength)
    );

    // Non-minimal multi-byte length 0x81 0x05 (< 128)
    let mut nonmin = vec![0xFA, 0xDE, 0x71, 0x72, 0x00, 0x00, 0x00, 0x10];
    nonmin.extend_from_slice(&[0x70, 0x81, 0x05, 0x02, 0x01, 0x01, 0x31, 0x00]);
    assert_eq!(
        decode_der_entitlements_blob(&nonmin),
        Err(DerCeError::NonMinimalLength)
    );
}

#[test]
fn rejects_trailing_bytes_and_bad_magic() {
    let dict = OsValue::Dict(vec![("a".into(), OsValue::Bool(true))]);
    let mut blob = encode_der_entitlements_blob(&dict).unwrap();
    blob.push(0x00);
    assert_eq!(
        decode_der_entitlements_blob(&blob),
        Err(DerCeError::TrailingBytes)
    );

    let mut bad_magic = encode_der_entitlements_blob(&dict).unwrap();
    bad_magic[3] = 0x71;
    assert_eq!(
        decode_der_entitlements_blob(&bad_magic),
        Err(DerCeError::InvalidMagic)
    );
}

#[test]
fn rejects_overlong_nesting_depth_over_16() {
    let mut cur = OsValue::Bool(true);
    for _ in 0..=MAX_DER_DEPTH {
        cur = OsValue::Array(vec![cur]);
    }
    let root = OsValue::Dict(vec![("deep".into(), cur)]);
    assert_eq!(
        encode_der_entitlements_blob(&root),
        Err(DerCeError::NestingTooDeep)
    );
}
