#![forbid(unsafe_code)]

//! Wave 32 Track 6 (Phase 204): Canonical Apple `IOCFSerialize` / XML plist encoder
//! and lossless `OSSerializeBinary` (`0x0000_00D3`) <-> XML transcoding tests.

use rxnu_osserialize::{
    decode_binary, decode_xml_subset, encode_iocf_plist_xml, encode_osserialize_binary_checked,
    encode_osserialize_xml, escape_xml_text, is_binary_osserialize_header,
    transcode_binary_to_xml, transcode_xml_to_binary, OsValue, SerializeError, MAX_XML_DEPTH,
};

#[test]
fn escape_xml_text_handles_all_five_entities() {
    assert_eq!(
        escape_xml_text("a&b<c>d'e\"f"),
        "a&amp;b&lt;c&gt;d&apos;e&quot;f"
    );
    assert_eq!(escape_xml_text("plain-ascii_123"), "plain-ascii_123");
}

#[test]
fn encode_iocf_plist_xml_has_doctype_and_plist_wrapper() {
    let val = OsValue::Dict(vec![
        ("Label".into(), OsValue::string("com.apple.rxnu")),
        ("RunAtLoad".into(), OsValue::Bool(true)),
    ]);
    let doc = encode_iocf_plist_xml(&val).unwrap();
    assert!(doc.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
    assert!(doc.contains(concat!("<!DOCTYPE", " plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\"")));
    assert!(doc.contains("<plist version=\"1.0\">"));
    assert!(doc.trim_end().ends_with("</plist>"));
    assert_eq!(decode_xml_subset(&doc).unwrap(), val);
}

#[test]
fn encode_osserialize_xml_roundtrips_all_supported_types() {
    let obj = OsValue::Dict(vec![
        ("bool_t".into(), OsValue::Bool(true)),
        ("bool_f".into(), OsValue::Bool(false)),
        ("int_u64".into(), OsValue::u64(0x1234_5678_9ABC_DEF0)),
        ("str_esc".into(), OsValue::string("x < y & z > \"q'")),
        ("str_empty".into(), OsValue::string("")),
        ("data_empty".into(), OsValue::Data(vec![])),
        ("data_raw".into(), OsValue::Data(vec![0, 1, 2, 253, 254, 255])),
        ("arr_empty".into(), OsValue::Array(vec![])),
        ("dict_empty".into(), OsValue::Dict(vec![])),
        (
            "nested".into(),
            OsValue::Array(vec![
                OsValue::u64(42),
                OsValue::string("item"),
                OsValue::Bool(false),
            ]),
        ),
    ]);
    let xml = encode_osserialize_xml(&obj).unwrap();
    let decoded = decode_xml_subset(&xml).unwrap();
    assert_eq!(decoded, obj);
}

#[test]
fn transcode_binary_xml_binary_roundtrip_is_lossless() {
    let original = OsValue::Dict(vec![
        ("name".into(), OsValue::string("rxnu-nvram")),
        ("boot-args".into(), OsValue::string("-v debug=0x14e & safe")),
        ("enabled".into(), OsValue::Bool(true)),
        ("version".into(), OsValue::u64(25)),
        ("blob".into(), OsValue::Data(vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01])),
        (
            "list".into(),
            OsValue::Array(vec![OsValue::u64(1), OsValue::u64(2), OsValue::u64(3)]),
        ),
    ]);
    let bin1 = encode_osserialize_binary_checked(&original).unwrap();
    assert!(is_binary_osserialize_header(&bin1));

    let xml = transcode_binary_to_xml(&bin1).unwrap();
    assert!(xml.contains(concat!("<!DOCTYPE", " plist")));
    assert!(xml.contains("debug=0x14e &amp; safe"));

    let bin2 = transcode_xml_to_binary(&xml).unwrap();
    assert!(is_binary_osserialize_header(&bin2));
    assert_eq!(decode_binary(&bin2).unwrap(), original);
}

#[test]
fn encode_osserialize_xml_maps_symbol_and_set_to_xml_compatible_tags() {
    let val = OsValue::Dict(vec![
        ("sym".into(), OsValue::sym("IOService")),
        ("set".into(), OsValue::Set(vec![OsValue::u64(7), OsValue::u64(8)])),
    ]);
    let xml = encode_osserialize_xml(&val).unwrap();
    let decoded = decode_xml_subset(&xml).unwrap();
    assert_eq!(decoded.dict_get_str("sym"), Some("IOService"));
    assert_eq!(
        decoded.dict_get("set"),
        Some(&OsValue::Array(vec![OsValue::u64(7), OsValue::u64(8)]))
    );
}

#[test]
fn encode_osserialize_xml_rejects_excessive_nesting_depth() {
    let mut deep = OsValue::Bool(true);
    for _ in 0..=(MAX_XML_DEPTH + 1) {
        deep = OsValue::Array(vec![deep]);
    }
    assert_eq!(
        encode_osserialize_xml(&deep),
        Err(SerializeError::NestingTooDeep)
    );
}
