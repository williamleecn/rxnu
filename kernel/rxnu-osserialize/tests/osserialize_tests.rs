#![forbid(unsafe_code)]

extern crate alloc;
use rxnu_osserialize::*;

use alloc::vec;

#[test]
fn test_binary_roundtrip_nested_and_interned_symbols() {
    let mut inner1 = PropMap::new();
    inner1.insert("vendor-id", OsValue::u32(0x8086));
    inner1.insert("device-id", OsValue::u32(0x2922));

    let mut inner2 = PropMap::new();
    inner2.insert("vendor-id", OsValue::u32(0x1AF4)); // exercises kOSSerializeObject symbol back-ref!
    inner2.insert("IOName", OsValue::string("pci1af4,1000"));

    let mut root = PropMap::new();
    root.insert("IOProviderClass", OsValue::sym("IOPCIDevice"));
    root.insert("Active", OsValue::Bool(true));
    root.insert("BAR5", OsValue::Data(vec![0x00, 0x10, 0xBF, 0xFE]));
    root.insert(
        "Children",
        OsValue::Array(vec![inner1.into_os_value(), inner2.into_os_value()]),
    );

    let expected = root.into_os_value();
    let bytes = encode_binary(&expected).expect("encode_binary");
    assert_eq!(&bytes[0..4], &OS_SERIALIZE_BINARY_SIGNATURE);
    assert_eq!(bytes.len() % 4, 0);

    let decoded = decode_binary(&bytes).expect("decode_binary");
    assert_eq!(decoded, expected);
}

#[test]
fn test_xml_matching_dict_parse() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
    <plist version="1.0">
    <dict>
        <key>IOProviderClass</key>
        <string>IOPCIDevice</string>
        <key>IOPCIMatch</key>
        <string>0x29228086</string>
        <key>IOPCITunnelCompatible</key>
        <true/>
    </dict>
    </plist>"#;
    let parsed = decode_auto(xml.as_bytes()).expect("decode_xml");
    assert_eq!(
        parsed.dict_get("IOProviderClass").and_then(|v| v.as_str()),
        Some("IOPCIDevice")
    );
    assert_eq!(
        parsed.dict_get("IOPCIMatch").and_then(|v| v.as_str()),
        Some("0x29228086")
    );
    assert_eq!(parsed.dict_get("IOPCITunnelCompatible"), Some(&OsValue::Bool(true)));
}
