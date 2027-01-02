#![forbid(unsafe_code)]

//! Wave 34 Track 6 (Phase 224): Apple `bplist00` encoder/decoder, security checks,
//! Unicode UTF-16BE, extended-length collections, and XML / `0xD3` transcoding tests.

use rxnu_osserialize::bplist00::*;
use rxnu_osserialize::{decode_binary, decode_xml_subset, is_binary_osserialize_header, OsValue};

#[test]
fn bplist00_magic_trailer_and_scalars_roundtrip() {
    let val = OsValue::Dict(vec![
        ("bool_f".into(), OsValue::Bool(false)),
        ("bool_t".into(), OsValue::Bool(true)),
        ("u8".into(), OsValue::Number { value: 42, bit_width: 8 }),
        ("u16".into(), OsValue::Number { value: 0x1234, bit_width: 16 }),
        ("u32".into(), OsValue::Number { value: 0x1234_5678, bit_width: 32 }),
        ("u64".into(), OsValue::Number { value: 0x0102_0304_0506_0708, bit_width: 64 }),
        ("bytes".into(), OsValue::Data(vec![0xDE, 0xAD, 0xBE, 0xEF])),
        ("ascii".into(), OsValue::string("Darwin 25")),
    ]);
    let enc = encode_bplist00(&val);
    assert_eq!(&enc[..8], &BPLIST00_MAGIC);
    assert!(enc.len() >= 8 + BPLIST00_TRAILER_LEN);

    let dec = decode_bplist00(&enc).unwrap();
    assert_eq!(dec.dict_get_bool("bool_f"), Some(false));
    assert_eq!(dec.dict_get_bool("bool_t"), Some(true));
    assert_eq!(dec.dict_get_u64("u8"), Some(42));
    assert_eq!(dec.dict_get_u64("u16"), Some(0x1234));
    assert_eq!(dec.dict_get_u64("u32"), Some(0x1234_5678));
    assert_eq!(dec.dict_get_u64("u64"), Some(0x0102_0304_0506_0708));
    assert_eq!(
        dec.dict_get("bytes"),
        Some(&OsValue::Data(vec![0xDE, 0xAD, 0xBE, 0xEF]))
    );
    assert_eq!(dec.dict_get_str("ascii"), Some("Darwin 25"));
}

#[test]
fn bplist00_unicode_utf16be_strings_and_keys_roundtrip() {
    let val = OsValue::Dict(vec![
        ("日本語キー".into(), OsValue::string("こんにちは, macOS 🚀")),
        ("greeting".into(), OsValue::string("café naïve")),
    ]);
    let enc = encode_bplist00(&val);
    // Verify at least one UTF-16BE string marker (0x60..=0x6F) was emitted.
    assert!(enc[8..enc.len() - 32].iter().any(|&b| (0x60..=0x6F).contains(&b)));
    let dec = decode_bplist00(&enc).unwrap();
    assert_eq!(dec, val);
}

#[test]
fn bplist00_extended_count_dict_array_and_data_over_15() {
    let items: Vec<OsValue> = (0u64..20).map(|i| OsValue::u64(i * 10)).collect();
    let entries: Vec<(String, OsValue)> = (0u64..18)
        .map(|i| (format!("k{i:02}"), OsValue::u64(i)))
        .collect();
    let blob: Vec<u8> = (0u8..64).collect();
    let root = OsValue::Dict(vec![
        ("arr".into(), OsValue::Array(items.clone())),
        ("dict".into(), OsValue::Dict(entries.clone())),
        ("blob".into(), OsValue::Data(blob.clone())),
    ]);
    let enc = encode_bplist00(&root);
    let dec = decode_bplist00(&enc).unwrap();
    assert_eq!(dec.dict_get("arr").and_then(|v| match v { OsValue::Array(a) => Some(a.len()), _ => None }), Some(20));
    assert_eq!(dec.dict_get("dict").and_then(|v| match v { OsValue::Dict(d) => Some(d.len()), _ => None }), Some(18));
    assert_eq!(dec.dict_get("blob"), Some(&OsValue::Data(blob)));
}

#[test]
fn bplist00_rejects_cyclic_offset_bomb() {
    // Craft minimal bplist00 with 1 array object whose sole element references index 0 (self-cycle).
    let mut buf = Vec::new();
    buf.extend_from_slice(b"bplist00");
    // offset 8: array of length 1, element ref = 0
    buf.push(0xA1);
    buf.push(0x00);
    let offset_table_offset = buf.len() as u64; // 10
    buf.push(8); // object 0 is at offset 8
    // 32-byte trailer
    buf.extend_from_slice(&[0u8; 6]);
    buf.push(1); // offset_int_size
    buf.push(1); // object_ref_size
    buf.extend_from_slice(&1u64.to_be_bytes()); // num_objects
    buf.extend_from_slice(&0u64.to_be_bytes()); // top_object
    buf.extend_from_slice(&offset_table_offset.to_be_bytes());
    assert_eq!(decode_bplist00(&buf), Err(BplistError::CycleDetected));
}

#[test]
fn bplist00_rejects_bad_magic_and_invalid_trailer_sizes() {
    assert_eq!(decode_bplist00(b"short"), Err(BplistError::BufferTooShort));
    let mut bad = encode_bplist00(&OsValue::Bool(true));
    bad[0] = b'x';
    assert_eq!(decode_bplist00(&bad), Err(BplistError::InvalidMagic));

    let mut bad_off_sz = encode_bplist00(&OsValue::Bool(true));
    let t = bad_off_sz.len() - 32;
    bad_off_sz[t + 6] = 3; // invalid offset_int_size
    assert_eq!(
        decode_bplist00(&bad_off_sz),
        Err(BplistError::InvalidOffsetIntSize)
    );

    let mut bad_ref_sz = encode_bplist00(&OsValue::Bool(true));
    let t2 = bad_ref_sz.len() - 32;
    bad_ref_sz[t2 + 7] = 5; // invalid object_ref_size
    assert_eq!(
        decode_bplist00(&bad_ref_sz),
        Err(BplistError::InvalidObjectRefSize)
    );
}

#[test]
fn bplist00_transcodes_to_xml_and_osserialize_binary_0xd3() {
    let val = OsValue::Dict(vec![
        ("Label".into(), OsValue::string("com.apple.rxnu")),
        ("KeepAlive".into(), OsValue::Bool(true)),
        ("Priority".into(), OsValue::u64(40)),
        ("Data".into(), OsValue::Data(vec![1, 2, 3, 4])),
    ]);
    let bp = encode_bplist00(&val);

    let xml = transcode_bplist00_to_xml(&bp).unwrap();
    assert!(xml.contains(concat!("<!DOCTYPE", " plist")));
    assert_eq!(decode_xml_subset(&xml).unwrap(), val);

    let bin = transcode_bplist00_to_osserialize_binary(&bp).unwrap();
    assert!(is_binary_osserialize_header(&bin));
    let bin_dec = decode_binary(&bin).unwrap();
    assert_eq!(bin_dec.dict_get_str("Label"), Some("com.apple.rxnu"));
    assert_eq!(bin_dec.dict_get_bool("KeepAlive"), Some(true));
    assert_eq!(bin_dec.dict_get_u64("Priority"), Some(40));
    assert_eq!(bin_dec.dict_get("Data"), Some(&OsValue::Data(vec![1, 2, 3, 4])));
}
