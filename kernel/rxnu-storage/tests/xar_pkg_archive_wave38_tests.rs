#![forbid(unsafe_code)]

use rxnu_storage::xar_pkg_archive_spec::{
    parse_xar_toc_xml, resolve_heap_slice, XarChecksumAlg, XarEncoding, XarError, XarFileKind,
    XarHeaderWire, XAR_CKSUM_SHA1, XAR_CKSUM_SHA256, XAR_HEADER_MAGIC, XAR_HEADER_MIN_SIZE,
    XAR_HEADER_VERSION,
};

#[test]
fn xar_header_roundtrip_and_heap_offset() {
    let hdr = XarHeaderWire {
        magic: XAR_HEADER_MAGIC,
        size: XAR_HEADER_MIN_SIZE,
        version: XAR_HEADER_VERSION,
        toc_length_compressed: 512,
        toc_length_uncompressed: 2048,
        cksum_alg: XAR_CKSUM_SHA1,
        extended_hash_name: None,
    };
    let wire = hdr.encode().unwrap();
    assert_eq!(wire.len(), 28);
    let parsed = XarHeaderWire::parse(&wire).unwrap();
    assert_eq!(parsed, hdr);
    assert_eq!(parsed.checksum_alg(), XarChecksumAlg::Sha1);
    assert_eq!(parsed.checksum_alg().digest_len(), Some(20));
    assert_eq!(parsed.heap_offset().unwrap(), 540);
    assert_eq!(parsed.validate_archive_len(1000).unwrap(), 460);
}

#[test]
fn xar_header_extended_padding_hash_name() {
    let hdr = XarHeaderWire {
        magic: XAR_HEADER_MAGIC,
        size: 36,
        version: XAR_HEADER_VERSION,
        toc_length_compressed: 128,
        toc_length_uncompressed: 300,
        cksum_alg: XAR_CKSUM_SHA256,
        extended_hash_name: Some(String::from("sha256")),
    };
    let wire = hdr.encode().unwrap();
    assert_eq!(wire.len(), 36);
    let parsed = XarHeaderWire::parse(&wire).unwrap();
    assert_eq!(parsed.extended_hash_name.as_deref(), Some("sha256"));
    assert_eq!(parsed.checksum_alg(), XarChecksumAlg::Sha256);
    assert_eq!(parsed.checksum_alg().digest_len(), Some(32));
}

#[test]
fn xar_header_rejects_bad_magic_size_version() {
    let mut raw = [0u8; 28];
    raw[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
    assert_eq!(XarHeaderWire::parse(&raw), Err(XarError::InvalidMagic));
    assert_eq!(XarHeaderWire::parse(&raw[..10]), Err(XarError::TruncatedHeader));

    raw[0..4].copy_from_slice(&XAR_HEADER_MAGIC.to_be_bytes());
    raw[4..6].copy_from_slice(&20u16.to_be_bytes());
    assert_eq!(XarHeaderWire::parse(&raw), Err(XarError::InvalidHeaderSize));

    raw[4..6].copy_from_slice(&28u16.to_be_bytes());
    raw[6..8].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(XarHeaderWire::parse(&raw), Err(XarError::UnsupportedVersion));
}

#[test]
fn xar_toc_xml_extracts_checksum_and_nested_files() {
    let xml = concat!(
        "<xar><toc>",
        "<checksum style=\"sha1\"><offset>0</offset><size>20</size></checksum>",
        "<file id=\"1\"><name>PayloadDir</name><type>directory</type>",
        "<file id=\"2\"><name>PackageInfo</name><type>file</type>",
        "<data><offset>20</offset><length>42</length><size>100</size>",
        "<encoding style=\"application/x-gzip\"/>",
        "<extracted-checksum style=\"sha256\">abcd</extracted-checksum>",
        "<archived-checksum style=\"sha1\">ef01</archived-checksum>",
        "</data></file></file>",
        "</toc></xar>"
    );
    let toc = parse_xar_toc_xml(xml, Some(100)).unwrap();
    let ck = toc.checksum.unwrap();
    assert_eq!(ck.style, "sha1");
    assert_eq!(ck.offset, 0);
    assert_eq!(ck.size, 20);
    assert_eq!(toc.files.len(), 2);
    assert_eq!(toc.files[0].kind, XarFileKind::Directory);
    assert_eq!(toc.files[1].full_path, "PayloadDir/PackageInfo");
    assert_eq!(toc.files[1].encoding, Some(XarEncoding::Gzip));
    assert_eq!(toc.files[1].data_offset, Some(20));
    assert_eq!(toc.files[1].data_length, Some(42));
    assert_eq!(toc.files[1].data_size, Some(100));
    assert_eq!(
        toc.files[1].extracted_checksum,
        Some((String::from("sha256"), String::from("abcd")))
    );
}

#[test]
fn xar_toc_rejects_path_traversal_and_heap_oob() {
    let bad_path = "<xar><toc><file><name>../evil</name><type>file</type></file></toc></xar>";
    assert_eq!(parse_xar_toc_xml(bad_path, Some(100)), Err(XarError::PathTraversal));

    let abs_path = "<xar><toc><file><name>/etc/passwd</name><type>file</type></file></toc></xar>";
    assert_eq!(parse_xar_toc_xml(abs_path, Some(100)), Err(XarError::PathTraversal));

    let oob_xml = concat!(
        "<xar><toc><file><name>big</name><type>file</type>",
        "<data><offset>50</offset><length>60</length><size>60</size>",
        "<encoding style=\"application/octet-stream\"/></data>",
        "</file></toc></xar>"
    );
    assert_eq!(parse_xar_toc_xml(oob_xml, Some(100)), Err(XarError::HeapOutOfBounds));
}

#[test]
fn xar_resolve_heap_slice_bounds() {
    let hdr = XarHeaderWire {
        magic: XAR_HEADER_MAGIC,
        size: 28,
        version: 1,
        toc_length_compressed: 4,
        toc_length_uncompressed: 4,
        cksum_alg: XAR_CKSUM_SHA1,
        extended_hash_name: None,
    };
    let mut archive = hdr.encode().unwrap();
    archive.extend_from_slice(&[0xAA; 4]);
    archive.extend_from_slice(b"hello-xar-heap");
    let slice = resolve_heap_slice(&archive, &hdr, 6, 3).unwrap();
    assert_eq!(slice, b"xar");
    assert_eq!(
        resolve_heap_slice(&archive, &hdr, 10, 10),
        Err(XarError::HeapOutOfBounds)
    );
}
