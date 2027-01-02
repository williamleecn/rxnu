#![forbid(unsafe_code)]

use rxnu_storage::pbzx_cpio_odc_payload_spec::{
    build_cpio_odc_archive, build_pbzx_mixed_stream, build_pbzx_raw_stream,
    parse_cpio_odc_archive, parse_pbzx_stream, reassemble_pbzx_raw_stream, sanitize_cpio_path,
    CpioOdcEntry, PayloadError, XZ_FOOTER_MAGIC, XZ_HEADER_MAGIC,
};

#[test]
fn pbzx_raw_chunk_roundtrip_and_reassembly() {
    let payload = b"070707-simulated-cpio-stream-bytes-across-multiple-chunks";
    let wire = build_pbzx_raw_stream(16, payload).unwrap();
    let stream = parse_pbzx_stream(&wire).unwrap();
    assert_eq!(stream.header.flags_block_size, 16);
    assert!(stream.chunks.len() >= 4);
    for ch in &stream.chunks {
        assert!(!ch.is_compressed);
    }
    assert_eq!(reassemble_pbzx_raw_stream(&stream).unwrap(), payload);
}

#[test]
fn pbzx_xz_framed_compressed_chunk_validation() {
    let mut xz_chunk = Vec::new();
    xz_chunk.extend_from_slice(XZ_HEADER_MAGIC);
    xz_chunk.extend_from_slice(b"compressed-body");
    xz_chunk.extend_from_slice(XZ_FOOTER_MAGIC);
    let wire = build_pbzx_mixed_stream(0x100_0000, &[(1024, &xz_chunk)]).unwrap();
    let stream = parse_pbzx_stream(&wire).unwrap();
    assert_eq!(stream.chunks.len(), 1);
    assert!(stream.chunks[0].is_compressed);
    assert_eq!(
        reassemble_pbzx_raw_stream(&stream),
        Err(PayloadError::CompressedChunkNeedsDecoder)
    );
}

#[test]
fn pbzx_rejects_bad_magic_and_bad_xz_framing() {
    assert_eq!(parse_pbzx_stream(b"bad!\x00\x00\x00\x00\x00\x00\x00\x01"), Err(PayloadError::InvalidMagic));

    let bad_xz = build_pbzx_mixed_stream(64, &[(64, b"not-an-xz-stream")]).unwrap();
    assert_eq!(parse_pbzx_stream(&bad_xz), Err(PayloadError::InvalidXzHeader));

    let mut no_footer = Vec::new();
    no_footer.extend_from_slice(XZ_HEADER_MAGIC);
    no_footer.extend_from_slice(b"body-without-yz");
    let bad_footer = build_pbzx_mixed_stream(64, &[(64, &no_footer)]).unwrap();
    assert_eq!(parse_pbzx_stream(&bad_footer), Err(PayloadError::InvalidXzFooter));
}

#[test]
fn cpio_odc_archive_roundtrip_multiple_entries() {
    let entries = vec![
        CpioOdcEntry {
            dev: 1,
            ino: 2,
            mode: 0o040755,
            uid: 0,
            gid: 0,
            nlink: 2,
            rdev: 0,
            mtime: 1_700_000_000,
            name: String::from("./System/Library"),
            data: Vec::new(),
        },
        CpioOdcEntry {
            dev: 1,
            ino: 3,
            mode: 0o100644,
            uid: 0,
            gid: 0,
            nlink: 1,
            rdev: 0,
            mtime: 1_700_000_001,
            name: String::from("/System/Library/CoreServices/SystemVersion.plist"),
            data: b"<plist/>".to_vec(),
        },
    ];
    let archive = build_cpio_odc_archive(&entries).unwrap();
    let parsed = parse_cpio_odc_archive(&archive).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].name, "System/Library");
    assert_eq!(parsed[1].name, "System/Library/CoreServices/SystemVersion.plist");
    assert_eq!(parsed[1].data, b"<plist/>");
}

#[test]
fn cpio_odc_rejects_path_traversal_and_missing_trailer() {
    assert_eq!(sanitize_cpio_path("../etc/passwd"), Err(PayloadError::PathTraversal));
    assert_eq!(sanitize_cpio_path("a\\b"), Err(PayloadError::PathTraversal));

    let entry = CpioOdcEntry {
        dev: 1,
        ino: 1,
        mode: 0o100644,
        uid: 0,
        gid: 0,
        nlink: 1,
        rdev: 0,
        mtime: 0,
        name: String::from("ok.txt"),
        data: b"hi".to_vec(),
    };
    let full = build_cpio_odc_archive(&[entry]).unwrap();
    // Truncate off the TRAILER!!! record (last 76 + 11 = 87 bytes).
    let truncated = &full[..full.len() - 87];
    assert_eq!(parse_cpio_odc_archive(truncated), Err(PayloadError::MissingTrailer));
}
