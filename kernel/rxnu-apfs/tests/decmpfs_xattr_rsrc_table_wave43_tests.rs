#![forbid(unsafe_code)]

use rxnu_apfs::decmpfs_xattr_rsrc_table_spec::{
    build_le_offset_rsrc_table, build_zlib_rsrc_table, parse_decmpfs_inline_xattr,
    parse_le_offset_rsrc_table, parse_zlib_rsrc_table, DecmpfsCompressionKind, DecmpfsDiskHeader,
    DecmpfsSpecError, CMP_TYPE_LZVN_INLINE, CMP_TYPE_ZLIB_INLINE, CMP_TYPE_ZLIB_RSRC,
    DATALESS_PKG_CMPFS_TYPE, DECMPFS_PKG_CHLD_COUNT_SHIFT, DECMPFS_SPEC_CHUNK_SIZE,
    DECMPFS_SPEC_MAGIC, MAX_DECMPFS_XATTR_SIZE,
};

#[test]
fn header_roundtrip_and_dataless_pkg_bitfields() {
    let hdr = DecmpfsDiskHeader::new(CMP_TYPE_ZLIB_RSRC, 131_072);
    let raw = hdr.encode();
    let decoded = DecmpfsDiskHeader::parse(&raw).unwrap();
    assert_eq!(decoded.compression_magic, DECMPFS_SPEC_MAGIC);
    assert_eq!(decoded.compression_type, CMP_TYPE_ZLIB_RSRC);
    assert_eq!(decoded.uncompressed_size, 131_072);
    assert!(!decoded.is_dataless());

    let val = 0x12_3456_789Au64 | (42u64 << DECMPFS_PKG_CHLD_COUNT_SHIFT);
    let pkg = DecmpfsDiskHeader::new(DATALESS_PKG_CMPFS_TYPE, val);
    assert!(pkg.is_dataless());
    assert_eq!(pkg.pkg_size(), 0x12_3456_789Au64);
    assert_eq!(pkg.pkg_child_count(), 42);
}

#[test]
fn inline_zlib_and_lzvn_raw_escape_parsing() {
    let mut xattr_zlib = Vec::new();
    xattr_zlib.extend_from_slice(&DecmpfsDiskHeader::new(CMP_TYPE_ZLIB_INLINE, 4).encode());
    xattr_zlib.push(0xFF);
    xattr_zlib.extend_from_slice(b"ABCD");
    let v_z = parse_decmpfs_inline_xattr(&xattr_zlib).unwrap();
    assert_eq!(v_z.kind, DecmpfsCompressionKind::ZlibInline);
    assert!(v_z.is_raw_uncompressed);
    assert_eq!(v_z.payload, b"ABCD");

    let mut xattr_lzvn = Vec::new();
    xattr_lzvn.extend_from_slice(&DecmpfsDiskHeader::new(CMP_TYPE_LZVN_INLINE, 3).encode());
    xattr_lzvn.push(0x06);
    xattr_lzvn.extend_from_slice(b"XYZ");
    let v_l = parse_decmpfs_inline_xattr(&xattr_lzvn).unwrap();
    assert_eq!(v_l.kind, DecmpfsCompressionKind::LzvnInline);
    assert!(v_l.is_raw_uncompressed);
    assert_eq!(v_l.payload, b"XYZ");

    let oversized = vec![0u8; MAX_DECMPFS_XATTR_SIZE + 1];
    assert_eq!(parse_decmpfs_inline_xattr(&oversized), Err(DecmpfsSpecError::XattrTooLarge));
}

#[test]
fn zlib_rsrc_chunk_table_build_parse_and_window_slice() {
    let uncomp = (DECMPFS_SPEC_CHUNK_SIZE as u64) * 2 + 100;
    let c0 = b"chunk0-zlib";
    let c1 = b"chunk1-zlib-data";
    let c2 = b"tail";
    let (blob, built) = build_zlib_rsrc_table(uncomp, &[c0, c1, c2]).unwrap();
    let parsed = parse_zlib_rsrc_table(&blob, uncomp).unwrap();
    assert_eq!(parsed, built);
    assert_eq!(parsed.spans.len(), 3);

    let slices = parsed.slice_window(DECMPFS_SPEC_CHUNK_SIZE as u64 - 16, 40).unwrap();
    assert_eq!(slices.len(), 2);
    assert_eq!(slices[0].chunk_index, 0);
    assert_eq!(slices[0].in_chunk_offset, (DECMPFS_SPEC_CHUNK_SIZE - 16) as u32);
    assert_eq!(slices[0].take_len, 16);
    assert_eq!(slices[1].chunk_index, 1);
    assert_eq!(slices[1].in_chunk_offset, 0);
    assert_eq!(slices[1].take_len, 24);
}

#[test]
fn lzvn_and_lzfse_le_offset_table_roundtrip() {
    let uncomp = (DECMPFS_SPEC_CHUNK_SIZE as u64) + 512;
    let c0 = b"lzvn-block-zero";
    let c1 = b"lzvn-block-one";
    for kind in [DecmpfsCompressionKind::LzvnRsrc, DecmpfsCompressionKind::LzfseRsrc] {
        let (blob, built) = build_le_offset_rsrc_table(kind, uncomp, &[c0, c1]).unwrap();
        let parsed = parse_le_offset_rsrc_table(kind, &blob, uncomp).unwrap();
        assert_eq!(parsed, built);
        assert_eq!(parsed.spans[0].length, c0.len() as u32);
        assert_eq!(parsed.spans[1].length, c1.len() as u32);
    }
}

#[test]
fn rejects_non_monotonic_offsets_truncation_and_oob_windows() {
    let uncomp = (DECMPFS_SPEC_CHUNK_SIZE as u64) * 2;
    let (mut lzvn_blob, parsed) =
        build_le_offset_rsrc_table(DecmpfsCompressionKind::LzvnRsrc, uncomp, &[b"aaaa", b"bbbb"])
            .unwrap();
    assert_eq!(parsed.slice_window(uncomp - 4, 8), Err(DecmpfsSpecError::RangeOutOfBounds));

    // Corrupt offset[2] < offset[1]
    lzvn_blob[8..12].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        parse_le_offset_rsrc_table(DecmpfsCompressionKind::LzvnRsrc, &lzvn_blob, uncomp),
        Err(DecmpfsSpecError::NonMonotonicOffset)
    );

    // Truncate Zlib chunk table
    let (z_blob, _) = build_zlib_rsrc_table(uncomp, &[b"1111", b"2222"]).unwrap();
    assert_eq!(
        parse_zlib_rsrc_table(&z_blob[..z_blob.len() - 1], uncomp),
        Err(DecmpfsSpecError::ChunkOutOfBounds)
    );
}
