#![forbid(unsafe_code)]

use rxnu_hfsplus::decmpfs_hfs_transparent_spec::{
    encode_hfs_attr_inline_decmpfs, encode_hfs_decmpfs_rsrc_fork, locate_hfs_decmpfs_rsrc_chunk,
    parse_hfs_attr_inline_decmpfs, resolve_hfs_uf_compressed_stat_size, HfsDecmpfsDiskHeader,
    HfsDecmpfsError, HfsRsrcForkHeader, HFS_CMP_TYPE_LZFSE_RSRC, HFS_CMP_TYPE_LZVN_RSRC,
    HFS_CMP_TYPE_ZLIB_RSRC, HFS_DECMPFS_CHUNK_SIZE, HFS_DECMPFS_MAGIC, HFS_UF_COMPRESSED,
};

#[test]
fn attr_inline_decmpfs_header_roundtrip() {
    let hdr = HfsDecmpfsDiskHeader::new(HFS_CMP_TYPE_ZLIB_RSRC, 131_072);
    let rec = encode_hfs_attr_inline_decmpfs(&hdr, b"extra");
    let decoded = parse_hfs_attr_inline_decmpfs(&rec).unwrap();
    assert_eq!(decoded.compression_magic, HFS_DECMPFS_MAGIC);
    assert_eq!(decoded.compression_type, HFS_CMP_TYPE_ZLIB_RSRC);
    assert_eq!(decoded.uncompressed_size, 131_072);
}

#[test]
fn encode_and_locate_hfs_decmpfs_rsrc_chunks() {
    let uncomp = (HFS_DECMPFS_CHUNK_SIZE as u64) * 2 + 77;
    let hdr = HfsDecmpfsDiskHeader::new(HFS_CMP_TYPE_LZVN_RSRC, uncomp);
    let c0 = b"hfs-lzvn-chunk-0";
    let c1 = b"hfs-lzvn-chunk-1-longer";
    let c2 = b"end";
    let rsrc = encode_hfs_decmpfs_rsrc_fork(&hdr, &[c0, c1, c2]).unwrap();

    let rsrc_hdr = HfsRsrcForkHeader::parse(&rsrc).unwrap();
    assert_eq!(rsrc_hdr.data_offset, 256);

    let loc1 = locate_hfs_decmpfs_rsrc_chunk(&rsrc, uncomp, 1).unwrap();
    assert_eq!(loc1.chunk_index, 1);
    assert_eq!(loc1.logical_start, HFS_DECMPFS_CHUNK_SIZE as u64);
    assert_eq!(loc1.logical_len, HFS_DECMPFS_CHUNK_SIZE as u32);
    assert_eq!(&rsrc[loc1.data_fork_offset..loc1.data_fork_offset + loc1.chunk_len as usize], c1);

    let loc2 = locate_hfs_decmpfs_rsrc_chunk(&rsrc, uncomp, 2).unwrap();
    assert_eq!(loc2.logical_len, 77);
    assert_eq!(&rsrc[loc2.data_fork_offset..loc2.data_fork_offset + loc2.chunk_len as usize], c2);
}

#[test]
fn lzfse_rsrc_encode_and_locate() {
    let uncomp = 4096u64;
    let hdr = HfsDecmpfsDiskHeader::new(HFS_CMP_TYPE_LZFSE_RSRC, uncomp);
    let c0 = b"lzfse-payload";
    let rsrc = encode_hfs_decmpfs_rsrc_fork(&hdr, &[c0]).unwrap();
    let loc0 = locate_hfs_decmpfs_rsrc_chunk(&rsrc, uncomp, 0).unwrap();
    assert_eq!(&rsrc[loc0.data_fork_offset..loc0.data_fork_offset + loc0.chunk_len as usize], c0);
}

#[test]
fn uf_compressed_stat_size_override_and_fallback() {
    let hdr_bytes = HfsDecmpfsDiskHeader::new(HFS_CMP_TYPE_ZLIB_RSRC, 99_999).encode();
    assert_eq!(resolve_hfs_uf_compressed_stat_size(HFS_UF_COMPRESSED, 0, Some(&hdr_bytes)), 99_999);
    // Flag cleared => fallback to raw data fork size
    assert_eq!(resolve_hfs_uf_compressed_stat_size(0, 1234, Some(&hdr_bytes)), 1234);
    // Unsupported type => fallback to raw data fork size (0)
    let bad_hdr = HfsDecmpfsDiskHeader::new(250, 99_999).encode();
    assert_eq!(resolve_hfs_uf_compressed_stat_size(HFS_UF_COMPRESSED, 0, Some(&bad_hdr)), 0);
}

#[test]
fn rejects_corrupt_resource_map_and_missing_cmpf() {
    let hdr = HfsDecmpfsDiskHeader::new(HFS_CMP_TYPE_ZLIB_RSRC, 1024);
    let mut rsrc = encode_hfs_decmpfs_rsrc_fork(&hdr, &[b"zlib"]).unwrap();
    // Corrupt 'cmpf' FourCC in resource map
    let map_off = u32::from_be_bytes([rsrc[4], rsrc[5], rsrc[6], rsrc[7]]) as usize;
    rsrc[map_off + 30..map_off + 34].copy_from_slice(b"XXXX");
    assert_eq!(
        locate_hfs_decmpfs_rsrc_chunk(&rsrc, 1024, 0),
        Err(HfsDecmpfsError::MissingCmpfResource)
    );

    assert_eq!(
        HfsRsrcForkHeader::parse(&[0u8; 64]),
        Err(HfsDecmpfsError::Truncated)
    );
}
