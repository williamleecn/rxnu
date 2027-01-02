#![forbid(unsafe_code)]

use rxnu_storage::crc32_ieee;
use rxnu_storage::gzip_udbz_bwt_mtf_stream_spec::{
    bwt_forward, bwt_inverse, bzip2_crc32, bzip2_rle1_decode, bzip2_rle1_encode,
    bzip2_transform_decode_block, bzip2_transform_encode_block, compress_gzip,
    compress_gzip_with_header, decompress_gzip, mtf_decode, mtf_encode,
    parse_bzip2_block_marker, parse_bzip2_stream_header, parse_gzip_header,
    validate_udbz_chunk_header, zero_rle2_decode, zero_rle2_encode, Bzip2BlockMarker,
    GzipUdbzError, BZIP2_BLOCK_MAGIC, BZIP2_EOS_MAGIC, GZIP_FLAG_FEXTRA, GZIP_FLAG_FHCRC,
    GZIP_FLAG_FNAME, GZIP_MAGIC, UDIF_BLOCK_TYPE_BZIP2_UDBZ,
};

const PYTHON_GZIP_L9_FIXTURE: &[u8] = &[
    0x1F, 0x8B, 0x08, 0x00, 0x00, 0xF1, 0x53, 0x65, 0x02, 0xFF, 0x2B, 0xAA, 0xC8, 0x2B, 0xD5, 0x2D,
    0x2E, 0xC9, 0x2F, 0x4A, 0x4C, 0x4F, 0x55, 0x08, 0x4F, 0x2C, 0x4B, 0x55, 0x30, 0x31, 0x51, 0x70,
    0x8F, 0xF2, 0x0C, 0x50, 0x08, 0x72, 0x73, 0x56, 0x30, 0xB4, 0x34, 0x35, 0x52, 0x48, 0xCB, 0xAC,
    0x28, 0x29, 0x2D, 0x4A, 0x55, 0x54, 0x28, 0x1A, 0x55, 0x3B, 0xEC, 0xD5, 0x1A, 0x18, 0x1A, 0x19,
    0x9B, 0x98, 0x9A, 0x99, 0x5B, 0x58, 0x3A, 0x3A, 0x39, 0xBB, 0xB8, 0xBA, 0x91, 0xCA, 0x07, 0x00,
    0x7E, 0x33, 0xB6, 0xC2, 0x50, 0x02, 0x00, 0x00,
];

#[test]
fn decompress_genuine_python_gzip_level9_fixture() {
    let mut expected = Vec::new();
    for _ in 0..12 {
        expected.extend_from_slice(b"rxnu-storage Wave 44 GZIP RFC 1952 fixture! ");
    }
    for _ in 0..4 {
        expected.extend_from_slice(b"0123456789ABCDEF");
    }
    assert_eq!(expected.len(), 592);
    assert_eq!(crc32_ieee(&expected), 0xC2B6_337E);

    let (hdr, out) = decompress_gzip(PYTHON_GZIP_L9_FIXTURE, 4096).expect("gzip decompress");
    assert_eq!(hdr.method, 8);
    assert_eq!(hdr.mtime, 1_700_000_000);
    assert_eq!(hdr.xfl, 2);
    assert_eq!(out, expected);
}

#[test]
fn gzip_roundtrip_with_optional_fname_fcomment_and_hcrc() {
    let payload = b"BootROM EFI payload! BootROM EFI payload! ABCDEFGHIJ0123456789";
    let gz = compress_gzip_with_header(
        payload,
        Some("kernel.macho"),
        Some("rxnu wave44"),
        0x6553_F100,
        true,
    );
    let (hdr, out) = decompress_gzip(&gz, 4096).expect("decompress with metadata");
    assert_eq!(hdr.fname.as_deref(), Some("kernel.macho"));
    assert_eq!(hdr.fcomment.as_deref(), Some("rxnu wave44"));
    assert_eq!(hdr.mtime, 0x6553_F100);
    assert!(hdr.hcrc16.is_some());
    assert_ne!(hdr.flags & GZIP_FLAG_FHCRC, 0);
    assert_ne!(hdr.flags & GZIP_FLAG_FNAME, 0);
    assert_eq!(out, payload);
}

#[test]
fn gzip_parser_handles_fextra_and_rejects_corrupt_crc_or_hcrc() {
    let mut raw = Vec::new();
    raw.extend_from_slice(&GZIP_MAGIC);
    raw.push(8);
    raw.push(GZIP_FLAG_FEXTRA | GZIP_FLAG_FHCRC);
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.extend_from_slice(&[0, 0x03]); // XFL, OS=Unix
    raw.extend_from_slice(&4u16.to_le_bytes());
    raw.extend_from_slice(b"RXNU");
    let hcrc = (crc32_ieee(&raw) & 0xFFFF) as u16;
    raw.extend_from_slice(&hcrc.to_le_bytes());
    let (hdr, off) = parse_gzip_header(&raw).expect("valid header");
    assert_eq!(hdr.extra, b"RXNU");
    assert_eq!(off, raw.len());

    // Flip a bit in FHCRC.
    raw[off - 1] ^= 0x01;
    assert_eq!(parse_gzip_header(&raw), Err(GzipUdbzError::InvalidHeaderCrc));

    // Flip a bit in trailer CRC of a compressed stream.
    let mut gz = compress_gzip(b"hello gzip world");
    let last = gz.len() - 6;
    gz[last] ^= 0xFF;
    assert!(matches!(
        decompress_gzip(&gz, 256),
        Err(GzipUdbzError::Crc32Mismatch { .. })
    ));
}

#[test]
fn gzip_rejects_isize_mismatch_and_trailing_data() {
    let mut gz = compress_gzip(b"short");
    let len = gz.len();
    gz[len - 1] ^= 0x01;
    assert!(matches!(
        decompress_gzip(&gz, 256),
        Err(GzipUdbzError::IsizeMismatch { .. })
    ));

    let mut trailing = compress_gzip(b"short");
    trailing.push(0x00);
    assert_eq!(
        decompress_gzip(&trailing, 256),
        Err(GzipUdbzError::TrailingData)
    );
}

#[test]
fn bzip2_crc32_and_udbz_stream_block_headers() {
    assert_eq!(bzip2_crc32(b"123456789"), 0xFC89_1918);

    let hdr = validate_udbz_chunk_header(UDIF_BLOCK_TYPE_BZIP2_UDBZ, b"BZh9\x31")
        .expect("valid BZh9 header");
    assert_eq!(hdr.level, 9);
    assert_eq!(hdr.block_size_bytes, 900_000);

    assert_eq!(
        validate_udbz_chunk_header(0x8000_0005, b"BZh9"),
        Err(GzipUdbzError::InvalidUdbzChunkType(0x8000_0005))
    );
    assert_eq!(
        parse_bzip2_stream_header(b"BZh0"),
        Err(GzipUdbzError::UnsupportedBzip2Level(b'0'))
    );

    // Block start magic (pi) + crc + randomised=1 + orig_ptr=0x12345.
    let orig_ptr: u32 = 0x12345;
    let mut block_hdr = [0u8; 14];
    block_hdr[0..6].copy_from_slice(&BZIP2_BLOCK_MAGIC.to_be_bytes()[2..8]);
    block_hdr[6..10].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
    block_hdr[10] = 0x80 | ((orig_ptr >> 17) as u8);
    block_hdr[11] = (orig_ptr >> 9) as u8;
    block_hdr[12] = (orig_ptr >> 1) as u8;
    block_hdr[13] = ((orig_ptr & 1) as u8) << 7;
    assert_eq!(
        parse_bzip2_block_marker(&block_hdr),
        Ok(Bzip2BlockMarker::BlockStart {
            crc32: 0xDEAD_BEEF,
            randomised: true,
            orig_ptr,
        })
    );

    let mut eos = [0u8; 10];
    eos[0..6].copy_from_slice(&BZIP2_EOS_MAGIC.to_be_bytes()[2..8]);
    eos[6..10].copy_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    assert_eq!(
        parse_bzip2_block_marker(&eos),
        Ok(Bzip2BlockMarker::EndOfStream {
            combined_crc32: 0xCAFE_BABE
        })
    );
}

#[test]
fn bzip2_rle1_bwt_mtf_zero_rle2_stages_roundtrip() {
    let sample = b"AAAAABBBCCCCDDDDDDbanana_banana_banana\x00\x00\x00\x00\x00\x00!";
    let rle1 = bzip2_rle1_encode(sample);
    assert_eq!(bzip2_rle1_decode(&rle1, 4096).expect("rle1"), sample);

    let (bwt, idx) = bwt_forward(&rle1);
    assert_eq!(bwt_inverse(&bwt, idx).expect("bwt"), rle1);

    let mtf = mtf_encode(&bwt);
    assert_eq!(mtf_decode(&mtf), bwt);

    let rle2 = zero_rle2_encode(&mtf);
    assert_eq!(zero_rle2_decode(&rle2, 4096).expect("rle2"), mtf);
}

#[test]
fn bzip2_full_pipeline_empty_and_large_run_roundtrip() {
    let empty_blk = bzip2_transform_encode_block(&[]);
    assert_eq!(bzip2_transform_decode_block(&empty_blk, 64).expect("empty"), b"");

    let mut data = vec![b'Z'; 300];
    data.extend_from_slice(b"mississippi river! mississippi river! ");
    data.extend_from_slice(&[0u8; 64]);
    let mut blk = bzip2_transform_encode_block(&data);
    let restored = bzip2_transform_decode_block(&blk, 4096).expect("full pipeline");
    assert_eq!(restored, data);

    // Tampered CRC must be rejected.
    blk.crc32 ^= 1;
    assert!(matches!(
        bzip2_transform_decode_block(&blk, 4096),
        Err(GzipUdbzError::Crc32Mismatch { .. })
    ));
}
