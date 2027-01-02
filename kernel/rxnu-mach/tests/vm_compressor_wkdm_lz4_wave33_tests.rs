#![forbid(unsafe_code)]
//! Wave 33 Track 2 integration tests: Darwin 25 WKdm, LZ4 & VM page codec selector.

use rxnu_mach::vm_compressor_wkdm_lz4_darwin25::*;

fn roundtrip_codec(page: &[u8; VM_PAGE_BYTES]) -> VmCompressedPageCodec {
    let (codec, blob) = compress_vm_page_4k(page);
    let mut restored = [0xAAu8; VM_PAGE_BYTES];
    decompress_vm_page_4k(codec, &blob, &mut restored).unwrap();
    assert_eq!(&restored, page);
    codec
}

#[test]
fn darwin25_lz4_and_wkdm_constants_match_spec() {
    assert_eq!(VM_PAGE_BYTES, 4096);
    assert_eq!(WKDM_WORDS_PER_PAGE, 1024);
    assert_eq!(WKDM_DICT_ENTRIES, 16);
    assert_eq!(LZ4_COMPRESS_HASH_BITS, 10);
    assert_eq!(LZ4_COMPRESS_HASH_ENTRIES, 1024);
    assert_eq!(LZ4_COMPRESS_HASH_MULTIPLY, 2_654_435_761);
    assert_eq!(LZ4_COMPRESS_HASH_SHIFT, 22);
    assert_eq!(LZ4_GOFAST_SAFETY_MARGIN, 128);
    assert_eq!(LZ4_DISTANCE_BOUND, 65_536);
}

#[test]
fn zero_page_and_single_word_fill_fast_paths() {
    let zero = [0u8; VM_PAGE_BYTES];
    let (c, d) = compress_vm_page_4k(&zero);
    assert_eq!(c, VmCompressedPageCodec::ZeroPage);
    assert!(d.is_empty());
    assert_eq!(roundtrip_codec(&zero), VmCompressedPageCodec::ZeroPage);

    let mut fill = [0u8; VM_PAGE_BYTES];
    let pat = 0xDEAD_BEEFu32.to_le_bytes();
    for ch in fill.chunks_exact_mut(4) {
        ch.copy_from_slice(&pat);
    }
    let (c2, d2) = compress_vm_page_4k(&fill);
    assert_eq!(c2, VmCompressedPageCodec::SingleWordFill(0xDEAD_BEEF));
    assert!(d2.is_empty());
    assert_eq!(
        roundtrip_codec(&fill),
        VmCompressedPageCodec::SingleWordFill(0xDEAD_BEEF)
    );
}

#[test]
fn wkdm_pointer_and_struct_heavy_page_roundtrip() {
    let mut page = [0u8; VM_PAGE_BYTES];
    for i in 0..WKDM_WORDS_PER_PAGE {
        let word = match i % 4 {
            0 => 0,
            1 => 0x1040_0000u32 | ((i as u32 & 0x3F) << 2), // partial high-22 match
            2 => 0x1040_0010u32,                            // exact dict hit
            _ => 0x2080_0000u32 | ((i as u32 * 4) & 0x03FF),
        };
        page[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    let mut compressed = [0u8; VM_PAGE_BYTES];
    let len = wkdm_compress_4k(&page, &mut compressed).expect("WKdm should compress struct page");
    assert!(len < VM_PAGE_BYTES / 2, "expected >2x compression, got {len}");

    let mut restored = [0u8; VM_PAGE_BYTES];
    wkdm_decompress_4k(&compressed[..len], &mut restored).unwrap();
    assert_eq!(restored, page);

    let codec = roundtrip_codec(&page);
    assert!(matches!(
        codec,
        VmCompressedPageCodec::Wkdm | VmCompressedPageCodec::Lz4
    ));
}

#[test]
fn lz4_overlapping_rle_match_copy_and_repetitive_text() {
    // Craft an explicit raw LZ4 stream with overlapping RLE copy (offset = 2, match_len = 20)
    // Token: lit_len = 2 (0x20), match_len_minus_4 = 15 (0x0F) -> extra byte = 1 => match_len = 20
    let stream = [0x2Fu8, b'A', b'B', 0x02, 0x00, 0x01];
    let mut out = [0u8; 64];
    let n = lz4_decompress_block(&stream, &mut out).unwrap();
    assert_eq!(n, 22);
    assert_eq!(&out[..22], b"ABABABABABABABABABABAB");

    // Repetitive text page should compress strongly with LZ4
    let mut page = [0u8; VM_PAGE_BYTES];
    let phrase = b"Darwin25 RXNU VM Compressor LZ4 block test! ";
    for i in 0..VM_PAGE_BYTES {
        page[i] = phrase[i % phrase.len()];
    }
    let mut dst = [0u8; VM_PAGE_BYTES + LZ4_GOFAST_SAFETY_MARGIN];
    let clen = lz4_compress_block(&page, &mut dst).unwrap();
    assert!(clen < 512, "expected strong LZ4 ratio, got {clen}");
    let mut restored = [0u8; VM_PAGE_BYTES];
    let dlen = lz4_decompress_block(&dst[..clen], &mut restored).unwrap();
    assert_eq!(dlen, VM_PAGE_BYTES);
    assert_eq!(restored, page);
    assert_eq!(roundtrip_codec(&page), VmCompressedPageCodec::Lz4);
}

#[test]
fn incompressible_prng_page_falls_back_cleanly() {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut page = [0u8; VM_PAGE_BYTES];
    for chunk in page.chunks_exact_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        chunk.copy_from_slice(&state.to_le_bytes());
    }
    let mut wkdm_buf = [0u8; VM_PAGE_BYTES];
    assert!(wkdm_compress_4k(&page, &mut wkdm_buf).is_none());
    let (codec, blob) = compress_vm_page_4k(&page);
    assert_eq!(codec, VmCompressedPageCodec::Uncompressed);
    assert_eq!(blob.len(), VM_PAGE_BYTES);
    assert_eq!(roundtrip_codec(&page), VmCompressedPageCodec::Uncompressed);
}

#[test]
fn malformed_and_truncated_wkdm_and_lz4_streams_rejected() {
    let mut page = [0u8; VM_PAGE_BYTES];
    assert_eq!(
        wkdm_decompress_4k(&[0u8; 12], &mut page),
        Err(VmDecompressError::BadHeader)
    );
    let mut bad_hdr = [0u8; (WKDM_HEADER_WORDS + WKDM_TAGS_WORDS) * 4];
    bad_hdr[0..4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    assert_eq!(
        wkdm_decompress_4k(&bad_hdr, &mut page),
        Err(VmDecompressError::BadHeader)
    );

    // LZ4 offset == 0 rejected
    let bad_off_zero = [0x10u8, b'X', 0x00, 0x00];
    assert_eq!(
        lz4_decompress_block(&bad_off_zero, &mut page),
        Err(VmDecompressError::BadOffset)
    );
    // LZ4 offset > output position rejected
    let bad_off_oob = [0x10u8, b'X', 0x05, 0x00];
    assert_eq!(
        lz4_decompress_block(&bad_off_oob, &mut page),
        Err(VmDecompressError::BadOffset)
    );
    // LZ4 truncated literal length extension rejected
    let trunc_lit = [0xF0u8];
    assert_eq!(
        lz4_decompress_block(&trunc_lit, &mut page),
        Err(VmDecompressError::TruncatedInput)
    );
    // LZ4 output overflow rejected
    let mut tiny = [0u8; 4];
    let too_big = [0x80u8, b'A', b'B', b'C', b'D', b'E', b'F', b'G', b'H'];
    assert_eq!(
        lz4_decompress_block(&too_big, &mut tiny),
        Err(VmDecompressError::OutputOverflow)
    );
}
