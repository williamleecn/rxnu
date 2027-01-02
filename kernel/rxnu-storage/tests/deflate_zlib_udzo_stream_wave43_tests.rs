#![forbid(unsafe_code)]

use rxnu_storage::deflate_zlib_udzo_stream_spec::{
    adler32, compress_zlib_best, compress_zlib_fixed, compress_zlib_stored, decompress_udzo_chunk,
    decompress_zlib, make_zlib_header, parse_zlib_header, ZlibDeflateError,
    UDIF_BLOCK_TYPE_ZLIB_UDZO,
};

// Genuine Python `zlib.compress(payload, level=9)` fixture (dynamic Huffman `BTYPE=10`).
const PY_ZLIB_LEVEL9_FIXTURE: &[u8] = &[
    0x78, 0xda, 0xed, 0xd0, 0xcd, 0x6e, 0x82, 0x40, 0x14, 0x05, 0xe0, 0xbd, 0x4f, 0x71, 0x79,
    0x00, 0x5a, 0xa8, 0xd2, 0xaa, 0x89, 0x0b, 0x7e, 0xc5, 0x96, 0x54, 0x83, 0x98, 0x68, 0x37,
    0x64, 0x84, 0x19, 0x3b, 0x16, 0x18, 0x3b, 0xc3, 0x54, 0xe5, 0xe9, 0xcb, 0x7d, 0x85, 0x76,
    0x65, 0xe2, 0xb7, 0x38, 0x9b, 0x93, 0xb3, 0x39, 0xe9, 0xf6, 0x7d, 0x63, 0x6e, 0x82, 0x45,
    0xd4, 0xc7, 0xc7, 0xd2, 0xcc, 0xc2, 0x75, 0x66, 0xae, 0xdc, 0x5d, 0xb2, 0x74, 0x03, 0x03,
    0xd2, 0x7b, 0xf9, 0x9f, 0x32, 0xfb, 0xa4, 0xf0, 0xad, 0x79, 0xf1, 0x05, 0x7b, 0x29, 0xce,
    0x0d, 0x30, 0x71, 0x81, 0xa3, 0xae, 0x4f, 0x0a, 0xc4, 0x0f, 0x95, 0xd0, 0xf6, 0x75, 0x45,
    0xba, 0x2b, 0x94, 0xe2, 0xf0, 0x00, 0x96, 0xfd, 0x34, 0x1c, 0x39, 0xcf, 0x2f, 0xe3, 0x89,
    0xeb, 0xf9, 0x41, 0x18, 0x0d, 0xee, 0xeb, 0xbf, 0xac, 0x5d, 0xe4, 0x21, 0x1f, 0x05, 0x28,
    0x44, 0x11, 0x9a, 0xa3, 0x18, 0x2d, 0xd0, 0x2b, 0x7a, 0x43, 0x09, 0xba, 0xd5, 0xb1, 0xbc,
    0x34, 0xda, 0x54, 0xad, 0x90, 0xe4, 0x40, 0xa7, 0xd3, 0x92, 0xb2, 0x8a, 0xb4, 0x34, 0xef,
    0x2a, 0xbe, 0xcf, 0x75, 0xd9, 0x89, 0x5c, 0xb5, 0x92, 0x92, 0x3a, 0x57, 0x27, 0x5a, 0x40,
    0x7f, 0x21, 0x67, 0x9c, 0x2a, 0x48, 0x23, 0x1f, 0xec, 0x89, 0x63, 0x3d, 0xf6, 0x61, 0x43,
    0x79, 0x6d, 0x48, 0xcd, 0x0b, 0x88, 0x35, 0x63, 0x35, 0x69, 0xc0, 0xcb, 0x76, 0xab, 0x70,
    0x66, 0x5b, 0xc6, 0x2f, 0xa0, 0x79, 0x38, 0xdb,
];

fn expected_fixture_payload() -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..12 {
        out.extend_from_slice(b"RXNU-UDIF-UDZO-TEST-PAYLOAD! ");
    }
    for _ in 0..6 {
        out.extend_from_slice(b"The quick brown fox jumps over the lazy dog. 0123456789ABCDEF\n");
    }
    for _ in 0..4 {
        out.extend_from_slice(b"AAAAABBBBBCCCCCDDDDDEEEEEFFFFFGGGGGHHHHHIIIIIJJJJJKKKKKLLLLL\n");
    }
    out.extend_from_slice(
        b"rxnu-storage::deflate_zlib_udzo_stream_spec verifies RFC 1950/1951 dynamic Huffman BTYPE=10!",
    );
    out
}

#[test]
fn test_decompress_python_zlib_level9_dynamic_huffman() {
    assert_eq!((PY_ZLIB_LEVEL9_FIXTURE[2] >> 1) & 0x03, 2); // BTYPE = 10
    let expected = expected_fixture_payload();
    let got = decompress_udzo_chunk(UDIF_BLOCK_TYPE_ZLIB_UDZO, PY_ZLIB_LEVEL9_FIXTURE, 4096)
        .expect("dynamic Huffman inflate should succeed");
    assert_eq!(got, expected);
    assert_eq!(adler32(&got), 0xa079_38db);
}

#[test]
fn test_stored_block_roundtrip_and_empty() {
    for payload in [
        &b""[..],
        &b"single"[..],
        &b"non-compressed stored block payload 0123456789"[..],
    ] {
        let comp = compress_zlib_stored(payload);
        assert_eq!((comp[2] >> 1) & 0x03, 0); // BTYPE = 00
        let dec = decompress_zlib(&comp, payload.len() + 16).unwrap();
        assert_eq!(dec, payload);
    }
}

#[test]
fn test_fixed_huffman_roundtrip_and_overlapping_rle() {
    let mut payload = vec![b'Z'; 512];
    payload.extend_from_slice(b"ABABABABABABABABABABABABABABABAB");
    payload.extend_from_slice(b"end-of-stream-marker-123456");

    let comp = compress_zlib_fixed(&payload);
    assert_eq!((comp[2] >> 1) & 0x03, 1); // BTYPE = 01
    assert!(comp.len() < payload.len());
    let dec = decompress_zlib(&comp, payload.len()).unwrap();
    assert_eq!(dec, payload);
}

#[test]
fn test_compress_zlib_best_incompressible_fallback() {
    let mut pseudo_random = Vec::with_capacity(256);
    let mut state: u32 = 0x1357_9BDF;
    for _ in 0..256 {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        pseudo_random.push((state >> 24) as u8);
    }
    let comp = compress_zlib_best(&pseudo_random);
    let dec = decompress_zlib(&comp, pseudo_random.len()).unwrap();
    assert_eq!(dec, pseudo_random);
}

#[test]
fn test_reject_bad_fcheck_and_header() {
    let hdr = make_zlib_header(2);
    let (parsed, off) = parse_zlib_header(&hdr).unwrap();
    assert_eq!(off, 2);
    assert_eq!(parsed.cm, 8);
    assert_eq!(parsed.cinfo, 7);

    let mut bad_fcheck = PY_ZLIB_LEVEL9_FIXTURE.to_vec();
    bad_fcheck[1] ^= 0x01;
    assert_eq!(
        decompress_zlib(&bad_fcheck, 4096),
        Err(ZlibDeflateError::FcheckMismatch)
    );

    let bad_cm = [0x79, 0x00];
    assert_eq!(
        parse_zlib_header(&bad_cm),
        Err(ZlibDeflateError::UnsupportedCompressionMethod(9))
    );
}

#[test]
fn test_reject_bad_adler32_and_wrong_udzo_chunk_type() {
    let mut bad_adler = PY_ZLIB_LEVEL9_FIXTURE.to_vec();
    let last = bad_adler.len() - 1;
    bad_adler[last] ^= 0xFF;
    match decompress_zlib(&bad_adler, 4096) {
        Err(ZlibDeflateError::Adler32Mismatch { expected, actual }) => {
            assert_eq!(actual, 0xa079_38db);
            assert_ne!(expected, actual);
        }
        other => panic!("expected Adler32Mismatch, got {other:?}"),
    }

    assert_eq!(
        decompress_udzo_chunk(0x8000_0004, PY_ZLIB_LEVEL9_FIXTURE, 4096),
        Err(ZlibDeflateError::InvalidBlockType)
    );
}

#[test]
fn test_reject_output_limit_exceeded() {
    assert_eq!(
        decompress_zlib(PY_ZLIB_LEVEL9_FIXTURE, 64),
        Err(ZlibDeflateError::OutputLimitExceeded)
    );
}
