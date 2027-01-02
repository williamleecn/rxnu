#![forbid(unsafe_code)]

use rxnu_storage::lzvn_lzfse_bvx_stream_spec::{
    decode_bvx_stream, decode_lzvn, encode_bvx_stream, encode_lzvn, parse_bvx_blocks,
    BvxBlockInfo, BvxError, BVX_MAGIC_EOS, BVX_MAGIC_LZFSE_V2, LZVN_OP_EOS, LZVN_OP_NOP_0E,
    LZVN_OP_NOP_16,
};

#[test]
fn lzvn_literal_repeat_and_overlapping_rle_roundtrip() {
    let mut input = Vec::new();
    input.extend_from_slice(b"RXNU-LZVN-Compression-Test-Header!");
    input.extend(core::iter::repeat_n(b'Q', 80)); // triggers overlapping match + prev_d reuse
    input.extend_from_slice(b"RXNU-LZVN-Compression-Test-Header!");
    let comp = encode_lzvn(&input);
    assert!(comp.len() < input.len());
    assert_eq!(comp.last().copied(), Some(LZVN_OP_EOS));
    let decoded = decode_lzvn(&comp, input.len() + 64).unwrap();
    assert_eq!(decoded, input);
}

#[test]
fn lzvn_nops_and_prev_d_match_opcodes() {
    // NOPs + literal "AB" (0xE2) + sml_d match (M=3, D=2 -> op=0x00, b1=0x02 => "ABA")
    // + prev_d small match (0xF4 -> M=4, D=2 => "BABA") + EOS (0x06)
    let stream = [LZVN_OP_NOP_0E, 0xE2, b'A', b'B', LZVN_OP_NOP_16, 0x00, 0x02, 0xF4, LZVN_OP_EOS];
    let decoded = decode_lzvn(&stream, 32).unwrap();
    assert_eq!(&decoded, b"ABABABABA");
}

#[test]
fn lzvn_rejects_missing_eos_and_bad_distance() {
    assert_eq!(decode_lzvn(&[0xE2, b'A', b'B'], 32), Err(BvxError::MissingEndOfStream));
    assert_eq!(decode_lzvn(&[0xF3, LZVN_OP_EOS], 32), Err(BvxError::InvalidDistance));
}

#[test]
fn bvx_multiblock_roundtrip_compresses_and_falls_back_to_raw() {
    let mut data = Vec::new();
    data.extend(core::iter::repeat_n(b'M', 200)); // compresses to bvxn
    data.extend_from_slice(&[0x01, 0x73, 0xA9, 0x44, 0xF2, 0x10]); // falls back to bvx-
    let stream = encode_bvx_stream(&data, 200);
    let blocks = parse_bvx_blocks(&stream).unwrap();
    assert_eq!(blocks.len(), 2);
    assert!(matches!(blocks[0], BvxBlockInfo::Lzvn { .. }));
    assert!(matches!(blocks[1], BvxBlockInfo::Raw { .. }));
    assert_eq!(decode_bvx_stream(&stream, 512).unwrap(), data);
}

#[test]
fn bvx_inspects_lzfse_v2_and_reports_external_decoder_required() {
    let mut stream = Vec::new();
    stream.extend_from_slice(&BVX_MAGIC_LZFSE_V2.to_le_bytes());
    stream.extend_from_slice(&128u32.to_le_bytes());
    stream.extend_from_slice(&4u32.to_le_bytes());
    stream.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
    stream.extend_from_slice(&BVX_MAGIC_EOS.to_le_bytes());

    let blocks = parse_bvx_blocks(&stream).unwrap();
    assert_eq!(blocks.len(), 1);
    assert!(matches!(blocks[0], BvxBlockInfo::LzfseV2 { n_raw_bytes: 128, n_payload_bytes: 4, .. }));
    assert_eq!(
        decode_bvx_stream(&stream, 256),
        Err(BvxError::ExternalLzfseDecoderRequired(BVX_MAGIC_LZFSE_V2))
    );
}
