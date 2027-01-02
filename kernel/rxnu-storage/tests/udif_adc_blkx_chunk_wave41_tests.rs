#![forbid(unsafe_code)]

use rxnu_storage::udif_adc_blkx_chunk_spec::{
    decode_apple_adc, encode_apple_adc, materialize_blkx_chunk, AdcError, UdifBlkxChunkType,
};
use rxnu_storage::udif_koly_mish_spec::{
    UDIF_CHUNK_ADC, UDIF_CHUNK_COMMENT, UDIF_CHUNK_IGNORE, UDIF_CHUNK_RAW, UDIF_CHUNK_UDBZ_BZIP2,
    UDIF_CHUNK_UDZO_ZLIB, UDIF_CHUNK_ULFO_LZFSE, UDIF_CHUNK_ULMO_LZMA, UDIF_CHUNK_ZERO_FILL,
};

#[test]
fn adc_literal_and_overlapping_rle_roundtrip() {
    let mut input = Vec::new();
    input.extend_from_slice(b"AppleDataCompression!");
    input.extend(core::iter::repeat_n(b'Z', 40)); // triggers overlapping RLE match
    let compressed = encode_apple_adc(&input);
    assert!(compressed.len() < input.len());
    let decoded = decode_apple_adc(&compressed, input.len() + 64).unwrap();
    assert_eq!(decoded, input);
}

#[test]
fn adc_manual_three_opcode_stream_decode() {
    // 1. Literal 4 bytes: b0 = 0x80 | 3 = 0x83, "ABCD"
    // 2. Short match (2B): len=5 -> ((5-3)<<2)=0x08, off=4 -> 3 -> b0=0x08, b1=0x03 => "ABCD" + "A"
    // 3. Long match (3B): len=4 -> 0x40|0=0x40, off=2 -> 1 -> b1=0x00, b2=0x01 => "DA" + "DA"
    let stream = [0x83, b'A', b'B', b'C', b'D', 0x08, 0x03, 0x40, 0x00, 0x01];
    let decoded = decode_apple_adc(&stream, 64).unwrap();
    assert_eq!(&decoded, b"ABCDABCDADADA");
}

#[test]
fn adc_rejects_bad_offset_and_output_limit() {
    // Short match with offset 10 on empty output.
    assert_eq!(
        decode_apple_adc(&[0x00, 0x09], 64),
        Err(AdcError::InvalidBackReferenceOffset)
    );
    // Literal of 8 bytes when max_output is 4.
    assert_eq!(
        decode_apple_adc(&[0x87, 1, 2, 3, 4, 5, 6, 7, 8], 4),
        Err(AdcError::OutputLimitExceeded)
    );
}

#[test]
fn blkx_materialize_zerofill_ignore_raw_and_adc() {
    let zeros = materialize_blkx_chunk(UDIF_CHUNK_ZERO_FILL, 2, &[]).unwrap();
    assert_eq!(zeros.len(), 1024);
    assert!(zeros.iter().all(|&b| b == 0));

    let ignored = materialize_blkx_chunk(UDIF_CHUNK_IGNORE, 1, &[]).unwrap();
    assert_eq!(ignored.len(), 512);

    let raw = vec![0x42u8; 512];
    assert_eq!(materialize_blkx_chunk(UDIF_CHUNK_RAW, 1, &raw).unwrap(), raw);

    let adc_payload = encode_apple_adc(&raw);
    assert_eq!(materialize_blkx_chunk(UDIF_CHUNK_ADC, 1, &adc_payload).unwrap(), raw);
}

#[test]
fn blkx_external_codec_framing_and_non_data_chunks() {
    // Valid Zlib header (0x78, 0x9C) -> ExternalDecoderRequired(Zlib)
    assert_eq!(
        materialize_blkx_chunk(UDIF_CHUNK_UDZO_ZLIB, 1, &[0x78, 0x9C, 0x01, 0x02]),
        Err(AdcError::ExternalDecoderRequired(UdifBlkxChunkType::Zlib))
    );
    assert_eq!(
        materialize_blkx_chunk(UDIF_CHUNK_UDZO_ZLIB, 1, &[0x00, 0x00]),
        Err(AdcError::InvalidCodecFraming)
    );
    assert_eq!(
        materialize_blkx_chunk(UDIF_CHUNK_UDBZ_BZIP2, 1, b"BZh9abcd"),
        Err(AdcError::ExternalDecoderRequired(UdifBlkxChunkType::Bz2))
    );
    assert_eq!(
        materialize_blkx_chunk(UDIF_CHUNK_ULFO_LZFSE, 1, b"bvx2abcd"),
        Err(AdcError::ExternalDecoderRequired(UdifBlkxChunkType::Lzfse))
    );
    assert_eq!(
        materialize_blkx_chunk(UDIF_CHUNK_ULMO_LZMA, 1, b"\xFD7zXZ\x00"),
        Err(AdcError::ExternalDecoderRequired(UdifBlkxChunkType::Lzma))
    );
    assert_eq!(
        materialize_blkx_chunk(UDIF_CHUNK_COMMENT, 0, b"comment"),
        Err(AdcError::NonDataChunk(UdifBlkxChunkType::Comment))
    );
}
