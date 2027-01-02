#![forbid(unsafe_code)]

use rxnu_crypto::sha256;
use rxnu_crypto::sha384;
use rxnu_crypto::siphash_img4_compression::{
    BV41_MAGIC, BV4_EOS_MAGIC, BV4_RAW_MAGIC, COMPRESSION_LZ4, COMPRESSION_LZ4_RAW,
    COMPRESSION_SMB_LZ77, COMPRESSION_SMB_LZ77H, COMPRESSION_SMB_LZNT1, CompressionError,
    IMG4_INTERFACE_VERSION, Img4ManifestProps, Img4VerifyError, SIPHASH_BLOCK_LENGTH,
    SIPHASH_DIGEST_LENGTH, SIPHASH_KEY_LENGTH, SipHashCtx, bv4_decode_frame, bv4_encode_frame,
    extract_im4m_props, find_im4m_manifest_property, identify_bv4_algorithm,
    lz4_raw_compress_block, lz4_raw_decompress_block, parse_im4p, parse_img4, siphash13,
    siphash24, siphash48, verify_img4_payload_digest,
};

// Official Aumasson-Bernstein SipHash-2-4 test vectors (key = 0x00..=0x0f,
// msg = 0x00..len for len in 0..64), stored as little-endian byte arrays.
const SIPHASH24_VECTORS: [[u8; 8]; 64] = [
    [0x31, 0x0e, 0x0e, 0xdd, 0x47, 0xdb, 0x6f, 0x72],
    [0xfd, 0x67, 0xdc, 0x93, 0xc5, 0x39, 0xf8, 0x74],
    [0x5a, 0x4f, 0xa9, 0xd9, 0x09, 0x80, 0x6c, 0x0d],
    [0x2d, 0x7e, 0xfb, 0xd7, 0x96, 0x66, 0x67, 0x85],
    [0xb7, 0x87, 0x71, 0x27, 0xe0, 0x94, 0x27, 0xcf],
    [0x8d, 0xa6, 0x99, 0xcd, 0x64, 0x55, 0x76, 0x18],
    [0xce, 0xe3, 0xfe, 0x58, 0x6e, 0x46, 0xc9, 0xcb],
    [0x37, 0xd1, 0x01, 0x8b, 0xf5, 0x00, 0x02, 0xab],
    [0x62, 0x24, 0x93, 0x9a, 0x79, 0xf5, 0xf5, 0x93],
    [0xb0, 0xe4, 0xa9, 0x0b, 0xdf, 0x82, 0x00, 0x9e],
    [0xf3, 0xb9, 0xdd, 0x94, 0xc5, 0xbb, 0x5d, 0x7a],
    [0xa7, 0xad, 0x6b, 0x22, 0x46, 0x2f, 0xb3, 0xf4],
    [0xfb, 0xe5, 0x0e, 0x86, 0xbc, 0x8f, 0x1e, 0x75],
    [0x90, 0x3d, 0x84, 0xc0, 0x27, 0x56, 0xea, 0x14],
    [0xee, 0xf2, 0x7a, 0x8e, 0x90, 0xca, 0x23, 0xf7],
    [0xe5, 0x45, 0xbe, 0x49, 0x61, 0xca, 0x29, 0xa1],
    [0xdb, 0x9b, 0xc2, 0x57, 0x7f, 0xcc, 0x2a, 0x3f],
    [0x94, 0x47, 0xbe, 0x2c, 0xf5, 0xe9, 0x9a, 0x69],
    [0x9c, 0xd3, 0x8d, 0x96, 0xf0, 0xb3, 0xc1, 0x4b],
    [0xbd, 0x61, 0x79, 0xa7, 0x1d, 0xc9, 0x6d, 0xbb],
    [0x98, 0xee, 0xa2, 0x1a, 0xf2, 0x5c, 0xd6, 0xbe],
    [0xc7, 0x67, 0x3b, 0x2e, 0xb0, 0xcb, 0xf2, 0xd0],
    [0x88, 0x3e, 0xa3, 0xe3, 0x95, 0x67, 0x53, 0x93],
    [0xc8, 0xce, 0x5c, 0xcd, 0x8c, 0x03, 0x0c, 0xa8],
    [0x94, 0xaf, 0x49, 0xf6, 0xc6, 0x50, 0xad, 0xb8],
    [0xea, 0xb8, 0x85, 0x8a, 0xde, 0x92, 0xe1, 0xbc],
    [0xf3, 0x15, 0xbb, 0x5b, 0xb8, 0x35, 0xd8, 0x17],
    [0xad, 0xcf, 0x6b, 0x07, 0x63, 0x61, 0x2e, 0x2f],
    [0xa5, 0xc9, 0x1d, 0xa7, 0xac, 0xaa, 0x4d, 0xde],
    [0x71, 0x65, 0x95, 0x87, 0x66, 0x50, 0xa2, 0xa6],
    [0x28, 0xef, 0x49, 0x5c, 0x53, 0xa3, 0x87, 0xad],
    [0x42, 0xc3, 0x41, 0xd8, 0xfa, 0x92, 0xd8, 0x32],
    [0xce, 0x7c, 0xf2, 0x72, 0x2f, 0x51, 0x27, 0x71],
    [0xe3, 0x78, 0x59, 0xf9, 0x46, 0x23, 0xf3, 0xa7],
    [0x38, 0x12, 0x05, 0xbb, 0x1a, 0xb0, 0xe0, 0x12],
    [0xae, 0x97, 0xa1, 0x0f, 0xd4, 0x34, 0xe0, 0x15],
    [0xb4, 0xa3, 0x15, 0x08, 0xbe, 0xff, 0x4d, 0x31],
    [0x81, 0x39, 0x62, 0x29, 0xf0, 0x90, 0x79, 0x02],
    [0x4d, 0x0c, 0xf4, 0x9e, 0xe5, 0xd4, 0xdc, 0xca],
    [0x5c, 0x73, 0x33, 0x6a, 0x76, 0xd8, 0xbf, 0x9a],
    [0xd0, 0xa7, 0x04, 0x53, 0x6b, 0xa9, 0x3e, 0x0e],
    [0x92, 0x59, 0x58, 0xfc, 0xd6, 0x42, 0x0c, 0xad],
    [0xa9, 0x15, 0xc2, 0x9b, 0xc8, 0x06, 0x73, 0x18],
    [0x95, 0x2b, 0x79, 0xf3, 0xbc, 0x0a, 0xa6, 0xd4],
    [0xf2, 0x1d, 0xf2, 0xe4, 0x1d, 0x45, 0x35, 0xf9],
    [0x87, 0x57, 0x75, 0x19, 0x04, 0x8f, 0x53, 0xa9],
    [0x10, 0xa5, 0x6c, 0xf5, 0xdf, 0xcd, 0x9a, 0xdb],
    [0xeb, 0x75, 0x09, 0x5c, 0xcd, 0x98, 0x6c, 0xd0],
    [0x51, 0xa9, 0xcb, 0x9e, 0xcb, 0xa3, 0x12, 0xe6],
    [0x96, 0xaf, 0xad, 0xfc, 0x2c, 0xe6, 0x66, 0xc7],
    [0x72, 0xfe, 0x52, 0x97, 0x5a, 0x43, 0x64, 0xee],
    [0x5a, 0x16, 0x45, 0xb2, 0x76, 0xd5, 0x92, 0xa1],
    [0xb2, 0x74, 0xcb, 0x8e, 0xbf, 0x87, 0x87, 0x0a],
    [0x6f, 0x9b, 0xb4, 0x20, 0x3d, 0xe7, 0xb3, 0x81],
    [0xea, 0xec, 0xb2, 0xa3, 0x0b, 0x22, 0xa8, 0x7f],
    [0x99, 0x24, 0xa4, 0x3c, 0xc1, 0x31, 0x57, 0x24],
    [0xbd, 0x83, 0x8d, 0x3a, 0xaf, 0xbf, 0x8d, 0xb7],
    [0x0b, 0x1a, 0x2a, 0x32, 0x65, 0xd5, 0x1a, 0xea],
    [0x13, 0x50, 0x79, 0xa3, 0x23, 0x1c, 0xe6, 0x60],
    [0x93, 0x2b, 0x28, 0x46, 0xe4, 0xd7, 0x06, 0x66],
    [0xe1, 0x91, 0x5f, 0x5c, 0xb1, 0xec, 0xa4, 0x6c],
    [0xf3, 0x25, 0x96, 0x5c, 0xa1, 0x6d, 0x62, 0x9f],
    [0x57, 0x5f, 0xf2, 0x8e, 0x60, 0x38, 0x1b, 0xe5],
    [0x72, 0x45, 0x06, 0xeb, 0x4c, 0x32, 0x8a, 0x95],
];

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len() + 6);
    out.push(tag);
    let len = val.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(val);
    out
}

fn der_ia5(s: &[u8]) -> Vec<u8> {
    der_tlv(0x16, s)
}

fn der_octet(b: &[u8]) -> Vec<u8> {
    der_tlv(0x04, b)
}

fn der_bool(v: bool) -> Vec<u8> {
    der_tlv(0x01, &[if v { 0xff } else { 0x00 }])
}

fn der_u64(v: u64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    let mut val = Vec::new();
    if (bytes[first_nz] & 0x80) != 0 {
        val.push(0);
    }
    val.extend_from_slice(&bytes[first_nz..]);
    der_tlv(0x02, &val)
}

fn der_prop_entry(tag_4cc: &[u8; 4], val_tlv: &[u8]) -> Vec<u8> {
    let mut seq = Vec::new();
    seq.extend_from_slice(&der_ia5(tag_4cc));
    seq.extend_from_slice(val_tlv);
    let seq_tlv = der_tlv(0x30, &seq);
    der_tlv(0x80, &seq_tlv)
}

fn build_test_img4(
    tag_4cc: &[u8; 4],
    desc: &[u8],
    payload: &[u8],
    kbag: Option<&[u8]>,
    digest: &[u8],
    props: &Img4ManifestProps,
) -> Vec<u8> {
    // IM4P
    let mut im4p_body = Vec::new();
    im4p_body.extend_from_slice(&der_ia5(b"IM4P"));
    im4p_body.extend_from_slice(&der_ia5(tag_4cc));
    im4p_body.extend_from_slice(&der_ia5(desc));
    im4p_body.extend_from_slice(&der_octet(payload));
    if let Some(kb) = kbag {
        im4p_body.extend_from_slice(&der_octet(kb));
    }
    let im4p = der_tlv(0x30, &im4p_body);

    // MANP set
    let mut manp_body = Vec::new();
    if let Some(v) = props.bord { manp_body.extend_from_slice(&der_prop_entry(b"BORD", &der_u64(v))); }
    if let Some(v) = props.chip { manp_body.extend_from_slice(&der_prop_entry(b"CHIP", &der_u64(v))); }
    if let Some(v) = props.ecid { manp_body.extend_from_slice(&der_prop_entry(b"ECID", &der_u64(v))); }
    if let Some(v) = props.sdom { manp_body.extend_from_slice(&der_prop_entry(b"SDOM", &der_u64(v))); }
    if let Some(v) = props.cpro { manp_body.extend_from_slice(&der_prop_entry(b"CPRO", &der_bool(v))); }
    if let Some(v) = props.csec { manp_body.extend_from_slice(&der_prop_entry(b"CSEC", &der_bool(v))); }
    let manp_set = der_tlv(0x31, &manp_body);

    // Payload digest section
    let sec_body = der_prop_entry(b"DGST", &der_octet(digest));
    let sec_set = der_tlv(0x31, &sec_body);

    // MANB set
    let mut manb_body = Vec::new();
    manb_body.extend_from_slice(&der_prop_entry(b"MANP", &manp_set));
    manb_body.extend_from_slice(&der_prop_entry(tag_4cc, &sec_set));
    let manb_set = der_tlv(0x31, &manb_body);

    // IM4M
    let outer_set = der_tlv(0x31, &der_prop_entry(b"MANB", &manb_set));
    let mut im4m_body = Vec::new();
    im4m_body.extend_from_slice(&der_ia5(b"IM4M"));
    im4m_body.extend_from_slice(&der_u64(0));
    im4m_body.extend_from_slice(&outer_set);
    let im4m = der_tlv(0x30, &im4m_body);

    // IMG4
    let mut img4_body = Vec::new();
    img4_body.extend_from_slice(&der_ia5(b"IMG4"));
    img4_body.extend_from_slice(&im4p);
    img4_body.extend_from_slice(&der_tlv(0xa0, &im4m));
    der_tlv(0x30, &img4_body)
}

#[test]
fn test_siphash24_official_64_vectors() {
    assert_eq!(SIPHASH_BLOCK_LENGTH, 8);
    assert_eq!(SIPHASH_KEY_LENGTH, 16);
    assert_eq!(SIPHASH_DIGEST_LENGTH, 8);

    let key: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let mut msg = [0u8; 64];
    for i in 0..64 {
        msg[i] = i as u8;
    }

    for len in 0..64 {
        let got = siphash24(&key, &msg[..len]).to_le_bytes();
        assert_eq!(got, SIPHASH24_VECTORS[len], "SipHash-2-4 mismatch at len={len}");
    }
}

#[test]
fn test_siphash_streaming_and_variants() {
    let key: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    ];
    let msg: Vec<u8> = (0u8..97).collect();

    for chunk in [1usize, 3, 7, 8, 9, 16, 31] {
        let mut c24 = SipHashCtx::new_24(&key);
        let mut c48 = SipHashCtx::new_48(&key);
        let mut c13 = SipHashCtx::new_13(&key);
        for part in msg.chunks(chunk) {
            c24.update(part);
            c48.update(part);
            c13.update(part);
        }
        assert_eq!(c24.finish(), siphash24(&key, &msg));
        assert_eq!(c24.finish_bytes(), siphash24(&key, &msg).to_le_bytes());
        assert_eq!(c48.finish(), siphash48(&key, &msg));
        assert_eq!(c13.finish(), siphash13(&key, &msg));
    }

    // Distinct round profiles produce distinct tags
    let h24 = siphash24(&key, &msg);
    let h48 = siphash48(&key, &msg);
    let h13 = siphash13(&key, &msg);
    assert_ne!(h24, h48);
    assert_ne!(h24, h13);
    assert_ne!(h48, h13);
}

#[test]
fn test_img4_parse_and_verify_sha384_sha256() {
    assert_eq!(IMG4_INTERFACE_VERSION, 20);

    let payload = b"RXNU-kernelcache-darwin25-payload-bytes";
    let kbag = b"0123456789abcdef";
    let props = Img4ManifestProps {
        bord: Some(0x0a),
        chip: Some(0x8122),
        ecid: Some(0x0011_2233_4455_6677),
        sdom: Some(1),
        cpro: Some(true),
        csec: Some(true),
    };

    // SHA-384
    let d384 = sha384(payload);
    let img4_384 = build_test_img4(b"krnl", b"KernelCache-12377", payload, Some(kbag), &d384, &props);

    let parsed = parse_img4(&img4_384).expect("parse_img4");
    assert_eq!(&parsed.payload.tag_4cc, b"krnl");
    assert_eq!(parsed.payload.description, b"KernelCache-12377");
    assert_eq!(parsed.payload.payload, payload);
    assert_eq!(parsed.payload.kbag, Some(&kbag[..]));

    let extracted = extract_im4m_props(parsed.manifest_raw).expect("extract_im4m_props");
    assert_eq!(extracted, props);
    assert!(find_im4m_manifest_property(parsed.manifest_raw, b"krnl", b"DGST").is_some());

    let verified = verify_img4_payload_digest(&img4_384, Some(&props)).expect("verify sha384");
    assert_eq!(verified.payload, payload);

    // SHA-256 without kbag
    let d256 = sha256(payload);
    let img4_256 = build_test_img4(b"rdsk", b"RestoreRamDisk", payload, None, &d256, &props);
    let verified_256 = verify_img4_payload_digest(&img4_256, Some(&props)).expect("verify sha256");
    assert_eq!(&verified_256.tag_4cc, b"rdsk");
    assert!(verified_256.kbag.is_none());

    // Standalone IM4P
    let mut im4p_body = Vec::new();
    im4p_body.extend_from_slice(&der_ia5(b"IM4P"));
    im4p_body.extend_from_slice(&der_ia5(b"dtre"));
    im4p_body.extend_from_slice(&der_ia5(b"DeviceTree"));
    im4p_body.extend_from_slice(&der_octet(b"dt-bytes"));
    let im4p = der_tlv(0x30, &im4p_body);
    let p = parse_im4p(&im4p).expect("parse_im4p");
    assert_eq!(&p.tag_4cc, b"dtre");
    assert_eq!(p.payload, b"dt-bytes");
}

#[test]
fn test_img4_tamper_and_policy_rejection() {
    let payload = b"authentic-firmware-image";
    let d384 = sha384(payload);
    let props = Img4ManifestProps {
        bord: Some(0x0a),
        chip: Some(0x8122),
        ecid: Some(0x1234),
        sdom: Some(1),
        cpro: Some(true),
        csec: Some(true),
    };

    // Digest mismatch
    let mut bad_d = d384;
    bad_d[0] ^= 0xff;
    let img4_bad_d = build_test_img4(b"krnl", b"k", payload, None, &bad_d, &props);
    assert_eq!(
        verify_img4_payload_digest(&img4_bad_d, Some(&props)),
        Err(Img4VerifyError::DigestMismatch)
    );

    // Unsupported digest length
    let img4_short_d = build_test_img4(b"krnl", b"k", payload, None, &[0xaa; 20], &props);
    assert_eq!(
        verify_img4_payload_digest(&img4_short_d, None),
        Err(Img4VerifyError::UnsupportedDigestLength(20))
    );

    // Property mismatches
    let img4_ok = build_test_img4(b"krnl", b"k", payload, None, &d384, &props);
    assert_eq!(
        verify_img4_payload_digest(&img4_ok, Some(&Img4ManifestProps { bord: Some(0x0b), ..Default::default() })),
        Err(Img4VerifyError::PropertyMismatch("BORD"))
    );
    assert_eq!(
        verify_img4_payload_digest(&img4_ok, Some(&Img4ManifestProps { chip: Some(0x6000), ..Default::default() })),
        Err(Img4VerifyError::PropertyMismatch("CHIP"))
    );
    assert_eq!(
        verify_img4_payload_digest(&img4_ok, Some(&Img4ManifestProps { ecid: Some(0x9999), ..Default::default() })),
        Err(Img4VerifyError::PropertyMismatch("ECID"))
    );
    assert_eq!(
        verify_img4_payload_digest(&img4_ok, Some(&Img4ManifestProps { cpro: Some(false), ..Default::default() })),
        Err(Img4VerifyError::PropertyMismatch("CPRO"))
    );

    // Malformed DER
    assert_eq!(verify_img4_payload_digest(&[0x30, 0x05, 0x01], None), Err(Img4VerifyError::MalformedDer));
}

#[test]
fn test_compression_constants_and_bv41_roundtrip() {
    assert_eq!(COMPRESSION_LZ4, 0x100);
    assert_eq!(COMPRESSION_LZ4_RAW, 0x101);
    assert_eq!(COMPRESSION_SMB_LZNT1, 0xC00);
    assert_eq!(COMPRESSION_SMB_LZ77, 0xC10);
    assert_eq!(COMPRESSION_SMB_LZ77H, 0xC20);

    let mut src = Vec::new();
    for _ in 0..32 {
        src.extend_from_slice(b"DARWIN25-RXNU-LZ4-BV41-BLOCK-DATA!!");
    }
    let mut enc = vec![0u8; src.len() + 64];
    let enc_len = bv4_encode_frame(&src, &mut enc, false).expect("bv4_encode_frame");
    assert_eq!(&enc[0..4], &BV41_MAGIC);
    assert_eq!(&enc[enc_len - 4..enc_len], &BV4_EOS_MAGIC);
    assert!(enc_len < src.len(), "expected bv41 compression to shrink repetitive input");
    assert_eq!(identify_bv4_algorithm(&enc[..enc_len]), Some(COMPRESSION_LZ4));

    let mut dec = vec![0u8; src.len()];
    let dec_len = bv4_decode_frame(&enc[..enc_len], &mut dec).expect("bv4_decode_frame");
    assert_eq!(&dec[..dec_len], &src[..]);

    // Direct raw LZ4 block roundtrip
    let mut raw_comp = vec![0u8; src.len() + 64];
    let clen = lz4_raw_compress_block(&src, &mut raw_comp).expect("raw compress");
    let mut raw_dec = vec![0u8; src.len()];
    let dlen = lz4_raw_decompress_block(&raw_comp[..clen], &mut raw_dec, src.len()).expect("raw decompress");
    assert_eq!(&raw_dec[..dlen], &src[..]);
}

#[test]
fn test_bv4_uncompressed_fallback_and_empty() {
    let src = b"short-uncompressed-payload";
    let mut enc = vec![0u8; 64];
    let enc_len = bv4_encode_frame(src, &mut enc, true).expect("bv4- encode");
    assert_eq!(&enc[0..4], &BV4_RAW_MAGIC);
    assert_eq!(&enc[enc_len - 4..enc_len], &BV4_EOS_MAGIC);
    assert_eq!(identify_bv4_algorithm(&enc[..enc_len]), Some(COMPRESSION_LZ4));

    let mut dec = vec![0u8; src.len()];
    let dec_len = bv4_decode_frame(&enc[..enc_len], &mut dec).expect("bv4- decode");
    assert_eq!(&dec[..dec_len], &src[..]);

    // Empty input uses bv4- fallback
    let empty_enc_len = bv4_encode_frame(&[], &mut enc, false).expect("empty encode");
    let empty_dec_len = bv4_decode_frame(&enc[..empty_enc_len], &mut dec).expect("empty decode");
    assert_eq!(empty_dec_len, 0);
}

#[test]
fn test_bv4_error_and_bounds_checks() {
    let src = b"hello world payload for bv4 framing error checks";
    let mut enc = vec![0u8; 128];
    let enc_len = bv4_encode_frame(src, &mut enc, true).expect("encode");

    // Trailing bytes after bv4$
    let mut trailing = enc[..enc_len].to_vec();
    trailing.push(0x00);
    let mut dec = vec![0u8; 128];
    assert_eq!(bv4_decode_frame(&trailing, &mut dec), Err(CompressionError::TrailingBytes));

    // Missing bv4$
    assert_eq!(bv4_decode_frame(&enc[..enc_len - 4], &mut dec), Err(CompressionError::MissingEndOfStream));

    // Bad magic
    assert_eq!(bv4_decode_frame(b"NOPE\x00\x00\x00\x00", &mut dec), Err(CompressionError::BadMagic));
    assert_eq!(identify_bv4_algorithm(b"NOPE"), None);
    assert_eq!(identify_bv4_algorithm(b"bv"), None);

    // Truncated header
    assert_eq!(bv4_decode_frame(b"bv4", &mut dec), Err(CompressionError::TruncatedInput));
    assert_eq!(bv4_decode_frame(b"bv41\x01\x02", &mut dec), Err(CompressionError::TruncatedInput));

    // Output buffer too small
    let mut tiny = [0u8; 4];
    assert_eq!(bv4_decode_frame(&enc[..enc_len], &mut tiny), Err(CompressionError::OutputTooSmall));
    assert_eq!(bv4_encode_frame(src, &mut tiny, true), Err(CompressionError::OutputTooSmall));

    // Corrupt LZ4 offset (0)
    let bad_lz4 = [0x01u8, b'A', 0x00, 0x00, 0x00];
    assert_eq!(
        lz4_raw_decompress_block(&bad_lz4, &mut dec, 5),
        Err(CompressionError::CorruptStream)
    );
}
