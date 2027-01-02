//! Wave 24 Track 1 (Phase 140) tests for Darwin 25 TrustCache, CoreEntitlements,
//! Image4, and libDER ASN.1 constants and pure parsers in `rxnu-crypto`.

use rxnu_crypto::{
    compute_cs_cdhash, compute_cs_digest, cs_hashtype_digest_len, lookup_trust_cache_v1_cdhash,
    parse_der_tlv_header, parse_trust_cache_v1_header, sha256, ASN1_BIT_STRING, ASN1_BOOLEAN,
    ASN1_CLASS_APPLICATION, ASN1_CLASS_CONTEXT_SPECIFIC, ASN1_CLASS_PRIVATE, ASN1_CLASS_UNIVERSAL,
    ASN1_CONSTRUCTED, ASN1_CONSTR_SEQUENCE, ASN1_CONSTR_SET, ASN1_GENERALIZED_TIME,
    ASN1_IA5_STRING, ASN1_INTEGER, ASN1_NULL, ASN1_OBJECT_ID, ASN1_OCTET_STRING,
    ASN1_PRINTABLE_STRING, ASN1_PRIMITIVE, ASN1_SEQUENCE, ASN1_SET, ASN1_UTC_TIME,
    ASN1_UTF8_STRING, CE_ERR_ALLOCATION_FAILED, CE_ERR_MALFORMED_ENTITLEMENTS, CE_ERR_NO_ERROR,
    CE_ERR_QUERY_CANNOT_BE_SATISFIED, CE_OP_DYNAMIC, CE_OP_MATCH_BOOL, CE_OP_SELECT_KEY,
    CE_TYPE_BOOL, CE_TYPE_DICTIONARY, CE_VERSION_INVALID, CE_VERSION_ONE, CE_VERSION_ZERO,
    CSMAGIC_EMBEDDED_DER_ENTITLEMENTS, CSMAGIC_EMBEDDED_ENTITLEMENTS,
    CSMAGIC_EMBEDDED_LAUNCH_CONSTRAINT, CSSLOT_DER_ENTITLEMENTS, CS_CDHASH_LEN,
    CS_HASHTYPE_SHA256, CS_HASHTYPE_SHA256_TRUNCATED, CS_HASHTYPE_SHA384, CS_TRUST_CACHE_AMFID,
    DR_BUF_OVERFLOW, DR_DECODE_ERROR, DR_SUCCESS, IMAGE4_DIGEST_MAX_LEN, IMAGE4_NONCE_MAX_LEN,
    IMAGE4_TRUST_STRUCT_VERSION, IMG4_API_VERSION, IMG4_DGST_MAX_LEN, IMG4_NONCE_MAX_LENGTH,
    IMG4_TAG_BNCN, IMG4_TAG_IM4M, IMG4_TAG_IM4P, IMG4_TAG_IM4R, IMG4_TAG_IMG4, IMG4_TAG_MANB,
    IMG4_TAG_MANP, TC_ENTRY1_LEN, TC_LOOKUP_FLAGS_MASK, TC_LOOKUP_FLAGS_SHIFT, TC_LOOKUP_FOUND,
    TC_LOOKUP_HASH_TYPE_MASK, TC_LOOKUP_HASH_TYPE_SHIFT, TC_LOOKUP_RESULT_MASK,
    TC_MODULE1_HEADER_LEN, TC_VERSION_0, TC_VERSION_1, TC_VERSION_2,
};

fn build_trust_cache_v1(uuid: [u8; 16], entries: &[([u8; CS_CDHASH_LEN], u8, u8)]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(TC_MODULE1_HEADER_LEN + entries.len() * TC_ENTRY1_LEN);
    buf.extend_from_slice(&TC_VERSION_1.to_le_bytes());
    buf.extend_from_slice(&uuid);
    buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (cdhash, hash_type, flags) in entries {
        buf.extend_from_slice(cdhash);
        buf.push(*hash_type);
        buf.push(*flags);
    }
    buf
}

#[test]
fn test_der_tlv_valid_short_and_long_forms() {
    // Short-form INTEGER of length 1: 02 01 05
    assert_eq!(parse_der_tlv_header(&[ASN1_INTEGER, 0x01, 0x05]), Some((0x02, 2, 1)));

    // Zero-length NULL: 05 00
    assert_eq!(parse_der_tlv_header(&[ASN1_NULL, 0x00]), Some((0x05, 2, 0)));

    // Long-form 1-byte length (128 bytes): 30 81 80 <128 bytes>
    let mut seq = vec![ASN1_CONSTR_SEQUENCE, 0x81, 0x80];
    seq.resize(3 + 128, 0xaa);
    assert_eq!(parse_der_tlv_header(&seq), Some((0x30, 3, 128)));

    // Long-form 2-byte length (256 bytes): 04 82 01 00 <256 bytes>
    let mut oct = vec![ASN1_OCTET_STRING, 0x82, 0x01, 0x00];
    oct.resize(4 + 256, 0x55);
    assert_eq!(parse_der_tlv_header(&oct), Some((0x04, 4, 256)));
}

#[test]
fn test_der_tlv_rejects_invalid_and_overflow_cases() {
    // Empty and 1-byte buffers
    assert_eq!(parse_der_tlv_header(&[]), None);
    assert_eq!(parse_der_tlv_header(&[ASN1_SEQUENCE]), None);

    // Indefinite length (0x80) and reserved length byte (0xff)
    assert_eq!(parse_der_tlv_header(&[ASN1_CONSTR_SEQUENCE, 0x80, 0x00, 0x00]), None);
    assert_eq!(parse_der_tlv_header(&[ASN1_CONSTR_SEQUENCE, 0xff, 0x01]), None);

    // Non-minimal long-form encodings
    assert_eq!(parse_der_tlv_header(&[ASN1_OCTET_STRING, 0x81, 0x7f, 0x00]), None);
    let mut leading_zero = vec![ASN1_OCTET_STRING, 0x82, 0x00, 0x80];
    leading_zero.resize(4 + 128, 0);
    assert_eq!(parse_der_tlv_header(&leading_zero), None);

    // Truncated length bytes & truncated payload
    assert_eq!(parse_der_tlv_header(&[ASN1_OCTET_STRING, 0x82, 0x01]), None);
    assert_eq!(parse_der_tlv_header(&[ASN1_OCTET_STRING, 0x04, 0xaa, 0xbb]), None);

    // High-tag-number one-byte placeholder (0x1f / 0xdf)
    assert_eq!(parse_der_tlv_header(&[0x1f, 0x00]), None);
    assert_eq!(parse_der_tlv_header(&[0xdf, 0x01, 0x00]), None);

    // Length byte count exceeding usize width
    let mut huge = vec![ASN1_OCTET_STRING, 0x89];
    huge.resize(2 + 9, 0x01);
    assert_eq!(parse_der_tlv_header(&huge), None);
}

#[test]
fn test_asn1_tag_constants_match_libder() {
    assert_eq!(ASN1_PRIMITIVE, 0x00);
    assert_eq!(ASN1_CONSTRUCTED, 0x20);
    assert_eq!(ASN1_CLASS_UNIVERSAL, 0x00);
    assert_eq!(ASN1_CLASS_APPLICATION, 0x40);
    assert_eq!(ASN1_CLASS_CONTEXT_SPECIFIC, 0x80);
    assert_eq!(ASN1_CLASS_PRIVATE, 0xc0);
    assert_eq!(ASN1_BOOLEAN, 0x01);
    assert_eq!(ASN1_INTEGER, 0x02);
    assert_eq!(ASN1_BIT_STRING, 0x03);
    assert_eq!(ASN1_OCTET_STRING, 0x04);
    assert_eq!(ASN1_NULL, 0x05);
    assert_eq!(ASN1_OBJECT_ID, 0x06);
    assert_eq!(ASN1_UTF8_STRING, 0x0c);
    assert_eq!(ASN1_SEQUENCE, 0x10);
    assert_eq!(ASN1_SET, 0x11);
    assert_eq!(ASN1_PRINTABLE_STRING, 0x13);
    assert_eq!(ASN1_IA5_STRING, 0x16);
    assert_eq!(ASN1_UTC_TIME, 0x17);
    assert_eq!(ASN1_GENERALIZED_TIME, 0x18);
    assert_eq!(ASN1_CONSTR_SEQUENCE, 0x30);
    assert_eq!(ASN1_CONSTR_SET, 0x31);
    assert_eq!(DR_SUCCESS, 0);
    assert_eq!(DR_DECODE_ERROR, 3);
    assert_eq!(DR_BUF_OVERFLOW, 7);
}

#[test]
fn test_trust_cache_v1_header_validation_and_bounds() {
    let uuid = [0x11u8; 16];
    let empty_tc = build_trust_cache_v1(uuid, &[]);
    assert_eq!(empty_tc.len(), TC_MODULE1_HEADER_LEN);
    assert_eq!(parse_trust_cache_v1_header(&empty_tc), Some((uuid, 0)));

    // Too short
    assert_eq!(parse_trust_cache_v1_header(&empty_tc[..23]), None);

    // Wrong version (0 or 2)
    let mut wrong_ver = empty_tc.clone();
    wrong_ver[0..4].copy_from_slice(&TC_VERSION_0.to_le_bytes());
    assert_eq!(parse_trust_cache_v1_header(&wrong_ver), None);
    wrong_ver[0..4].copy_from_slice(&TC_VERSION_2.to_le_bytes());
    assert_eq!(parse_trust_cache_v1_header(&wrong_ver), None);

    // Overflowing entry count
    let mut overflow = empty_tc.clone();
    overflow[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(parse_trust_cache_v1_header(&overflow), None);

    // Declared 1 entry but missing entry bytes
    let mut truncated = empty_tc;
    truncated[20..24].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(parse_trust_cache_v1_header(&truncated), None);
}

#[test]
fn test_trust_cache_v1_sorted_cdhash_lookup() {
    let uuid = [0x42u8; 16];
    let h1 = [0x01u8; CS_CDHASH_LEN];
    let h2 = [0x22u8; CS_CDHASH_LEN];
    let h3 = [0x7fu8; CS_CDHASH_LEN];
    let missing = [0x50u8; CS_CDHASH_LEN];

    let entries = [
        (h1, CS_HASHTYPE_SHA256, 0x00),
        (h2, CS_HASHTYPE_SHA256_TRUNCATED, CS_TRUST_CACHE_AMFID),
        (h3, CS_HASHTYPE_SHA384, CS_TRUST_CACHE_AMFID),
    ];
    let tc = build_trust_cache_v1(uuid, &entries);
    assert_eq!(parse_trust_cache_v1_header(&tc), Some((uuid, 3)));
    assert_eq!(
        lookup_trust_cache_v1_cdhash(&tc, &h1),
        Some((CS_HASHTYPE_SHA256, 0x00))
    );
    assert_eq!(
        lookup_trust_cache_v1_cdhash(&tc, &h2),
        Some((CS_HASHTYPE_SHA256_TRUNCATED, CS_TRUST_CACHE_AMFID))
    );
    assert_eq!(
        lookup_trust_cache_v1_cdhash(&tc, &h3),
        Some((CS_HASHTYPE_SHA384, CS_TRUST_CACHE_AMFID))
    );
    assert_eq!(lookup_trust_cache_v1_cdhash(&tc, &missing), None);

    // Verify lookup result bitfield encoding constants
    let packed = ((CS_HASHTYPE_SHA256 as u32) << TC_LOOKUP_HASH_TYPE_SHIFT)
        | ((CS_TRUST_CACHE_AMFID as u32) << TC_LOOKUP_FLAGS_SHIFT)
        | TC_LOOKUP_FOUND;
    assert_eq!((packed & TC_LOOKUP_HASH_TYPE_MASK) >> TC_LOOKUP_HASH_TYPE_SHIFT, 2);
    assert_eq!((packed & TC_LOOKUP_FLAGS_MASK) >> TC_LOOKUP_FLAGS_SHIFT, 1);
    assert_eq!(packed & TC_LOOKUP_RESULT_MASK, TC_LOOKUP_FOUND);
}

#[test]
fn test_core_entitlements_and_img4_constants() {
    assert_eq!(CSMAGIC_EMBEDDED_ENTITLEMENTS, 0xfade_7171);
    assert_eq!(CSMAGIC_EMBEDDED_DER_ENTITLEMENTS, 0xfade_7172);
    assert_eq!(CSMAGIC_EMBEDDED_LAUNCH_CONSTRAINT, 0xfade_8181);
    assert_eq!(CSSLOT_DER_ENTITLEMENTS, 7);

    assert_eq!(CE_VERSION_INVALID, 0);
    assert_eq!(CE_VERSION_ZERO, 1);
    assert_eq!(CE_VERSION_ONE, 2);
    assert_eq!(CE_TYPE_DICTIONARY, 1);
    assert_eq!(CE_TYPE_BOOL, 5);
    assert_eq!(CE_ERR_NO_ERROR, 0);
    assert_eq!(CE_ERR_ALLOCATION_FAILED, 3);
    assert_eq!(CE_ERR_MALFORMED_ENTITLEMENTS, 4);
    assert_eq!(CE_ERR_QUERY_CANNOT_BE_SATISFIED, 5);
    assert_eq!(CE_OP_SELECT_KEY, 1);
    assert_eq!(CE_OP_MATCH_BOOL, 5);
    assert_eq!(CE_OP_DYNAMIC, 1i64 << 62);

    assert_eq!(IMG4_API_VERSION, 2022_1202);
    assert_eq!(IMG4_DGST_MAX_LEN, 48);
    assert_eq!(IMG4_NONCE_MAX_LENGTH, 48);
    assert_eq!(IMAGE4_DIGEST_MAX_LEN, 64);
    assert_eq!(IMAGE4_NONCE_MAX_LEN, 16);
    assert_eq!(IMAGE4_TRUST_STRUCT_VERSION, 1);

    assert_eq!(IMG4_TAG_IMG4.to_be_bytes(), *b"IMG4");
    assert_eq!(IMG4_TAG_IM4P.to_be_bytes(), *b"IM4P");
    assert_eq!(IMG4_TAG_IM4M.to_be_bytes(), *b"IM4M");
    assert_eq!(IMG4_TAG_IM4R.to_be_bytes(), *b"IM4R");
    assert_eq!(IMG4_TAG_MANB.to_be_bytes(), *b"MANB");
    assert_eq!(IMG4_TAG_MANP.to_be_bytes(), *b"MANP");
    assert_eq!(IMG4_TAG_BNCN.to_be_bytes(), *b"BNCN");
}

#[test]
fn test_regression_cs_blobs_digest_and_cdhash_with_trustcache() {
    let payload = b"rxnu-wave24-codedirectory-payload";
    let expected = sha256(payload);
    let mut out = [0u8; 32];
    assert_eq!(compute_cs_digest(CS_HASHTYPE_SHA256, payload, &mut out), Some(32));
    assert_eq!(out, expected);
    assert_eq!(cs_hashtype_digest_len(CS_HASHTYPE_SHA256), Some(32));

    let cdhash = compute_cs_cdhash(CS_HASHTYPE_SHA256, payload).expect("cdhash");
    assert_eq!(&cdhash[..], &expected[..CS_CDHASH_LEN]);

    let tc = build_trust_cache_v1([0xaa; 16], &[(cdhash, CS_HASHTYPE_SHA256, CS_TRUST_CACHE_AMFID)]);
    assert_eq!(
        lookup_trust_cache_v1_cdhash(&tc, &cdhash),
        Some((CS_HASHTYPE_SHA256, CS_TRUST_CACHE_AMFID))
    );
}
