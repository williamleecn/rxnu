#![forbid(unsafe_code)]

//! Wave 35 Track 6 (Phase 234): Apple `LC_CODE_SIGNATURE` `CS_SuperBlob` /
//! `CS_CodeDirectory` / DER Entitlements & FIPS 180-4 SHA-256 tests.

use rxnu_rkext_loader::codesig_superblob_der_darwin25::*;

#[test]
fn sha256_matches_fips_180_4_abc_vector() {
    let digest = sha256(b"abc");
    let expected: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    assert_eq!(digest, expected);
}

#[test]
fn adhoc_superblob_roundtrips_with_der_entitlements_and_verifies_pages() {
    let code = vec![0x90u8; 8192 + 123]; // 3 pages (4096B each)
    let der = b"\x30\x05\x0c\x03ent";
    let sb_bytes = build_adhoc_codesig_superblob("com.apple.rxnu.test", &code, Some(der), 0x1);

    let sb = CsSuperBlobView::parse(&sb_bytes).unwrap();
    assert_eq!(sb.magic, CSMAGIC_EMBEDDED_SIGNATURE);
    assert_eq!(sb.count, 2);
    assert_eq!(sb.der_entitlements_payload(), Some(der.as_slice()));

    let cd = sb.code_directory().unwrap();
    assert_eq!(cd.version, CS_SUPPORTSRUNTIME);
    assert_eq!(cd.flags, CS_ADHOC);
    assert_eq!(cd.ident(), Some("com.apple.rxnu.test"));
    assert_eq!(cd.n_code_slots, 3);
    assert_eq!(cd.code_limit, code.len() as u32);
    assert_eq!(cd.code_limit_64, code.len() as u64);
    assert_eq!(cd.exec_seg_flags, 0x1);
    assert_eq!(cd.hash_type, CS_HASHTYPE_SHA256);
    assert_eq!(cd.hash_size, CS_SHA256_LEN as u8);
    assert_eq!(cd.cdhash_sha256().len(), CS_CDHASH_LEN);

    assert!(cd.verify_code_pages(&code).is_ok());
}

#[test]
fn verify_code_pages_detects_single_byte_tampering() {
    let mut code = vec![0xCCu8; 5000];
    let sb_bytes = build_adhoc_codesig_superblob("org.rxnu.tamper", &code, None, 0);
    let sb = CsSuperBlobView::parse(&sb_bytes).unwrap();
    let cd = sb.code_directory().unwrap();
    assert!(cd.verify_code_pages(&code).is_ok());

    code[4096] ^= 0x01;
    assert_eq!(cd.verify_code_pages(&code), Err(CodeSigError::CodeSlotMismatch));
}

#[test]
fn superblob_parser_rejects_bad_magic_and_truncated_input() {
    assert_eq!(CsSuperBlobView::parse(&[0u8; 4]), Err(CodeSigError::BufferTooShort));
    let mut bad = build_adhoc_codesig_superblob("x", b"code", None, 0);
    bad[0] ^= 0xFF;
    assert_eq!(CsSuperBlobView::parse(&bad), Err(CodeSigError::InvalidMagic));
}

#[test]
fn cs_blobs_constants_match_darwin25_header() {
    assert_eq!(CSMAGIC_REQUIREMENT, 0xFADE_0C00);
    assert_eq!(CSMAGIC_REQUIREMENTS, 0xFADE_0C01);
    assert_eq!(CSMAGIC_CODEDIRECTORY, 0xFADE_0C02);
    assert_eq!(CSMAGIC_EMBEDDED_SIGNATURE, 0xFADE_0CC0);
    assert_eq!(CSMAGIC_DETACHED_SIGNATURE, 0xFADE_0CC1);
    assert_eq!(CSMAGIC_BLOBWRAPPER, 0xFADE_0B01);
    assert_eq!(CSMAGIC_EMBEDDED_ENTITLEMENTS, 0xFADE_7171);
    assert_eq!(CSMAGIC_EMBEDDED_DER_ENTITLEMENTS, 0xFADE_7172);
    assert_eq!(CSSLOT_CODEDIRECTORY, 0);
    assert_eq!(CSSLOT_DER_ENTITLEMENTS, 7);
    assert_eq!(CSSLOT_ALTERNATE_CODEDIRECTORIES, 0x1000);
    assert_eq!(CSSLOT_SIGNATURESLOT, 0x1_0000);
    assert_eq!(CS_HASHTYPE_SHA1, 1);
    assert_eq!(CS_HASHTYPE_SHA256, 2);
    assert_eq!(CS_HASHTYPE_SHA256_TRUNCATED, 3);
    assert_eq!(CS_HASHTYPE_SHA384, 4);
}
