//! Wave 22 Track 2 (Phase 127) integration tests:
//! Darwin 25 `osfmk/kern/cs_blobs.h` hash/cipher constants, constant-time
//! comparison, and unified `compute_cs_digest` / `compute_cs_cdhash` parity.

use rxnu_crypto::{
    compute_cs_cdhash, compute_cs_digest, cs_hashtype_digest_len, ct_eq_slice,
    AES128_XTS_KEY_LEN, AES256_XTS_KEY_LEN, AES_BLOCK_LEN, CHACHA20_KEY_LEN, CHACHA20_NONCE_LEN,
    CS_CDHASH_LEN, CS_HASHTYPE_NO_HASH, CS_HASHTYPE_SHA1, CS_HASHTYPE_SHA256,
    CS_HASHTYPE_SHA256_TRUNCATED, CS_HASHTYPE_SHA384, CS_HASHTYPE_SHA512, CS_HASH_MAX_SIZE,
    CS_SHA1_LEN, CS_SHA256_LEN, CS_SHA256_TRUNCATED_LEN, CS_SUPPORTSEXECSEG,
    CS_SUPPORTSCODELIMIT64, CS_SUPPORTSLINKAGE, CS_SUPPORTSRUNTIME, CS_SUPPORTSSCATTER,
    CS_SUPPORTSTEAMID, ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, POLY1305_TAG_LEN,
    SHA256_BLOCK_LEN, SHA256_DIGEST_LEN, SHA384_BLOCK_LEN, SHA384_DIGEST_LEN, SHA512_BLOCK_LEN,
    SHA512_DIGEST_LEN, X25519_KEY_LEN,
};

const FIPS_SHA256_ABC: [u8; 32] = [
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
    0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
    0x15, 0xad,
];

const FIPS_SHA384_ABC: [u8; 48] = [
    0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50,
    0x07, 0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff,
    0x5b, 0xed, 0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34,
    0xc8, 0x25, 0xa7,
];

const FIPS_SHA512_ABC: [u8; 64] = [
    0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41,
    0x31, 0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55,
    0xd3, 0x9a, 0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba, 0x3c, 0x23, 0xa3,
    0xfe, 0xeb, 0xbd, 0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f,
    0xa5, 0x4c, 0xa4, 0x9f,
];

#[test]
fn cs_blobs_constants_match_xnu_12377() {
    assert_eq!(CS_HASHTYPE_NO_HASH, 0);
    assert_eq!(CS_HASHTYPE_SHA1, 1);
    assert_eq!(CS_HASHTYPE_SHA256, 2);
    assert_eq!(CS_HASHTYPE_SHA256_TRUNCATED, 3);
    assert_eq!(CS_HASHTYPE_SHA384, 4);
    assert_eq!(CS_HASHTYPE_SHA512, 5);

    assert_eq!(CS_SHA1_LEN, 20);
    assert_eq!(CS_SHA256_LEN, 32);
    assert_eq!(CS_SHA256_TRUNCATED_LEN, 20);
    assert_eq!(CS_CDHASH_LEN, 20);
    assert_eq!(CS_HASH_MAX_SIZE, 48);

    assert_eq!(CS_SUPPORTSSCATTER, 0x20100);
    assert_eq!(CS_SUPPORTSTEAMID, 0x20200);
    assert_eq!(CS_SUPPORTSCODELIMIT64, 0x20300);
    assert_eq!(CS_SUPPORTSEXECSEG, 0x20400);
    assert_eq!(CS_SUPPORTSRUNTIME, 0x20500);
    assert_eq!(CS_SUPPORTSLINKAGE, 0x20600);

    assert_eq!(SHA256_DIGEST_LEN, 32);
    assert_eq!(SHA256_BLOCK_LEN, 64);
    assert_eq!(SHA384_DIGEST_LEN, 48);
    assert_eq!(SHA384_BLOCK_LEN, 128);
    assert_eq!(SHA512_DIGEST_LEN, 64);
    assert_eq!(SHA512_BLOCK_LEN, 128);

    assert_eq!(AES_BLOCK_LEN, 16);
    assert_eq!(AES128_XTS_KEY_LEN, 32);
    assert_eq!(AES256_XTS_KEY_LEN, 64);

    assert_eq!(CHACHA20_KEY_LEN, 32);
    assert_eq!(CHACHA20_NONCE_LEN, 12);
    assert_eq!(POLY1305_TAG_LEN, 16);

    assert_eq!(X25519_KEY_LEN, 32);
    assert_eq!(ED25519_PUBLIC_KEY_LEN, 32);
    assert_eq!(ED25519_SIGNATURE_LEN, 64);
}

#[test]
fn cs_hashtype_digest_len_table() {
    assert_eq!(cs_hashtype_digest_len(CS_HASHTYPE_NO_HASH), None);
    assert_eq!(cs_hashtype_digest_len(CS_HASHTYPE_SHA1), Some(20));
    assert_eq!(cs_hashtype_digest_len(CS_HASHTYPE_SHA256), Some(32));
    assert_eq!(
        cs_hashtype_digest_len(CS_HASHTYPE_SHA256_TRUNCATED),
        Some(20)
    );
    assert_eq!(cs_hashtype_digest_len(CS_HASHTYPE_SHA384), Some(48));
    assert_eq!(cs_hashtype_digest_len(CS_HASHTYPE_SHA512), Some(64));
    assert_eq!(cs_hashtype_digest_len(6), None);
    assert_eq!(cs_hashtype_digest_len(u8::MAX), None);
}

#[test]
fn ct_eq_slice_matches_and_mismatches() {
    assert!(ct_eq_slice(b"", b""));
    assert!(ct_eq_slice(b"darwin-25-cs", b"darwin-25-cs"));
    assert!(!ct_eq_slice(b"darwin-25-cs", b"darwin-25-ct"));
    assert!(!ct_eq_slice(b"darwin-25-cs", b"earwin-25-cs"));
    assert!(!ct_eq_slice(b"darwin-25-cs", b"darwin-25-c"));
    assert!(!ct_eq_slice(b"abc", b"abcd"));

    let a = [0xAAu8; 32];
    let mut b = a;
    assert!(ct_eq_slice(&a, &b));
    b[15] ^= 0x01;
    assert!(!ct_eq_slice(&a, &b));
}

#[test]
fn compute_cs_digest_sha256_and_truncated_fips_180_4_abc() {
    let mut out = [0u8; 64];
    let len = compute_cs_digest(CS_HASHTYPE_SHA256, b"abc", &mut out).expect("sha256 digest");
    assert_eq!(len, CS_SHA256_LEN);
    assert!(ct_eq_slice(&out[..len], &FIPS_SHA256_ABC));

    let mut trunc = [0u8; 20];
    let tlen = compute_cs_digest(CS_HASHTYPE_SHA256_TRUNCATED, b"abc", &mut trunc)
        .expect("sha256 truncated digest");
    assert_eq!(tlen, CS_SHA256_TRUNCATED_LEN);
    assert!(ct_eq_slice(&trunc[..tlen], &FIPS_SHA256_ABC[..20]));
}

#[test]
fn compute_cs_digest_sha384_fips_180_4_abc() {
    let mut out = [0u8; 48];
    let len = compute_cs_digest(CS_HASHTYPE_SHA384, b"abc", &mut out).expect("sha384 digest");
    assert_eq!(len, SHA384_DIGEST_LEN);
    assert!(ct_eq_slice(&out[..len], &FIPS_SHA384_ABC));
}

#[test]
fn compute_cs_digest_sha512_fips_180_4_abc() {
    let mut out = [0u8; 64];
    let len = compute_cs_digest(CS_HASHTYPE_SHA512, b"abc", &mut out).expect("sha512 digest");
    assert_eq!(len, SHA512_DIGEST_LEN);
    assert!(ct_eq_slice(&out[..len], &FIPS_SHA512_ABC));
}

#[test]
fn compute_cs_digest_rejects_short_buffer_and_unsupported_types() {
    let mut buf31 = [0u8; 31];
    assert_eq!(
        compute_cs_digest(CS_HASHTYPE_SHA256, b"abc", &mut buf31),
        None
    );
    let mut buf19 = [0u8; 19];
    assert_eq!(
        compute_cs_digest(CS_HASHTYPE_SHA256_TRUNCATED, b"abc", &mut buf19),
        None
    );
    let mut buf47 = [0u8; 47];
    assert_eq!(
        compute_cs_digest(CS_HASHTYPE_SHA384, b"abc", &mut buf47),
        None
    );
    let mut buf63 = [0u8; 63];
    assert_eq!(
        compute_cs_digest(CS_HASHTYPE_SHA512, b"abc", &mut buf63),
        None
    );

    let mut buf64 = [0u8; 64];
    assert_eq!(
        compute_cs_digest(CS_HASHTYPE_NO_HASH, b"abc", &mut buf64),
        None
    );
    assert_eq!(
        compute_cs_digest(CS_HASHTYPE_SHA1, b"abc", &mut buf64),
        None
    );
    assert_eq!(compute_cs_digest(99, b"abc", &mut buf64), None);
}

#[test]
fn compute_cs_cdhash_truncates_to_20_bytes() {
    let blob = b"abc";
    assert_eq!(
        compute_cs_cdhash(CS_HASHTYPE_SHA256, blob).unwrap(),
        FIPS_SHA256_ABC[..CS_CDHASH_LEN]
    );
    assert_eq!(
        compute_cs_cdhash(CS_HASHTYPE_SHA256_TRUNCATED, blob).unwrap(),
        FIPS_SHA256_ABC[..CS_CDHASH_LEN]
    );
    assert_eq!(
        compute_cs_cdhash(CS_HASHTYPE_SHA384, blob).unwrap(),
        FIPS_SHA384_ABC[..CS_CDHASH_LEN]
    );
    assert_eq!(
        compute_cs_cdhash(CS_HASHTYPE_SHA512, blob).unwrap(),
        FIPS_SHA512_ABC[..CS_CDHASH_LEN]
    );

    assert_eq!(compute_cs_cdhash(CS_HASHTYPE_NO_HASH, blob), None);
    assert_eq!(compute_cs_cdhash(CS_HASHTYPE_SHA1, blob), None);
    assert_eq!(compute_cs_cdhash(42, blob), None);
}
