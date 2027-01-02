#![forbid(unsafe_code)]

use rxnu_crypto::{
    compute_cs_cdhash, compute_cs_digest, hmac_sha1, pbkdf2_hmac_sha1, sha1, Sha1, Uuid128,
    CS_HASHTYPE_SHA1, UUID_NAMESPACE_DNS, UUID_NAMESPACE_OID, UUID_NAMESPACE_URL,
    UUID_NAMESPACE_X500,
};

fn hex_to_bytes<const N: usize>(hex: &str) -> [u8; N] {
    let bytes = hex.as_bytes();
    assert_eq!(bytes.len(), N * 2);
    let mut out = [0u8; N];
    let nibble = |b: u8| match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex digit"),
    };
    for i in 0..N {
        out[i] = (nibble(bytes[2 * i]) << 4) | nibble(bytes[2 * i + 1]);
    }
    out
}

#[test]
fn sha1_fips_180_4_vectors_and_streaming() {
    assert_eq!(
        sha1(b""),
        hex_to_bytes::<20>("da39a3ee5e6b4b0d3255bfef95601890afd80709")
    );
    assert_eq!(
        sha1(b"abc"),
        hex_to_bytes::<20>("a9993e364706816aba3e25717850c26c9cd0d89d")
    );
    assert_eq!(
        sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        hex_to_bytes::<20>("84983e441c3bd26ebaae4aa1f95129e5e54670f1")
    );

    let msg_112 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    let expected_112 = hex_to_bytes::<20>("a49b2446a02c645bf419f995b67091253a04a259");
    assert_eq!(Sha1::digest(msg_112), expected_112);

    // Chunked streaming across 64-byte block boundary
    let mut h = Sha1::new();
    h.update(&msg_112[..13]);
    h.update(&msg_112[13..64]);
    h.update(&msg_112[64..65]);
    h.update(&msg_112[65..]);
    assert_eq!(h.finalize(), expected_112);

    // Darwin 25 CodeSign must continue rejecting CS_HASHTYPE_SHA1
    let mut out = [0u8; 64];
    assert_eq!(compute_cs_digest(CS_HASHTYPE_SHA1, b"abc", &mut out), None);
    assert_eq!(compute_cs_cdhash(CS_HASHTYPE_SHA1, b"abc"), None);
}

#[test]
fn hmac_sha1_rfc2202_vectors() {
    // Test Case 1
    assert_eq!(
        hmac_sha1(&[0x0b; 20], b"Hi There"),
        hex_to_bytes::<20>("b617318655057264e28bc0b6fb378c8ef146be00")
    );
    // Test Case 2
    assert_eq!(
        hmac_sha1(b"Jefe", b"what do ya want for nothing?"),
        hex_to_bytes::<20>("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79")
    );
    // Test Case 3
    assert_eq!(
        hmac_sha1(&[0xaa; 20], &[0xdd; 50]),
        hex_to_bytes::<20>("125d7342b9ac11cd91a39af48aa17b4f63f175d3")
    );
    // Test Case 6 (key > 64 bytes)
    assert_eq!(
        hmac_sha1(
            &[0xaa; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        ),
        hex_to_bytes::<20>("aa4ae5e15272d00e95705637ce8a3b55ed402112")
    );
    // Test Case 7 (key > 64 bytes and data > 64 bytes)
    assert_eq!(
        hmac_sha1(
            &[0xaa; 80],
            b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data"
        ),
        hex_to_bytes::<20>("e8e99d0f45237d786d6bbaa7965c7808bbff1a91")
    );
}

#[test]
fn pbkdf2_hmac_sha1_rfc6070_vectors() {
    let mut dk20 = [0u8; 20];
    assert!(!pbkdf2_hmac_sha1(b"password", b"salt", 0, &mut dk20));

    assert!(pbkdf2_hmac_sha1(b"password", b"salt", 1, &mut dk20));
    assert_eq!(
        dk20,
        hex_to_bytes::<20>("0c60c80f961f0e71f3a9b524af6012062fe037a6")
    );

    assert!(pbkdf2_hmac_sha1(b"password", b"salt", 2, &mut dk20));
    assert_eq!(
        dk20,
        hex_to_bytes::<20>("ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957")
    );

    assert!(pbkdf2_hmac_sha1(b"password", b"salt", 4096, &mut dk20));
    assert_eq!(
        dk20,
        hex_to_bytes::<20>("4b007901b765489abead49d926f721d065a429c1")
    );

    let mut dk25 = [0u8; 25];
    assert!(pbkdf2_hmac_sha1(
        b"passwordPASSWORDpassword",
        b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
        4096,
        &mut dk25
    ));
    assert_eq!(
        dk25,
        hex_to_bytes::<25>("3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038")
    );

    assert!(pbkdf2_hmac_sha1(b"password", b"salt", 1, &mut dk25));
    assert_eq!(
        dk25,
        hex_to_bytes::<25>("0c60c80f961f0e71f3a9b524af6012062fe037a6e0f0eb94fe")
    );

    let mut empty = [];
    assert!(pbkdf2_hmac_sha1(b"password", b"salt", 1, &mut empty));
}

#[test]
fn uuid128_rfc9562_and_gpt_mixed_endian() {
    assert_eq!(
        &UUID_NAMESPACE_DNS.format_hyphenated_lower(),
        b"6ba7b810-9dad-11d1-80b4-00c04fd430c8"
    );
    assert_eq!(
        &UUID_NAMESPACE_URL.format_hyphenated_lower(),
        b"6ba7b811-9dad-11d1-80b4-00c04fd430c8"
    );
    assert_eq!(
        &UUID_NAMESPACE_OID.format_hyphenated_lower(),
        b"6ba7b812-9dad-11d1-80b4-00c04fd430c8"
    );
    assert_eq!(
        &UUID_NAMESPACE_X500.format_hyphenated_lower(),
        b"6ba7b814-9dad-11d1-80b4-00c04fd430c8"
    );
    assert_eq!(
        &Uuid128::NIL.format_hyphenated_lower(),
        b"00000000-0000-0000-0000-000000000000"
    );
    assert_eq!(
        &Uuid128::MAX.format_hyphenated_upper(),
        b"FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"
    );

    // UUIDv4 masking
    let v4 = Uuid128::v4_from_random_bytes([0xff; 16]);
    assert_eq!(v4.version(), 4);
    assert_eq!(v4.variant(), 2);

    // UUIDv5 official vector
    let v5 = Uuid128::v5_sha1(&UUID_NAMESPACE_DNS, b"www.example.com");
    assert_eq!(v5.version(), 5);
    assert_eq!(v5.variant(), 2);
    assert_eq!(
        &v5.format_hyphenated_lower(),
        b"2ed6657d-e927-568b-95e1-2665a8aea6a2"
    );
    assert_eq!(
        &v5.format_hyphenated_upper(),
        b"2ED6657D-E927-568B-95E1-2665A8AEA6A2"
    );

    // UUIDv7 ordering & fields
    let v7_a = Uuid128::v7_from_unix_ms(1_700_000_000_000, [0xaa; 10]);
    let v7_b = Uuid128::v7_from_unix_ms(1_700_000_000_001, [0x00; 10]);
    assert_eq!(v7_a.version(), 7);
    assert_eq!(v7_a.variant(), 2);
    assert_eq!(v7_b.version(), 7);
    assert_eq!(v7_b.variant(), 2);
    assert!(v7_a < v7_b);

    // Parse hyphenated (lower & upper) and raw 32-byte hex
    assert_eq!(
        Uuid128::parse_ascii(b"2ed6657d-e927-568b-95e1-2665a8aea6a2"),
        Some(v5)
    );
    assert_eq!(
        Uuid128::parse_ascii(b"2ED6657D-E927-568B-95E1-2665A8AEA6A2"),
        Some(v5)
    );
    assert_eq!(
        Uuid128::parse_ascii(b"2ed6657de927568b95e12665a8aea6a2"),
        Some(v5)
    );
    assert_eq!(Uuid128::parse_ascii(b"not-a-uuid"), None);
    assert_eq!(
        Uuid128::parse_ascii(b"2ed6657d_e927-568b-95e1-2665a8aea6a2"),
        None
    );

    // Apple APFS Container GPT mixed-endian GUID: 7C3457EF-0000-11AA-AA11-00306543ECAC
    let apfs = Uuid128::parse_ascii(b"7C3457EF-0000-11AA-AA11-00306543ECAC").unwrap();
    let gpt = apfs.to_gpt_mixed_endian();
    assert_eq!(
        gpt,
        hex_to_bytes::<16>("ef57347c0000aa11aa1100306543ecac")
    );
    assert_eq!(Uuid128::from_gpt_mixed_endian(gpt), apfs);
    assert_eq!(
        Uuid128::from_bytes(*apfs.as_bytes()),
        apfs
    );
}
