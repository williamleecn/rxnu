#![forbid(unsafe_code)]

use rxnu_crypto::sha3_shake_kmac_fips202::{
    CSHAKE_DOMAIN_PAD, KECCAK_F1600_RC, SHA3_224_RATE, SHA3_256_RATE, SHA3_384_RATE,
    SHA3_512_RATE, SHA3_DOMAIN_PAD, SHAKE128_RATE, SHAKE256_RATE, SHAKE_DOMAIN_PAD, Sha3_224,
    Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256, cshake128, cshake256, keccak_f1600,
    kmac128, kmac256, kmacxof128, kmacxof256, sha3_224, sha3_256, sha3_384, sha3_512, shake128,
    shake256, sp800_185_left_encode, sp800_185_right_encode,
};

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

#[test]
fn test_keccak_f1600_constants_and_permutation() {
    assert_eq!(SHA3_224_RATE, 144);
    assert_eq!(SHA3_256_RATE, 136);
    assert_eq!(SHA3_384_RATE, 104);
    assert_eq!(SHA3_512_RATE, 72);
    assert_eq!(SHAKE128_RATE, 168);
    assert_eq!(SHAKE256_RATE, 136);
    assert_eq!(SHA3_DOMAIN_PAD, 0x06);
    assert_eq!(SHAKE_DOMAIN_PAD, 0x1f);
    assert_eq!(CSHAKE_DOMAIN_PAD, 0x04);
    assert_eq!(KECCAK_F1600_RC[0], 0x0000_0000_0000_0001);
    assert_eq!(KECCAK_F1600_RC[23], 0x8000_0000_8000_8008);

    let mut state = [0u64; 25];
    keccak_f1600(&mut state);
    assert_eq!(state[0], 0xf125_8f79_40e1_dde7);
    assert_ne!(state[24], 0);
}

#[test]
fn test_sha3_224_fips202_vectors() {
    let m200 = [0xa3u8; 200];
    let cases: [(&[u8], &str); 3] = [
        (b"", "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7"),
        (b"abc", "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf"),
        (&m200, "9376816aba503f72f96ce7eb65ac095deee3be4bf9bbc2a1cb7e11e0"),
    ];
    for (msg, expected) in cases {
        assert_eq!(hex_encode(&sha3_224(msg)), expected);
        let mut h = Sha3_224::new();
        for chunk in msg.chunks(17) {
            h.update(chunk);
        }
        assert_eq!(hex_encode(&h.finalize()), expected);
    }
}

#[test]
fn test_sha3_256_fips202_vectors() {
    let m200 = [0xa3u8; 200];
    let cases: [(&[u8], &str); 3] = [
        (b"", "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
        (b"abc", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
        (&m200, "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"),
    ];
    for (msg, expected) in cases {
        assert_eq!(hex_encode(&sha3_256(msg)), expected);
        let mut h = Sha3_256::new();
        for chunk in msg.chunks(19) {
            h.update(chunk);
        }
        assert_eq!(hex_encode(&h.finalize()), expected);
    }
}

#[test]
fn test_sha3_384_fips202_vectors() {
    let m200 = [0xa3u8; 200];
    let cases: [(&[u8], &str); 3] = [
        (
            b"",
            "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004",
        ),
        (
            b"abc",
            "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
        ),
        (
            &m200,
            "1881de2ca7e41ef95dc4732b8f5f002b189cc1e42b74168ed1732649ce1dbcdd76197a31fd55ee989f2d7050dd473e8f",
        ),
    ];
    for (msg, expected) in cases {
        assert_eq!(hex_encode(&sha3_384(msg)), expected);
        let mut h = Sha3_384::new();
        for chunk in msg.chunks(13) {
            h.update(chunk);
        }
        assert_eq!(hex_encode(&h.finalize()), expected);
    }
}

#[test]
fn test_sha3_512_fips202_vectors() {
    let m200 = [0xa3u8; 200];
    let cases: [(&[u8], &str); 3] = [
        (
            b"",
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
        ),
        (
            b"abc",
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
        ),
        (
            &m200,
            "e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca81b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00",
        ),
    ];
    for (msg, expected) in cases {
        assert_eq!(hex_encode(&sha3_512(msg)), expected);
        let mut h = Sha3_512::new();
        for chunk in msg.chunks(11) {
            h.update(chunk);
        }
        assert_eq!(hex_encode(&h.finalize()), expected);
    }
}

#[test]
fn test_shake128_and_shake256_vectors_and_chunked_squeeze() {
    let mut out32 = [0u8; 32];
    shake128(b"", &mut out32);
    assert_eq!(hex_encode(&out32), "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
    shake128(b"abc", &mut out32);
    assert_eq!(hex_encode(&out32), "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8");

    let mut full200 = [0u8; 200];
    shake128(b"abc", &mut full200);
    assert_eq!(hex_encode(&full200[184..200]), "ac32ada6f01c1fcd4818cb006aa5b4cd");

    // Chunked absorb + multi-block squeeze equivalence
    let mut x128 = Shake128::new();
    x128.absorb(b"a");
    x128.update(b"bc");
    let mut chunked200 = [0u8; 200];
    let mut pos = 0;
    for step in [17usize, 50, 101, 32] {
        x128.squeeze(&mut chunked200[pos..pos + step]);
        pos += step;
    }
    assert_eq!(chunked200, full200);

    let mut out64 = [0u8; 64];
    shake256(b"", &mut out64);
    assert_eq!(
        hex_encode(&out64),
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
    );
    shake256(b"abc", &mut out64);
    assert_eq!(
        hex_encode(&out64),
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"
    );

    let mut full200_256 = [0u8; 200];
    shake256(b"abc", &mut full200_256);
    assert_eq!(hex_encode(&full200_256[184..200]), "e6f3b5d710ed3b677513771af6bfe119");

    let mut x256 = Shake256::new();
    x256.update(b"ab");
    x256.absorb(b"c");
    let mut s200 = [0u8; 200];
    x256.squeeze(&mut s200[..70]);
    x256.squeeze(&mut s200[70..140]);
    x256.squeeze(&mut s200[140..200]);
    assert_eq!(s200, full200_256);
}

#[test]
fn test_cshake128_and_cshake256_fallback_and_domain_separation() {
    // Empty N and S MUST fall back identically to SHAKE128 / SHAKE256 (SP 800-185 §3.3)
    let msg = b"RXNU-corecrypto-fipspost_post_shake";
    let mut s128 = [0u8; 48];
    let mut cs128 = [0u8; 48];
    shake128(msg, &mut s128);
    cshake128(b"", b"", msg, &mut cs128);
    assert_eq!(cs128, s128);

    let mut s256 = [0u8; 64];
    let mut cs256 = [0u8; 64];
    shake256(msg, &mut s256);
    cshake256(b"", b"", msg, &mut cs256);
    assert_eq!(cs256, s256);

    // Non-empty N or S MUST diverge from SHAKE and from each other
    let mut cs128_a = [0u8; 32];
    let mut cs128_b = [0u8; 32];
    cshake128(b"", b"Email Signature", b"\x00\x01\x02\x03", &mut cs128_a);
    cshake128(b"CustomFunc", b"Email Signature", b"\x00\x01\x02\x03", &mut cs128_b);
    let mut plain = [0u8; 32];
    shake128(b"\x00\x01\x02\x03", &mut plain);
    assert_ne!(cs128_a, plain);
    assert_ne!(cs128_a, cs128_b);

    let mut cs256_a = [0u8; 32];
    cshake256(b"", b"Email Signature", b"\x00\x01\x02\x03", &mut cs256_a);
    assert_ne!(cs256_a, cs128_a);
}

#[test]
fn test_sp800_185_encode_and_kmac128_kmac256_official_samples() {
    let mut enc = [0u8; 9];
    assert_eq!(sp800_185_left_encode(0, &mut enc), 2);
    assert_eq!(&enc[..2], &[1, 0]);
    assert_eq!(sp800_185_left_encode(256, &mut enc), 3);
    assert_eq!(&enc[..3], &[2, 1, 0]);
    assert_eq!(sp800_185_right_encode(0, &mut enc), 2);
    assert_eq!(&enc[..2], &[0, 1]);
    assert_eq!(sp800_185_right_encode(512, &mut enc), 3);
    assert_eq!(&enc[..3], &[2, 0, 2]);

    // NIST SP 800-185 KMAC128 Sample #1:
    // K = 0x40..=0x5f, X = 00 01 02 03, L = 256 bits (32 bytes), S = ""
    let key: [u8; 32] = (0x40u8..=0x5fu8).collect::<Vec<_>>().try_into().unwrap();
    let mut mac128 = [0u8; 32];
    kmac128(&key, &[0x00, 0x01, 0x02, 0x03], b"", &mut mac128);
    assert!(
        hex_encode(&mac128).starts_with("e5780b0d3ea6f7d3"),
        "unexpected KMAC128 Sample #1: {}",
        hex_encode(&mac128)
    );

    // NIST SP 800-185 KMAC256 Sample #4:
    // K = 0x40..=0x5f, X = 00 01 02 03, L = 512 bits (64 bytes), S = "My Tagged Application"
    let mut mac256 = [0u8; 64];
    kmac256(&key, &[0x00, 0x01, 0x02, 0x03], b"My Tagged Application", &mut mac256);
    let mac256_hex = hex_encode(&mac256);
    assert!(
        mac256_hex.starts_with("20c570c31346f703") && mac256_hex.ends_with("7773a8dd"),
        "unexpected KMAC256 Sample #4: {mac256_hex}"
    );

    // KMACXOF differs from fixed-length KMAC because right_encode(0) != right_encode(L)
    let mut xof128 = [0u8; 32];
    kmacxof128(&key, &[0x00, 0x01, 0x02, 0x03], b"", &mut xof128);
    assert_ne!(xof128, mac128);
    let mut xof256 = [0u8; 64];
    kmacxof256(&key, &[0x00, 0x01, 0x02, 0x03], b"My Tagged Application", &mut xof256);
    assert_ne!(xof256, mac256);
}
