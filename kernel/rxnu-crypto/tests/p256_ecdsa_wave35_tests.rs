#![forbid(unsafe_code)]

use rxnu_crypto::{
    ecdsa_p256_sha256_verify, ecdsa_p256_verify_prehashed, p256_public_key_from_secret, sha256,
    EcdsaP256Signature, P256AffinePoint,
};

const RFC6979_SK: &str = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
const RFC6979_PUB65: &str = "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";
const RFC6979_PUB33: &str = "0360fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6";

const SAMPLE_R: &str = "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716";
const SAMPLE_S: &str = "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8";
const SAMPLE_DER: &str = "3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea8\
4eaf3716022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8";

const TEST_R: &str = "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367";
const TEST_S: &str = "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083";
const TEST_DER: &str = "3045022100f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0\
b7d383670220019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083";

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
fn rfc6979_a25_public_key_derivation_and_sec1_roundtrip() {
    let sk = hex_to_bytes::<32>(RFC6979_SK);
    let expected_pub65 = hex_to_bytes::<65>(RFC6979_PUB65);
    let expected_pub33 = hex_to_bytes::<33>(RFC6979_PUB33);

    let derived = p256_public_key_from_secret(&sk).unwrap();
    assert_eq!(derived, expected_pub65);

    let pt_uncomp = P256AffinePoint::from_sec1_bytes(&expected_pub65).unwrap();
    let pt_comp = P256AffinePoint::from_sec1_bytes(&expected_pub33).unwrap();
    assert_eq!(pt_uncomp, pt_comp);
    assert_eq!(pt_uncomp.to_sec1_compressed(), expected_pub33);
    assert_eq!(pt_comp.to_sec1_uncompressed(), expected_pub65);

    // Invalid secrets: 0 and >= n
    assert_eq!(p256_public_key_from_secret(&[0u8; 32]), None);
    let n_be = hex_to_bytes::<32>("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    assert_eq!(p256_public_key_from_secret(&n_be), None);
}

#[test]
fn rfc6979_a25_sample_verify_raw64_and_der() {
    let pub65 = hex_to_bytes::<65>(RFC6979_PUB65);
    let pub33 = hex_to_bytes::<33>(RFC6979_PUB33);
    let r = hex_to_bytes::<32>(SAMPLE_R);
    let s = hex_to_bytes::<32>(SAMPLE_S);
    let mut raw64 = [0u8; 64];
    raw64[..32].copy_from_slice(&r);
    raw64[32..].copy_from_slice(&s);
    let der = hex_to_bytes::<72>(SAMPLE_DER);

    assert!(ecdsa_p256_sha256_verify(&pub65, b"sample", &raw64));
    assert!(ecdsa_p256_sha256_verify(&pub33, b"sample", &raw64));
    assert!(ecdsa_p256_sha256_verify(&pub65, b"sample", &der));
    assert!(ecdsa_p256_sha256_verify(&pub33, b"sample", &der));

    let sig = EcdsaP256Signature::from_der(&der).unwrap();
    assert_eq!(sig, EcdsaP256Signature::from_raw64(&raw64).unwrap());
    let digest = sha256(b"sample");
    assert!(ecdsa_p256_verify_prehashed(&pub33, &digest, &sig));
}

#[test]
fn rfc6979_a25_test_verify_raw64_and_der() {
    let pub65 = hex_to_bytes::<65>(RFC6979_PUB65);
    let pub33 = hex_to_bytes::<33>(RFC6979_PUB33);
    let r = hex_to_bytes::<32>(TEST_R);
    let s = hex_to_bytes::<32>(TEST_S);
    let mut raw64 = [0u8; 64];
    raw64[..32].copy_from_slice(&r);
    raw64[32..].copy_from_slice(&s);
    let der = hex_to_bytes::<71>(TEST_DER);

    assert!(ecdsa_p256_sha256_verify(&pub65, b"test", &raw64));
    assert!(ecdsa_p256_sha256_verify(&pub33, b"test", &der));
}

#[test]
fn rejects_off_curve_and_invalid_sec1_points() {
    let mut off_curve = hex_to_bytes::<65>(RFC6979_PUB65);
    off_curve[64] ^= 0x01;
    assert_eq!(P256AffinePoint::from_sec1_bytes(&off_curve), None);

    // Wrong prefix byte
    let mut bad_prefix = hex_to_bytes::<65>(RFC6979_PUB65);
    bad_prefix[0] = 0x02;
    assert_eq!(P256AffinePoint::from_sec1_bytes(&bad_prefix), None);

    // Truncated / wrong length
    assert_eq!(P256AffinePoint::from_sec1_bytes(&[0x04; 32]), None);

    // x == p
    let mut x_eq_p = [0u8; 33];
    x_eq_p[0] = 0x02;
    x_eq_p[1..33].copy_from_slice(&hex_to_bytes::<32>(
        "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
    ));
    assert_eq!(P256AffinePoint::from_sec1_bytes(&x_eq_p), None);
}

#[test]
fn rejects_malformed_der_and_out_of_range_signatures() {
    let der = hex_to_bytes::<72>(SAMPLE_DER);

    // Trailing byte
    let mut trailing = [0u8; 73];
    trailing[..72].copy_from_slice(&der);
    assert_eq!(EcdsaP256Signature::from_der(&trailing), None);

    // Missing leading zero on negative-MSB integer r
    let mut neg_r = [0u8; 71];
    neg_r[0] = 0x30;
    neg_r[1] = 69;
    neg_r[2] = 0x02;
    neg_r[3] = 32;
    neg_r[4..36].copy_from_slice(&der[5..37]); // starts with 0xef (MSB set)
    neg_r[36..71].copy_from_slice(&der[37..72]);
    assert_eq!(EcdsaP256Signature::from_der(&neg_r), None);

    // Non-minimal leading zero on s in TEST_DER (0x01 does not have MSB set)
    let mut non_minimal = [0u8; 72];
    let test_der = hex_to_bytes::<71>(TEST_DER);
    non_minimal[..37].copy_from_slice(&test_der[..37]);
    non_minimal[1] += 1;
    non_minimal[37] = 0x02;
    non_minimal[38] = 33;
    non_minimal[39] = 0x00;
    non_minimal[40..72].copy_from_slice(&test_der[39..71]);
    assert_eq!(EcdsaP256Signature::from_der(&non_minimal), None);

    // r == 0 and s == n rejected in raw64
    let mut zero_r = [0u8; 64];
    zero_r[32..].copy_from_slice(&hex_to_bytes::<32>(SAMPLE_S));
    assert_eq!(EcdsaP256Signature::from_raw64(&zero_r), None);

    let mut s_eq_n = [0u8; 64];
    s_eq_n[..32].copy_from_slice(&hex_to_bytes::<32>(SAMPLE_R));
    s_eq_n[32..].copy_from_slice(&hex_to_bytes::<32>(
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    ));
    assert_eq!(EcdsaP256Signature::from_raw64(&s_eq_n), None);
}

#[test]
fn rejects_tampered_message_and_signature_bitflips() {
    let pub65 = hex_to_bytes::<65>(RFC6979_PUB65);
    let r = hex_to_bytes::<32>(SAMPLE_R);
    let s = hex_to_bytes::<32>(SAMPLE_S);
    let mut raw64 = [0u8; 64];
    raw64[..32].copy_from_slice(&r);
    raw64[32..].copy_from_slice(&s);

    assert!(!ecdsa_p256_sha256_verify(&pub65, b"samplf", &raw64));

    let mut bad_r = raw64;
    bad_r[0] ^= 0x01;
    assert!(!ecdsa_p256_sha256_verify(&pub65, b"sample", &bad_r));

    let mut bad_s = raw64;
    bad_s[63] ^= 0x01;
    assert!(!ecdsa_p256_sha256_verify(&pub65, b"sample", &bad_s));

    // Wrong public key (generator G)
    let g = P256AffinePoint::generator().to_sec1_uncompressed();
    assert!(!ecdsa_p256_sha256_verify(&g, b"sample", &raw64));
}
