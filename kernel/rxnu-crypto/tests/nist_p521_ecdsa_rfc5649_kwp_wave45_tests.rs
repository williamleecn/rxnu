#![forbid(unsafe_code)]

use rxnu_crypto::nist_p521_ecdsa_rfc5649_kwp::{
    aes128_kwp_unwrap_rfc5649, aes128_kwp_wrap_rfc5649, aes256_kwp_unwrap_rfc5649,
    aes256_kwp_wrap_rfc5649, ecdsa_p521_sha512_verify, p521_compress_pubkey, p521_decode_pubkey,
    p521_ecdh_shared_x, p521_public_key_from_private, AesKwpError,
};

fn decode_hex<const N: usize>(s: &str) -> [u8; N] {
    let b = s.as_bytes();
    assert_eq!(b.len(), N * 2);
    let mut out = [0u8; N];
    let hex_val = |c: u8| -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("invalid hex"),
        }
    };
    for i in 0..N {
        out[i] = (hex_val(b[2 * i]) << 4) | hex_val(b[2 * i + 1]);
    }
    out
}

const D1_HEX: &str = "0000fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75dc896d76f2a647b8316760d90b9a9c2d5c4e2f30f92b2855091a31e02f3f5f8c7a";
const Q1_UNCOMP_HEX: &str = "04014a3daae403cc8d018e933dd1669ed32fa4e29ffb2305e88425cf16e536e17d69ee6d71f967e9d2149c384aae1283a12bdc4ca9e9fe877389cf163a99c63131181d006a86ac1a61b751e8a525954e7266ec2fe76794eaf5fe6b7942c18a1a667a088151d305f6753a08b10f934e623a90d5b7f281015e58afc972c45a4c64177c205ace";
const Q1_COMP_HEX: &str = "02014a3daae403cc8d018e933dd1669ed32fa4e29ffb2305e88425cf16e536e17d69ee6d71f967e9d2149c384aae1283a12bdc4ca9e9fe877389cf163a99c63131181d";
const D2_HEX: &str = "000123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef00";
const Q2_COMP_HEX: &str = "0301e9aaf079da268d289823505b89b27f00e98ef82e78a3cb97ecf357d2fb73dc4829e72ae11153941da28f7b88f2180f5dc5d4323acd224b2fd603ccc8e3f1c5b30c";
const SHARED_X_HEX: &str = "015e98df36f437ed2d4277353120941577f7dd400fe0c12a22d0092ae922498da49a606febe3360805733e76b4be8c1a71721ddf58db137c6930874bb627f6fbc185";
const SIG_RAW_HEX: &str = "013af140f07048c70c074724f07aff17000a5d031cf50a89ecf1cf5fe7d28ba8aa0b909c6af5ad36c2bba444d2e2127d2a53e9461fedb94f839e4a67438904686fb3005ca93a0c49e0063f1acd36a3941110cfed974bddc1b9e08f7dd1931edc4c632008b06f2c0dd8ef28fd716da8f50d1923bfb1a53b4ae99ac3f3bce5ed1b04979c85";
const SIG_DER_HEX: &str = "3081870242013af140f07048c70c074724f07aff17000a5d031cf50a89ecf1cf5fe7d28ba8aa0b909c6af5ad36c2bba444d2e2127d2a53e9461fedb94f839e4a67438904686fb302415ca93a0c49e0063f1acd36a3941110cfed974bddc1b9e08f7dd1931edc4c632008b06f2c0dd8ef28fd716da8f50d1923bfb1a53b4ae99ac3f3bce5ed1b04979c85";
const MSG: &[u8] = b"rxnu-crypto Wave 45 NIST P-521 ECDSA-SHA512 verification vector";

#[test]
fn p521_public_key_and_sec1_compression_roundtrip() {
    let d1 = decode_hex::<66>(D1_HEX);
    let q1_expected = decode_hex::<133>(Q1_UNCOMP_HEX);
    let q1_comp_expected = decode_hex::<67>(Q1_COMP_HEX);

    let q1 = p521_public_key_from_private(&d1).expect("valid scalar");
    assert_eq!(q1, q1_expected);

    let q1_comp = p521_compress_pubkey(&q1).expect("compress");
    assert_eq!(q1_comp, q1_comp_expected);

    let (ux, uy) = p521_decode_pubkey(&q1).expect("decode uncompressed");
    let (cx, cy) = p521_decode_pubkey(&q1_comp).expect("decode compressed");
    assert_eq!((ux, uy), (cx, cy));
}

#[test]
fn p521_ecdh_shared_secret_symmetry() {
    let d1 = decode_hex::<66>(D1_HEX);
    let d2 = decode_hex::<66>(D2_HEX);
    let q1_comp = decode_hex::<67>(Q1_COMP_HEX);
    let q2_comp = decode_hex::<67>(Q2_COMP_HEX);
    let expected = decode_hex::<66>(SHARED_X_HEX);

    let s1 = p521_ecdh_shared_x(&d1, &q2_comp).expect("ecdh 1->2");
    let s2 = p521_ecdh_shared_x(&d2, &q1_comp).expect("ecdh 2->1");
    assert_eq!(s1, expected);
    assert_eq!(s2, expected);
}

#[test]
fn p521_ecdsa_sha512_verify_raw_and_der() {
    let q1 = decode_hex::<133>(Q1_UNCOMP_HEX);
    let q1_comp = decode_hex::<67>(Q1_COMP_HEX);
    let sig_raw = decode_hex::<132>(SIG_RAW_HEX);
    let sig_der = decode_hex::<138>(SIG_DER_HEX);

    assert!(ecdsa_p521_sha512_verify(&q1, MSG, &sig_raw));
    assert!(ecdsa_p521_sha512_verify(&q1_comp, MSG, &sig_raw));
    assert!(ecdsa_p521_sha512_verify(&q1, MSG, &sig_der));
    assert!(ecdsa_p521_sha512_verify(&q1_comp, MSG, &sig_der));
}

#[test]
fn p521_ecdsa_rejects_tampered_message_sig_and_off_curve_key() {
    let mut q1 = decode_hex::<133>(Q1_UNCOMP_HEX);
    let mut sig_raw = decode_hex::<132>(SIG_RAW_HEX);
    let sig_der = decode_hex::<138>(SIG_DER_HEX);

    assert!(!ecdsa_p521_sha512_verify(&q1, b"tampered message", &sig_raw));
    assert!(!ecdsa_p521_sha512_verify(&q1, b"tampered message", &sig_der));

    sig_raw[131] ^= 0x01;
    assert!(!ecdsa_p521_sha512_verify(&q1, MSG, &sig_raw));

    q1[132] ^= 0x01;
    assert!(p521_decode_pubkey(&q1).is_none());
    assert!(!ecdsa_p521_sha512_verify(&q1, MSG, &sig_der));
}

#[test]
fn rfc5649_aes256_kwp_single_block_m7() {
    let kek = decode_hex::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let plain = decode_hex::<7>("466f7250617369");
    let expected = decode_hex::<16>("443b17837bb39348610d19202df8a1f9");

    let mut wrapped = [0u8; 32];
    let wlen = aes256_kwp_wrap_rfc5649(&kek, &plain, &mut wrapped).expect("wrap m=7");
    assert_eq!(wlen, 16);
    assert_eq!(&wrapped[..wlen], &expected);

    let mut unwrapped = [0u8; 32];
    let ulen = aes256_kwp_unwrap_rfc5649(&kek, &wrapped[..wlen], &mut unwrapped).expect("unwrap");
    assert_eq!(ulen, 7);
    assert_eq!(&unwrapped[..ulen], &plain);
}

#[test]
fn rfc5649_aes256_kwp_multi_block_m20() {
    let kek = decode_hex::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let plain = decode_hex::<20>("c37b7e6492584340bed12207808941155068f738");
    let expected =
        decode_hex::<32>("29b7fa191c2165684374eee9f74595e2a42bace75c425b3053efa26ffe1bb32f");

    let mut wrapped = [0u8; 64];
    let wlen = aes256_kwp_wrap_rfc5649(&kek, &plain, &mut wrapped).expect("wrap m=20");
    assert_eq!(wlen, 32);
    assert_eq!(&wrapped[..wlen], &expected);

    let mut unwrapped = [0u8; 64];
    let ulen = aes256_kwp_unwrap_rfc5649(&kek, &wrapped[..wlen], &mut unwrapped).expect("unwrap");
    assert_eq!(ulen, 20);
    assert_eq!(&unwrapped[..ulen], &plain);
}

#[test]
fn rfc5649_aes128_kwp_vectors_m7_and_m20() {
    let kek = decode_hex::<16>("000102030405060708090a0b0c0d0e0f");
    let p7 = decode_hex::<7>("466f7250617369");
    let e7 = decode_hex::<16>("be80535e12e9394c8f8df26bd9528a35");
    let p20 = decode_hex::<20>("c37b7e6492584340bed12207808941155068f738");
    let e20 = decode_hex::<32>("e1f7176ecbd75d42e82b24f989a2816c209c6ef2d1aa94d2a3e60284900d03a2");

    let mut w = [0u8; 64];
    let mut u = [0u8; 64];
    assert_eq!(aes128_kwp_wrap_rfc5649(&kek, &p7, &mut w).unwrap(), 16);
    assert_eq!(&w[..16], &e7);
    assert_eq!(aes128_kwp_unwrap_rfc5649(&kek, &w[..16], &mut u).unwrap(), 7);
    assert_eq!(&u[..7], &p7);

    assert_eq!(aes128_kwp_wrap_rfc5649(&kek, &p20, &mut w).unwrap(), 32);
    assert_eq!(&w[..32], &e20);
    assert_eq!(aes128_kwp_unwrap_rfc5649(&kek, &w[..32], &mut u).unwrap(), 20);
    assert_eq!(&u[..20], &p20);
}

#[test]
fn rfc5649_kwp_integrity_and_boundary_errors() {
    let kek = decode_hex::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let mut w = [0u8; 64];
    let mut u = [0u8; 64];

    assert_eq!(aes256_kwp_wrap_rfc5649(&kek, &[], &mut w), Err(AesKwpError::InvalidLength));
    let too_big = [0xAAu8; 513];
    assert_eq!(aes256_kwp_wrap_rfc5649(&kek, &too_big, &mut w), Err(AesKwpError::TooLarge));

    let mut ct = decode_hex::<32>("29b7fa191c2165684374eee9f74595e2a42bace75c425b3053efa26ffe1bb32f");
    ct[0] ^= 0x80;
    assert_eq!(
        aes256_kwp_unwrap_rfc5649(&kek, &ct, &mut u),
        Err(AesKwpError::IntegrityCheckFailed)
    );

    // Exact 1-byte and 8-byte single-block roundtrip
    let p1 = [0x5Au8; 1];
    assert_eq!(aes256_kwp_wrap_rfc5649(&kek, &p1, &mut w).unwrap(), 16);
    assert_eq!(aes256_kwp_unwrap_rfc5649(&kek, &w[..16], &mut u).unwrap(), 1);
    assert_eq!(&u[..1], &p1);

    let p8 = [0xA5u8; 8];
    assert_eq!(aes256_kwp_wrap_rfc5649(&kek, &p8, &mut w).unwrap(), 16);
    assert_eq!(aes256_kwp_unwrap_rfc5649(&kek, &w[..16], &mut u).unwrap(), 8);
    assert_eq!(&u[..8], &p8);
}
