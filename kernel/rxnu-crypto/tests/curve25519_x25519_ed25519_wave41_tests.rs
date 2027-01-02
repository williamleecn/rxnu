#![forbid(unsafe_code)]

use rxnu_crypto::curve25519_x25519_ed25519::{
    Curve25519Error, ed25519_is_canonical_y, ed25519_public_key_from_seed,
    ed25519_scalar_is_canonical, ed25519_sign_msg, ed25519_verify_strict, x25519,
    x25519_basepoint, x25519_clamp_scalar, x25519_shared_secret,
};

fn hex_decode(s: &str) -> Vec<u8> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert_eq!(clean.len() % 2, 0);
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).expect("hex") as u8;
        let lo = (pair[1] as char).to_digit(16).expect("hex") as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn hex_32(s: &str) -> [u8; 32] {
    hex_decode(s).try_into().unwrap()
}

fn hex_64(s: &str) -> [u8; 64] {
    hex_decode(s).try_into().unwrap()
}

#[test]
fn test_rfc7748_sec61_x25519_dh_exchange() {
    let a_priv = hex_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let b_priv = hex_32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let expected_a_pub = hex_32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let expected_b_pub = hex_32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let expected_shared = hex_32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    let a_pub = x25519_basepoint(&a_priv);
    let b_pub = x25519_basepoint(&b_priv);
    assert_eq!(a_pub, expected_a_pub);
    assert_eq!(b_pub, expected_b_pub);

    let ss_ab = x25519_shared_secret(&a_priv, &b_pub).expect("shared A->B");
    let ss_ba = x25519_shared_secret(&b_priv, &a_pub).expect("shared B->A");
    assert_eq!(ss_ab, expected_shared);
    assert_eq!(ss_ba, expected_shared);
}

#[test]
fn test_rfc7748_sec52_x25519_1_and_1000_iterations() {
    let mut k = [0u8; 32];
    k[0] = 9;
    let mut u = k;

    let iter1 = x25519(&k, &u);
    assert_eq!(
        iter1,
        hex_32("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
    );

    k = iter1;
    for _ in 1..1000 {
        let next = x25519(&k, &u);
        u = k;
        k = next;
    }
    assert_eq!(
        k,
        hex_32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
    );
}

#[test]
fn test_x25519_clamp_and_low_order_rejection() {
    let mut s = [0xffu8; 32];
    x25519_clamp_scalar(&mut s);
    assert_eq!(s[0] & 0x07, 0);
    assert_eq!(s[31] & 0xc0, 0x40);

    // Zero point & order-2 point (u = 0 and u = 1) must be rejected
    let privk = hex_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    assert_eq!(x25519_shared_secret(&privk, &[0u8; 32]), Err(Curve25519Error::LowOrderPoint));
    let mut u1 = [0u8; 32];
    u1[0] = 1;
    assert_eq!(x25519_shared_secret(&privk, &u1), Err(Curve25519Error::LowOrderPoint));
}

#[test]
fn test_rfc8032_sec71_test1_empty_message() {
    let seed = hex_32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let expected_pk = hex_32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let expected_sig = hex_64(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );

    let pk = ed25519_public_key_from_seed(&seed);
    assert_eq!(pk, expected_pk);
    let sig = ed25519_sign_msg(&seed, b"");
    assert_eq!(sig, expected_sig);
    assert_eq!(ed25519_verify_strict(&pk, b"", &sig), Ok(()));
}

#[test]
fn test_rfc8032_sec71_test2_single_byte() {
    let seed = hex_32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    let expected_pk = hex_32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    let expected_sig = hex_64(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );

    let pk = ed25519_public_key_from_seed(&seed);
    assert_eq!(pk, expected_pk);
    let sig = ed25519_sign_msg(&seed, &[0x72]);
    assert_eq!(sig, expected_sig);
    assert_eq!(ed25519_verify_strict(&pk, &[0x72], &sig), Ok(()));
}

#[test]
fn test_rfc8032_sec71_test3_two_bytes() {
    let seed = hex_32("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
    let expected_pk = hex_32("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
    let expected_sig = hex_64(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
         18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    );

    let pk = ed25519_public_key_from_seed(&seed);
    assert_eq!(pk, expected_pk);
    let sig = ed25519_sign_msg(&seed, &[0xaf, 0x82]);
    assert_eq!(sig, expected_sig);
    assert_eq!(ed25519_verify_strict(&pk, &[0xaf, 0x82], &sig), Ok(()));
}

#[test]
fn test_ed25519_roundtrip_and_tamper_rejection() {
    let seed = [0x42u8; 32];
    let msg = b"RXNU Darwin 25 Wave 41 Ed25519 strict verification";
    let pk = ed25519_public_key_from_seed(&seed);
    let sig = ed25519_sign_msg(&seed, msg);
    assert_eq!(ed25519_verify_strict(&pk, msg, &sig), Ok(()));

    // Tampered message
    let mut bad_msg = msg.to_vec();
    bad_msg[0] ^= 0x01;
    assert_eq!(ed25519_verify_strict(&pk, &bad_msg, &sig), Err(Curve25519Error::InvalidSignature));

    // Tampered R
    let mut bad_r = sig;
    bad_r[0] ^= 0x01;
    assert_eq!(ed25519_verify_strict(&pk, msg, &bad_r), Err(Curve25519Error::InvalidSignature));

    // Tampered S
    let mut bad_s = sig;
    bad_s[32] ^= 0x01;
    assert_eq!(ed25519_verify_strict(&pk, msg, &bad_s), Err(Curve25519Error::InvalidSignature));
}

#[test]
fn test_ed25519_rejects_non_canonical_s_and_non_canonical_y() {
    let seed = hex_32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let pk = ed25519_public_key_from_seed(&seed);
    let mut sig = ed25519_sign_msg(&seed, b"");

    // S = L (exact group order, little-endian) must be rejected
    let l_le = hex_32("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    assert!(!ed25519_scalar_is_canonical(&l_le));
    assert!(ed25519_scalar_is_canonical(&[0u8; 32]));
    sig[32..64].copy_from_slice(&l_le);
    assert_eq!(ed25519_verify_strict(&pk, b"", &sig), Err(Curve25519Error::NonCanonicalScalar));

    // Non-canonical y = p (2^255 - 19) must be rejected
    let p_le = hex_32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    assert!(!ed25519_is_canonical_y(&p_le));
    assert!(ed25519_is_canonical_y(&pk));
    assert_eq!(ed25519_verify_strict(&p_le, b"", &sig), Err(Curve25519Error::InvalidPublicKey));
}
