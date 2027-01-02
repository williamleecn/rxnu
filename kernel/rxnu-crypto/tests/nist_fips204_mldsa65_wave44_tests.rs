#![forbid(unsafe_code)]

use rxnu_crypto::nist_fips204_mldsa65::*;
use rxnu_crypto::sha3_shake_kmac_fips202::sha3_256;

fn hex_decode_32(hex: &str) -> [u8; 32] {
    let b = hex.as_bytes();
    assert_eq!(b.len(), 64);
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = match b[2 * i] {
            c @ b'0'..=b'9' => c - b'0',
            c @ b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("bad hex"),
        };
        let lo = match b[2 * i + 1] {
            c @ b'0'..=b'9' => c - b'0',
            c @ b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("bad hex"),
        };
        out[i] = (hi << 4) | lo;
    }
    out
}

#[test]
fn test_mldsa65_ntt_inv_ntt_identity() {
    let mut orig = [0i32; MLDSA_N];
    let mut x = 1234567u64;
    for i in 0..MLDSA_N {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        orig[i] = ((x >> 32) as i32).rem_euclid(MLDSA_Q);
    }
    let mut poly = orig;
    ntt(&mut poly);
    inv_ntt(&mut poly);
    assert_eq!(poly, orig);
}

#[test]
fn test_mldsa65_power2round_decompose_hint_identities() {
    let mut x = 0x9e3779b97f4a7c15u64;
    for _ in 0..5000 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        let r = ((x >> 32) as i32).rem_euclid(MLDSA_Q);
        let (r1, r0) = power2round(r);
        assert_eq!(mod_q((r1 << MLDSA_D) + r0), r);
        assert!(r0 > -(1 << (MLDSA_D - 1)) && r0 <= (1 << (MLDSA_D - 1)));

        let (d1, d0) = decompose(r);
        assert_eq!(mod_q(d1 * (2 * MLDSA65_GAMMA2) + d0), r);
        assert!((0..=15).contains(&d1));
        assert!(d0 >= -MLDSA65_GAMMA2 && d0 <= MLDSA65_GAMMA2);

        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        let z = ((x >> 32) as i32).rem_euclid(2 * MLDSA65_GAMMA2 + 1) - MLDSA65_GAMMA2;
        let h = make_hint(z, r);
        assert_eq!(use_hint(h, r), high_bits(mod_q(r + z)));
    }
}

#[test]
fn test_mldsa65_python_kat_keygen_sign_verify() {
    let xi = [0x42u8; 32];
    let rnd = [0x00u8; 32];
    let msg = b"Apple Darwin 25 corecrypto ML-DSA-65 KAT";
    let (pk, sk) = mldsa65_keygen_internal(&xi);
    let sig = mldsa65_sign_internal(&sk, msg, &rnd);

    let exp_pk = hex_decode_32("4115f60260f8dccd9610f67ceffa247ad2b05991722032758854eb733520edf6");
    let exp_sk = hex_decode_32("5a38c3ee614e36aa0fe2694e205ac8e40c84142a4c307955d3b5e92841cb6b9a");
    let exp_sig = hex_decode_32("c0278a9d9550a0a08455643cb38d91472d66c0d58c8e562dd3764307c1d9eb42");

    assert_eq!(sha3_256(&pk), exp_pk);
    assert_eq!(sha3_256(&sk), exp_sk);
    assert_eq!(sha3_256(&sig), exp_sig);
    assert!(mldsa65_verify_internal(&pk, msg, &sig));
}

#[test]
fn test_mldsa65_pure_sign_verify_context_separation() {
    let xi = [0x17u8; 32];
    let rnd = [0x99u8; 32];
    let msg = b"Darwin 25 Mach-O CodeDirectory payload";
    let ctx = b"com.apple.codesign.mldsa65";
    let (pk, sk) = mldsa65_keygen_internal(&xi);

    let sig = mldsa65_sign(&sk, msg, ctx, &rnd).expect("valid ctx");
    assert!(mldsa65_verify(&pk, msg, &sig, ctx));
    assert!(!mldsa65_verify(&pk, msg, &sig, b"com.apple.codesign.other"));
    assert!(!mldsa65_verify(&pk, msg, &sig, b""));
    assert!(!mldsa65_verify_internal(&pk, msg, &sig));

    let too_long_ctx = [0xabu8; 256];
    assert_eq!(
        mldsa65_sign(&sk, msg, &too_long_ctx, &rnd),
        Err(MlDsaError::InvalidContextLength)
    );
    assert!(!mldsa65_verify(&pk, msg, &sig, &too_long_ctx));
}

#[test]
fn test_mldsa65_rejects_tampered_message() {
    let xi = [0x42u8; 32];
    let rnd = [0x00u8; 32];
    let msg = b"Apple Darwin 25 corecrypto ML-DSA-65 KAT";
    let (pk, sk) = mldsa65_keygen_internal(&xi);
    let sig = mldsa65_sign_internal(&sk, msg, &rnd);

    let mut tampered = *msg;
    tampered[0] ^= 0x01;
    assert!(!mldsa65_verify_internal(&pk, &tampered, &sig));
}

#[test]
fn test_mldsa65_rejects_tampered_signature_and_noncanonical_hint() {
    let xi = [0x42u8; 32];
    let rnd = [0x00u8; 32];
    let msg = b"Apple Darwin 25 corecrypto ML-DSA-65 KAT";
    let (pk, sk) = mldsa65_keygen_internal(&xi);
    let sig = mldsa65_sign_internal(&sk, msg, &rnd);

    // Flip a bit in c_tilde
    let mut bad_c = sig;
    bad_c[0] ^= 0x80;
    assert!(!mldsa65_verify_internal(&pk, msg, &bad_c));

    // Non-zero padding byte in hint region
    let mut bad_pad = sig;
    bad_pad[MLDSA65_CTILDE_LEN + MLDSA65_L * 640 + MLDSA65_OMEGA - 1] = 0x01;
    assert!(!mldsa65_verify_internal(&pk, msg, &bad_pad));

    // Total hints > OMEGA (55)
    let mut bad_cnt = sig;
    bad_cnt[MLDSA65_SIG_LEN - 1] = (MLDSA65_OMEGA + 1) as u8;
    assert!(!mldsa65_verify_internal(&pk, msg, &bad_cnt));

    // Non-monotonic hint indices
    let mut bad_mono = [0u8; MLDSA65_HINT_LEN];
    bad_mono[0] = 10;
    bad_mono[1] = 10;
    bad_mono[MLDSA65_OMEGA] = 2;
    let mut h = [[0u8; MLDSA_N]; MLDSA65_K];
    assert!(!hint_bitunpack(&bad_mono, &mut h));
}

#[test]
fn test_mldsa65_rejects_oversized_z_norm() {
    let xi = [0x42u8; 32];
    let rnd = [0x00u8; 32];
    let msg = b"Apple Darwin 25 corecrypto ML-DSA-65 KAT";
    let (pk, sk) = mldsa65_keygen_internal(&xi);
    let mut sig = mldsa65_sign_internal(&sk, msg, &rnd);

    let mut bad_z = [0i32; MLDSA_N];
    bad_z[0] = MLDSA65_GAMMA1 - MLDSA65_BETA; // exactly at forbidden boundary
    let so = MLDSA65_CTILDE_LEN;
    bitpack_z(&bad_z, &mut sig[so..so + 640]);
    assert!(!mldsa65_verify_internal(&pk, msg, &sig));
}
