#![forbid(unsafe_code)]

use rxnu_crypto::nist_fips203_mlkem768::{
    byte_decode, byte_encode, compress_d, decompress_d, fq_add, fq_mul, inv_ntt,
    mlkem768_decaps_internal, mlkem768_encaps_internal, mlkem768_keygen_internal, multiply_ntts,
    ntt, MlKemError, MLKEM768_CT_LEN, MLKEM768_DK_LEN, MLKEM768_EK_LEN, MLKEM_N, MLKEM_Q, ZETAS,
};
use rxnu_crypto::sha3_shake_kmac_fips202::{sha3_256, shake256};

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[test]
fn test_zetas_table_endpoints_and_bounds() {
    assert_eq!(ZETAS[..8], [1, 1729, 2580, 3289, 2642, 630, 1897, 848]);
    assert_eq!(ZETAS[120..], [1722, 1212, 1874, 1029, 2110, 2935, 885, 2154]);
    for &z in ZETAS.iter() {
        assert!(z < MLKEM_Q);
    }
}

#[test]
fn test_ntt_and_inv_ntt_identity_and_python_kat() {
    let mut orig = [0u16; MLKEM_N];
    for i in 0..MLKEM_N {
        orig[i] = ((i * 17 + 3) % (MLKEM_Q as usize)) as u16;
    }
    let mut poly = orig;
    ntt(&mut poly);
    assert_eq!(poly[..8], [2593, 3007, 1677, 1309, 217, 1551, 2171, 2077]);
    assert_eq!(poly[248..], [861, 989, 2354, 1054, 1482, 1884, 1670, 1290]);
    inv_ntt(&mut poly);
    assert_eq!(poly, orig);
}

#[test]
fn test_multiply_ntts_matches_negacyclic_schoolbook() {
    let mut a = [0u16; MLKEM_N];
    let mut b = [0u16; MLKEM_N];
    for i in 0..MLKEM_N {
        a[i] = ((i * 31 + 7) % (MLKEM_Q as usize)) as u16;
        b[i] = ((i * 53 + 11) % (MLKEM_Q as usize)) as u16;
    }
    let mut schoolbook = [0u16; MLKEM_N];
    for i in 0..MLKEM_N {
        for j in 0..MLKEM_N {
            let prod = fq_mul(a[i], b[j]);
            if i + j < MLKEM_N {
                schoolbook[i + j] = fq_add(schoolbook[i + j], prod);
            } else {
                let k = i + j - MLKEM_N;
                let neg = if prod == 0 { 0 } else { MLKEM_Q - prod };
                schoolbook[k] = fq_add(schoolbook[k], neg);
            }
        }
    }
    let mut a_hat = a;
    let mut b_hat = b;
    ntt(&mut a_hat);
    ntt(&mut b_hat);
    let mut c_hat = [0u16; MLKEM_N];
    multiply_ntts(&a_hat, &b_hat, &mut c_hat);
    inv_ntt(&mut c_hat);
    assert_eq!(c_hat, schoolbook);
}

#[test]
fn test_compress_decompress_bounds_and_roundtrip() {
    for &d in &[1usize, 4, 10] {
        let mask = (1u16 << d) - 1;
        for x in 0..MLKEM_Q {
            let c = compress_d(d, x);
            assert!(c <= mask);
            let num = ((x as u32) << d) + 1664;
            let expected = ((num / (MLKEM_Q as u32)) as u16) & mask;
            assert_eq!(c, expected, "compress_d mismatch d={d} x={x}");
            let dec = decompress_d(d, c);
            assert!(dec < MLKEM_Q);
        }
    }
}

#[test]
fn test_byte_encode_decode_roundtrip_all_widths() {
    for &d in &[1usize, 4, 10, 12] {
        let mut f = [0u16; MLKEM_N];
        let modulus = if d == 12 { MLKEM_Q } else { 1u16 << d };
        for i in 0..MLKEM_N {
            f[i] = ((i * 29 + 5) % (modulus as usize)) as u16;
        }
        let mut buf = vec![0u8; 32 * d];
        byte_encode(d, &f, &mut buf).unwrap();
        let mut decoded = [0u16; MLKEM_N];
        byte_decode(d, &buf, &mut decoded, d == 12).unwrap();
        assert_eq!(decoded, f);
    }
}

#[test]
fn test_mlkem768_python_cross_verified_kat_vector() {
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    let mut m = [0u8; 32];
    for i in 0..32 {
        d[i] = i as u8;
        z[i] = (32 + i) as u8;
        m[i] = (64 + i) as u8;
    }

    let (ek, dk) = mlkem768_keygen_internal(&d, &z);
    assert_eq!(ek.len(), MLKEM768_EK_LEN);
    assert_eq!(dk.len(), MLKEM768_DK_LEN);
    assert_eq!(
        to_hex(&sha3_256(&ek)),
        "a24e16d8f8f9383a95b77050f4d9fd2f5733eec1d63ef3c23ebf9918173669a7"
    );
    assert_eq!(
        to_hex(&sha3_256(&dk)),
        "1149f17c3c4ac6ab1e3e2d9d8bd0171355ac0fa31bb8855c48ceade874c0864b"
    );

    let (ss_enc, ct) = mlkem768_encaps_internal(&ek, &m).expect("valid ek");
    assert_eq!(ct.len(), MLKEM768_CT_LEN);
    assert_eq!(
        to_hex(&sha3_256(&ct)),
        "b4cfbd24cef67afd3764276c6980e0f88f8e9ca57f59b7f12fe1a9c1e72f4710"
    );
    assert_eq!(
        to_hex(&ss_enc),
        "9cddd089ffe70e3996e76f7c8d06746df34d07e8657bc0fcf2bb0e1c3084aea1"
    );

    let ss_dec = mlkem768_decaps_internal(&dk, &ct);
    assert_eq!(ss_dec, ss_enc);
}

#[test]
fn test_mlkem768_rejects_malformed_ek_coefficient_ge_q() {
    let d = [0x11u8; 32];
    let z = [0x22u8; 32];
    let m = [0x33u8; 32];
    let (mut ek, _) = mlkem768_keygen_internal(&d, &z);
    // Force first 12-bit coefficient to 3329 (0x0D01) -> LE low byte 0x01, high nibble 0x0D.
    ek[0] = 0x01;
    ek[1] = (ek[1] & 0xf0) | 0x0d;
    assert_eq!(
        mlkem768_encaps_internal(&ek, &m),
        Err(MlKemError::InvalidEncapsulationKey)
    );
    // Also test 4095 (0x0FFF)
    ek[0] = 0xff;
    ek[1] = (ek[1] & 0xf0) | 0x0f;
    assert_eq!(
        mlkem768_encaps_internal(&ek, &m),
        Err(MlKemError::InvalidEncapsulationKey)
    );
}

#[test]
fn test_mlkem768_tampered_ct_implicit_rejection_returns_j_z_c() {
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    let mut m = [0u8; 32];
    for i in 0..32 {
        d[i] = i as u8;
        z[i] = (32 + i) as u8;
        m[i] = (64 + i) as u8;
    }
    let (ek, dk) = mlkem768_keygen_internal(&d, &z);
    let (ss_enc, mut ct) = mlkem768_encaps_internal(&ek, &m).expect("valid ek");
    ct[0] ^= 0x01;

    let ss_rej = mlkem768_decaps_internal(&dk, &ct);
    let mut j_in = [0u8; 32 + MLKEM768_CT_LEN];
    j_in[..32].copy_from_slice(&z);
    j_in[32..].copy_from_slice(&ct);
    let mut expected_j = [0u8; 32];
    shake256(&j_in, &mut expected_j);

    assert_eq!(ss_rej, expected_j);
    assert_eq!(
        to_hex(&ss_rej),
        "dcfc80c6db46ff7028e3a4398651c063ae7a42c107a6dc8cb07141861698ab92"
    );
    assert_ne!(ss_rej, ss_enc);
}
