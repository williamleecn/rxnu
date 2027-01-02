#![forbid(unsafe_code)]

use rxnu_crypto::p384_ecdsa_verify::{
    P384AffinePoint, p384_scalar_mul_base, parse_ecdsa_p384_signature,
    verify_ecdsa_p384_digest, verify_ecdsa_p384_sha384,
};
use rxnu_crypto::sha384;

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

fn der_int_48(val: &[u8; 48]) -> Vec<u8> {
    let first_nz = val.iter().position(|&b| b != 0).unwrap_or(47);
    let mut body = Vec::new();
    if (val[first_nz] & 0x80) != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(&val[first_nz..]);
    let mut out = vec![0x02, body.len() as u8];
    out.extend_from_slice(&body);
    out
}

fn encode_der_sig(r: &[u8; 48], s: &[u8; 48]) -> Vec<u8> {
    let mut body = der_int_48(r);
    body.extend_from_slice(&der_int_48(s));
    let mut out = vec![0x30, body.len() as u8];
    out.extend_from_slice(&body);
    out
}

const MSG: &[u8] = b"RXNU Darwin 25 Apple Root CA G3 Image4 CoreTrust P-384 verification";

const Q_X_HEX: &str = "b80741736ee05b8849a831728ff3cdbe3674b3fa1e2fb078874205244ea7bb8346e2ac5d5033d929f56c61ec01ad2ddd";
const Q_Y_HEX: &str = "686e0ccb406adf63645735725a33a12ea29385a22e65dc8050bb78d1913884d38d6033534520408d147350b50a8f488e";
const SIG_R_HEX: &str = "c76f2283dda95cd49b0ed9e733d2904474e37216f124e13d2c9ab4cf01021c49ad9cabb3d0b97499aef2f0ab313fa028";
const SIG_S_HEX: &str = "02ce761173d8d70c29c76d1de684b1f6015579d64f200e8dbfbb4010b42f17b636bb62f2eb2dbb9ccf8fba6b3de44ee8";

const Q2_X_HEX: &str = "be674ef64ceb4956dc5f80e09cf625f8e89266ea67a62b71863d84710bdaf22e82337a0ed5d6b90daf584f6ca2b778d9";
const Q2_Y_HEX: &str = "f71963dc88704a3c998ab59b8c3170bb540e32a6925e0d1448b3500337d6177088cf756292359c4391c674d6b0a25cfd";
const SIG2_R_HEX: &str = "ed5b48890a3b671faae697d33fb7de214891a7e07e25c9f734243f451c88244057fb0a6dfdd5dcfa3dcc493af11486be";
const SIG2_S_HEX: &str = "ba6032e4da789b1243e231ea9ad1dc34cff5b22f42c1853e27e8e2191f3e47faded5c2e0fd7481c2ac73c3307caa5a88";

fn pub_uncompressed(x_hex: &str, y_hex: &str) -> Vec<u8> {
    let mut pubkey = vec![0x04u8];
    pubkey.extend_from_slice(&hex_decode(x_hex));
    pubkey.extend_from_slice(&hex_decode(y_hex));
    pubkey
}

#[test]
fn test_p384_generator_on_curve_and_scalar_mul_2g_3g() {
    let g = P384AffinePoint::generator();
    assert!(g.is_on_curve());

    let g1 = p384_scalar_mul_base(&[1, 0, 0, 0, 0, 0]).expect("1G");
    assert_eq!(g1, g);

    let g2 = p384_scalar_mul_base(&[2, 0, 0, 0, 0, 0]).expect("2G");
    assert!(g2.is_on_curve());
    let g2_sec1 = g2.to_sec1_uncompressed();
    assert_eq!(
        &g2_sec1[1..49],
        &hex_decode("08d999057ba3d2d969260045c55b97f089025959a6f434d651d207d19fb96e9e4fe0e86ebe0e64f85b96a9c75295df61")[..]
    );
    assert_eq!(
        &g2_sec1[49..97],
        &hex_decode("8e80f1fa5b1b3cedb7bfe8dffd6dba74b275d875bc6cc43e904e505f256ab4255ffd43e94d39e22d61501e700a940e80")[..]
    );

    let g3 = p384_scalar_mul_base(&[3, 0, 0, 0, 0, 0]).expect("3G");
    assert!(g3.is_on_curve());
    let g3_sec1 = g3.to_sec1_uncompressed();
    assert_eq!(
        &g3_sec1[1..49],
        &hex_decode("077a41d4606ffa1464793c7e5fdc7d98cb9d3910202dcd06bea4f240d3566da6b408bbae5026580d02d7e5c70500c831")[..]
    );
    assert_eq!(
        &g3_sec1[49..97],
        &hex_decode("c995f7ca0b0c42837d0bbe9602a9fc998520b41c85115aa5f7684c0edc111eacc24abd6be4b5d298b65f28600a2f1df1")[..]
    );
}

#[test]
fn test_p384_sec1_uncompressed_and_compressed_both_parities() {
    let q1_un = pub_uncompressed(Q_X_HEX, Q_Y_HEX);
    let q1 = P384AffinePoint::from_sec1(&q1_un).expect("q1 uncompressed");
    let q1_comp = q1.to_sec1_compressed();
    assert_eq!(q1_comp[0], 0x02, "q1.y is even");
    let q1_rec = P384AffinePoint::from_sec1(&q1_comp).expect("q1 compressed 0x02");
    assert_eq!(q1_rec, q1);

    let q2_un = pub_uncompressed(Q2_X_HEX, Q2_Y_HEX);
    let q2 = P384AffinePoint::from_sec1(&q2_un).expect("q2 uncompressed");
    let q2_comp = q2.to_sec1_compressed();
    assert_eq!(q2_comp[0], 0x03, "q2.y is odd");
    let q2_rec = P384AffinePoint::from_sec1(&q2_comp).expect("q2 compressed 0x03");
    assert_eq!(q2_rec, q2);
}

#[test]
fn test_ecdsa_p384_sha384_raw_and_digest_verify() {
    let pub1 = pub_uncompressed(Q_X_HEX, Q_Y_HEX);
    let mut raw_sig = hex_decode(SIG_R_HEX);
    raw_sig.extend_from_slice(&hex_decode(SIG_S_HEX));

    assert!(verify_ecdsa_p384_sha384(&pub1, MSG, &raw_sig));
    let digest = sha384(MSG);
    assert!(verify_ecdsa_p384_digest(&pub1, &digest, &raw_sig));

    // Also verify with 0x02 compressed key
    let comp1 = P384AffinePoint::from_sec1(&pub1).unwrap().to_sec1_compressed();
    assert!(verify_ecdsa_p384_sha384(&comp1, MSG, &raw_sig));
}

#[test]
fn test_ecdsa_p384_sha384_der_and_odd_compressed_key() {
    let r: [u8; 48] = hex_decode(SIG2_R_HEX).try_into().unwrap();
    let s: [u8; 48] = hex_decode(SIG2_S_HEX).try_into().unwrap();
    let der_sig = encode_der_sig(&r, &s);

    let (pr, ps) = parse_ecdsa_p384_signature(&der_sig).expect("parse DER");
    assert_eq!(pr, r);
    assert_eq!(ps, s);

    let pub2 = pub_uncompressed(Q2_X_HEX, Q2_Y_HEX);
    let comp2 = P384AffinePoint::from_sec1(&pub2).unwrap().to_sec1_compressed();
    assert_eq!(comp2[0], 0x03);
    assert!(verify_ecdsa_p384_sha384(&pub2, MSG, &der_sig));
    assert!(verify_ecdsa_p384_sha384(&comp2, MSG, &der_sig));
}

#[test]
fn test_ecdsa_p384_rejects_tampered_message_r_s() {
    let pub1 = pub_uncompressed(Q_X_HEX, Q_Y_HEX);
    let mut raw_sig = hex_decode(SIG_R_HEX);
    raw_sig.extend_from_slice(&hex_decode(SIG_S_HEX));

    // Tampered message
    let mut bad_msg = MSG.to_vec();
    bad_msg[0] ^= 0x01;
    assert!(!verify_ecdsa_p384_sha384(&pub1, &bad_msg, &raw_sig));

    // Tampered r
    let mut bad_r = raw_sig.clone();
    bad_r[0] ^= 0x01;
    assert!(!verify_ecdsa_p384_sha384(&pub1, MSG, &bad_r));

    // Tampered s
    let mut bad_s = raw_sig;
    bad_s[95] ^= 0x01;
    assert!(!verify_ecdsa_p384_sha384(&pub1, MSG, &bad_s));
}

#[test]
fn test_ecdsa_p384_rejects_out_of_range_r_and_s() {
    let pub1 = pub_uncompressed(Q_X_HEX, Q_Y_HEX);
    let n_bytes = hex_decode("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");
    let valid_s = hex_decode(SIG_S_HEX);
    let valid_r = hex_decode(SIG_R_HEX);

    // r = 0
    let mut sig = vec![0u8; 48];
    sig.extend_from_slice(&valid_s);
    assert!(!verify_ecdsa_p384_sha384(&pub1, MSG, &sig));

    // s = 0
    let mut sig = valid_r.clone();
    sig.extend_from_slice(&[0u8; 48]);
    assert!(!verify_ecdsa_p384_sha384(&pub1, MSG, &sig));

    // r == n
    let mut sig = n_bytes.clone();
    sig.extend_from_slice(&valid_s);
    assert!(!verify_ecdsa_p384_sha384(&pub1, MSG, &sig));

    // s == n
    let mut sig = valid_r;
    sig.extend_from_slice(&n_bytes);
    assert!(!verify_ecdsa_p384_sha384(&pub1, MSG, &sig));
}

#[test]
fn test_p384_rejects_off_curve_and_malformed_pubkeys() {
    let mut bad_pub = pub_uncompressed(Q_X_HEX, Q_Y_HEX);
    bad_pub[96] ^= 0x01; // flips Y off curve
    assert!(P384AffinePoint::from_sec1(&bad_pub).is_none());

    let mut raw_sig = hex_decode(SIG_R_HEX);
    raw_sig.extend_from_slice(&hex_decode(SIG_S_HEX));
    assert!(!verify_ecdsa_p384_sha384(&bad_pub, MSG, &raw_sig));

    // Wrong prefix, wrong length, point at infinity
    assert!(P384AffinePoint::from_sec1(&[0x00]).is_none());
    assert!(P384AffinePoint::from_sec1(&[0x04; 65]).is_none());
    let mut bad_prefix = pub_uncompressed(Q_X_HEX, Q_Y_HEX);
    bad_prefix[0] = 0x06;
    assert!(P384AffinePoint::from_sec1(&bad_prefix).is_none());
}

#[test]
fn test_ecdsa_p384_der_strictness_checks() {
    let r: [u8; 48] = hex_decode(SIG_R_HEX).try_into().unwrap();
    let s: [u8; 48] = hex_decode(SIG_S_HEX).try_into().unwrap();
    let mut der = encode_der_sig(&r, &s);
    assert!(parse_ecdsa_p384_signature(&der).is_some());

    // Trailing byte rejected
    der.push(0x00);
    assert!(parse_ecdsa_p384_signature(&der).is_none());

    // Wrong outer tag
    assert!(parse_ecdsa_p384_signature(&[0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]).is_none());

    // Non-minimal positive integer encoding (extra leading 0x00 before 0x01)
    assert!(parse_ecdsa_p384_signature(&[0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01]).is_none());
}
