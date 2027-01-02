#![forbid(unsafe_code)]

//! Pure Safe Zero-`alloc` (`#![no_std]`) Wave 45 Track 4 (Phase 332) primitives:
//! - **NIST FIPS 186-5 / SEC 2 `P-521` (`secp521r1`)**: Mersenne prime `p = 2^521 - 1`
//!   field arithmetic, Jacobian point ops (`a = -3`), SEC1 uncompressed (133 B) & compressed
//!   (67 B) public keys, `ECDH-P521`, and `ECDSA-P521-SHA512` verifier (raw 132 B `r || s`
//!   and strict ASN.1 DER `Ecdsa-Sig-Value`, short & `0x81` long form).
//! - **RFC 5649 `AES-128/256-KWP`**: AES Key Wrap with Padding (`AIV = 0xA65959A6 || MLI_be32`)
//!   for arbitrary plaintext lengths `1..=512` bytes, reusing `crate::aes_xts`.

use crate::aes_xts::{aes_decrypt_block, aes_encrypt_block, expand_key};
use crate::{ct_eq_slice, sha512};

// ============================================================================
// Part A: NIST FIPS 186-5 P-521 (secp521r1) Constants (little-endian [u64; 9])
// ============================================================================

const P521_P: [u64; 9] = [
    0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff,
    0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff,
    0xffffffffffffffff, 0xffffffffffffffff, 0x00000000000001ff,
];
const P521_N: [u64; 9] = [
    0xbb6fb71e91386409, 0x3bb5c9b8899c47ae, 0x7fcc0148f709a5d0,
    0x51868783bf2f966b, 0xfffffffffffffffa, 0xffffffffffffffff,
    0xffffffffffffffff, 0xffffffffffffffff, 0x00000000000001ff,
];
const P521_B: [u64; 9] = [
    0xef451fd46b503f00, 0x3573df883d2c34f1, 0x1652c0bd3bb1bf07,
    0x56193951ec7e937b, 0xb8b489918ef109e1, 0xa2da725b99b315f3,
    0x929a21a0b68540ee, 0x953eb9618e1c9a1f, 0x0000000000000051,
];
const P521_GX: [u64; 9] = [
    0xf97e7e31c2e5bd66, 0x3348b3c1856a429b, 0xfe1dc127a2ffa8de,
    0xa14b5e77efe75928, 0xf828af606b4d3dba, 0x9c648139053fb521,
    0x9e3ecb662395b442, 0x858e06b70404e9cd, 0x00000000000000c6,
];
const P521_GY: [u64; 9] = [
    0x88be94769fd16650, 0x353c7086a272c240, 0xc550b9013fad0761,
    0x97ee72995ef42640, 0x17afbd17273e662c, 0x98f54449579b4468,
    0x5c8a5fb42c7d1bd9, 0x39296a789a3bc004, 0x0000000000000118,
];
const P521_N_MINUS_2: [u64; 9] = [
    0xbb6fb71e91386407, 0x3bb5c9b8899c47ae, 0x7fcc0148f709a5d0,
    0x51868783bf2f966b, 0xfffffffffffffffa, 0xffffffffffffffff,
    0xffffffffffffffff, 0xffffffffffffffff, 0x00000000000001ff,
];

const ZERO: [u64; 9] = [0; 9];
const ONE: [u64; 9] = [1, 0, 0, 0, 0, 0, 0, 0, 0];

// ============================================================================
// 521-bit Limb Helpers & Mersenne Field Arithmetic (mod 2^521 - 1)
// ============================================================================

#[inline]
const fn u521_is_zero(a: &[u64; 9]) -> bool {
    (a[0] | a[1] | a[2] | a[3] | a[4] | a[5] | a[6] | a[7] | a[8]) == 0
}

#[inline]
const fn u521_eq(a: &[u64; 9], b: &[u64; 9]) -> bool {
    let mut i = 0;
    while i < 9 { if a[i] != b[i] { return false; } i += 1; }
    true
}

#[inline]
const fn u521_ge(a: &[u64; 9], b: &[u64; 9]) -> bool {
    let mut i = 9;
    while i > 0 { i -= 1; if a[i] != b[i] { return a[i] > b[i]; } }
    true
}

#[inline]
fn u521_from_be66(bytes: &[u8; 66]) -> [u64; 9] {
    let mut out = [0u64; 9];
    out[8] = u16::from_be_bytes([bytes[0], bytes[1]]) as u64;
    for i in 0..8 {
        let o = 2 + (7 - i) * 8;
        out[i] = u64::from_be_bytes([
            bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3],
            bytes[o + 4], bytes[o + 5], bytes[o + 6], bytes[o + 7],
        ]);
    }
    out
}

#[inline]
fn u521_to_be66(a: &[u64; 9]) -> [u8; 66] {
    let mut out = [0u8; 66];
    let top = (a[8] as u16).to_be_bytes();
    out[0] = top[0]; out[1] = top[1];
    for i in 0..8 {
        let o = 2 + (7 - i) * 8;
        out[o..o + 8].copy_from_slice(&a[i].to_be_bytes());
    }
    out
}

#[inline]
fn u521_add_raw(a: &[u64; 9], b: &[u64; 9]) -> ([u64; 9], u64) {
    let (mut out, mut carry) = ([0u64; 9], 0u128);
    for i in 0..9 {
        let s = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = s as u64; carry = s >> 64;
    }
    (out, carry as u64)
}

#[inline]
fn u521_sub_raw(a: &[u64; 9], b: &[u64; 9]) -> ([u64; 9], u64) {
    let (mut out, mut borrow) = ([0u64; 9], 0u64);
    for i in 0..9 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2; borrow = (b1 as u64) | (b2 as u64);
    }
    (out, borrow)
}

/// Fast Mersenne folding mod `2^521 - 1`: `hi * 2^521 + lo ≡ hi + lo (mod p)`.
#[inline]
fn fp_fold(mut a: [u64; 9]) -> [u64; 9] {
    for _ in 0..2 {
        let hi = a[8] >> 9;
        a[8] &= 0x1ff;
        if hi != 0 {
            let mut carry = hi as u128;
            for limb in &mut a {
                if carry == 0 { break; }
                let s = (*limb as u128) + carry;
                *limb = s as u64; carry = s >> 64;
            }
        }
    }
    if u521_eq(&a, &P521_P) { ZERO } else { a }
}

#[inline] fn fp_add(a: &[u64; 9], b: &[u64; 9]) -> [u64; 9] { fp_fold(u521_add_raw(a, b).0) }
#[inline] fn fp_sub(a: &[u64; 9], b: &[u64; 9]) -> [u64; 9] {
    let (diff, borrow) = u521_sub_raw(a, b);
    if borrow != 0 { fp_fold(u521_add_raw(&diff, &P521_P).0) } else { diff }
}
#[inline] fn fp_neg(a: &[u64; 9]) -> [u64; 9] {
    if u521_is_zero(a) { ZERO } else { u521_sub_raw(&P521_P, a).0 }
}

fn fp_mul(a: &[u64; 9], b: &[u64; 9]) -> [u64; 9] {
    let mut t = [0u64; 18];
    for i in 0..9 {
        let mut carry = 0u128;
        for j in 0..9 {
            let prod = (a[i] as u128) * (b[j] as u128) + (t[i + j] as u128) + carry;
            t[i + j] = prod as u64; carry = prod >> 64;
        }
        t[i + 9] = carry as u64;
    }
    let mut lo = [0u64; 9];
    lo[..8].copy_from_slice(&t[..8]);
    lo[8] = t[8] & 0x1ff;
    let mut hi = [0u64; 9];
    for k in 0..9 {
        let next = if k + 9 < 18 { t[k + 9] << 55 } else { 0 };
        hi[k] = (t[k + 8] >> 9) | next;
    }
    fp_fold(u521_add_raw(&lo, &hi).0)
}

#[inline] fn fp_sqr(a: &[u64; 9]) -> [u64; 9] { fp_mul(a, a) }

/// Fermat inversion mod `2^521 - 1`: `a^(2^521 - 3)` (only bit 1 is 0).
fn fp_inv(a: &[u64; 9]) -> [u64; 9] {
    let mut res = ONE;
    for bit in (0..521).rev() {
        res = fp_sqr(&res);
        if bit != 1 { res = fp_mul(&res, a); }
    }
    res
}

/// Modular square root mod `2^521 - 1`: `(p + 1) / 4 = 2^519` (519 squarings).
fn fp_sqrt(a: &[u64; 9]) -> Option<[u64; 9]> {
    let mut root = *a;
    for _ in 0..519 { root = fp_sqr(&root); }
    if u521_eq(&fp_sqr(&root), a) { Some(root) } else { None }
}

// ============================================================================
// Scalar Arithmetic modulo `n`
// ============================================================================

#[inline]
fn fn_add(a: &[u64; 9], b: &[u64; 9]) -> [u64; 9] {
    let (sum, carry) = u521_add_raw(a, b);
    if carry != 0 || u521_ge(&sum, &P521_N) { u521_sub_raw(&sum, &P521_N).0 } else { sum }
}

#[inline]
fn fn_sub_n_once(a: &[u64; 9]) -> [u64; 9] {
    if u521_ge(a, &P521_N) { u521_sub_raw(a, &P521_N).0 } else { *a }
}

fn fn_mul(a: &[u64; 9], b: &[u64; 9]) -> [u64; 9] {
    let a_red = fn_sub_n_once(a);
    let mut acc = ZERO;
    for limb in (0..9).rev() {
        for bit in (0..64).rev() {
            acc = fn_add(&acc, &acc);
            if ((b[limb] >> bit) & 1) != 0 { acc = fn_add(&acc, &a_red); }
        }
    }
    acc
}

fn fn_inv(a: &[u64; 9]) -> [u64; 9] {
    let mut res = ONE;
    for limb in (0..9).rev() {
        for bit in (0..64).rev() {
            res = fn_mul(&res, &res);
            if ((P521_N_MINUS_2[limb] >> bit) & 1) != 0 { res = fn_mul(&res, a); }
        }
    }
    res
}

// ============================================================================
// Jacobian Projective Point Operations (a = -3)
// ============================================================================

#[derive(Clone, Copy)]
struct JacPoint { x: [u64; 9], y: [u64; 9], z: [u64; 9] }

impl JacPoint {
    const INFINITY: Self = Self { x: ONE, y: ONE, z: ZERO };
    const BASE: Self = Self { x: P521_GX, y: P521_GY, z: ONE };
    #[inline] const fn is_inf(&self) -> bool { u521_is_zero(&self.z) }
    fn from_affine(x: [u64; 9], y: [u64; 9]) -> Self { Self { x, y, z: ONE } }
    fn to_affine(&self) -> Option<([u64; 9], [u64; 9])> {
        if self.is_inf() { return None; }
        let z_inv = fp_inv(&self.z);
        let z_inv2 = fp_sqr(&z_inv);
        Some((fp_mul(&self.x, &z_inv2), fp_mul(&self.y, &fp_mul(&z_inv2, &z_inv))))
    }
}

fn point_double(p: &JacPoint) -> JacPoint {
    if p.is_inf() || u521_is_zero(&p.y) { return JacPoint::INFINITY; }
    let delta = fp_sqr(&p.z);
    let gamma = fp_sqr(&p.y);
    let beta = fp_mul(&p.x, &gamma);
    let alpha0 = fp_mul(&fp_sub(&p.x, &delta), &fp_add(&p.x, &delta));
    let alpha = fp_add(&fp_add(&alpha0, &alpha0), &alpha0);
    let beta2 = fp_add(&beta, &beta);
    let beta4 = fp_add(&beta2, &beta2);
    let x3 = fp_sub(&fp_sqr(&alpha), &fp_add(&beta4, &beta4));
    let z3 = fp_sub(&fp_sub(&fp_sqr(&fp_add(&p.y, &p.z)), &gamma), &delta);
    let g2 = fp_add(&fp_sqr(&gamma), &fp_sqr(&gamma));
    let g4 = fp_add(&g2, &g2);
    let y3 = fp_sub(&fp_mul(&alpha, &fp_sub(&beta4, &x3)), &fp_add(&g4, &g4));
    JacPoint { x: x3, y: y3, z: z3 }
}

fn point_add(p: &JacPoint, q: &JacPoint) -> JacPoint {
    if p.is_inf() { return *q; }
    if q.is_inf() { return *p; }
    let z1z1 = fp_sqr(&p.z);
    let z2z2 = fp_sqr(&q.z);
    let u1 = fp_mul(&p.x, &z2z2);
    let u2 = fp_mul(&q.x, &z1z1);
    let s1 = fp_mul(&p.y, &fp_mul(&q.z, &z2z2));
    let s2 = fp_mul(&q.y, &fp_mul(&p.z, &z1z1));
    if u521_eq(&u1, &u2) {
        return if u521_eq(&s1, &s2) { point_double(p) } else { JacPoint::INFINITY };
    }
    let h = fp_sub(&u2, &u1);
    let i = fp_sqr(&fp_add(&h, &h));
    let j = fp_mul(&h, &i);
    let r0 = fp_sub(&s2, &s1);
    let r = fp_add(&r0, &r0);
    let v = fp_mul(&u1, &i);
    let x3 = fp_sub(&fp_sub(&fp_sqr(&r), &j), &fp_add(&v, &v));
    let s1j = fp_mul(&s1, &j);
    let y3 = fp_sub(&fp_mul(&r, &fp_sub(&v, &x3)), &fp_add(&s1j, &s1j));
    let z3 = fp_mul(&fp_sub(&fp_sub(&fp_sqr(&fp_add(&p.z, &q.z)), &z1z1), &z2z2), &h);
    JacPoint { x: x3, y: y3, z: z3 }
}

fn scalar_mul(k: &[u64; 9], p: &JacPoint) -> JacPoint {
    let mut acc = JacPoint::INFINITY;
    for limb in (0..9).rev() {
        for bit in (0..64).rev() {
            acc = point_double(&acc);
            if ((k[limb] >> bit) & 1) != 0 { acc = point_add(&acc, p); }
        }
    }
    acc
}

#[inline]
fn curve_rhs(x: &[u64; 9]) -> [u64; 9] {
    let x3 = fp_mul(&fp_sqr(x), x);
    let three_x = fp_add(&fp_add(x, x), x);
    fp_add(&fp_sub(&x3, &three_x), &P521_B)
}

/// Decodes a SEC1 uncompressed (133 B) or compressed (67 B) P-521 public key and validates on-curve.
pub fn p521_decode_pubkey(pubkey: &[u8]) -> Option<([u64; 9], [u64; 9])> {
    if pubkey.len() == 133 && pubkey[0] == 0x04 {
        let mut xb = [0u8; 66]; xb.copy_from_slice(&pubkey[1..67]);
        let mut yb = [0u8; 66]; yb.copy_from_slice(&pubkey[67..133]);
        let (x, y) = (u521_from_be66(&xb), u521_from_be66(&yb));
        if u521_ge(&x, &P521_P) || u521_ge(&y, &P521_P) || !u521_eq(&fp_sqr(&y), &curve_rhs(&x)) {
            return None;
        }
        Some((x, y))
    } else if pubkey.len() == 67 && (pubkey[0] == 0x02 || pubkey[0] == 0x03) {
        let mut xb = [0u8; 66]; xb.copy_from_slice(&pubkey[1..67]);
        let x = u521_from_be66(&xb);
        if u521_ge(&x, &P521_P) { return None; }
        let mut y = fp_sqrt(&curve_rhs(&x))?;
        if (y[0] & 1) != ((pubkey[0] & 1) as u64) { y = fp_neg(&y); }
        Some((x, y))
    } else {
        None
    }
}

/// Derives the 133-byte SEC1 uncompressed P-521 public key from a 66-byte BE scalar.
pub fn p521_public_key_from_private(priv_be: &[u8; 66]) -> Option<[u8; 133]> {
    let d = u521_from_be66(priv_be);
    if u521_is_zero(&d) || u521_ge(&d, &P521_N) { return None; }
    let (qx, qy) = scalar_mul(&d, &JacPoint::BASE).to_affine()?;
    let mut out = [0u8; 133];
    out[0] = 0x04;
    out[1..67].copy_from_slice(&u521_to_be66(&qx));
    out[67..133].copy_from_slice(&u521_to_be66(&qy));
    Some(out)
}

/// Encodes a 133-byte uncompressed SEC1 P-521 public key as a 67-byte compressed key.
pub fn p521_compress_pubkey(uncompressed: &[u8; 133]) -> Option<[u8; 67]> {
    let (x, y) = p521_decode_pubkey(uncompressed)?;
    let mut out = [0u8; 67];
    out[0] = if (y[0] & 1) != 0 { 0x03 } else { 0x02 };
    out[1..67].copy_from_slice(&u521_to_be66(&x));
    Some(out)
}

/// Computes the 66-byte big-endian `ECDH-P521` shared x-coordinate.
pub fn p521_ecdh_shared_x(priv_be: &[u8; 66], peer_pubkey: &[u8]) -> Option<[u8; 66]> {
    let d = u521_from_be66(priv_be);
    if u521_is_zero(&d) || u521_ge(&d, &P521_N) { return None; }
    let (px, py) = p521_decode_pubkey(peer_pubkey)?;
    let (sx, _) = scalar_mul(&d, &JacPoint::from_affine(px, py)).to_affine()?;
    Some(u521_to_be66(&sx))
}

fn parse_der_int_66(buf: &[u8]) -> Option<([u8; 66], &[u8])> {
    if buf.len() < 3 || buf[0] != 0x02 { return None; }
    let len = buf[1] as usize;
    if len == 0 || len > 67 || buf.len() < 2 + len { return None; }
    let val = &buf[2..2 + len];
    if (val[0] & 0x80) != 0 || (len > 1 && val[0] == 0x00 && (val[1] & 0x80) == 0) {
        return None;
    }
    let trimmed = if len == 67 {
        if val[0] != 0x00 { return None; }
        &val[1..]
    } else {
        val
    };
    let mut out = [0u8; 66];
    out[66 - trimmed.len()..].copy_from_slice(trimmed);
    Some((out, &buf[2 + len..]))
}

fn parse_ecdsa_sig(sig: &[u8]) -> Option<([u64; 9], [u64; 9])> {
    if sig.len() == 132 {
        let mut rb = [0u8; 66]; rb.copy_from_slice(&sig[..66]);
        let mut sb = [0u8; 66]; sb.copy_from_slice(&sig[66..132]);
        return Some((u521_from_be66(&rb), u521_from_be66(&sb)));
    }
    if sig.len() < 8 || sig[0] != 0x30 { return None; }
    let (body_len, rest) = if (sig[1] & 0x80) == 0 {
        (sig[1] as usize, &sig[2..])
    } else if sig[1] == 0x81 && sig.len() >= 3 && sig[2] >= 128 {
        (sig[2] as usize, &sig[3..])
    } else {
        return None;
    };
    if rest.len() != body_len { return None; }
    let (rb, rest2) = parse_der_int_66(rest)?;
    let (sb, tail) = parse_der_int_66(rest2)?;
    if !tail.is_empty() { return None; }
    Some((u521_from_be66(&rb), u521_from_be66(&sb)))
}

/// Verifies a NIST FIPS 186-5 `ECDSA-P521-SHA512` signature over `msg`.
/// Uses the 512-bit SHA-512 digest directly since `512 < 521` (FIPS 186-5 §6.4).
pub fn ecdsa_p521_sha512_verify(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Some((qx, qy)) = p521_decode_pubkey(pubkey) else { return false; };
    let Some((r, s)) = parse_ecdsa_sig(sig) else { return false; };
    if u521_is_zero(&r) || u521_ge(&r, &P521_N) || u521_is_zero(&s) || u521_ge(&s, &P521_N) {
        return false;
    }
    let mut z_be = [0u8; 66];
    z_be[2..66].copy_from_slice(&sha512(msg));
    let z = u521_from_be66(&z_be);
    let w = fn_inv(&s);
    let (u1, u2) = (fn_mul(&z, &w), fn_mul(&r, &w));
    let pt = point_add(&scalar_mul(&u1, &JacPoint::BASE), &scalar_mul(&u2, &JacPoint::from_affine(qx, qy)));
    let Some((vx, _)) = pt.to_affine() else { return false; };
    u521_eq(&fn_sub_n_once(&vx), &r)
}

// ============================================================================
// Part B: RFC 5649 AES-128/256-KWP (AES Key Wrap with Padding)
// ============================================================================

/// Fixed 32-bit Alternative Initial Value prefix specified in RFC 5649 §3.
pub const RFC5649_AIV_PREFIX: [u8; 4] = [0xA6, 0x59, 0x59, 0xA6];
/// Maximum plaintext key length supported without heap allocation (512 bytes).
pub const RFC5649_MAX_KEY_LEN: usize = 512;
const RFC5649_MAX_BLOCKS: usize = RFC5649_MAX_KEY_LEN / 8;

/// Errors returned by RFC 5649 AES-KWP wrap / unwrap operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AesKwpError {
    InvalidLength,
    TooLarge,
    OutputTooSmall,
    IntegrityCheckFailed,
}

fn kwp_wrap(rks: &[[u8; 16]; 15], rounds: usize, plain: &[u8], out: &mut [u8]) -> Result<usize, AesKwpError> {
    let m = plain.len();
    if m == 0 { return Err(AesKwpError::InvalidLength); }
    if m > RFC5649_MAX_KEY_LEN { return Err(AesKwpError::TooLarge); }
    let padded_len = m + ((8 - (m % 8)) % 8);
    let needed = padded_len + 8;
    if out.len() < needed { return Err(AesKwpError::OutputTooSmall); }
    let mli = (m as u32).to_be_bytes();
    let mut a = [
        RFC5649_AIV_PREFIX[0], RFC5649_AIV_PREFIX[1], RFC5649_AIV_PREFIX[2], RFC5649_AIV_PREFIX[3],
        mli[0], mli[1], mli[2], mli[3],
    ];
    if m <= 8 {
        let mut blk = [0u8; 16];
        blk[..8].copy_from_slice(&a);
        blk[8..8 + m].copy_from_slice(plain);
        out[..16].copy_from_slice(&aes_encrypt_block(rks, rounds, &blk));
        return Ok(16);
    }
    let n = padded_len / 8;
    let mut flat = [0u8; RFC5649_MAX_KEY_LEN];
    flat[..m].copy_from_slice(plain);
    let mut r = [[0u8; 8]; RFC5649_MAX_BLOCKS];
    for i in 0..n { r[i].copy_from_slice(&flat[i * 8..i * 8 + 8]); }
    for j in 0..6usize {
        for i in 0..n {
            let mut blk = [0u8; 16];
            blk[..8].copy_from_slice(&a);
            blk[8..16].copy_from_slice(&r[i]);
            let b = aes_encrypt_block(rks, rounds, &blk);
            let t_bytes = (((n * j) + (i + 1)) as u64).to_be_bytes();
            for k in 0..8 { a[k] = b[k] ^ t_bytes[k]; }
            r[i].copy_from_slice(&b[8..16]);
        }
    }
    out[..8].copy_from_slice(&a);
    for i in 0..n { out[(i + 1) * 8..(i + 2) * 8].copy_from_slice(&r[i]); }
    Ok(needed)
}

fn kwp_unwrap(rks: &[[u8; 16]; 15], rounds: usize, wrapped: &[u8], out: &mut [u8]) -> Result<usize, AesKwpError> {
    if wrapped.len() < 16 || (wrapped.len() % 8) != 0 { return Err(AesKwpError::InvalidLength); }
    let n = (wrapped.len() / 8) - 1;
    if n > RFC5649_MAX_BLOCKS { return Err(AesKwpError::TooLarge); }
    let mut a = [0u8; 8];
    let mut r = [[0u8; 8]; RFC5649_MAX_BLOCKS];
    if n == 1 {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(&wrapped[..16]);
        let b = aes_decrypt_block(rks, rounds, &blk);
        a.copy_from_slice(&b[..8]);
        r[0].copy_from_slice(&b[8..16]);
    } else {
        a.copy_from_slice(&wrapped[..8]);
        for i in 0..n { r[i].copy_from_slice(&wrapped[(i + 1) * 8..(i + 2) * 8]); }
        for j in (0..6usize).rev() {
            for i in (0..n).rev() {
                let t_bytes = (((n * j) + (i + 1)) as u64).to_be_bytes();
                let mut blk = [0u8; 16];
                for k in 0..8 { blk[k] = a[k] ^ t_bytes[k]; }
                blk[8..16].copy_from_slice(&r[i]);
                let b = aes_decrypt_block(rks, rounds, &blk);
                a.copy_from_slice(&b[..8]);
                r[i].copy_from_slice(&b[8..16]);
            }
        }
    }
    if !ct_eq_slice(&a[..4], &RFC5649_AIV_PREFIX) { return Err(AesKwpError::IntegrityCheckFailed); }
    let mli = u32::from_be_bytes([a[4], a[5], a[6], a[7]]) as usize;
    let max_len = n * 8;
    if mli == 0 || mli > max_len || (max_len - mli) > 7 { return Err(AesKwpError::IntegrityCheckFailed); }
    let mut flat = [0u8; RFC5649_MAX_KEY_LEN];
    for i in 0..n { flat[i * 8..i * 8 + 8].copy_from_slice(&r[i]); }
    let mut pad_or = 0u8;
    for byte in &flat[mli..max_len] { pad_or |= *byte; }
    if pad_or != 0 { return Err(AesKwpError::IntegrityCheckFailed); }
    if out.len() < mli { return Err(AesKwpError::OutputTooSmall); }
    out[..mli].copy_from_slice(&flat[..mli]);
    Ok(mli)
}

/// Wraps `plain` (`1..=512` B) using RFC 5649 `AES-128-KWP` into `out`.
pub fn aes128_kwp_wrap_rfc5649(kek: &[u8; 16], plain: &[u8], out: &mut [u8]) -> Result<usize, AesKwpError> {
    kwp_wrap(&expand_key::<4, 10>(kek), 10, plain, out)
}
/// Unwraps `wrapped` using RFC 5649 `AES-128-KWP` into `out`.
pub fn aes128_kwp_unwrap_rfc5649(kek: &[u8; 16], wrapped: &[u8], out: &mut [u8]) -> Result<usize, AesKwpError> {
    kwp_unwrap(&expand_key::<4, 10>(kek), 10, wrapped, out)
}
/// Wraps `plain` (`1..=512` B) using RFC 5649 `AES-256-KWP` into `out`.
pub fn aes256_kwp_wrap_rfc5649(kek: &[u8; 32], plain: &[u8], out: &mut [u8]) -> Result<usize, AesKwpError> {
    kwp_wrap(&expand_key::<8, 14>(kek), 14, plain, out)
}
/// Unwraps `wrapped` using RFC 5649 `AES-256-KWP` into `out`.
pub fn aes256_kwp_unwrap_rfc5649(kek: &[u8; 32], wrapped: &[u8], out: &mut [u8]) -> Result<usize, AesKwpError> {
    kwp_unwrap(&expand_key::<8, 14>(kek), 14, wrapped, out)
}
