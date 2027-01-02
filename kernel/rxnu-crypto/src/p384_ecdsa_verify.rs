#![forbid(unsafe_code)]

//! Pure Safe Zero-`alloc` (`#![no_std]`) NIST FIPS 186-5 / SEC 2 `P-384` (`secp384r1`)
//! Short-Weierstrass Elliptic Curve & `ECDSA-P384-SHA384` Signature Verifier.
//!
//! Supports SEC1 uncompressed (97B `0x04 || X || Y`) and compressed (49B `0x02`/`0x03 || X`)
//! public keys, raw 96B `(r || s)` and strict ASN.1 DER `Ecdsa-Sig-Value` signatures,
//! and reuses `crate::sha384`.

use crate::sha384;

/// Prime modulus `p = 2^384 - 2^128 - 2^96 + 2^32 - 1` (little-endian `[u64; 6]`).
const P384_P: [u64; 6] = [
    0x00000000ffffffff, 0xffffffff00000000, 0xfffffffffffffffe,
    0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff,
];
/// Group order `n` of base point `G` (little-endian `[u64; 6]`).
const P384_N: [u64; 6] = [
    0xecec196accc52973, 0x581a0db248b0a77a, 0xc7634d81f4372ddf,
    0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff,
];
/// Curve constant `b` for `y^2 = x^3 - 3x + b (mod p)`.
const P384_B: [u64; 6] = [
    0x2a85c8edd3ec2aef, 0xc656398d8a2ed19d, 0x0314088f5013875a,
    0x181d9c6efe814112, 0x988e056be3f82d19, 0xb3312fa7e23ee7e4,
];
/// Standard base point `G.x`.
const P384_GX: [u64; 6] = [
    0x3a545e3872760ab7, 0x5502f25dbf55296c, 0x59f741e082542a38,
    0x6e1d3b628ba79b98, 0x8eb1c71ef320ad74, 0xaa87ca22be8b0537,
];
/// Standard base point `G.y`.
const P384_GY: [u64; 6] = [
    0x7a431d7c90ea0e5f, 0x0a60b1ce1d7e819d, 0xe9da3113b5f0b8c0,
    0xf8f41dbd289a147c, 0x5d9e98bf9292dc29, 0x3617de4a96262c6f,
];
const P384_P_MINUS_2: [u64; 6] = [
    0x00000000fffffffd, 0xffffffff00000000, 0xfffffffffffffffe,
    0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff,
];
/// `(p + 1) / 4` used for modular square root since `p ≡ 3 (mod 4)`.
const P384_P_PLUS_1_DIV_4: [u64; 6] = [
    0x0000000040000000, 0xbfffffffc0000000, 0xffffffffffffffff,
    0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff,
];
const P384_N_MINUS_2: [u64; 6] = [
    0xecec196accc52971, 0x581a0db248b0a77a, 0xc7634d81f4372ddf,
    0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff,
];

const ZERO: [u64; 6] = [0; 6];
const ONE: [u64; 6] = [1, 0, 0, 0, 0, 0];
const TWO: [u64; 6] = [2, 0, 0, 0, 0, 0];
const THREE: [u64; 6] = [3, 0, 0, 0, 0, 0];

// ============================================================================
// 1. 384-bit Limb & Modular Arithmetic (mod p and mod n)
// ============================================================================

#[inline]
const fn u384_is_zero(a: &[u64; 6]) -> bool {
    (a[0] | a[1] | a[2] | a[3] | a[4] | a[5]) == 0
}

#[inline]
const fn u384_eq(a: &[u64; 6], b: &[u64; 6]) -> bool {
    a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3] && a[4] == b[4] && a[5] == b[5]
}

#[inline]
const fn u384_ge(a: &[u64; 6], b: &[u64; 6]) -> bool {
    let mut i = 6usize;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

#[inline]
fn u384_from_be48(bytes: &[u8; 48]) -> [u64; 6] {
    let rd = |o: usize| {
        u64::from_be_bytes([
            bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3],
            bytes[o + 4], bytes[o + 5], bytes[o + 6], bytes[o + 7],
        ])
    };
    [rd(40), rd(32), rd(24), rd(16), rd(8), rd(0)]
}

#[inline]
fn u384_to_be48(a: &[u64; 6]) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[0..8].copy_from_slice(&a[5].to_be_bytes());
    out[8..16].copy_from_slice(&a[4].to_be_bytes());
    out[16..24].copy_from_slice(&a[3].to_be_bytes());
    out[24..32].copy_from_slice(&a[2].to_be_bytes());
    out[32..40].copy_from_slice(&a[1].to_be_bytes());
    out[40..48].copy_from_slice(&a[0].to_be_bytes());
    out
}

#[inline]
fn u384_add_raw(a: &[u64; 6], b: &[u64; 6]) -> ([u64; 6], u64) {
    let mut out = [0u64; 6];
    let mut carry = 0u128;
    let mut i = 0usize;
    while i < 6 {
        let sum = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
        i += 1;
    }
    (out, carry as u64)
}

#[inline]
fn u384_sub_raw(a: &[u64; 6], b: &[u64; 6]) -> ([u64; 6], u64) {
    let mut out = [0u64; 6];
    let mut borrow = 0u64;
    let mut i = 0usize;
    while i < 6 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = (b1 as u64) | (b2 as u64);
        i += 1;
    }
    (out, borrow)
}

#[inline]
fn mod_add(a: &[u64; 6], b: &[u64; 6], m: &[u64; 6]) -> [u64; 6] {
    let (sum, carry) = u384_add_raw(a, b);
    if carry != 0 || u384_ge(&sum, m) {
        u384_sub_raw(&sum, m).0
    } else {
        sum
    }
}

#[inline]
fn mod_sub(a: &[u64; 6], b: &[u64; 6], m: &[u64; 6]) -> [u64; 6] {
    let (diff, borrow) = u384_sub_raw(a, b);
    if borrow != 0 {
        u384_add_raw(&diff, m).0
    } else {
        diff
    }
}

fn mod_reduce_768(prod: &[u64; 12], m: &[u64; 6]) -> [u64; 6] {
    let mut r = [0u64; 6];
    let mut i = 768usize;
    while i > 0 {
        i -= 1;
        let bit = (prod[i / 64] >> (i % 64)) & 1;
        let carry = r[5] >> 63;
        r[5] = (r[5] << 1) | (r[4] >> 63);
        r[4] = (r[4] << 1) | (r[3] >> 63);
        r[3] = (r[3] << 1) | (r[2] >> 63);
        r[2] = (r[2] << 1) | (r[1] >> 63);
        r[1] = (r[1] << 1) | (r[0] >> 63);
        r[0] = (r[0] << 1) | bit;
        if carry != 0 || u384_ge(&r, m) {
            r = u384_sub_raw(&r, m).0;
        }
    }
    r
}

fn mod_mul(a: &[u64; 6], b: &[u64; 6], m: &[u64; 6]) -> [u64; 6] {
    let mut prod = [0u64; 12];
    let mut i = 0usize;
    while i < 6 {
        let mut carry = 0u128;
        let mut j = 0usize;
        while j < 6 {
            let cur = (prod[i + j] as u128) + (a[i] as u128) * (b[j] as u128) + carry;
            prod[i + j] = cur as u64;
            carry = cur >> 64;
            j += 1;
        }
        prod[i + 6] = carry as u64;
        i += 1;
    }
    mod_reduce_768(&prod, m)
}

fn mod_pow(base: &[u64; 6], exp: &[u64; 6], m: &[u64; 6]) -> [u64; 6] {
    let mut acc = ONE;
    let mut cur = *base;
    let mut i = 0usize;
    while i < 384 {
        if ((exp[i / 64] >> (i % 64)) & 1) != 0 {
            acc = mod_mul(&acc, &cur, m);
        }
        cur = mod_mul(&cur, &cur, m);
        i += 1;
    }
    acc
}

#[inline]
fn fp_add(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] { mod_add(a, b, &P384_P) }
#[inline]
fn fp_sub(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] { mod_sub(a, b, &P384_P) }
#[inline]
fn fp_mul(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] { mod_mul(a, b, &P384_P) }
#[inline]
fn fp_sqr(a: &[u64; 6]) -> [u64; 6] { mod_mul(a, a, &P384_P) }
#[inline]
fn fp_inv(a: &[u64; 6]) -> [u64; 6] { mod_pow(a, &P384_P_MINUS_2, &P384_P) }

#[inline]
fn fn_reduce(a: &[u64; 6]) -> [u64; 6] {
    if u384_ge(a, &P384_N) { u384_sub_raw(a, &P384_N).0 } else { *a }
}
#[inline]
fn fn_mul(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] { mod_mul(a, b, &P384_N) }
#[inline]
fn fn_inv(a: &[u64; 6]) -> [u64; 6] { mod_pow(a, &P384_N_MINUS_2, &P384_N) }

// ============================================================================
// 2. P-384 Affine & Jacobian Projective Curve Arithmetic
// ============================================================================

/// Affine point on NIST `P-384` (`y^2 = x^3 - 3x + b mod p`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P384AffinePoint {
    pub x: [u64; 6],
    pub y: [u64; 6],
}

/// Jacobian projective point `(X : Y : Z)` with `x = X / Z^2, y = Y / Z^3`.
#[derive(Clone, Copy)]
struct P384JacobianPoint {
    x: [u64; 6],
    y: [u64; 6],
    z: [u64; 6],
}

impl P384AffinePoint {
    /// Returns the standard NIST `P-384` base generator point `G`.
    #[inline]
    pub const fn generator() -> Self {
        Self { x: P384_GX, y: P384_GY }
    }

    /// Returns `true` iff `(x, y)` lies on `secp384r1` with `x, y < p`.
    pub fn is_on_curve(&self) -> bool {
        if u384_ge(&self.x, &P384_P) || u384_ge(&self.y, &P384_P) {
            return false;
        }
        let y2 = fp_sqr(&self.y);
        let x2 = fp_sqr(&self.x);
        let x3 = fp_mul(&x2, &self.x);
        let three_x = fp_mul(&THREE, &self.x);
        let rhs = fp_add(&fp_sub(&x3, &three_x), &P384_B);
        u384_eq(&y2, &rhs)
    }

    /// Decodes a SEC1 uncompressed (97B `0x04 || X || Y`) or compressed
    /// (49B `0x02`/`0x03 || X`) public key and validates it lies on `P-384`.
    pub fn from_sec1(bytes: &[u8]) -> Option<Self> {
        match bytes.len() {
            97 if bytes[0] == 0x04 => {
                let mut xb = [0u8; 48];
                let mut yb = [0u8; 48];
                xb.copy_from_slice(&bytes[1..49]);
                yb.copy_from_slice(&bytes[49..97]);
                let pt = Self { x: u384_from_be48(&xb), y: u384_from_be48(&yb) };
                if pt.is_on_curve() { Some(pt) } else { None }
            }
            49 if bytes[0] == 0x02 || bytes[0] == 0x03 => {
                let mut xb = [0u8; 48];
                xb.copy_from_slice(&bytes[1..49]);
                let x = u384_from_be48(&xb);
                if u384_ge(&x, &P384_P) {
                    return None;
                }
                let x2 = fp_sqr(&x);
                let x3 = fp_mul(&x2, &x);
                let rhs = fp_add(&fp_sub(&x3, &fp_mul(&THREE, &x)), &P384_B);
                let mut y = mod_pow(&rhs, &P384_P_PLUS_1_DIV_4, &P384_P);
                if !u384_eq(&fp_sqr(&y), &rhs) {
                    return None;
                }
                let want_odd = (bytes[0] & 1) as u64;
                if (y[0] & 1) != want_odd {
                    y = fp_sub(&ZERO, &y);
                }
                Some(Self { x, y })
            }
            _ => None,
        }
    }

    /// Encodes the affine point in uncompressed SEC1 format (`0x04 || X || Y`).
    pub fn to_sec1_uncompressed(&self) -> [u8; 97] {
        let mut out = [0u8; 97];
        out[0] = 0x04;
        out[1..49].copy_from_slice(&u384_to_be48(&self.x));
        out[49..97].copy_from_slice(&u384_to_be48(&self.y));
        out
    }

    /// Encodes the affine point in compressed SEC1 format (`0x02`/`0x03 || X`).
    pub fn to_sec1_compressed(&self) -> [u8; 49] {
        let mut out = [0u8; 49];
        out[0] = if (self.y[0] & 1) == 0 { 0x02 } else { 0x03 };
        out[1..49].copy_from_slice(&u384_to_be48(&self.x));
        out
    }
}

impl P384JacobianPoint {
    const fn identity() -> Self { Self { x: ZERO, y: ONE, z: ZERO } }
    const fn from_affine(p: P384AffinePoint) -> Self { Self { x: p.x, y: p.y, z: ONE } }
    fn is_identity(&self) -> bool { u384_is_zero(&self.z) }

    /// Point doubling for short Weierstrass curve with `a = -3` (DB-2001-b).
    fn double(&self) -> Self {
        if self.is_identity() || u384_is_zero(&self.y) {
            return Self::identity();
        }
        let delta = fp_sqr(&self.z);
        let gamma = fp_sqr(&self.y);
        let beta = fp_mul(&self.x, &gamma);
        let alpha = fp_mul(&THREE, &fp_mul(&fp_sub(&self.x, &delta), &fp_add(&self.x, &delta)));
        let eight_beta = fp_mul(&[8, 0, 0, 0, 0, 0], &beta);
        let x3 = fp_sub(&fp_sqr(&alpha), &eight_beta);
        let z3 = fp_sub(&fp_sub(&fp_sqr(&fp_add(&self.y, &self.z)), &gamma), &delta);
        let four_beta = fp_mul(&[4, 0, 0, 0, 0, 0], &beta);
        let gamma2 = fp_sqr(&gamma);
        let y3 = fp_sub(&fp_mul(&alpha, &fp_sub(&four_beta, &x3)), &fp_mul(&[8, 0, 0, 0, 0, 0], &gamma2));
        Self { x: x3, y: y3, z: z3 }
    }

    fn add(&self, other: &Self) -> Self {
        if self.is_identity() { return *other; }
        if other.is_identity() { return *self; }
        let z1z1 = fp_sqr(&self.z);
        let z2z2 = fp_sqr(&other.z);
        let u1 = fp_mul(&self.x, &z2z2);
        let u2 = fp_mul(&other.x, &z1z1);
        let s1 = fp_mul(&self.y, &fp_mul(&other.z, &z2z2));
        let s2 = fp_mul(&other.y, &fp_mul(&self.z, &z1z1));
        if u384_eq(&u1, &u2) {
            return if u384_eq(&s1, &s2) { self.double() } else { Self::identity() };
        }
        let h = fp_sub(&u2, &u1);
        let i = fp_sqr(&fp_mul(&TWO, &h));
        let j = fp_mul(&h, &i);
        let r = fp_mul(&TWO, &fp_sub(&s2, &s1));
        let v = fp_mul(&u1, &i);
        let x3 = fp_sub(&fp_sub(&fp_sqr(&r), &j), &fp_mul(&TWO, &v));
        let y3 = fp_sub(&fp_mul(&r, &fp_sub(&v, &x3)), &fp_mul(&TWO, &fp_mul(&s1, &j)));
        let z3 = fp_mul(&fp_sub(&fp_sub(&fp_sqr(&fp_add(&self.z, &other.z)), &z1z1), &z2z2), &h);
        Self { x: x3, y: y3, z: z3 }
    }

    fn to_affine(&self) -> Option<P384AffinePoint> {
        if self.is_identity() {
            return None;
        }
        let z_inv = fp_inv(&self.z);
        let z_inv2 = fp_sqr(&z_inv);
        let z_inv3 = fp_mul(&z_inv2, &z_inv);
        Some(P384AffinePoint { x: fp_mul(&self.x, &z_inv2), y: fp_mul(&self.y, &z_inv3) })
    }
}

fn scalar_mul(k: &[u64; 6], p: P384AffinePoint) -> P384JacobianPoint {
    let mut acc = P384JacobianPoint::identity();
    let base = P384JacobianPoint::from_affine(p);
    let mut i = 384usize;
    while i > 0 {
        i -= 1;
        acc = acc.double();
        if ((k[i / 64] >> (i % 64)) & 1) != 0 {
            acc = acc.add(&base);
        }
    }
    acc
}

/// Computes `k * G` on NIST `P-384` and returns the affine result (or `None` at infinity).
pub fn p384_scalar_mul_base(k: &[u64; 6]) -> Option<P384AffinePoint> {
    scalar_mul(k, P384AffinePoint::generator()).to_affine()
}

// ============================================================================
// 3. Signature Decoding & ECDSA-P384-SHA384 Verification
// ============================================================================

fn parse_der_int_48(input: &[u8]) -> Option<([u8; 48], &[u8])> {
    if input.len() < 3 || input[0] != 0x02 {
        return None;
    }
    let len = input[1] as usize;
    if len == 0 || input.len() < 2 + len {
        return None;
    }
    let val = &input[2..2 + len];
    if (val[0] & 0x80) != 0 {
        return None;
    }
    if len > 1 && val[0] == 0 && (val[1] & 0x80) == 0 {
        return None;
    }
    let stripped = if val[0] == 0 && len > 1 { &val[1..] } else { val };
    if stripped.len() > 48 {
        return None;
    }
    let mut out = [0u8; 48];
    out[48 - stripped.len()..].copy_from_slice(stripped);
    Some((out, &input[2 + len..]))
}

/// Parses either a raw 96-byte `(r || s)` or a strict ASN.1 DER `Ecdsa-Sig-Value`.
pub fn parse_ecdsa_p384_signature(sig: &[u8]) -> Option<([u8; 48], [u8; 48])> {
    if sig.len() == 96 {
        let mut r = [0u8; 48];
        let mut s = [0u8; 48];
        r.copy_from_slice(&sig[0..48]);
        s.copy_from_slice(&sig[48..96]);
        return Some((r, s));
    }
    if sig.len() < 8 || sig[0] != 0x30 {
        return None;
    }
    let (seq_len, off) = if sig[1] < 0x80 {
        (sig[1] as usize, 2usize)
    } else if sig[1] == 0x81 && sig.len() >= 3 && sig[2] >= 0x80 {
        (sig[2] as usize, 3usize)
    } else {
        return None;
    };
    if off + seq_len != sig.len() {
        return None;
    }
    let (r, rest) = parse_der_int_48(&sig[off..])?;
    let (s, tail) = parse_der_int_48(rest)?;
    if !tail.is_empty() {
        return None;
    }
    Some((r, s))
}

/// Verifies an `ECDSA-P384` signature over a precomputed 48-byte digest (`digest_48`).
pub fn verify_ecdsa_p384_digest(pubkey_sec1: &[u8], digest_48: &[u8; 48], sig: &[u8]) -> bool {
    let q = match P384AffinePoint::from_sec1(pubkey_sec1) {
        Some(pt) => pt,
        None => return false,
    };
    let (r_bytes, s_bytes) = match parse_ecdsa_p384_signature(sig) {
        Some(pair) => pair,
        None => return false,
    };
    let r = u384_from_be48(&r_bytes);
    let s = u384_from_be48(&s_bytes);
    if u384_is_zero(&r) || u384_ge(&r, &P384_N) || u384_is_zero(&s) || u384_ge(&s, &P384_N) {
        return false;
    }
    let z = fn_reduce(&u384_from_be48(digest_48));
    let w = fn_inv(&s);
    let u1 = fn_mul(&z, &w);
    let u2 = fn_mul(&r, &w);
    let p1 = scalar_mul(&u1, P384AffinePoint::generator());
    let p2 = scalar_mul(&u2, q);
    match p1.add(&p2).to_affine() {
        Some(pt) => u384_eq(&fn_reduce(&pt.x), &r),
        None => false,
    }
}

/// Verifies an `ECDSA-P384-SHA384` signature over `message`, hashing with `crate::sha384`.
pub fn verify_ecdsa_p384_sha384(pubkey_sec1: &[u8], message: &[u8], sig: &[u8]) -> bool {
    let digest = sha384(message);
    verify_ecdsa_p384_digest(pubkey_sec1, &digest, sig)
}
