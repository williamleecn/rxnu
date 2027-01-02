#![forbid(unsafe_code)]

//! Pure Safe Zero-`alloc` (`#![no_std]`) NIST FIPS 186-5 `P-256` (`secp256r1`)
//! Short-Weierstrass Elliptic Curve & `ECDSA-P256-SHA256` Signature Verifier.
//!
//! Supports SEC1 uncompressed (65B) and compressed (33B) public keys, raw 64B
//! `(r || s)` and strict ASN.1 DER signatures, and reuses `crate::sha256`.

use crate::sha256;

/// Prime modulus `p = 2^256 - 2^224 + 2^192 + 2^96 - 1` (little-endian limbs).
const P256_P: [u64; 4] = [0xffffffffffffffff, 0x00000000ffffffff, 0x0000000000000000, 0xffffffff00000001];
/// Group order `n` of base point `G` (little-endian limbs).
const P256_N: [u64; 4] = [0xf3b9cac2fc632551, 0xbce6faada7179e84, 0xffffffffffffffff, 0xffffffff00000000];
/// Curve constant `b` for `y^2 = x^3 - 3x + b (mod p)`.
const P256_B: [u64; 4] = [0x3bce3c3e27d2604b, 0x651d06b0cc53b0f6, 0xb3ebbd55769886bc, 0x5ac635d8aa3a93e7];
/// Base point `G.x`.
const P256_GX: [u64; 4] = [0xf4a13945d898c296, 0x77037d812deb33a0, 0xf8bce6e563a440f2, 0x6b17d1f2e12c4247];
/// Base point `G.y`.
const P256_GY: [u64; 4] = [0xcbb6406837bf51f5, 0x2bce33576b315ece, 0x8ee7eb4a7c0f9e16, 0x4fe342e2fe1a7f9b];
const P256_P_MINUS_2: [u64; 4] = [0xfffffffffffffffd, 0x00000000ffffffff, 0x0000000000000000, 0xffffffff00000001];
const P256_P_PLUS_1_DIV_4: [u64; 4] = [0x0000000000000000, 0x0000000040000000, 0x4000000000000000, 0x3fffffffc0000000];
const P256_N_MINUS_2: [u64; 4] = [0xf3b9cac2fc63254f, 0xbce6faada7179e84, 0xffffffffffffffff, 0xffffffff00000000];

const ZERO: [u64; 4] = [0, 0, 0, 0];
const ONE: [u64; 4] = [1, 0, 0, 0];
const TWO: [u64; 4] = [2, 0, 0, 0];
const THREE: [u64; 4] = [3, 0, 0, 0];

// ============================================================================
// 1. 256-bit Limb & Modular Arithmetic (mod p and mod n)
// ============================================================================

#[inline]
const fn u256_is_zero(a: &[u64; 4]) -> bool { (a[0] | a[1] | a[2] | a[3]) == 0 }

#[inline]
const fn u256_eq(a: &[u64; 4], b: &[u64; 4]) -> bool {
    a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3]
}

#[inline]
const fn u256_ge(a: &[u64; 4], b: &[u64; 4]) -> bool {
    if a[3] != b[3] { return a[3] > b[3]; }
    if a[2] != b[2] { return a[2] > b[2]; }
    if a[1] != b[1] { return a[1] > b[1]; }
    a[0] >= b[0]
}

#[inline]
const fn u256_lt(a: &[u64; 4], b: &[u64; 4]) -> bool { !u256_ge(a, b) }

#[inline]
fn u256_from_be32(bytes: &[u8; 32]) -> [u64; 4] {
    let rd = |o: usize| u64::from_be_bytes([
        bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3],
        bytes[o + 4], bytes[o + 5], bytes[o + 6], bytes[o + 7],
    ]);
    [rd(24), rd(16), rd(8), rd(0)]
}

#[inline]
fn u256_to_be32(a: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&a[3].to_be_bytes());
    out[8..16].copy_from_slice(&a[2].to_be_bytes());
    out[16..24].copy_from_slice(&a[1].to_be_bytes());
    out[24..32].copy_from_slice(&a[0].to_be_bytes());
    out
}

#[inline]
fn u256_add_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    let mut i = 0usize;
    while i < 4 {
        let sum = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
        i += 1;
    }
    (out, carry as u64)
}

#[inline]
fn u256_sub_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    let mut i = 0usize;
    while i < 4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = (b1 as u64) | (b2 as u64);
        i += 1;
    }
    (out, borrow)
}

#[inline]
fn mod_add(a: &[u64; 4], b: &[u64; 4], m: &[u64; 4]) -> [u64; 4] {
    let (sum, carry) = u256_add_raw(a, b);
    if carry != 0 || u256_ge(&sum, m) { u256_sub_raw(&sum, m).0 } else { sum }
}

#[inline]
fn mod_sub(a: &[u64; 4], b: &[u64; 4], m: &[u64; 4]) -> [u64; 4] {
    let (diff, borrow) = u256_sub_raw(a, b);
    if borrow != 0 { u256_add_raw(&diff, m).0 } else { diff }
}

fn mod_reduce_512(prod: &[u64; 8], m: &[u64; 4]) -> [u64; 4] {
    let mut r = [0u64; 4];
    let mut i = 512usize;
    while i > 0 {
        i -= 1;
        let bit = (prod[i / 64] >> (i % 64)) & 1;
        let carry = r[3] >> 63;
        r[3] = (r[3] << 1) | (r[2] >> 63);
        r[2] = (r[2] << 1) | (r[1] >> 63);
        r[1] = (r[1] << 1) | (r[0] >> 63);
        r[0] = (r[0] << 1) | bit;
        if carry != 0 || u256_ge(&r, m) {
            r = u256_sub_raw(&r, m).0;
        }
    }
    r
}

fn mod_mul(a: &[u64; 4], b: &[u64; 4], m: &[u64; 4]) -> [u64; 4] {
    let mut prod = [0u64; 8];
    let mut i = 0usize;
    while i < 4 {
        let mut carry = 0u128;
        let mut j = 0usize;
        while j < 4 {
            let cur = (prod[i + j] as u128) + (a[i] as u128) * (b[j] as u128) + carry;
            prod[i + j] = cur as u64;
            carry = cur >> 64;
            j += 1;
        }
        prod[i + 4] = carry as u64;
        i += 1;
    }
    mod_reduce_512(&prod, m)
}

fn mod_pow(base: &[u64; 4], exp: &[u64; 4], m: &[u64; 4]) -> [u64; 4] {
    let mut acc = ONE;
    let mut cur = *base;
    let mut i = 0usize;
    while i < 256 {
        if ((exp[i / 64] >> (i % 64)) & 1) != 0 {
            acc = mod_mul(&acc, &cur, m);
        }
        cur = mod_mul(&cur, &cur, m);
        i += 1;
    }
    acc
}

#[inline] fn fp_add(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] { mod_add(a, b, &P256_P) }
#[inline] fn fp_sub(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] { mod_sub(a, b, &P256_P) }
#[inline] fn fp_mul(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] { mod_mul(a, b, &P256_P) }
#[inline] fn fp_sqr(a: &[u64; 4]) -> [u64; 4] { mod_mul(a, a, &P256_P) }
#[inline] fn fp_inv(a: &[u64; 4]) -> Option<[u64; 4]> {
    if u256_is_zero(a) { None } else { Some(mod_pow(a, &P256_P_MINUS_2, &P256_P)) }
}
#[inline] fn fp_sqrt(a: &[u64; 4]) -> Option<[u64; 4]> {
    let root = mod_pow(a, &P256_P_PLUS_1_DIV_4, &P256_P);
    if u256_eq(&fp_sqr(&root), a) { Some(root) } else { None }
}
#[inline] fn fn_add(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] { mod_add(a, b, &P256_N) }
#[inline] fn fn_mul(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] { mod_mul(a, b, &P256_N) }
#[inline] fn fn_inv(a: &[u64; 4]) -> Option<[u64; 4]> {
    if u256_is_zero(a) { None } else { Some(mod_pow(a, &P256_N_MINUS_2, &P256_N)) }
}

// ============================================================================
// 2. Affine & Jacobian Point Operations (Short-Weierstrass a = -3)
// ============================================================================

/// Affine point `(x, y)` on NIST `P-256` (`secp256r1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P256AffinePoint {
    pub x: [u64; 4],
    pub y: [u64; 4],
}

impl P256AffinePoint {
    /// Returns the NIST `P-256` generator base point `G`.
    pub const fn generator() -> Self { Self { x: P256_GX, y: P256_GY } }

    /// Checks `x < p`, `y < p`, and `y^2 == x^3 - 3x + b (mod p)`.
    pub fn is_on_curve(&self) -> bool {
        if !u256_lt(&self.x, &P256_P) || !u256_lt(&self.y, &P256_P) {
            return false;
        }
        let lhs = fp_sqr(&self.y);
        let x3 = fp_mul(&fp_sqr(&self.x), &self.x);
        let rhs = fp_add(&fp_sub(&x3, &fp_mul(&THREE, &self.x)), &P256_B);
        u256_eq(&lhs, &rhs)
    }

    /// Parses a SEC1 uncompressed (65B `0x04`) or compressed (33B `0x02`/`0x03`) key.
    pub fn from_sec1_bytes(pubkey: &[u8]) -> Option<Self> {
        match pubkey.len() {
            65 if pubkey[0] == 0x04 => {
                let mut xb = [0u8; 32];
                let mut yb = [0u8; 32];
                xb.copy_from_slice(&pubkey[1..33]);
                yb.copy_from_slice(&pubkey[33..65]);
                let pt = Self { x: u256_from_be32(&xb), y: u256_from_be32(&yb) };
                if pt.is_on_curve() { Some(pt) } else { None }
            }
            33 if pubkey[0] == 0x02 || pubkey[0] == 0x03 => {
                let mut xb = [0u8; 32];
                xb.copy_from_slice(&pubkey[1..33]);
                let x = u256_from_be32(&xb);
                if !u256_lt(&x, &P256_P) {
                    return None;
                }
                let x3 = fp_mul(&fp_sqr(&x), &x);
                let rhs = fp_add(&fp_sub(&x3, &fp_mul(&THREE, &x)), &P256_B);
                let mut y = fp_sqrt(&rhs)?;
                if (y[0] & 1) != ((pubkey[0] & 1) as u64) {
                    y = fp_sub(&ZERO, &y);
                }
                let pt = Self { x, y };
                if pt.is_on_curve() { Some(pt) } else { None }
            }
            _ => None,
        }
    }

    /// Encodes the affine point as a 65-byte SEC1 uncompressed public key.
    pub fn to_sec1_uncompressed(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&u256_to_be32(&self.x));
        out[33..65].copy_from_slice(&u256_to_be32(&self.y));
        out
    }

    /// Encodes the affine point as a 33-byte SEC1 compressed public key.
    pub fn to_sec1_compressed(&self) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[0] = if (self.y[0] & 1) != 0 { 0x03 } else { 0x02 };
        out[1..33].copy_from_slice(&u256_to_be32(&self.x));
        out
    }
}

#[derive(Clone, Copy)]
struct JacobianPoint { x: [u64; 4], y: [u64; 4], z: [u64; 4], infinity: bool }

impl JacobianPoint {
    const INFINITY: Self = Self { x: ZERO, y: ONE, z: ZERO, infinity: true };

    const fn from_affine(p: &P256AffinePoint) -> Self {
        Self { x: p.x, y: p.y, z: ONE, infinity: false }
    }

    fn double(&self) -> Self {
        if self.infinity || u256_is_zero(&self.y) {
            return Self::INFINITY;
        }
        let z2 = fp_sqr(&self.z);
        let m = fp_mul(&THREE, &fp_mul(&fp_sub(&self.x, &z2), &fp_add(&self.x, &z2)));
        let y2 = fp_sqr(&self.y);
        let s = fp_mul(&[4, 0, 0, 0], &fp_mul(&self.x, &y2));
        let x3 = fp_sub(&fp_sqr(&m), &fp_mul(&TWO, &s));
        let y4 = fp_sqr(&y2);
        let y3 = fp_sub(&fp_mul(&m, &fp_sub(&s, &x3)), &fp_mul(&[8, 0, 0, 0], &y4));
        let z3 = fp_mul(&TWO, &fp_mul(&self.y, &self.z));
        Self { x: x3, y: y3, z: z3, infinity: false }
    }

    fn add(&self, q: &Self) -> Self {
        if self.infinity { return *q; }
        if q.infinity { return *self; }
        let z1z1 = fp_sqr(&self.z);
        let z2z2 = fp_sqr(&q.z);
        let u1 = fp_mul(&self.x, &z2z2);
        let u2 = fp_mul(&q.x, &z1z1);
        let s1 = fp_mul(&self.y, &fp_mul(&q.z, &z2z2));
        let s2 = fp_mul(&q.y, &fp_mul(&self.z, &z1z1));
        if u256_eq(&u1, &u2) {
            return if u256_eq(&s1, &s2) { self.double() } else { Self::INFINITY };
        }
        let h = fp_sub(&u2, &u1);
        let hh = fp_sqr(&h);
        let hhh = fp_mul(&h, &hh);
        let r = fp_sub(&s2, &s1);
        let u1hh = fp_mul(&u1, &hh);
        let x3 = fp_sub(&fp_sub(&fp_sqr(&r), &hhh), &fp_mul(&TWO, &u1hh));
        let y3 = fp_sub(&fp_mul(&r, &fp_sub(&u1hh, &x3)), &fp_mul(&s1, &hhh));
        let z3 = fp_mul(&fp_mul(&self.z, &q.z), &h);
        Self { x: x3, y: y3, z: z3, infinity: false }
    }

    fn scalar_mul(k: &[u64; 4], p: &P256AffinePoint) -> Self {
        let mut acc = Self::INFINITY;
        let base = Self::from_affine(p);
        let mut i = 256usize;
        while i > 0 {
            i -= 1;
            acc = acc.double();
            if ((k[i / 64] >> (i % 64)) & 1) != 0 {
                acc = acc.add(&base);
            }
        }
        acc
    }

    fn to_affine(&self) -> Option<P256AffinePoint> {
        if self.infinity || u256_is_zero(&self.z) {
            return None;
        }
        let z_inv = fp_inv(&self.z)?;
        let z_inv2 = fp_sqr(&z_inv);
        let z_inv3 = fp_mul(&z_inv2, &z_inv);
        Some(P256AffinePoint { x: fp_mul(&self.x, &z_inv2), y: fp_mul(&self.y, &z_inv3) })
    }
}

// ============================================================================
// 3. ECDSA-P256 Signature Decoding & Verification
// ============================================================================

/// Validated `ECDSA-P256` signature pair `(r, s)` with `r, s in [1, n - 1]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcdsaP256Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
}

fn parse_der_int_u256(slice: &[u8]) -> Option<([u64; 4], usize)> {
    if slice.len() < 3 || slice[0] != 0x02 { return None; }
    let len = slice[1] as usize;
    if len == 0 || (len & 0x80) != 0 || 2 + len > slice.len() { return None; }
    let body = &slice[2..2 + len];
    if (body[0] & 0x80) != 0 { return None; }
    if len > 1 && body[0] == 0x00 && (body[1] & 0x80) == 0 { return None; }
    let trimmed = if body[0] == 0x00 { &body[1..] } else { body };
    if trimmed.len() > 32 { return None; }
    let mut be32 = [0u8; 32];
    be32[32 - trimmed.len()..].copy_from_slice(trimmed);
    Some((u256_from_be32(&be32), 2 + len))
}

impl EcdsaP256Signature {
    /// Parses a raw 64-byte `(r_be32 || s_be32)` signature.
    pub fn from_raw64(raw: &[u8]) -> Option<Self> {
        if raw.len() != 64 { return None; }
        let mut rb = [0u8; 32];
        let mut sb = [0u8; 32];
        rb.copy_from_slice(&raw[0..32]);
        sb.copy_from_slice(&raw[32..64]);
        let (r, s) = (u256_from_be32(&rb), u256_from_be32(&sb));
        if u256_is_zero(&r) || !u256_lt(&r, &P256_N) || u256_is_zero(&s) || !u256_lt(&s, &P256_N) {
            return None;
        }
        Some(Self { r, s })
    }

    /// Parses a strict ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` signature.
    pub fn from_der(der: &[u8]) -> Option<Self> {
        if der.len() < 8 || der[0] != 0x30 || (der[1] & 0x80) != 0 { return None; }
        let seq_len = der[1] as usize;
        if 2 + seq_len != der.len() { return None; }
        let inner = &der[2..];
        let (r, used_r) = parse_der_int_u256(inner)?;
        let (s, used_s) = parse_der_int_u256(&inner[used_r..])?;
        if used_r + used_s != inner.len() { return None; }
        if u256_is_zero(&r) || !u256_lt(&r, &P256_N) || u256_is_zero(&s) || !u256_lt(&s, &P256_N) {
            return None;
        }
        Some(Self { r, s })
    }
}

/// Derives the 65-byte uncompressed SEC1 public key for a secret scalar in `[1, n - 1]`.
pub fn p256_public_key_from_secret(sk_be32: &[u8; 32]) -> Option<[u8; 65]> {
    let k = u256_from_be32(sk_be32);
    if u256_is_zero(&k) || !u256_lt(&k, &P256_N) { return None; }
    let pt = JacobianPoint::scalar_mul(&k, &P256AffinePoint::generator()).to_affine()?;
    Some(pt.to_sec1_uncompressed())
}

/// Verifies an `ECDSA-P256` signature over a prehashed 32-byte digest.
pub fn ecdsa_p256_verify_prehashed(
    pubkey_sec1: &[u8],
    digest32: &[u8; 32],
    sig: &EcdsaP256Signature,
) -> bool {
    let q = match P256AffinePoint::from_sec1_bytes(pubkey_sec1) {
        Some(pt) => pt,
        None => return false,
    };
    if u256_is_zero(&sig.r) || !u256_lt(&sig.r, &P256_N) || u256_is_zero(&sig.s) || !u256_lt(&sig.s, &P256_N) {
        return false;
    }
    let mut z = u256_from_be32(digest32);
    if u256_ge(&z, &P256_N) { z = u256_sub_raw(&z, &P256_N).0; }
    let w = match fn_inv(&sig.s) { Some(v) => v, None => return false };
    let u1 = fn_mul(&z, &w);
    let u2 = fn_mul(&sig.r, &w);
    let sum = JacobianPoint::scalar_mul(&u1, &P256AffinePoint::generator())
        .add(&JacobianPoint::scalar_mul(&u2, &q));
    let mut v = match sum.to_affine() { Some(pt) => pt.x, None => return false };
    if u256_ge(&v, &P256_N) { v = u256_sub_raw(&v, &P256_N).0; }
    let _ = fn_add;
    u256_eq(&v, &sig.r)
}

/// Verifies an `ECDSA-P256-SHA256` signature (either raw 64B or strict ASN.1 DER).
pub fn ecdsa_p256_sha256_verify(pubkey_sec1: &[u8], msg: &[u8], sig_raw_or_der: &[u8]) -> bool {
    let sig = match EcdsaP256Signature::from_raw64(sig_raw_or_der)
        .or_else(|| EcdsaP256Signature::from_der(sig_raw_or_der))
    {
        Some(s) => s,
        None => return false,
    };
    let digest = sha256(msg);
    ecdsa_p256_verify_prehashed(pubkey_sec1, &digest, &sig)
}
