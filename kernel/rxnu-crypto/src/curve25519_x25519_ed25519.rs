#![forbid(unsafe_code)]

//! Pure Safe Zero-`alloc` (`#![no_std]`) RFC 7748 `X25519` ECDH Key Agreement
//! & RFC 8032 Pure `Ed25519` Digital Signature Signer / Strict Verifier.
//!
//! Reuses `crate::curve25519` (`GF(2^255 - 19)` radix-`2^51` ladder, Edwards
//! extended coordinates, and `crate::sha512`) with zero duplicate math and
//! adds low-order shared-secret rejection, scalar/y canonicality guards, and
//! typed error reporting.

use crate::consts::ED25519_L;
pub use crate::curve25519::{
    ed25519_public_key, ed25519_sign, ed25519_verify, x25519, x25519_basepoint,
};

/// Errors returned by RFC 7748 / RFC 8032 strict helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve25519Error {
    /// Computed X25519 shared secret was all zeros (low-order / small-subgroup peer key).
    LowOrderPoint,
    /// Compressed Ed25519 public key encoding was non-canonical or off-curve.
    InvalidPublicKey,
    /// Signature scalar `S` was non-canonical (`S >= L`).
    NonCanonicalScalar,
    /// Signature verification equation failed.
    InvalidSignature,
}

/// Applies RFC 7748 Section 5 scalar clamping in place:
/// `s[0] &= 248; s[31] &= 127; s[31] |= 64;`.
#[inline]
pub fn x25519_clamp_scalar(scalar: &mut [u8; 32]) {
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
}

/// Computes the RFC 7748 `X25519` shared secret and rejects all-zero output
/// produced by low-order peer points (RFC 7748 Section 6.1) in constant time.
pub fn x25519_shared_secret(
    scalar: &[u8; 32],
    peer_pubkey: &[u8; 32],
) -> Result<[u8; 32], Curve25519Error> {
    let ss = x25519(scalar, peer_pubkey);
    let mut acc = 0u8;
    let mut i = 0usize;
    while i < 32 {
        acc |= ss[i];
        i += 1;
    }
    if acc == 0 {
        Err(Curve25519Error::LowOrderPoint)
    } else {
        Ok(ss)
    }
}

/// Returns `true` iff `s` (little-endian 256-bit integer) satisfies `s < L`
/// where `L = 2^252 + 27742317777372353535851937790883648493`.
pub fn ed25519_scalar_is_canonical(s: &[u8; 32]) -> bool {
    let mut w = [0u64; 5];
    let mut i = 0usize;
    while i < 4 {
        let j = i * 8;
        w[i] = u64::from_le_bytes([
            s[j], s[j + 1], s[j + 2], s[j + 3], s[j + 4], s[j + 5], s[j + 6], s[j + 7],
        ]);
        i += 1;
    }
    let mut idx = 5usize;
    while idx > 0 {
        idx -= 1;
        if w[idx] != ED25519_L[idx] {
            return w[idx] < ED25519_L[idx];
        }
    }
    false
}

/// Returns `true` iff the lower 255 bits of `enc` represent a canonical field
/// element `y < 2^255 - 19`.
pub fn ed25519_is_canonical_y(enc: &[u8; 32]) -> bool {
    // p = 2^255 - 19 = [0xffffffffffffffed, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]
    const P_LE: [u64; 4] = [
        0xffff_ffff_ffff_ffed,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x7fff_ffff_ffff_ffff,
    ];
    let mut y = *enc;
    y[31] &= 0x7f;
    let w = [
        u64::from_le_bytes([y[0], y[1], y[2], y[3], y[4], y[5], y[6], y[7]]),
        u64::from_le_bytes([y[8], y[9], y[10], y[11], y[12], y[13], y[14], y[15]]),
        u64::from_le_bytes([y[16], y[17], y[18], y[19], y[20], y[21], y[22], y[23]]),
        u64::from_le_bytes([y[24], y[25], y[26], y[27], y[28], y[29], y[30], y[31]]),
    ];
    let mut i = 4usize;
    while i > 0 {
        i -= 1;
        if w[i] != P_LE[i] {
            return w[i] < P_LE[i];
        }
    }
    false
}

/// Derives the 32-byte compressed RFC 8032 `Ed25519` public key from a 32-byte seed.
#[inline]
pub fn ed25519_public_key_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_public_key(seed)
}

/// Signs `msg` with a 32-byte RFC 8032 `Ed25519` private seed, returning the 64-byte signature.
#[inline]
pub fn ed25519_sign_msg(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    ed25519_sign(seed, msg)
}

/// Strictly verifies an RFC 8032 `Ed25519` signature, rejecting non-canonical
/// `y >= 2^255 - 19` public keys and non-canonical `S >= L` scalars.
pub fn ed25519_verify_strict(
    pubkey: &[u8; 32],
    msg: &[u8],
    sig: &[u8; 64],
) -> Result<(), Curve25519Error> {
    if !ed25519_is_canonical_y(pubkey) {
        return Err(Curve25519Error::InvalidPublicKey);
    }
    let mut r_enc = [0u8; 32];
    r_enc.copy_from_slice(&sig[0..32]);
    if !ed25519_is_canonical_y(&r_enc) {
        return Err(Curve25519Error::InvalidSignature);
    }
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&sig[32..64]);
    if !ed25519_scalar_is_canonical(&s_bytes) {
        return Err(Curve25519Error::NonCanonicalScalar);
    }
    if ed25519_verify(pubkey, msg, sig) {
        Ok(())
    } else {
        Err(Curve25519Error::InvalidSignature)
    }
}
