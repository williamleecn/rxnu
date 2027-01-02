#![forbid(unsafe_code)]

//! Pure Safe Rust (`#![no_std]`, zero `alloc`) RFC 3394 AES Key Wrap & Unwrap
//! for 128-bit and 256-bit Key Encryption Keys (KEKs).
//!
//! Reuses the FIPS 197 single-block AES-128 / AES-256 primitives from
//! `crate::aes_xts` and verifies the 64-bit integrity check value in constant
//! time via `crate::ct_eq_slice`.

use crate::aes_xts::{aes_decrypt_block, aes_encrypt_block, expand_key};
use crate::ct_eq_slice;

/// Default 64-bit Initial Value specified in RFC 3394 Section 2.2.3.1.
pub const RFC3394_DEFAULT_IV: [u8; 8] = [0xA6; 8];

/// Maximum number of 64-bit plaintext key blocks supported without heap allocation
/// (`64 * 8 = 512` bytes).
pub const RFC3394_MAX_KEY_BLOCKS: usize = 64;

/// Errors returned by RFC 3394 AES Key Wrap / Unwrap operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AesKwError {
    /// Input length is too short or not a multiple of 8 bytes.
    InvalidLength,
    /// Input exceeds the fixed stack buffer bound (`RFC3394_MAX_KEY_BLOCKS * 8`).
    TooLarge,
    /// Destination slice is smaller than the required output length.
    OutputTooSmall,
    /// Constant-time integrity check on `RFC3394_DEFAULT_IV` failed during unwrap.
    IntegrityCheckFailed,
}

fn wrap_with_iv(
    rks: &[[u8; 16]; 15],
    rounds: usize,
    iv: &[u8; 8],
    plain: &[u8],
    out: &mut [u8],
) -> Result<usize, AesKwError> {
    if plain.len() < 16 || (plain.len() % 8) != 0 {
        return Err(AesKwError::InvalidLength);
    }
    let n = plain.len() / 8;
    if n > RFC3394_MAX_KEY_BLOCKS {
        return Err(AesKwError::TooLarge);
    }
    let needed = plain.len() + 8;
    if out.len() < needed {
        return Err(AesKwError::OutputTooSmall);
    }

    let mut a = *iv;
    let mut r = [[0u8; 8]; RFC3394_MAX_KEY_BLOCKS];
    for i in 0..n {
        r[i].copy_from_slice(&plain[i * 8..i * 8 + 8]);
    }

    for j in 0..6usize {
        for i in 0..n {
            let mut blk = [0u8; 16];
            blk[..8].copy_from_slice(&a);
            blk[8..16].copy_from_slice(&r[i]);
            let b = aes_encrypt_block(rks, rounds, &blk);
            let t = ((n * j) + (i + 1)) as u64;
            let t_bytes = t.to_be_bytes();
            for k in 0..8 {
                a[k] = b[k] ^ t_bytes[k];
            }
            r[i].copy_from_slice(&b[8..16]);
        }
    }

    out[..8].copy_from_slice(&a);
    for i in 0..n {
        out[(i + 1) * 8..(i + 2) * 8].copy_from_slice(&r[i]);
    }
    Ok(needed)
}

fn unwrap_with_iv(
    rks: &[[u8; 16]; 15],
    rounds: usize,
    iv: &[u8; 8],
    wrapped: &[u8],
    out: &mut [u8],
) -> Result<usize, AesKwError> {
    if wrapped.len() < 24 || (wrapped.len() % 8) != 0 {
        return Err(AesKwError::InvalidLength);
    }
    let n = (wrapped.len() / 8) - 1;
    if n > RFC3394_MAX_KEY_BLOCKS {
        return Err(AesKwError::TooLarge);
    }
    let needed = n * 8;
    if out.len() < needed {
        return Err(AesKwError::OutputTooSmall);
    }

    let mut a = [0u8; 8];
    a.copy_from_slice(&wrapped[..8]);
    let mut r = [[0u8; 8]; RFC3394_MAX_KEY_BLOCKS];
    for i in 0..n {
        r[i].copy_from_slice(&wrapped[(i + 1) * 8..(i + 2) * 8]);
    }

    for j in (0..6usize).rev() {
        for i in (0..n).rev() {
            let t = ((n * j) + (i + 1)) as u64;
            let t_bytes = t.to_be_bytes();
            let mut blk = [0u8; 16];
            for k in 0..8 {
                blk[k] = a[k] ^ t_bytes[k];
            }
            blk[8..16].copy_from_slice(&r[i]);
            let b = aes_decrypt_block(rks, rounds, &blk);
            a.copy_from_slice(&b[..8]);
            r[i].copy_from_slice(&b[8..16]);
        }
    }

    if !ct_eq_slice(&a, iv) {
        return Err(AesKwError::IntegrityCheckFailed);
    }

    for i in 0..n {
        out[i * 8..i * 8 + 8].copy_from_slice(&r[i]);
    }
    Ok(needed)
}

/// Wraps `plain` using RFC 3394 AES-128 Key Wrap into `out`, returning bytes written.
pub fn aes128_key_wrap_rfc3394(
    kek: &[u8; 16],
    plain: &[u8],
    out: &mut [u8],
) -> Result<usize, AesKwError> {
    let rks = expand_key::<4, 10>(kek);
    wrap_with_iv(&rks, 10, &RFC3394_DEFAULT_IV, plain, out)
}

/// Unwraps `wrapped` using RFC 3394 AES-128 Key Unwrap into `out`, returning bytes written.
pub fn aes128_key_unwrap_rfc3394(
    kek: &[u8; 16],
    wrapped: &[u8],
    out: &mut [u8],
) -> Result<usize, AesKwError> {
    let rks = expand_key::<4, 10>(kek);
    unwrap_with_iv(&rks, 10, &RFC3394_DEFAULT_IV, wrapped, out)
}

/// Wraps `plain` using RFC 3394 AES-256 Key Wrap into `out`, returning bytes written.
pub fn aes256_key_wrap_rfc3394(
    kek: &[u8; 32],
    plain: &[u8],
    out: &mut [u8],
) -> Result<usize, AesKwError> {
    let rks = expand_key::<8, 14>(kek);
    wrap_with_iv(&rks, 14, &RFC3394_DEFAULT_IV, plain, out)
}

/// Unwraps `wrapped` using RFC 3394 AES-256 Key Unwrap into `out`, returning bytes written.
pub fn aes256_key_unwrap_rfc3394(
    kek: &[u8; 32],
    wrapped: &[u8],
    out: &mut [u8],
) -> Result<usize, AesKwError> {
    let rks = expand_key::<8, 14>(kek);
    unwrap_with_iv(&rks, 14, &RFC3394_DEFAULT_IV, wrapped, out)
}
