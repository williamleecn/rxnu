#![forbid(unsafe_code)]

//! Pure Safe Zero-`alloc` (`#![no_std]`) NIST SP 800-132 `PBKDF2`, RFC 5869
//! `HKDF-SHA384` / `HKDF-SHA512`, and FIPS 197 / NIST SP 800-38A / RFC 4493
//! `AES-128/256-CBC` & `AES-128/256-CMAC`.
//!
//! Reuses `crate::Sha256`, `crate::Sha384`, `crate::Sha512`, `crate::hmac_sha384`,
//! `crate::hmac_sha512`, and `crate::aes_xts::{aes_decrypt_block, aes_encrypt_block, expand_key}`.

use crate::aes_xts::{aes_decrypt_block, aes_encrypt_block, expand_key};
use crate::{hmac_sha384, hmac_sha512, sha256, sha384, sha512, Sha256, Sha384, Sha512};

/// Errors returned by KDF, CBC, and CMAC operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoKdfError {
    /// PBKDF2 iteration count must be at least 1.
    InvalidIterations,
    /// Requested output length exceeds the specification limit.
    OutputTooLong,
    /// Buffer length is not a multiple of the 16-byte AES block size.
    InvalidBlockLength,
}

#[inline]
fn xor_block(dst: &mut [u8; 16], src: &[u8; 16]) {
    let mut i = 0usize;
    while i < 16 {
        dst[i] ^= src[i];
        i += 1;
    }
}

#[inline]
fn hmac_sha256_init(key: &[u8]) -> (Sha256, Sha256) {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let hk = sha256(key);
        k_pad[..32].copy_from_slice(&hk);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    let mut i = 0usize;
    while i < 64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
        i += 1;
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    let mut outer = Sha256::new();
    outer.update(&opad);
    (inner, outer)
}

#[inline]
fn hmac_sha384_init(key: &[u8]) -> (Sha384, Sha384) {
    let mut k_pad = [0u8; 128];
    if key.len() > 128 {
        let hk = sha384(key);
        k_pad[..48].copy_from_slice(&hk);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 128];
    let mut opad = [0x5cu8; 128];
    let mut i = 0usize;
    while i < 128 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
        i += 1;
    }
    let mut inner = Sha384::new();
    inner.update(&ipad);
    let mut outer = Sha384::new();
    outer.update(&opad);
    (inner, outer)
}

#[inline]
fn hmac_sha512_init(key: &[u8]) -> (Sha512, Sha512) {
    let mut k_pad = [0u8; 128];
    if key.len() > 128 {
        let hk = sha512(key);
        k_pad[..64].copy_from_slice(&hk);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 128];
    let mut opad = [0x5cu8; 128];
    let mut i = 0usize;
    while i < 128 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
        i += 1;
    }
    let mut inner = Sha512::new();
    inner.update(&ipad);
    let mut outer = Sha512::new();
    outer.update(&opad);
    (inner, outer)
}

// ============================================================================
// 1. NIST SP 800-132 / RFC 2898 PBKDF2-HMAC-SHA256 & PBKDF2-HMAC-SHA512
// ============================================================================

/// Derives a key of length `out.len()` using `PBKDF2-HMAC-SHA256`.
///
/// Rejects `iterations == 0` with `CryptoKdfError::InvalidIterations`.
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Result<(), CryptoKdfError> {
    if iterations == 0 {
        return Err(CryptoKdfError::InvalidIterations);
    }
    if out.is_empty() {
        return Ok(());
    }

    let (inner_base, outer_base) = hmac_sha256_init(password);
    let mut block_num = 1u32;
    let mut offset = 0usize;

    while offset < out.len() {
        let mut inner = inner_base.clone();
        inner.update(salt);
        inner.update(&block_num.to_be_bytes());
        let id = inner.finalize();
        let mut outer = outer_base.clone();
        outer.update(&id);
        let mut u = outer.finalize();
        let mut t = u;

        let mut iter = 1u32;
        while iter < iterations {
            let mut inner = inner_base.clone();
            inner.update(&u);
            let id = inner.finalize();
            let mut outer = outer_base.clone();
            outer.update(&id);
            u = outer.finalize();
            let mut j = 0usize;
            while j < 32 {
                t[j] ^= u[j];
                j += 1;
            }
            iter += 1;
        }

        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        if offset < out.len() {
            block_num = block_num.checked_add(1).ok_or(CryptoKdfError::OutputTooLong)?;
        }
    }

    Ok(())
}

/// Derives a key of length `out.len()` using `PBKDF2-HMAC-SHA512`.
///
/// Rejects `iterations == 0` with `CryptoKdfError::InvalidIterations`.
pub fn pbkdf2_hmac_sha512(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Result<(), CryptoKdfError> {
    if iterations == 0 {
        return Err(CryptoKdfError::InvalidIterations);
    }
    if out.is_empty() {
        return Ok(());
    }

    let (inner_base, outer_base) = hmac_sha512_init(password);
    let mut block_num = 1u32;
    let mut offset = 0usize;

    while offset < out.len() {
        let mut inner = inner_base.clone();
        inner.update(salt);
        inner.update(&block_num.to_be_bytes());
        let id = inner.finalize();
        let mut outer = outer_base.clone();
        outer.update(&id);
        let mut u = outer.finalize();
        let mut t = u;

        let mut iter = 1u32;
        while iter < iterations {
            let mut inner = inner_base.clone();
            inner.update(&u);
            let id = inner.finalize();
            let mut outer = outer_base.clone();
            outer.update(&id);
            u = outer.finalize();
            let mut j = 0usize;
            while j < 64 {
                t[j] ^= u[j];
                j += 1;
            }
            iter += 1;
        }

        let take = (out.len() - offset).min(64);
        out[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        if offset < out.len() {
            block_num = block_num.checked_add(1).ok_or(CryptoKdfError::OutputTooLong)?;
        }
    }

    Ok(())
}

// ============================================================================
// 2. RFC 5869 HKDF-SHA384 & HKDF-SHA512
// ============================================================================

/// RFC 5869 `HKDF-Extract` using `HMAC-SHA384`.
#[inline]
pub fn hkdf_sha384_extract(salt: &[u8], ikm: &[u8]) -> [u8; 48] {
    hmac_sha384(salt, ikm)
}

/// RFC 5869 `HKDF-Expand` using `HMAC-SHA384`.
///
/// Enforces `out.len() <= 255 * 48` (12,240 bytes).
pub fn hkdf_sha384_expand(
    prk: &[u8; 48],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoKdfError> {
    if out.len() > 255 * 48 {
        return Err(CryptoKdfError::OutputTooLong);
    }
    if out.is_empty() {
        return Ok(());
    }

    let (inner_base, outer_base) = hmac_sha384_init(prk);
    let mut prev = [0u8; 48];
    let mut has_prev = false;
    let mut counter = 1u8;

    for chunk in out.chunks_mut(48) {
        let mut inner = inner_base.clone();
        if has_prev {
            inner.update(&prev);
        }
        inner.update(info);
        inner.update(&[counter]);
        let id = inner.finalize();

        let mut outer = outer_base.clone();
        outer.update(&id);
        prev = outer.finalize();
        has_prev = true;

        chunk.copy_from_slice(&prev[..chunk.len()]);
        counter = counter.wrapping_add(1);
    }

    Ok(())
}

/// RFC 5869 `HKDF-Extract` using `HMAC-SHA512`.
#[inline]
pub fn hkdf_sha512_extract(salt: &[u8], ikm: &[u8]) -> [u8; 64] {
    hmac_sha512(salt, ikm)
}

/// RFC 5869 `HKDF-Expand` using `HMAC-SHA512`.
///
/// Enforces `out.len() <= 255 * 64` (16,320 bytes).
pub fn hkdf_sha512_expand(
    prk: &[u8; 64],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoKdfError> {
    if out.len() > 255 * 64 {
        return Err(CryptoKdfError::OutputTooLong);
    }
    if out.is_empty() {
        return Ok(());
    }

    let (inner_base, outer_base) = hmac_sha512_init(prk);
    let mut prev = [0u8; 64];
    let mut has_prev = false;
    let mut counter = 1u8;

    for chunk in out.chunks_mut(64) {
        let mut inner = inner_base.clone();
        if has_prev {
            inner.update(&prev);
        }
        inner.update(info);
        inner.update(&[counter]);
        let id = inner.finalize();

        let mut outer = outer_base.clone();
        outer.update(&id);
        prev = outer.finalize();
        has_prev = true;

        chunk.copy_from_slice(&prev[..chunk.len()]);
        counter = counter.wrapping_add(1);
    }

    Ok(())
}

// ============================================================================
// 3. FIPS 197 / NIST SP 800-38A AES-128-CBC & AES-256-CBC
// ============================================================================

fn cbc_encrypt_in_place(
    rks: &[[u8; 16]; 15],
    rounds: usize,
    iv: &[u8; 16],
    buf: &mut [u8],
) -> Result<(), CryptoKdfError> {
    if (buf.len() % 16) != 0 {
        return Err(CryptoKdfError::InvalidBlockLength);
    }
    let mut prev = *iv;
    for chunk in buf.chunks_exact_mut(16) {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(chunk);
        xor_block(&mut blk, &prev);
        let ct = aes_encrypt_block(rks, rounds, &blk);
        chunk.copy_from_slice(&ct);
        prev = ct;
    }
    Ok(())
}

fn cbc_decrypt_in_place(
    rks: &[[u8; 16]; 15],
    rounds: usize,
    iv: &[u8; 16],
    buf: &mut [u8],
) -> Result<(), CryptoKdfError> {
    if (buf.len() % 16) != 0 {
        return Err(CryptoKdfError::InvalidBlockLength);
    }
    let mut prev = *iv;
    for chunk in buf.chunks_exact_mut(16) {
        let mut ct = [0u8; 16];
        ct.copy_from_slice(chunk);
        let mut pt = aes_decrypt_block(rks, rounds, &ct);
        xor_block(&mut pt, &prev);
        chunk.copy_from_slice(&pt);
        prev = ct;
    }
    Ok(())
}

/// Encrypts `buf` in place using `AES-128-CBC` (no padding).
pub fn aes128_cbc_encrypt_in_place(
    key: &[u8; 16],
    iv: &[u8; 16],
    buf: &mut [u8],
) -> Result<(), CryptoKdfError> {
    let rks = expand_key::<4, 10>(key);
    cbc_encrypt_in_place(&rks, 10, iv, buf)
}

/// Decrypts `buf` in place using `AES-128-CBC` (no padding).
pub fn aes128_cbc_decrypt_in_place(
    key: &[u8; 16],
    iv: &[u8; 16],
    buf: &mut [u8],
) -> Result<(), CryptoKdfError> {
    let rks = expand_key::<4, 10>(key);
    cbc_decrypt_in_place(&rks, 10, iv, buf)
}

/// Encrypts `buf` in place using `AES-256-CBC` (no padding).
pub fn aes256_cbc_encrypt_in_place(
    key: &[u8; 32],
    iv: &[u8; 16],
    buf: &mut [u8],
) -> Result<(), CryptoKdfError> {
    let rks = expand_key::<8, 14>(key);
    cbc_encrypt_in_place(&rks, 14, iv, buf)
}

/// Decrypts `buf` in place using `AES-256-CBC` (no padding).
pub fn aes256_cbc_decrypt_in_place(
    key: &[u8; 32],
    iv: &[u8; 16],
    buf: &mut [u8],
) -> Result<(), CryptoKdfError> {
    let rks = expand_key::<8, 14>(key);
    cbc_decrypt_in_place(&rks, 14, iv, buf)
}

// ============================================================================
// 4. RFC 4493 / NIST SP 800-38B AES-128-CMAC & AES-256-CMAC
// ============================================================================

/// Left-shifts a 128-bit big-endian block by 1 bit and XORs with `Rb = 0x87`
/// if the shifted-out MSB was 1.
#[inline]
fn gf128_dbl_be(input: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    let mut i = 16usize;
    while i > 0 {
        i -= 1;
        let b = input[i];
        out[i] = (b << 1) | carry;
        carry = (b >> 7) & 1;
    }
    if carry != 0 {
        out[15] ^= 0x87;
    }
    out
}

fn cmac_with_rks(rks: &[[u8; 16]; 15], rounds: usize, msg: &[u8]) -> [u8; 16] {
    let l = aes_encrypt_block(rks, rounds, &[0u8; 16]);
    let k1 = gf128_dbl_be(&l);
    let k2 = gf128_dbl_be(&k1);

    let (n, flag_complete) = if msg.is_empty() {
        (1usize, false)
    } else {
        ((msg.len() + 15) / 16, (msg.len() % 16) == 0)
    };

    let mut x = [0u8; 16];
    let mut i = 0usize;
    while i + 1 < n {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(&msg[i * 16..(i + 1) * 16]);
        xor_block(&mut x, &blk);
        x = aes_encrypt_block(rks, rounds, &x);
        i += 1;
    }

    let mut m_last = [0u8; 16];
    let last_start = (n - 1) * 16;
    if flag_complete {
        m_last.copy_from_slice(&msg[last_start..last_start + 16]);
        xor_block(&mut m_last, &k1);
    } else {
        let tail = &msg[last_start..];
        m_last[..tail.len()].copy_from_slice(tail);
        m_last[tail.len()] = 0x80;
        xor_block(&mut m_last, &k2);
    }

    xor_block(&mut x, &m_last);
    aes_encrypt_block(rks, rounds, &x)
}

/// Computes the 16-byte RFC 4493 `AES-128-CMAC` tag for `msg`.
pub fn aes128_cmac(key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let rks = expand_key::<4, 10>(key);
    cmac_with_rks(&rks, 10, msg)
}

/// Computes the 16-byte NIST SP 800-38B `AES-256-CMAC` tag for `msg`.
pub fn aes256_cmac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let rks = expand_key::<8, 14>(key);
    cmac_with_rks(&rks, 14, msg)
}
