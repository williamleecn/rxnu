#![forbid(unsafe_code)]

//! Pure Safe Zero-`alloc` (`#![no_std]`) NIST SP 800-38D `AES-128-GCM` /
//! `AES-256-GCM` (`GHASH` AEAD) and Apple `bsd/kern/chunklist.h` `.chunklist`
//! (`"CNKL"`) wire codec & SHA-256 integrity verifier.
//!
//! Reuses `crate::aes_xts::{aes_encrypt_block, expand_key}`,
//! `crate::ct_eq_slice`, and `crate::sha256`.

use crate::aes_xts::{aes_encrypt_block, expand_key};
use crate::{ct_eq_slice, sha256};

// ============================================================================
// 1. NIST SP 800-38D AES-128-GCM & AES-256-GCM (GHASH AEAD)
// ============================================================================

/// NIST SP 800-38D reduction constant $R = 11100001 \| 0^{120}$.
const GHASH_R: u128 = 0xE100_0000_0000_0000_0000_0000_0000_0000u128;

/// Error returned when GCM authentication tag verification fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AesGcmAuthError {
    /// Provided authentication tag did not match the computed GHASH tag.
    /// The input buffer has been zeroized.
    AuthenticationFailed,
}

/// Branchless big-endian bit-reflected $GF(2^{128})$ multiplication per
/// NIST SP 800-38D Algorithm 1 with reduction polynomial `0xE1 << 120`.
#[inline]
pub fn ghash_mul_gf128(x: u128, h: u128) -> u128 {
    let mut z = 0u128;
    let mut v = h;
    let mut i = 0usize;
    while i < 128 {
        let bit = (x >> (127 - i)) & 1;
        let mask = 0u128.wrapping_sub(bit);
        z ^= v & mask;

        let lsb = v & 1;
        let r_mask = 0u128.wrapping_sub(lsb);
        v = (v >> 1) ^ (GHASH_R & r_mask);
        i += 1;
    }
    z
}

#[inline]
fn ghash_absorb_bytes(mut y: u128, h: u128, data: &[u8]) -> u128 {
    let mut chunks = data.chunks_exact(16);
    for blk in &mut chunks {
        let mut b = [0u8; 16];
        b.copy_from_slice(blk);
        y = ghash_mul_gf128(y ^ u128::from_be_bytes(b), h);
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut b = [0u8; 16];
        b[..rem.len()].copy_from_slice(rem);
        y = ghash_mul_gf128(y ^ u128::from_be_bytes(b), h);
    }
    y
}

/// Computes the 16-byte NIST SP 800-38D `GHASH_H(aad, ciphertext)`.
pub fn ghash(h: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let h_u = u128::from_be_bytes(*h);
    let mut y = 0u128;
    y = ghash_absorb_bytes(y, h_u, aad);
    y = ghash_absorb_bytes(y, h_u, ciphertext);

    let aad_bits = (aad.len() as u64).wrapping_mul(8);
    let ct_bits = (ciphertext.len() as u64).wrapping_mul(8);
    let mut len_blk = [0u8; 16];
    len_blk[..8].copy_from_slice(&aad_bits.to_be_bytes());
    len_blk[8..16].copy_from_slice(&ct_bits.to_be_bytes());
    y = ghash_mul_gf128(y ^ u128::from_be_bytes(len_blk), h_u);
    y.to_be_bytes()
}

#[inline]
fn gcm_j0(nonce96: &[u8; 12]) -> [u8; 16] {
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce96);
    j0[15] = 1;
    j0
}

#[inline]
fn inc32(counter: &mut [u8; 16]) {
    let c = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    counter[12..16].copy_from_slice(&c.wrapping_add(1).to_be_bytes());
}

fn gctr_in_place(rks: &[[u8; 16]; 15], rounds: usize, icb: &[u8; 16], buf: &mut [u8]) {
    let mut cb = *icb;
    for chunk in buf.chunks_mut(16) {
        let ks = aes_encrypt_block(rks, rounds, &cb);
        let mut i = 0usize;
        while i < chunk.len() {
            chunk[i] ^= ks[i];
            i += 1;
        }
        inc32(&mut cb);
    }
}

fn gcm_compute_tag(
    rks: &[[u8; 16]; 15],
    rounds: usize,
    h: &[u8; 16],
    j0: &[u8; 16],
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; 16] {
    let mut s = ghash(h, aad, ciphertext);
    let ej0 = aes_encrypt_block(rks, rounds, j0);
    let mut i = 0usize;
    while i < 16 {
        s[i] ^= ej0[i];
        i += 1;
    }
    s
}

fn gcm_encrypt_with_rks(
    rks: &[[u8; 16]; 15],
    rounds: usize,
    nonce96: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    let h = aes_encrypt_block(rks, rounds, &[0u8; 16]);
    let j0 = gcm_j0(nonce96);
    let mut icb = j0;
    inc32(&mut icb);
    gctr_in_place(rks, rounds, &icb, buf);
    gcm_compute_tag(rks, rounds, &h, &j0, aad, buf)
}

fn gcm_decrypt_with_rks(
    rks: &[[u8; 16]; 15],
    rounds: usize,
    nonce96: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), AesGcmAuthError> {
    let h = aes_encrypt_block(rks, rounds, &[0u8; 16]);
    let j0 = gcm_j0(nonce96);
    let expected = gcm_compute_tag(rks, rounds, &h, &j0, aad, buf);
    if !ct_eq_slice(&expected, tag) {
        for b in buf.iter_mut() {
            *b = 0;
        }
        return Err(AesGcmAuthError::AuthenticationFailed);
    }
    let mut icb = j0;
    inc32(&mut icb);
    gctr_in_place(rks, rounds, &icb, buf);
    Ok(())
}

/// Encrypts `buf` in place with `AES-128-GCM` and returns the 16-byte tag.
pub fn aes128_gcm_encrypt_in_place(
    key: &[u8; 16],
    nonce96: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    let rks = expand_key::<4, 10>(key);
    gcm_encrypt_with_rks(&rks, 10, nonce96, aad, buf)
}

/// Decrypts `buf` in place with `AES-128-GCM`. Zeroes `buf` on tag failure.
pub fn aes128_gcm_decrypt_in_place(
    key: &[u8; 16],
    nonce96: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), AesGcmAuthError> {
    let rks = expand_key::<4, 10>(key);
    gcm_decrypt_with_rks(&rks, 10, nonce96, aad, buf, tag)
}

/// Encrypts `buf` in place with `AES-256-GCM` and returns the 16-byte tag.
pub fn aes256_gcm_encrypt_in_place(
    key: &[u8; 32],
    nonce96: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    let rks = expand_key::<8, 14>(key);
    gcm_encrypt_with_rks(&rks, 14, nonce96, aad, buf)
}

/// Decrypts `buf` in place with `AES-256-GCM`. Zeroes `buf` on tag failure.
pub fn aes256_gcm_decrypt_in_place(
    key: &[u8; 32],
    nonce96: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), AesGcmAuthError> {
    let rks = expand_key::<8, 14>(key);
    gcm_decrypt_with_rks(&rks, 14, nonce96, aad, buf, tag)
}

// ============================================================================
// 2. Apple bsd/kern/chunklist.h (.chunklist "CNKL") Codec & Verifier
// ============================================================================

/// Little-endian magic `"CNKL"` (`0x4C4B_4E43`) from `bsd/kern/chunklist.h`.
pub const CHUNKLIST_MAGIC: u32 = 0x4C4B_4E43;
/// Packed header size (`sizeof(struct chunklist_hdr) == 36`).
pub const CHUNKLIST_HDR_SIZE: usize = 36;
/// Packed chunk entry size (`sizeof(struct chunklist_chunk) == 36`).
pub const CHUNKLIST_CHUNK_SIZE: usize = 36;
/// Supported chunklist file format version.
pub const CHUNKLIST_FILE_VERSION_10: u8 = 1;
/// Supported chunklist hashing method (SHA-256).
pub const CHUNKLIST_CHUNK_METHOD_10: u8 = 1;
/// RSA-2048 signature method REV1.
pub const CHUNKLIST_SIGNATURE_METHOD_REV1: u8 = 1;
/// Length of a REV1 signature in bytes.
pub const CHUNKLIST_REV1_SIG_LEN: usize = 256;
/// Length of a chunklist RSA-2048 public key in bytes.
pub const CHUNKLIST_PUBKEY_LEN: usize = 256;

/// Errors returned while parsing, encoding, or verifying a `.chunklist`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunklistVerifyError {
    /// Input buffer is shorter than `CHUNKLIST_HDR_SIZE`.
    TruncatedHeader,
    /// `cl_magic` did not match `CHUNKLIST_MAGIC`.
    BadMagic,
    /// `cl_header_size` did not match `CHUNKLIST_HDR_SIZE`.
    BadHeaderSize,
    /// Unsupported `cl_file_ver` or `cl_chunk_method`.
    UnsupportedVersionOrMethod,
    /// Chunk table or signature offset/length overflows or exceeds the buffer.
    InvalidBounds,
    /// Caller destination buffer is too small for encoding.
    OutputTooSmall,
    /// Invalid signature slice length for REV1 encoding.
    InvalidSignatureLength,
    /// Chunk size overflow or payload ended before chunk table finished.
    PayloadTooShort,
    /// Payload has trailing bytes not covered by any chunk entry.
    PayloadTooLong,
    /// Per-chunk SHA-256 digest mismatch at the given chunk index.
    ChunkDigestMismatch(usize),
}

/// Decoded `struct chunklist_hdr` (36 bytes little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunklistHdrWire {
    pub cl_magic: u32,
    pub cl_header_size: u32,
    pub cl_file_ver: u8,
    pub cl_chunk_method: u8,
    pub cl_sig_method: u8,
    pub cl_unused1: u8,
    pub cl_chunk_count: u64,
    pub cl_chunk_offset: u64,
    pub cl_sig_offset: u64,
}

impl ChunklistHdrWire {
    /// Encodes the header into 36 little-endian wire bytes.
    pub fn encode(&self) -> [u8; CHUNKLIST_HDR_SIZE] {
        let mut out = [0u8; CHUNKLIST_HDR_SIZE];
        out[0..4].copy_from_slice(&self.cl_magic.to_le_bytes());
        out[4..8].copy_from_slice(&self.cl_header_size.to_le_bytes());
        out[8] = self.cl_file_ver;
        out[9] = self.cl_chunk_method;
        out[10] = self.cl_sig_method;
        out[11] = self.cl_unused1;
        out[12..20].copy_from_slice(&self.cl_chunk_count.to_le_bytes());
        out[20..28].copy_from_slice(&self.cl_chunk_offset.to_le_bytes());
        out[28..36].copy_from_slice(&self.cl_sig_offset.to_le_bytes());
        out
    }

    /// Decodes and bounds-validates a `.chunklist` header against `raw.len()`.
    pub fn decode_and_validate(raw: &[u8]) -> Result<Self, ChunklistVerifyError> {
        if raw.len() < CHUNKLIST_HDR_SIZE {
            return Err(ChunklistVerifyError::TruncatedHeader);
        }
        let hdr = Self {
            cl_magic: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            cl_header_size: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            cl_file_ver: raw[8],
            cl_chunk_method: raw[9],
            cl_sig_method: raw[10],
            cl_unused1: raw[11],
            cl_chunk_count: u64::from_le_bytes([
                raw[12], raw[13], raw[14], raw[15], raw[16], raw[17], raw[18], raw[19],
            ]),
            cl_chunk_offset: u64::from_le_bytes([
                raw[20], raw[21], raw[22], raw[23], raw[24], raw[25], raw[26], raw[27],
            ]),
            cl_sig_offset: u64::from_le_bytes([
                raw[28], raw[29], raw[30], raw[31], raw[32], raw[33], raw[34], raw[35],
            ]),
        };
        if hdr.cl_magic != CHUNKLIST_MAGIC {
            return Err(ChunklistVerifyError::BadMagic);
        }
        if hdr.cl_header_size as usize != CHUNKLIST_HDR_SIZE {
            return Err(ChunklistVerifyError::BadHeaderSize);
        }
        if hdr.cl_file_ver != CHUNKLIST_FILE_VERSION_10
            || hdr.cl_chunk_method != CHUNKLIST_CHUNK_METHOD_10
        {
            return Err(ChunklistVerifyError::UnsupportedVersionOrMethod);
        }
        let chunk_off = usize::try_from(hdr.cl_chunk_offset)
            .map_err(|_| ChunklistVerifyError::InvalidBounds)?;
        if chunk_off < CHUNKLIST_HDR_SIZE {
            return Err(ChunklistVerifyError::InvalidBounds);
        }
        let chunk_count = usize::try_from(hdr.cl_chunk_count)
            .map_err(|_| ChunklistVerifyError::InvalidBounds)?;
        let table_bytes = chunk_count
            .checked_mul(CHUNKLIST_CHUNK_SIZE)
            .ok_or(ChunklistVerifyError::InvalidBounds)?;
        let chunks_end = chunk_off
            .checked_add(table_bytes)
            .ok_or(ChunklistVerifyError::InvalidBounds)?;
        if chunks_end > raw.len() {
            return Err(ChunklistVerifyError::InvalidBounds);
        }
        let sig_off = usize::try_from(hdr.cl_sig_offset)
            .map_err(|_| ChunklistVerifyError::InvalidBounds)?;
        if sig_off < chunks_end || sig_off > raw.len() {
            return Err(ChunklistVerifyError::InvalidBounds);
        }
        if hdr.cl_sig_method == CHUNKLIST_SIGNATURE_METHOD_REV1 {
            let sig_end = sig_off
                .checked_add(CHUNKLIST_REV1_SIG_LEN)
                .ok_or(ChunklistVerifyError::InvalidBounds)?;
            if sig_end > raw.len() {
                return Err(ChunklistVerifyError::InvalidBounds);
            }
        }
        Ok(hdr)
    }
}

/// Decoded `struct chunklist_chunk` (36 bytes little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunklistChunkWire {
    pub chunk_size: u32,
    pub chunk_sha256: [u8; 32],
}

impl ChunklistChunkWire {
    /// Encodes this chunk entry into 36 little-endian wire bytes.
    pub fn encode(&self) -> [u8; CHUNKLIST_CHUNK_SIZE] {
        let mut out = [0u8; CHUNKLIST_CHUNK_SIZE];
        out[0..4].copy_from_slice(&self.chunk_size.to_le_bytes());
        out[4..36].copy_from_slice(&self.chunk_sha256);
        out
    }

    /// Decodes a chunk entry from 36 little-endian wire bytes.
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CHUNKLIST_CHUNK_SIZE {
            return None;
        }
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&raw[4..36]);
        Some(Self {
            chunk_size: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            chunk_sha256: digest,
        })
    }
}

/// Zero-`alloc` iterator over validated `.chunklist` entries.
pub struct ChunklistIter<'a> {
    table: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for ChunklistIter<'a> {
    type Item = ChunklistChunkWire;

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos + CHUNKLIST_CHUNK_SIZE > self.table.len() {
            return None;
        }
        let entry = ChunklistChunkWire::decode(&self.table[self.pos..self.pos + CHUNKLIST_CHUNK_SIZE]);
        self.pos += CHUNKLIST_CHUNK_SIZE;
        entry
    }
}

/// Validates `raw` and returns a zero-`alloc` iterator over its chunk entries.
pub fn iter_chunklist_chunks(raw: &[u8]) -> Result<ChunklistIter<'_>, ChunklistVerifyError> {
    let hdr = ChunklistHdrWire::decode_and_validate(raw)?;
    let start = hdr.cl_chunk_offset as usize;
    let end = start + (hdr.cl_chunk_count as usize) * CHUNKLIST_CHUNK_SIZE;
    Ok(ChunklistIter {
        table: &raw[start..end],
        pos: 0,
    })
}

/// Encodes an unsigned or REV1-signed `.chunklist` for `payload` split into
/// fixed `chunk_size` slices (last chunk may be shorter) into caller `out`.
///
/// Returns total bytes written into `out`.
pub fn encode_unsigned_or_signed_chunklist(
    payload: &[u8],
    chunk_size: u32,
    sig_rev1: Option<&[u8]>,
    out: &mut [u8],
) -> Result<usize, ChunklistVerifyError> {
    if chunk_size == 0 {
        return Err(ChunklistVerifyError::InvalidBounds);
    }
    let cs = chunk_size as usize;
    let chunk_count = if payload.is_empty() {
        0usize
    } else {
        (payload.len() + cs - 1) / cs
    };
    let table_len = chunk_count
        .checked_mul(CHUNKLIST_CHUNK_SIZE)
        .ok_or(ChunklistVerifyError::InvalidBounds)?;
    let sig_offset = CHUNKLIST_HDR_SIZE
        .checked_add(table_len)
        .ok_or(ChunklistVerifyError::InvalidBounds)?;

    let (sig_method, sig_len) = match sig_rev1 {
        None => (0u8, 0usize),
        Some(sig) => {
            if sig.len() != CHUNKLIST_REV1_SIG_LEN {
                return Err(ChunklistVerifyError::InvalidSignatureLength);
            }
            (CHUNKLIST_SIGNATURE_METHOD_REV1, CHUNKLIST_REV1_SIG_LEN)
        }
    };
    let total = sig_offset
        .checked_add(sig_len)
        .ok_or(ChunklistVerifyError::InvalidBounds)?;
    if out.len() < total {
        return Err(ChunklistVerifyError::OutputTooSmall);
    }

    let hdr = ChunklistHdrWire {
        cl_magic: CHUNKLIST_MAGIC,
        cl_header_size: CHUNKLIST_HDR_SIZE as u32,
        cl_file_ver: CHUNKLIST_FILE_VERSION_10,
        cl_chunk_method: CHUNKLIST_CHUNK_METHOD_10,
        cl_sig_method: sig_method,
        cl_unused1: 0,
        cl_chunk_count: chunk_count as u64,
        cl_chunk_offset: CHUNKLIST_HDR_SIZE as u64,
        cl_sig_offset: sig_offset as u64,
    };
    out[..CHUNKLIST_HDR_SIZE].copy_from_slice(&hdr.encode());

    let mut pos = CHUNKLIST_HDR_SIZE;
    for chunk in payload.chunks(cs) {
        let entry = ChunklistChunkWire {
            chunk_size: chunk.len() as u32,
            chunk_sha256: sha256(chunk),
        };
        out[pos..pos + CHUNKLIST_CHUNK_SIZE].copy_from_slice(&entry.encode());
        pos += CHUNKLIST_CHUNK_SIZE;
    }

    if let Some(sig) = sig_rev1 {
        out[pos..pos + CHUNKLIST_REV1_SIG_LEN].copy_from_slice(sig);
    }
    Ok(total)
}

/// Verifies `payload` against `chunklist_bytes` (header bounds, exact chunk
/// count, per-chunk SHA-256 digests, and exact total length match).
///
/// Returns the verified chunk count on success.
pub fn verify_payload_with_chunklist(
    chunklist_bytes: &[u8],
    payload: &[u8],
) -> Result<usize, ChunklistVerifyError> {
    let chunks = iter_chunklist_chunks(chunklist_bytes)?;
    let mut offset = 0usize;
    let mut count = 0usize;

    for chunk in chunks {
        let size = chunk.chunk_size as usize;
        let end = offset
            .checked_add(size)
            .ok_or(ChunklistVerifyError::PayloadTooShort)?;
        if end > payload.len() {
            return Err(ChunklistVerifyError::PayloadTooShort);
        }
        let digest = sha256(&payload[offset..end]);
        if !ct_eq_slice(&digest, &chunk.chunk_sha256) {
            return Err(ChunklistVerifyError::ChunkDigestMismatch(count));
        }
        offset = end;
        count += 1;
    }

    if offset != payload.len() {
        return Err(ChunklistVerifyError::PayloadTooLong);
    }
    Ok(count)
}
