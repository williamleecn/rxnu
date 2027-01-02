#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-crypto` (v3.0.0) — 100% Safe Rust (`#![forbid(unsafe_code)]`, `#![no_std]`)
//! Cryptographic Primitives Suite for RXNU Kernel & Darwin Userland:
//! - **FIPS 180-4**: `SHA-256`, `SHA-512`, **RFC 2104** `HMAC-SHA256`, **RFC 5869** `HKDF-SHA256`
//! - **RFC 8439**: `ChaCha20` stream cipher, `Poly1305` MAC & `ChaCha20-Poly1305` IETF AEAD
//! - **RFC 7748**: `X25519` Elliptic-Curve Diffie-Hellman key agreement over $GF(2^{255}-19)$
//! - **RFC 8032**: Pure `Ed25519` digital signature generation & verification

// ============================================================================
// 1. FIPS 180-4 SHA-256, HMAC-SHA256 & HKDF-SHA256
// ============================================================================

pub mod aea_coretrust_crc32c;
pub mod aes_gcm_chunklist;
pub mod aes_xts;
pub mod aes_kw_rfc3394;
pub mod chacha20_poly1305;
pub mod consts;
pub mod curve25519;
pub mod curve25519_x25519_ed25519;
pub mod esp_chachapoly_md5;
pub mod nist_drbg_hmac_ctr_kbkdf;
pub mod nist_fips203_mlkem768;
pub mod nist_fips204_mldsa65;
pub mod nist_p521_ecdsa_rfc5649_kwp;
pub mod p256_ecdsa_verify;
pub mod p384_ecdsa_verify;
pub mod pbkdf2_hkdf_cmac;
pub mod rsa_pss_pkcs1_verify;
pub mod sha1_uuid;
pub mod sha3_shake_kmac_fips202;
pub mod siphash_img4_compression;

pub use aea_coretrust_crc32c::*;
pub use aes_gcm_chunklist::*;
pub use aes_xts::{Aes128Xts, Aes256Xts};
pub use aes_kw_rfc3394::*;
pub use chacha20_poly1305::{
    chacha20_block, chacha20_poly1305_decrypt_in_place, chacha20_poly1305_encrypt_in_place,
    chacha20_xor, poly1305_mac,
};
pub use consts::*;
use consts::{SHA256_IV, SHA256_K, SHA384_IV, SHA512_IV, SHA512_K};
pub use curve25519::{ed25519_public_key, ed25519_sign, ed25519_verify, x25519, x25519_basepoint};
pub use p256_ecdsa_verify::*;
pub use pbkdf2_hkdf_cmac::*;
pub use rsa_pss_pkcs1_verify::*;
pub use sha1_uuid::*;

#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    #[inline]
    pub fn digest(data: &[u8]) -> [u8; 32] {
        sha256(data)
    }

    pub const fn new() -> Self {
        Self {
            state: SHA256_IV,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress_block(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        let mut i = 0usize;
        while i < 16 {
            let j = i * 4;
            w[i] = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
            i += 1;
        }
        while i < 64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
            i += 1;
        }

        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];

        let mut r = 0usize;
        while r < 64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[r])
                .wrapping_add(w[r]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
            r += 1;
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                self.compress_block(&blk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            self.compress_block(&blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            while self.buf_len < 64 {
                self.buf[self.buf_len] = 0;
                self.buf_len += 1;
            }
            let blk = self.buf;
            self.compress_block(&blk);
            self.buf_len = 0;
        }
        while self.buf_len < 56 {
            self.buf[self.buf_len] = 0;
            self.buf_len += 1;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.buf;
        self.compress_block(&blk);

        let mut out = [0u8; 32];
        let mut i = 0usize;
        while i < 8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.state[i].to_be_bytes());
            i += 1;
        }
        out
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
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
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// RFC 5869 HKDF-Extract + HKDF-Expand deriving a 32-byte key from `(salt, ikm, info)`.
pub fn hkdf_sha256_derive32(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let prk = hmac_sha256(salt, ikm);
    let mut k_pad = [0u8; 64];
    k_pad[..32].copy_from_slice(&prk);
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
    inner.update(info);
    inner.update(&[0x01]);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

// ============================================================================
// 2. FIPS 180-4 SHA-512 (Required by RFC 8032 Ed25519)
// ============================================================================

#[derive(Clone)]
pub struct Sha512 {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    pub const fn new() -> Self {
        Self {
            state: SHA512_IV,
            buf: [0u8; 128],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress_block(&mut self, block: &[u8; 128]) {
        let mut w = [0u64; 80];
        let mut i = 0usize;
        while i < 16 {
            let j = i * 8;
            w[i] = u64::from_be_bytes([
                block[j],
                block[j + 1],
                block[j + 2],
                block[j + 3],
                block[j + 4],
                block[j + 5],
                block[j + 6],
                block[j + 7],
            ]);
            i += 1;
        }
        while i < 80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
            i += 1;
        }

        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];

        let mut r = 0usize;
        while r < 80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[r])
                .wrapping_add(w[r]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
            r += 1;
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (128 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 128 {
                let blk = self.buf;
                self.compress_block(&blk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 128 {
            let mut blk = [0u8; 128];
            blk.copy_from_slice(&data[..128]);
            self.compress_block(&blk);
            data = &data[128..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 64] {
        let bit_len_lo = self.total_len.wrapping_mul(8);
        let bit_len_hi = self.total_len >> 61;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 112 {
            while self.buf_len < 128 {
                self.buf[self.buf_len] = 0;
                self.buf_len += 1;
            }
            let blk = self.buf;
            self.compress_block(&blk);
            self.buf_len = 0;
        }
        while self.buf_len < 112 {
            self.buf[self.buf_len] = 0;
            self.buf_len += 1;
        }
        self.buf[112..120].copy_from_slice(&bit_len_hi.to_be_bytes());
        self.buf[120..128].copy_from_slice(&bit_len_lo.to_be_bytes());
        let blk = self.buf;
        self.compress_block(&blk);

        let mut out = [0u8; 64];
        let mut i = 0usize;
        while i < 8 {
            out[i * 8..i * 8 + 8].copy_from_slice(&self.state[i].to_be_bytes());
            i += 1;
        }
        out
    }
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize()
}

// ============================================================================
// 3. FIPS 180-4 SHA-384 & RFC 2104 HMAC-SHA384 / HMAC-SHA512
//    (Used by Darwin `CS_HASHTYPE_SHA384 = 4` CodeDirectory verification)
// ============================================================================

#[derive(Clone)]
pub struct Sha384 {
    inner: Sha512,
}

impl Default for Sha384 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha384 {
    #[inline]
    pub fn digest(data: &[u8]) -> [u8; 48] {
        sha384(data)
    }

    pub const fn new() -> Self {
        Self {
            inner: Sha512 {
                state: SHA384_IV,
                buf: [0u8; 128],
                buf_len: 0,
                total_len: 0,
            },
        }
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub fn finalize(self) -> [u8; 48] {
        let full = self.inner.finalize();
        let mut out = [0u8; 48];
        out.copy_from_slice(&full[..48]);
        out
    }
}

pub fn sha384(data: &[u8]) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(data);
    h.finalize()
}

pub fn hmac_sha384(key: &[u8], msg: &[u8]) -> [u8; 48] {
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
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Sha384::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

pub fn hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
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
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Sha512::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

// ============================================================================
// 4. Constant-Time Slice Equality & Darwin 25 CodeSign Digest / CDHash Helpers
// ============================================================================

/// Branchless constant-time byte-slice equality comparison.
///
/// Returns `false` immediately if slice lengths differ. When lengths match,
/// every byte pair is XOR-accumulated without early exit.
pub fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Computes a Darwin 25 CodeSign digest for `data` into `out` using the
/// requested `CS_HASHTYPE_*` algorithm.
///
/// Supports `CS_HASHTYPE_SHA256` (32 bytes), `CS_HASHTYPE_SHA256_TRUNCATED`
/// (first 20 bytes of SHA-256), `CS_HASHTYPE_SHA384` (48 bytes), and
/// `CS_HASHTYPE_SHA512` (64 bytes). Returns `Some(written_len)` on success,
/// or `None` if `hashtype` is unsupported or `out` is too small.
pub fn compute_cs_digest(hashtype: u8, data: &[u8], out: &mut [u8]) -> Option<usize> {
    match hashtype {
        CS_HASHTYPE_SHA256 => {
            if out.len() < CS_SHA256_LEN {
                return None;
            }
            let d = sha256(data);
            out[..CS_SHA256_LEN].copy_from_slice(&d);
            Some(CS_SHA256_LEN)
        }
        CS_HASHTYPE_SHA256_TRUNCATED => {
            if out.len() < CS_SHA256_TRUNCATED_LEN {
                return None;
            }
            let d = sha256(data);
            out[..CS_SHA256_TRUNCATED_LEN].copy_from_slice(&d[..CS_SHA256_TRUNCATED_LEN]);
            Some(CS_SHA256_TRUNCATED_LEN)
        }
        CS_HASHTYPE_SHA384 => {
            if out.len() < SHA384_DIGEST_LEN {
                return None;
            }
            let d = sha384(data);
            out[..SHA384_DIGEST_LEN].copy_from_slice(&d);
            Some(SHA384_DIGEST_LEN)
        }
        CS_HASHTYPE_SHA512 => {
            if out.len() < SHA512_DIGEST_LEN {
                return None;
            }
            let d = sha512(data);
            out[..SHA512_DIGEST_LEN].copy_from_slice(&d);
            Some(SHA512_DIGEST_LEN)
        }
        _ => None,
    }
}

/// Computes the 20-byte Darwin 25 `CDHash` for a `CodeDirectory` blob by
/// hashing it with `hashtype` and truncating to `CS_CDHASH_LEN` (20 bytes),
/// matching XNU `cs_blob_create_validated` semantics.
///
/// Returns `None` for unsupported hash types (including `CS_HASHTYPE_NO_HASH`
/// and `CS_HASHTYPE_SHA1`).
pub fn compute_cs_cdhash(hashtype: u8, code_directory_blob: &[u8]) -> Option<[u8; CS_CDHASH_LEN]> {
    let mut full = [0u8; SHA512_DIGEST_LEN];
    let len = compute_cs_digest(hashtype, code_directory_blob, &mut full)?;
    if len < CS_CDHASH_LEN {
        return None;
    }
    let mut cdhash = [0u8; CS_CDHASH_LEN];
    cdhash.copy_from_slice(&full[..CS_CDHASH_LEN]);
    Some(cdhash)
}

