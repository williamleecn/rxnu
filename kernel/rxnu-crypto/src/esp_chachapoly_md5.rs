#![forbid(unsafe_code)]

//! Pure Safe Zero-`alloc` (`#![no_std]`) RFC 8439 `ChaCha20-Poly1305` AEAD,
//! RFC 7634 / XNU IPsec ESP (`bsd/netinet6/esp_chachapoly.h`), RFC 1321 `MD5`
//! (`libkern/crypto/md5.h` & `bsd/sys/md5.h`), and RFC 2104 `HMAC-MD5`.

use crate::chacha20_poly1305::{
    chacha20_block, chacha20_poly1305_decrypt_in_place, chacha20_poly1305_encrypt_in_place,
    chacha20_xor, poly1305_mac,
};

// Re-export RFC 8439 primitives for convenient single-module access.
pub use crate::chacha20_poly1305::{
    chacha20_block as rfc8439_chacha20_block,
    chacha20_xor as rfc8439_chacha20_xor,
    poly1305_mac as rfc8439_poly1305_mac,
};

// ============================================================================
// 1. RFC 8439 AEAD Seal/Open & RFC 7634 / XNU IPsec ESP ChaCha20-Poly1305
// ============================================================================

/// XNU `ESP_CHACHAPOLY_PAD_BOUND` (1 byte).
pub const ESP_CHACHAPOLY_PAD_BOUND: usize = 1;
/// XNU `ESP_CHACHAPOLY_IV_LEN` (8-byte explicit IV).
pub const ESP_CHACHAPOLY_IV_LEN: usize = 8;
/// XNU `ESP_CHACHAPOLY_ICV_LEN` (16-byte Poly1305 authentication tag).
pub const ESP_CHACHAPOLY_ICV_LEN: usize = 16;
/// XNU `ESP_CHACHAPOLY_KEYBITS_WITH_SALT` (256-bit key + 32-bit salt = 288 bits).
pub const ESP_CHACHAPOLY_KEYBITS_WITH_SALT: usize = 288;
/// ChaCha20 key length in bytes (256 bits).
pub const ESP_CHACHAPOLY_KEY_LEN: usize = 32;
/// ESP per-SA fixed salt length in bytes (32 bits).
pub const ESP_CHACHAPOLY_SALT_LEN: usize = 4;
/// Total KEYMAT length requested for IPsec ESP ChaCha20-Poly1305 (36 bytes).
pub const ESP_CHACHAPOLY_KEYMAT_LEN: usize = ESP_CHACHAPOLY_KEY_LEN + ESP_CHACHAPOLY_SALT_LEN;

/// Seals `buf` in place under RFC 8439 `ChaCha20-Poly1305` AEAD, returning the 16-byte tag.
#[inline]
pub fn chacha20_poly1305_seal_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    chacha20_poly1305_encrypt_in_place(key, nonce, aad, buf)
}

/// Opens `buf` in place under RFC 8439 `ChaCha20-Poly1305` AEAD using constant-time
/// tag verification. Returns `false` without decrypting if authentication fails.
#[inline]
pub fn chacha20_poly1305_open_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    expected_tag: &[u8; 16],
) -> bool {
    chacha20_poly1305_decrypt_in_place(key, nonce, aad, buf, expected_tag)
}

/// Errors returned by RFC 7634 IPsec ESP ChaCha20-Poly1305 packet operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EspError {
    BadKeymatLen,
    BufferTooSmall,
    TruncatedPacket,
    AuthenticationFailed,
}

/// Parsed 36-byte IPsec ESP ChaCha20-Poly1305 keying material (32-byte key + 4-byte salt).
#[derive(Clone, Copy)]
pub struct EspChaChaPolyKey {
    pub key: [u8; ESP_CHACHAPOLY_KEY_LEN],
    pub salt: [u8; ESP_CHACHAPOLY_SALT_LEN],
}

impl EspChaChaPolyKey {
    /// Parses a 36-byte RFC 7634 `KEYMAT` slice (`key[0..32] || salt[32..36]`).
    pub fn from_keymat(keymat: &[u8]) -> Result<Self, EspError> {
        if keymat.len() != ESP_CHACHAPOLY_KEYMAT_LEN {
            return Err(EspError::BadKeymatLen);
        }
        let mut key = [0u8; ESP_CHACHAPOLY_KEY_LEN];
        let mut salt = [0u8; ESP_CHACHAPOLY_SALT_LEN];
        key.copy_from_slice(&keymat[..32]);
        salt.copy_from_slice(&keymat[32..36]);
        Ok(Self { key, salt })
    }

    /// Computes the 96-bit RFC 7634 nonce (`salt[0..4] || iv[0..8]`).
    #[inline]
    pub fn nonce(&self, iv: &[u8; ESP_CHACHAPOLY_IV_LEN]) -> [u8; 12] {
        esp_chachapoly_nonce(&self.salt, iv)
    }
}

/// Constructs the 96-bit RFC 7634 nonce: `salt (4B) || explicit IV (8B)`.
#[inline]
pub fn esp_chachapoly_nonce(
    salt: &[u8; ESP_CHACHAPOLY_SALT_LEN],
    iv: &[u8; ESP_CHACHAPOLY_IV_LEN],
) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(salt);
    nonce[4..12].copy_from_slice(iv);
    nonce
}

/// Builds RFC 7634 Section 2.1 ESP AAD in big-endian network byte order:
/// - Standard (`esn == false`): 8 bytes `[SPI (4B), seq_lo (4B)]`
/// - Extended Sequence Numbers (`esn == true`): 12 bytes `[SPI (4B), seq_hi (4B), seq_lo (4B)]`
#[inline]
pub fn esp_chachapoly_aad(spi: u32, seq: u64, esn: bool) -> ([u8; 12], usize) {
    let mut aad = [0u8; 12];
    aad[0..4].copy_from_slice(&spi.to_be_bytes());
    if esn {
        let seq_hi = (seq >> 32) as u32;
        let seq_lo = (seq & 0xffff_ffff) as u32;
        aad[4..8].copy_from_slice(&seq_hi.to_be_bytes());
        aad[8..12].copy_from_slice(&seq_lo.to_be_bytes());
        (aad, 12)
    } else {
        let seq_lo = (seq & 0xffff_ffff) as u32;
        aad[4..8].copy_from_slice(&seq_lo.to_be_bytes());
        (aad, 8)
    }
}

/// Seals an ESP payload in place and returns the 16-byte Poly1305 ICV.
pub fn esp_chachapoly_seal_in_place(
    sa_key: &EspChaChaPolyKey,
    spi: u32,
    seq: u64,
    esn: bool,
    iv: &[u8; ESP_CHACHAPOLY_IV_LEN],
    payload: &mut [u8],
) -> [u8; ESP_CHACHAPOLY_ICV_LEN] {
    let nonce = sa_key.nonce(iv);
    let (aad, aad_len) = esp_chachapoly_aad(spi, seq, esn);
    chacha20_poly1305_seal_in_place(&sa_key.key, &nonce, &aad[..aad_len], payload)
}

/// Opens an ESP payload in place with constant-time Poly1305 ICV verification.
pub fn esp_chachapoly_open_in_place(
    sa_key: &EspChaChaPolyKey,
    spi: u32,
    seq: u64,
    esn: bool,
    iv: &[u8; ESP_CHACHAPOLY_IV_LEN],
    payload: &mut [u8],
    icv: &[u8; ESP_CHACHAPOLY_ICV_LEN],
) -> Result<(), EspError> {
    let nonce = sa_key.nonce(iv);
    let (aad, aad_len) = esp_chachapoly_aad(spi, seq, esn);
    if chacha20_poly1305_open_in_place(&sa_key.key, &nonce, &aad[..aad_len], payload, icv) {
        Ok(())
    } else {
        Err(EspError::AuthenticationFailed)
    }
}

/// Seals a complete RFC 7634 ESP wire packet into `out`:
/// `[SPI (4B)][SeqNo_lo (4B)][IV (8B)][Ciphertext (plaintext.len())][ICV (16B)]`.
pub fn esp_chachapoly_seal_packet(
    sa_key: &EspChaChaPolyKey,
    spi: u32,
    seq: u64,
    esn: bool,
    iv: &[u8; ESP_CHACHAPOLY_IV_LEN],
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<usize, EspError> {
    let hdr_len = 4 + 4 + ESP_CHACHAPOLY_IV_LEN;
    let total = hdr_len
        .checked_add(plaintext.len())
        .and_then(|v| v.checked_add(ESP_CHACHAPOLY_ICV_LEN))
        .ok_or(EspError::BufferTooSmall)?;
    if out.len() < total {
        return Err(EspError::BufferTooSmall);
    }
    let seq_lo = (seq & 0xffff_ffff) as u32;
    out[0..4].copy_from_slice(&spi.to_be_bytes());
    out[4..8].copy_from_slice(&seq_lo.to_be_bytes());
    out[8..16].copy_from_slice(iv);
    let ct_end = hdr_len + plaintext.len();
    out[hdr_len..ct_end].copy_from_slice(plaintext);
    let icv = esp_chachapoly_seal_in_place(sa_key, spi, seq, esn, iv, &mut out[hdr_len..ct_end]);
    out[ct_end..total].copy_from_slice(&icv);
    Ok(total)
}

/// Verifies and decrypts a complete RFC 7634 ESP wire packet into `out_plain`.
/// For ESN (`esn == true`), `seq_hi` supplies the upper 32 bits of the sequence number.
/// Returns `(spi, full_seq, plaintext_len)`.
pub fn esp_chachapoly_open_packet(
    sa_key: &EspChaChaPolyKey,
    seq_hi: u32,
    esn: bool,
    packet: &[u8],
    out_plain: &mut [u8],
) -> Result<(u32, u64, usize), EspError> {
    let hdr_len = 4 + 4 + ESP_CHACHAPOLY_IV_LEN;
    let min_len = hdr_len + ESP_CHACHAPOLY_ICV_LEN;
    if packet.len() < min_len {
        return Err(EspError::TruncatedPacket);
    }
    let spi = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
    let seq_lo = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    let full_seq = if esn { ((seq_hi as u64) << 32) | (seq_lo as u64) } else { seq_lo as u64 };
    let mut iv = [0u8; ESP_CHACHAPOLY_IV_LEN];
    iv.copy_from_slice(&packet[8..16]);

    let ct_len = packet.len() - min_len;
    if out_plain.len() < ct_len {
        return Err(EspError::BufferTooSmall);
    }
    let ct_end = hdr_len + ct_len;
    out_plain[..ct_len].copy_from_slice(&packet[hdr_len..ct_end]);
    let mut icv = [0u8; ESP_CHACHAPOLY_ICV_LEN];
    icv.copy_from_slice(&packet[ct_end..ct_end + ESP_CHACHAPOLY_ICV_LEN]);

    let nonce = sa_key.nonce(&iv);
    let (aad, aad_len) = esp_chachapoly_aad(spi, full_seq, esn);
    if !chacha20_poly1305_open_in_place(&sa_key.key, &nonce, &aad[..aad_len], &mut out_plain[..ct_len], &icv) {
        for b in &mut out_plain[..ct_len] {
            *b = 0;
        }
        return Err(EspError::AuthenticationFailed);
    }
    Ok((spi, full_seq, ct_len))
}

/// Computes the RFC 8439 Poly1305 one-time key from block counter 0.
#[inline]
pub fn chacha20_poly1305_keygen(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let blk = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&blk[..32]);
    otk
}

// Unused import guard for exported helpers; keep clean under `-D warnings`.
#[allow(dead_code)]
fn _keep_reexports_referenced(k: &[u8; 32], n: &[u8; 12], d: &mut [u8]) -> [u8; 16] {
    chacha20_xor(k, 1, n, d);
    poly1305_mac(k, d)
}

// ============================================================================
// 2. RFC 1321 MD5 (`libkern/crypto/md5.h` & `bsd/sys/md5.h`) & RFC 2104 HMAC-MD5
// ============================================================================

/// MD5 digest length in bytes (`MD5_DIGEST_LENGTH`).
pub const MD5_DIGEST_LENGTH: usize = 16;
/// MD5 block length in bytes (`MD5_BLOCK_LENGTH`).
pub const MD5_BLOCK_LENGTH: usize = 64;

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee,
    0xf57c_0faf, 0x4787_c62a, 0xa830_4613, 0xfd46_9501,
    0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be,
    0x6b90_1122, 0xfd98_7193, 0xa679_438e, 0x49b4_0821,
    0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa,
    0xd62f_105d, 0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8,
    0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed,
    0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a,
    0xfffa_3942, 0x8771_f681, 0x6d9d_6122, 0xfde5_380c,
    0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70,
    0x289b_7ec6, 0xeaa1_27fa, 0xd4ef_3085, 0x0488_1d05,
    0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665,
    0xf429_2244, 0x432a_ff97, 0xab94_23a7, 0xfc93_a039,
    0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1,
    0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1,
    0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb, 0xeb86_d391,
];

/// Streaming RFC 1321 MD5 context mirroring XNU `MD5_CTX`.
#[derive(Clone, Copy)]
pub struct Md5 {
    state: [u32; 4],
    count_bytes: u64,
    buf: [u8; MD5_BLOCK_LENGTH],
    buf_len: usize,
}

impl Default for Md5 {
    fn default() -> Self {
        Self::new()
    }
}

impl Md5 {
    /// Initializes a new MD5 state (`MD5Init`).
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
            count_bytes: 0,
            buf: [0u8; MD5_BLOCK_LENGTH],
            buf_len: 0,
        }
    }

    fn compress_block(state: &mut [u32; 4], block: &[u8; 64]) {
        let mut m = [0u32; 16];
        let mut i = 0usize;
        while i < 16 {
            let j = i * 4;
            m[i] = u32::from_le_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
            i += 1;
        }
        let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
        let mut r = 0usize;
        while r < 64 {
            let (f, g) = match r {
                0..=15 => ((b & c) | ((!b) & d), r),
                16..=31 => ((d & b) | ((!d) & c), (5 * r + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * r + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * r) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(MD5_K[r]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(MD5_S[r]));
            a = temp;
            r += 1;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }

    /// Feeds input bytes into the MD5 state (`MD5Update`).
    pub fn update(&mut self, mut input: &[u8]) {
        self.count_bytes = self.count_bytes.wrapping_add(input.len() as u64);
        if self.buf_len > 0 {
            let need = MD5_BLOCK_LENGTH - self.buf_len;
            let take = need.min(input.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
            if self.buf_len == MD5_BLOCK_LENGTH {
                Self::compress_block(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        while input.len() >= MD5_BLOCK_LENGTH {
            let mut blk = [0u8; MD5_BLOCK_LENGTH];
            blk.copy_from_slice(&input[..MD5_BLOCK_LENGTH]);
            Self::compress_block(&mut self.state, &blk);
            input = &input[MD5_BLOCK_LENGTH..];
        }
        if !input.is_empty() {
            self.buf[..input.len()].copy_from_slice(input);
            self.buf_len = input.len();
        }
    }

    /// Finalizes and returns the 16-byte MD5 digest (`MD5Final`).
    pub fn finalize(mut self) -> [u8; MD5_DIGEST_LENGTH] {
        let bit_len = self.count_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..] {
                *b = 0;
            }
            Self::compress_block(&mut self.state, &self.buf);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_le_bytes());
        Self::compress_block(&mut self.state, &self.buf);

        let mut out = [0u8; MD5_DIGEST_LENGTH];
        out[0..4].copy_from_slice(&self.state[0].to_le_bytes());
        out[4..8].copy_from_slice(&self.state[1].to_le_bytes());
        out[8..12].copy_from_slice(&self.state[2].to_le_bytes());
        out[12..16].copy_from_slice(&self.state[3].to_le_bytes());
        out
    }

    /// One-shot RFC 1321 MD5 digest.
    #[inline]
    pub fn digest(data: &[u8]) -> [u8; MD5_DIGEST_LENGTH] {
        md5_digest(data)
    }
}

/// Computes the one-shot RFC 1321 MD5 digest of `data`.
#[inline]
pub fn md5_digest(data: &[u8]) -> [u8; MD5_DIGEST_LENGTH] {
    let mut ctx = Md5::new();
    ctx.update(data);
    ctx.finalize()
}

/// Computes the RFC 2104 `HMAC-MD5` MAC of `msg` under `key`.
pub fn hmac_md5(key: &[u8], msg: &[u8]) -> [u8; MD5_DIGEST_LENGTH] {
    let mut k_pad = [0u8; MD5_BLOCK_LENGTH];
    if key.len() > MD5_BLOCK_LENGTH {
        let hashed = md5_digest(key);
        k_pad[..MD5_DIGEST_LENGTH].copy_from_slice(&hashed);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; MD5_BLOCK_LENGTH];
    let mut opad = [0x5cu8; MD5_BLOCK_LENGTH];
    let mut i = 0usize;
    while i < MD5_BLOCK_LENGTH {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
        i += 1;
    }

    let mut inner = Md5::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Md5::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}
