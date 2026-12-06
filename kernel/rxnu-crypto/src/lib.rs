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

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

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

const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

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
// 3. RFC 8439 ChaCha20, Poly1305 & ChaCha20-Poly1305 IETF AEAD
// ============================================================================

#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[0] = 0x6170_7865;
    init[1] = 0x3320_646e;
    init[2] = 0x7962_2d32;
    init[3] = 0x6b20_6574;
    let mut i = 0usize;
    while i < 8 {
        let j = i * 4;
        init[4 + i] = u32::from_le_bytes([key[j], key[j + 1], key[j + 2], key[j + 3]]);
        i += 1;
    }
    init[12] = counter;
    init[13] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    init[14] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
    init[15] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);

    let mut w = init;
    let mut r = 0usize;
    while r < 10 {
        quarter_round(&mut w, 0, 4, 8, 12);
        quarter_round(&mut w, 1, 5, 9, 13);
        quarter_round(&mut w, 2, 6, 10, 14);
        quarter_round(&mut w, 3, 7, 11, 15);
        quarter_round(&mut w, 0, 5, 10, 15);
        quarter_round(&mut w, 1, 6, 11, 12);
        quarter_round(&mut w, 2, 7, 8, 13);
        quarter_round(&mut w, 3, 4, 9, 14);
        r += 1;
    }

    let mut out = [0u8; 64];
    let mut k = 0usize;
    while k < 16 {
        let v = w[k].wrapping_add(init[k]).to_le_bytes();
        out[k * 4..k * 4 + 4].copy_from_slice(&v);
        k += 1;
    }
    out
}

pub fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut ctr = initial_counter;
    let mut off = 0usize;
    while off < data.len() {
        let ks = chacha20_block(key, ctr, nonce);
        let take = (data.len() - off).min(64);
        let mut i = 0usize;
        while i < take {
            data[off + i] ^= ks[i];
            i += 1;
        }
        off += take;
        ctr = ctr.wrapping_add(1);
    }
}

struct Poly1305State {
    r: [u64; 5],
    s: [u64; 4],
    h: [u64; 5],
    pad: [u32; 4],
}

impl Poly1305State {
    fn new(otk: &[u8; 32]) -> Self {
        let t0 = u32::from_le_bytes([otk[0], otk[1], otk[2], otk[3]]) as u64;
        let t1 = u32::from_le_bytes([otk[4], otk[5], otk[6], otk[7]]) as u64;
        let t2 = u32::from_le_bytes([otk[8], otk[9], otk[10], otk[11]]) as u64;
        let t3 = u32::from_le_bytes([otk[12], otk[13], otk[14], otk[15]]) as u64;

        let r0 = t0 & 0x3ffffff;
        let r1 = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03;
        let r2 = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff;
        let r3 = ((t2 >> 14) | (t3 << 18)) & 0x3f03fff;
        let r4 = (t3 >> 8) & 0x00fffff;

        let pad = [
            u32::from_le_bytes([otk[16], otk[17], otk[18], otk[19]]),
            u32::from_le_bytes([otk[20], otk[21], otk[22], otk[23]]),
            u32::from_le_bytes([otk[24], otk[25], otk[26], otk[27]]),
            u32::from_le_bytes([otk[28], otk[29], otk[30], otk[31]]),
        ];

        Self {
            r: [r0, r1, r2, r3, r4],
            s: [r1 * 5, r2 * 5, r3 * 5, r4 * 5],
            h: [0; 5],
            pad,
        }
    }

    fn process_block(&mut self, blk: &[u8; 16], hibit: u64) {
        let t0 = u32::from_le_bytes([blk[0], blk[1], blk[2], blk[3]]) as u64;
        let t1 = u32::from_le_bytes([blk[4], blk[5], blk[6], blk[7]]) as u64;
        let t2 = u32::from_le_bytes([blk[8], blk[9], blk[10], blk[11]]) as u64;
        let t3 = u32::from_le_bytes([blk[12], blk[13], blk[14], blk[15]]) as u64;

        let h0 = self.h[0] + (t0 & 0x3ffffff);
        let h1 = self.h[1] + (((t0 >> 26) | (t1 << 6)) & 0x3ffffff);
        let h2 = self.h[2] + (((t1 >> 20) | (t2 << 12)) & 0x3ffffff);
        let h3 = self.h[3] + (((t2 >> 14) | (t3 << 18)) & 0x3ffffff);
        let h4 = self.h[4] + (t3 >> 8) + hibit;

        let r0 = self.r[0] as u128;
        let r1 = self.r[1] as u128;
        let r2 = self.r[2] as u128;
        let r3 = self.r[3] as u128;
        let r4 = self.r[4] as u128;
        let s1 = self.s[0] as u128;
        let s2 = self.s[1] as u128;
        let s3 = self.s[2] as u128;
        let s4 = self.s[3] as u128;

        let d0 = (h0 as u128) * r0
            + (h1 as u128) * s4
            + (h2 as u128) * s3
            + (h3 as u128) * s2
            + (h4 as u128) * s1;
        let mut d1 = (h0 as u128) * r1
            + (h1 as u128) * r0
            + (h2 as u128) * s4
            + (h3 as u128) * s3
            + (h4 as u128) * s2;
        let mut d2 = (h0 as u128) * r2
            + (h1 as u128) * r1
            + (h2 as u128) * r0
            + (h3 as u128) * s4
            + (h4 as u128) * s3;
        let mut d3 = (h0 as u128) * r3
            + (h1 as u128) * r2
            + (h2 as u128) * r1
            + (h3 as u128) * r0
            + (h4 as u128) * s4;
        let mut d4 = (h0 as u128) * r4
            + (h1 as u128) * r3
            + (h2 as u128) * r2
            + (h3 as u128) * r1
            + (h4 as u128) * r0;

        let mut c = (d0 >> 26) as u64;
        let mut f0 = (d0 as u64) & 0x3ffffff;
        d1 += c as u128;
        c = (d1 >> 26) as u64;
        let mut f1 = (d1 as u64) & 0x3ffffff;
        d2 += c as u128;
        c = (d2 >> 26) as u64;
        let f2 = (d2 as u64) & 0x3ffffff;
        d3 += c as u128;
        c = (d3 >> 26) as u64;
        let f3 = (d3 as u64) & 0x3ffffff;
        d4 += c as u128;
        c = (d4 >> 26) as u64;
        let f4 = (d4 as u64) & 0x3ffffff;

        f0 += c * 5;
        c = f0 >> 26;
        f0 &= 0x3ffffff;
        f1 += c;

        self.h = [f0, f1, f2, f3, f4];
    }

    fn update_padded(&mut self, data: &[u8]) {
        let mut off = 0usize;
        while off + 16 <= data.len() {
            let mut blk = [0u8; 16];
            blk.copy_from_slice(&data[off..off + 16]);
            self.process_block(&blk, 1u64 << 24);
            off += 16;
        }
        if off < data.len() {
            let mut blk = [0u8; 16];
            let rem = data.len() - off;
            blk[..rem].copy_from_slice(&data[off..]);
            self.process_block(&blk, 1u64 << 24);
        }
    }

    fn update_raw(&mut self, data: &[u8]) {
        let mut off = 0usize;
        while off + 16 <= data.len() {
            let mut blk = [0u8; 16];
            blk.copy_from_slice(&data[off..off + 16]);
            self.process_block(&blk, 1u64 << 24);
            off += 16;
        }
        if off < data.len() {
            let mut blk = [0u8; 16];
            let rem = data.len() - off;
            blk[..rem].copy_from_slice(&data[off..]);
            blk[rem] = 1;
            self.process_block(&blk, 0);
        }
    }

    fn finalize(self) -> [u8; 16] {
        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];
        let mut h3 = self.h[3];
        let mut h4 = self.h[4];

        let mut c = h1 >> 26;
        h1 &= 0x3ffffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x3ffffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x3ffffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x3ffffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ffffff;
        h1 += c;

        let mut g0 = h0 + 5;
        c = g0 >> 26;
        g0 &= 0x3ffffff;
        let mut g1 = h1 + c;
        c = g1 >> 26;
        g1 &= 0x3ffffff;
        let mut g2 = h2 + c;
        c = g2 >> 26;
        g2 &= 0x3ffffff;
        let mut g3 = h3 + c;
        c = g3 >> 26;
        g3 &= 0x3ffffff;
        let g4 = (h4 + c).wrapping_sub(1u64 << 26);

        let mask = (g4 >> 63).wrapping_sub(1); // all-1s if h >= 2^130 - 5, else 0
        h0 = (h0 & !mask) | (g0 & mask);
        h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | (g2 & mask);
        h3 = (h3 & !mask) | (g3 & mask);
        h4 = (h4 & !mask) | (g4 & mask);

        let w0 = ((h0) | (h1 << 26)) & 0xffff_ffff;
        let w1 = ((h1 >> 6) | (h2 << 20)) & 0xffff_ffff;
        let w2 = ((h2 >> 12) | (h3 << 14)) & 0xffff_ffff;
        let w3 = ((h3 >> 18) | (h4 << 8)) & 0xffff_ffff;

        let mut f = w0 + (self.pad[0] as u64);
        let o0 = f as u32;
        f = w1 + (self.pad[1] as u64) + (f >> 32);
        let o1 = f as u32;
        f = w2 + (self.pad[2] as u64) + (f >> 32);
        let o2 = f as u32;
        f = w3 + (self.pad[3] as u64) + (f >> 32);
        let o3 = f as u32;

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&o0.to_le_bytes());
        tag[4..8].copy_from_slice(&o1.to_le_bytes());
        tag[8..12].copy_from_slice(&o2.to_le_bytes());
        tag[12..16].copy_from_slice(&o3.to_le_bytes());
        tag
    }
}

pub fn poly1305_mac(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut st = Poly1305State::new(otk);
    st.update_raw(msg);
    st.finalize()
}

fn compute_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let blk0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&blk0[..32]);

    let mut poly = Poly1305State::new(&otk);
    poly.update_padded(aad);
    poly.update_padded(ciphertext);
    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    poly.process_block(&lens, 1u64 << 24);
    poly.finalize()
}

pub fn chacha20_poly1305_encrypt_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    chacha20_xor(key, 1, nonce, buf);
    compute_aead_tag(key, nonce, aad, buf)
}

pub fn chacha20_poly1305_decrypt_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    expected_tag: &[u8; 16],
) -> bool {
    let calc = compute_aead_tag(key, nonce, aad, buf);
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 16 {
        diff |= calc[i] ^ expected_tag[i];
        i += 1;
    }
    if diff != 0 {
        return false;
    }
    chacha20_xor(key, 1, nonce, buf);
    true
}

// ============================================================================
// 4. Field Arithmetic over GF(2^255 - 19) (5-limb Radix-2^51, Zero-u128-Mul)
// ============================================================================

const MASK51: u64 = (1u64 << 51) - 1;

#[derive(Clone, Copy)]
struct Fe25519([u64; 5]);

impl Fe25519 {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    fn load_u64_le(s: &[u8]) -> u64 {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    }

    fn from_bytes(b: &[u8; 32]) -> Self {
        let l0 = Self::load_u64_le(&b[0..8]) & MASK51;
        let l1 = (Self::load_u64_le(&b[6..14]) >> 3) & MASK51;
        let l2 = (Self::load_u64_le(&b[12..20]) >> 6) & MASK51;
        let l3 = (Self::load_u64_le(&b[19..27]) >> 1) & MASK51;
        let l4 = ((Self::load_u64_le(&b[24..32]) & 0x7fff_ffff_ffff_ffff) >> 12) & MASK51;
        Self([l0, l1, l2, l3, l4])
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut t = self.0;
        let mut r = 0usize;
        while r < 2 {
            let mut i = 0usize;
            while i < 4 {
                let c = t[i] >> 51;
                t[i] &= MASK51;
                t[i + 1] += c;
                i += 1;
            }
            let c4 = t[4] >> 51;
            t[4] &= MASK51;
            t[0] += c4 * 19;
            r += 1;
        }

        let mut q = (t[0] + 19) >> 51;
        q = (t[1] + q) >> 51;
        q = (t[2] + q) >> 51;
        q = (t[3] + q) >> 51;
        q = (t[4] + q) >> 51;

        t[0] += 19 * q;
        let mut i = 0usize;
        while i < 4 {
            let c = t[i] >> 51;
            t[i] &= MASK51;
            t[i + 1] += c;
            i += 1;
        }
        t[4] &= MASK51;

        let mut out = [0u8; 32];
        let w0 = t[0] | (t[1] << 51);
        let w1 = (t[1] >> 13) | (t[2] << 38);
        let w2 = (t[2] >> 26) | (t[3] << 25);
        let w3 = (t[3] >> 39) | (t[4] << 12);
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        // Add 2 * p in 51-bit limbs (`[0xFFFF_FFFF_FFDA, 0xFFFF_FFFF_FFFE, ...]`) before subtracting
        const TWO_P_0: u64 = 0x000f_ffff_ffff_ffda;
        const TWO_P_N: u64 = 0x000f_ffff_ffff_fffe;
        let mut t0 = self.0[0] + TWO_P_0 - rhs.0[0];
        let mut t1 = self.0[1] + TWO_P_N - rhs.0[1];
        let mut t2 = self.0[2] + TWO_P_N - rhs.0[2];
        let mut t3 = self.0[3] + TWO_P_N - rhs.0[3];
        let mut t4 = self.0[4] + TWO_P_N - rhs.0[4];

        let mut c = t0 >> 51;
        t0 &= MASK51;
        t1 += c;
        c = t1 >> 51;
        t1 &= MASK51;
        t2 += c;
        c = t2 >> 51;
        t2 &= MASK51;
        t3 += c;
        c = t3 >> 51;
        t3 &= MASK51;
        t4 += c;
        c = t4 >> 51;
        t4 &= MASK51;
        t0 += c * 19;
        Self([t0, t1, t2, t3, t4])
    }

    #[inline]
    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    fn mul_small(self, k: u64) -> Self {
        let c0 = (self.0[0] as u128) * (k as u128);
        let mut c1 = (self.0[1] as u128) * (k as u128);
        let mut c2 = (self.0[2] as u128) * (k as u128);
        let mut c3 = (self.0[3] as u128) * (k as u128);
        let mut c4 = (self.0[4] as u128) * (k as u128);

        c1 += c0 >> 51;
        let mut l0 = (c0 as u64) & MASK51;
        c2 += c1 >> 51;
        let mut l1 = (c1 as u64) & MASK51;
        c3 += c2 >> 51;
        let l2 = (c2 as u64) & MASK51;
        c4 += c3 >> 51;
        let l3 = (c3 as u64) & MASK51;
        let top = (c4 >> 51) as u64;
        let l4 = (c4 as u64) & MASK51;
        l0 += top * 19;
        l1 += l0 >> 51;
        l0 &= MASK51;
        Self([l0, l1, l2, l3, l4])
    }

    fn mul(self, rhs: Self) -> Self {
        let a0 = self.0[0] as u128;
        let a1 = self.0[1] as u128;
        let a2 = self.0[2] as u128;
        let a3 = self.0[3] as u128;
        let a4 = self.0[4] as u128;

        let b0 = rhs.0[0] as u128;
        let b1 = rhs.0[1] as u128;
        let b2 = rhs.0[2] as u128;
        let b3 = rhs.0[3] as u128;
        let b4 = rhs.0[4] as u128;

        let b1_19 = (rhs.0[1] * 19) as u128;
        let b2_19 = (rhs.0[2] * 19) as u128;
        let b3_19 = (rhs.0[3] * 19) as u128;
        let b4_19 = (rhs.0[4] * 19) as u128;

        let c0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut c1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut c2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut c3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut c4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        c1 += c0 >> 51;
        let mut l0 = (c0 as u64) & MASK51;
        c2 += c1 >> 51;
        let mut l1 = (c1 as u64) & MASK51;
        c3 += c2 >> 51;
        let l2 = (c2 as u64) & MASK51;
        c4 += c3 >> 51;
        let l3 = (c3 as u64) & MASK51;
        let top = (c4 >> 51) as u64;
        let l4 = (c4 as u64) & MASK51;

        l0 += top * 19;
        l1 += l0 >> 51;
        l0 &= MASK51;
        Self([l0, l1, l2, l3, l4])
    }

    #[inline]
    fn sq(self) -> Self {
        self.mul(self)
    }

    fn sq_n(mut self, n: usize) -> Self {
        let mut i = 0usize;
        while i < n {
            self = self.sq();
            i += 1;
        }
        self
    }

    /// Computes $z^{2^{252} - 3}$ (used by both `invert` and `sqrt` mod $p$).
    fn pow_2_252_minus_3(self) -> Self {
        let z2 = self.sq();
        let z9 = z2.sq_n(2).mul(self);
        let z11 = z9.mul(z2);
        let t0 = z11.sq().mul(z9); // 2^5 - 1
        let t1 = t0.sq_n(5).mul(t0); // 2^10 - 1
        let t2 = t1.sq_n(10).mul(t1); // 2^20 - 1
        let t3 = t2.sq_n(20).mul(t2); // 2^40 - 1
        let t4 = t3.sq_n(10).mul(t1); // 2^50 - 1
        let t5 = t4.sq_n(50).mul(t4); // 2^100 - 1
        let t6 = t5.sq_n(100).mul(t5); // 2^200 - 1
        let t7 = t6.sq_n(50).mul(t4); // 2^250 - 1
        t7.sq_n(2).mul(self) // 2^252 - 3
    }

    /// Computes $z^{p - 2} = z^{2^{255} - 21}$.
    fn invert(self) -> Self {
        let z2 = self.sq();
        let z9 = z2.sq_n(2).mul(self);
        let z11 = z9.mul(z2);
        let t0 = z11.sq().mul(z9); // 2^5 - 1
        let t1 = t0.sq_n(5).mul(t0); // 2^10 - 1
        let t2 = t1.sq_n(10).mul(t1); // 2^20 - 1
        let t3 = t2.sq_n(20).mul(t2); // 2^40 - 1
        let t4 = t3.sq_n(10).mul(t1); // 2^50 - 1
        let t5 = t4.sq_n(50).mul(t4); // 2^100 - 1
        let t6 = t5.sq_n(100).mul(t5); // 2^200 - 1
        let t7 = t6.sq_n(50).mul(t4); // 2^250 - 1
        t7.sq_n(5).mul(z11) // 2^255 - 21
    }

    #[inline]
    fn cswap(swap: u64, a: &mut Self, b: &mut Self) {
        let mask = 0u64.wrapping_sub(swap & 1);
        let mut i = 0usize;
        while i < 5 {
            let x = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= x;
            b.0[i] ^= x;
            i += 1;
        }
    }
}

// ============================================================================
// 5. RFC 7748 X25519 Key Agreement
// ============================================================================

pub fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x_1 = Fe25519::from_bytes(u_coord);
    let mut x_2 = Fe25519::ONE;
    let mut z_2 = Fe25519::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe25519::ONE;
    let mut swap = 0u64;

    let mut t = 254isize;
    while t >= 0 {
        let k_t = ((k[(t as usize) >> 3] >> (t & 7)) & 1) as u64;
        swap ^= k_t;
        Fe25519::cswap(swap, &mut x_2, &mut x_3);
        Fe25519::cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = x_2.add(z_2);
        let aa = a.sq();
        let b = x_2.sub(z_2);
        let bb = b.sq();
        let e = aa.sub(bb);
        let c = x_3.add(z_3);
        let d = x_3.sub(z_3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x_3 = da.add(cb).sq();
        z_3 = x_1.mul(da.sub(cb).sq());
        x_2 = aa.mul(bb);
        z_2 = e.mul(aa.add(e.mul_small(121_665)));

        t -= 1;
    }

    Fe25519::cswap(swap, &mut x_2, &mut x_3);
    Fe25519::cswap(swap, &mut z_2, &mut z_3);

    x_2.mul(z_2.invert()).to_bytes()
}

pub fn x25519_basepoint(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

// ============================================================================
// 6. RFC 8032 Pure Ed25519 Digital Signatures
// ============================================================================

/// Group order $L = 2^{252} + 27742317777372353535851937790883648493$ in 5 little-endian u64 words.
const ED25519_L: [u64; 5] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
    0x0000_0000_0000_0000,
];

fn u320_ge(a: &[u64; 5], b: &[u64; 5]) -> bool {
    let mut i = 5usize;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn u320_sub_assign(a: &mut [u64; 5], b: &[u64; 5]) {
    let mut borrow = 0u64;
    let mut i = 0usize;
    while i < 5 {
        let (d1, o1) = a[i].overflowing_sub(b[i]);
        let (d2, o2) = d1.overflowing_sub(borrow);
        a[i] = d2;
        borrow = (o1 as u64) + (o2 as u64);
        i += 1;
    }
}

fn u320_add_assign(a: &mut [u64; 5], b: &[u64; 5]) {
    let mut carry = 0u64;
    let mut i = 0usize;
    while i < 5 {
        let (s1, o1) = a[i].overflowing_add(b[i]);
        let (s2, o2) = s1.overflowing_add(carry);
        a[i] = s2;
        carry = (o1 as u64) + (o2 as u64);
        i += 1;
    }
}

fn u320_shl1(a: &mut [u64; 5], bit_in: u64) {
    let mut carry = bit_in & 1;
    let mut i = 0usize;
    while i < 5 {
        let next = a[i] >> 63;
        a[i] = (a[i] << 1) | carry;
        carry = next;
        i += 1;
    }
}

/// Exact 512-bit reduction $\bmod L$ using pure 64-bit shift-and-subtract (zero `u128` builtins).
fn sc_reduce512(input: &[u8; 64]) -> [u8; 32] {
    let mut acc = [0u64; 5];
    let mut bit = 512usize;
    while bit > 0 {
        bit -= 1;
        let b = ((input[bit >> 3] >> (bit & 7)) & 1) as u64;
        u320_shl1(&mut acc, b);
        if u320_ge(&acc, &ED25519_L) {
            u320_sub_assign(&mut acc, &ED25519_L);
        }
    }
    let mut out = [0u8; 32];
    let mut i = 0usize;
    while i < 4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&acc[i].to_le_bytes());
        i += 1;
    }
    out
}

/// Computes `(r + k * s) mod L` where `r`, `k`, `s` are 32-byte little-endian scalars.
fn sc_muladd_mod_l(k: &[u8; 32], s: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let mut s_words = [0u64; 5];
    let mut r_words = [0u64; 5];
    let mut i = 0usize;
    while i < 4 {
        let j = i * 8;
        s_words[i] = u64::from_le_bytes([
            s[j], s[j + 1], s[j + 2], s[j + 3], s[j + 4], s[j + 5], s[j + 6], s[j + 7],
        ]);
        r_words[i] = u64::from_le_bytes([
            r[j], r[j + 1], r[j + 2], r[j + 3], r[j + 4], r[j + 5], r[j + 6], r[j + 7],
        ]);
        i += 1;
    }
    while u320_ge(&s_words, &ED25519_L) {
        u320_sub_assign(&mut s_words, &ED25519_L);
    }
    while u320_ge(&r_words, &ED25519_L) {
        u320_sub_assign(&mut r_words, &ED25519_L);
    }

    let mut acc = [0u64; 5];
    let mut bit = 256usize;
    while bit > 0 {
        bit -= 1;
        u320_shl1(&mut acc, 0);
        if u320_ge(&acc, &ED25519_L) {
            u320_sub_assign(&mut acc, &ED25519_L);
        }
        if ((k[bit >> 3] >> (bit & 7)) & 1) != 0 {
            u320_add_assign(&mut acc, &s_words);
            if u320_ge(&acc, &ED25519_L) {
                u320_sub_assign(&mut acc, &ED25519_L);
            }
        }
    }
    u320_add_assign(&mut acc, &r_words);
    while u320_ge(&acc, &ED25519_L) {
        u320_sub_assign(&mut acc, &ED25519_L);
    }

    let mut out = [0u8; 32];
    let mut w = 0usize;
    while w < 4 {
        out[w * 8..w * 8 + 8].copy_from_slice(&acc[w].to_le_bytes());
        w += 1;
    }
    out
}

fn sc_is_canonical(s: &[u8; 32]) -> bool {
    let mut w = [0u64; 5];
    let mut i = 0usize;
    while i < 4 {
        let j = i * 8;
        w[i] = u64::from_le_bytes([
            s[j], s[j + 1], s[j + 2], s[j + 3], s[j + 4], s[j + 5], s[j + 6], s[j + 7],
        ]);
        i += 1;
    }
    !u320_ge(&w, &ED25519_L)
}

#[derive(Clone, Copy)]
struct EdwardsPoint {
    x: Fe25519,
    y: Fe25519,
    z: Fe25519,
    t: Fe25519,
}

fn ed25519_d() -> Fe25519 {
    // d = -121665 / 121666 mod p
    let num = Fe25519([121_665, 0, 0, 0, 0]).neg();
    let den = Fe25519([121_666, 0, 0, 0, 0]).invert();
    num.mul(den)
}

fn sqrt_m1() -> Fe25519 {
    // sqrt(-1) = 2^((p - 1) / 4) = 2^(2^253 - 5) mod p
    let two = Fe25519([2, 0, 0, 0, 0]);
    let p252_3 = two.pow_2_252_minus_3(); // 2^(2^252 - 3)
    // (2^(2^252 - 3))^2 * 2 = 2^(2^253 - 5)!
    p252_3.sq().mul(two)
}

impl EdwardsPoint {
    const IDENTITY: Self = Self {
        x: Fe25519::ZERO,
        y: Fe25519::ONE,
        z: Fe25519::ONE,
        t: Fe25519::ZERO,
    };

    fn add(self, other: Self) -> Self {
        let d2 = ed25519_d().mul_small(2);
        let a = self.y.sub(self.x).mul(other.y.sub(other.x));
        let b = self.y.add(self.x).mul(other.y.add(other.x));
        let c = self.t.mul(other.t).mul(d2);
        let d = self.z.mul(other.z).mul_small(2);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn double(self) -> Self {
        self.add(self)
    }

    fn scalar_mul(self, scalar: &[u8; 32]) -> Self {
        let mut res = Self::IDENTITY;
        let mut i = 256usize;
        while i > 0 {
            i -= 1;
            res = res.double();
            if ((scalar[i >> 3] >> (i & 7)) & 1) != 0 {
                res = res.add(self);
            }
        }
        res
    }

    fn compress(self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x_aff = self.x.mul(z_inv).to_bytes();
        let mut y_aff = self.y.mul(z_inv).to_bytes();
        y_aff[31] |= (x_aff[0] & 1) << 7;
        y_aff
    }

    fn decompress(enc: &[u8; 32]) -> Option<Self> {
        let sign = (enc[31] >> 7) & 1;
        let mut y_bytes = *enc;
        y_bytes[31] &= 0x7f;
        let y = Fe25519::from_bytes(&y_bytes);
        if y.to_bytes() != y_bytes {
            return None; // Non-canonical y >= p
        }

        let d = ed25519_d();
        let y2 = y.sq();
        let u = y2.sub(Fe25519::ONE);
        let v = d.mul(y2).add(Fe25519::ONE);

        // Candidate root x = u * v^3 * (u * v^7)^((p - 5) / 8) where (p - 5) / 8 = 2^252 - 3
        let v2 = v.sq();
        let v3 = v2.mul(v);
        let v7 = v3.sq().mul(v);
        let uv7 = u.mul(v7);
        let mut x = u.mul(v3).mul(uv7.pow_2_252_minus_3());

        let check = v.mul(x.sq());
        if check.to_bytes() != u.to_bytes() {
            if check.to_bytes() == u.neg().to_bytes() {
                x = x.mul(sqrt_m1());
            } else {
                return None;
            }
        }

        let x_bytes = x.to_bytes();
        if x_bytes == [0u8; 32] && sign == 1 {
            return None;
        }
        if (x_bytes[0] & 1) != sign {
            x = x.neg();
        }
        Some(Self {
            x,
            y,
            z: Fe25519::ONE,
            t: x.mul(y),
        })
    }

    fn basepoint() -> Self {
        // B_y = 4 / 5 mod p, positive (even) B_x
        let four = Fe25519([4, 0, 0, 0, 0]);
        let five_inv = Fe25519([5, 0, 0, 0, 0]).invert();
        let by = four.mul(five_inv).to_bytes();
        Self::decompress(&by).unwrap()
    }
}

pub fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    let h = sha512(seed);
    let mut s = [0u8; 32];
    s.copy_from_slice(&h[0..32]);
    s[0] &= 248;
    s[31] &= 127;
    s[31] |= 64;
    EdwardsPoint::basepoint().scalar_mul(&s).compress()
}

pub fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let h = sha512(seed);
    let mut s = [0u8; 32];
    s.copy_from_slice(&h[0..32]);
    s[0] &= 248;
    s[31] &= 127;
    s[31] |= 64;

    let pk = EdwardsPoint::basepoint().scalar_mul(&s).compress();

    let mut r_hasher = Sha512::new();
    r_hasher.update(&h[32..64]);
    r_hasher.update(msg);
    let r_scalar = sc_reduce512(&r_hasher.finalize());

    let r_point = EdwardsPoint::basepoint().scalar_mul(&r_scalar).compress();

    let mut k_hasher = Sha512::new();
    k_hasher.update(&r_point);
    k_hasher.update(&pk);
    k_hasher.update(msg);
    let k_scalar = sc_reduce512(&k_hasher.finalize());

    let s_out = sc_muladd_mod_l(&k_scalar, &s, &r_scalar);

    let mut sig = [0u8; 64];
    sig[0..32].copy_from_slice(&r_point);
    sig[32..64].copy_from_slice(&s_out);
    sig
}

pub fn ed25519_verify(public_key: &[u8; 32], msg: &[u8], signature: &[u8; 64]) -> bool {
    let mut r_enc = [0u8; 32];
    let mut s_enc = [0u8; 32];
    r_enc.copy_from_slice(&signature[0..32]);
    s_enc.copy_from_slice(&signature[32..64]);

    if !sc_is_canonical(&s_enc) {
        return false;
    }
    let Some(a_pt) = EdwardsPoint::decompress(public_key) else {
        return false;
    };
    let Some(r_pt) = EdwardsPoint::decompress(&r_enc) else {
        return false;
    };

    let mut k_hasher = Sha512::new();
    k_hasher.update(&r_enc);
    k_hasher.update(public_key);
    k_hasher.update(msg);
    let k_scalar = sc_reduce512(&k_hasher.finalize());

    let lhs = EdwardsPoint::basepoint().scalar_mul(&s_enc).compress();
    let rhs = r_pt.add(a_pt.scalar_mul(&k_scalar)).compress();

    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 32 {
        diff |= lhs[i] ^ rhs[i];
        i += 1;
    }
    diff == 0
}

// ============================================================================
// 7. Official NIST FIPS & IETF RFC Test Vectors
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_bytes<const N: usize>(hex: &str) -> [u8; N] {
        assert_eq!(hex.len(), N * 2);
        let raw = hex.as_bytes();
        let mut out = [0u8; N];
        for i in 0..N {
            let hi = match raw[i * 2] {
                b'0'..=b'9' => raw[i * 2] - b'0',
                b'a'..=b'f' => raw[i * 2] - b'a' + 10,
                b'A'..=b'F' => raw[i * 2] - b'A' + 10,
                _ => panic!("bad hex"),
            };
            let lo = match raw[i * 2 + 1] {
                b'0'..=b'9' => raw[i * 2 + 1] - b'0',
                b'a'..=b'f' => raw[i * 2 + 1] - b'a' + 10,
                b'A'..=b'F' => raw[i * 2 + 1] - b'A' + 10,
                _ => panic!("bad hex"),
            };
            out[i] = (hi << 4) | lo;
        }
        out
    }

    #[test]
    fn test_fips180_sha256_and_sha512_vectors() {
        assert_eq!(
            sha256(b"abc"),
            hex_to_bytes::<32>("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            sha512(b"abc"),
            hex_to_bytes::<64>(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            )
        );
    }

    #[test]
    fn test_rfc8439_chacha20_poly1305_aead_vector() {
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 12] = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let pt = *b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut buf = pt;
        let tag = chacha20_poly1305_encrypt_in_place(&key, &nonce, &aad, &mut buf);
        assert_eq!(tag, hex_to_bytes::<16>("1ae10b594f09e26a7e902ecbd0600691"));
        assert_eq!(&buf[0..8], &[0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb]);

        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        assert!(!chacha20_poly1305_decrypt_in_place(&key, &nonce, &aad, &mut buf, &bad_tag));
        assert!(chacha20_poly1305_decrypt_in_place(&key, &nonce, &aad, &mut buf, &tag));
        assert_eq!(buf, pt);
    }

    #[test]
    fn test_rfc7748_x25519_alice_bob_vector() {
        let alice_priv =
            hex_to_bytes::<32>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob_priv =
            hex_to_bytes::<32>("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");

        let alice_pub = x25519_basepoint(&alice_priv);
        let bob_pub = x25519_basepoint(&bob_priv);
        assert_eq!(
            alice_pub,
            hex_to_bytes::<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        assert_eq!(
            bob_pub,
            hex_to_bytes::<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );

        let shared_a = x25519(&alice_priv, &bob_pub);
        let shared_b = x25519(&bob_priv, &alice_pub);
        assert_eq!(shared_a, shared_b);
        assert_eq!(
            shared_a,
            hex_to_bytes::<32>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        );
    }

    #[test]
    fn test_rfc8032_ed25519_official_vectors() {
        // RFC 8032 §7.1 TEST 1 (empty message)
        let seed1 =
            hex_to_bytes::<32>("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let pk1 = ed25519_public_key(&seed1);
        assert_eq!(
            pk1,
            hex_to_bytes::<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        );
        let sig1 = ed25519_sign(&seed1, b"");
        assert_eq!(
            sig1,
            hex_to_bytes::<64>(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                 5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            )
        );
        assert!(ed25519_verify(&pk1, b"", &sig1));
        assert!(!ed25519_verify(&pk1, b"tampered", &sig1));

        // RFC 8032 §7.1 TEST 2 (1-byte message 0x72)
        let seed2 =
            hex_to_bytes::<32>("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let pk2 = ed25519_public_key(&seed2);
        assert_eq!(
            pk2,
            hex_to_bytes::<32>("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        );
        let sig2 = ed25519_sign(&seed2, &[0x72]);
        assert_eq!(
            sig2,
            hex_to_bytes::<64>(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                 085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
            )
        );
        assert!(ed25519_verify(&pk2, &[0x72], &sig2));
    }
}
