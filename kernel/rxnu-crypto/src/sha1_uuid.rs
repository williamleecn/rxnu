#![forbid(unsafe_code)]

//! Pure Safe Zero-`alloc` (`#![no_std]`) FIPS 180-4 `SHA-1`, RFC 2104
//! `HMAC-SHA1`, RFC 6070 `PBKDF2-HMAC-SHA1`, and RFC 9562 (RFC 4122) `Uuid128`
//! (`UUIDv4`, `UUIDv5`, `UUIDv7`, ASCII parse/format, Apple GPT mixed-endian).
//!
//! NOTE: `SHA-1` is provided for legacy/protocol compatibility (RFC 6070,
//! RFC 9562 UUIDv5, etc.). Darwin 25 CodeSign `compute_cs_digest` and
//! `compute_cs_cdhash` continue to reject `CS_HASHTYPE_SHA1`.

// ============================================================================
// 1. FIPS 180-4 SHA-1
// ============================================================================

const SHA1_IV: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

/// Streaming FIPS 180-4 `SHA-1` hasher.
#[derive(Clone)]
pub struct Sha1 {
    state: [u32; 5],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1 {
    /// Creates a new `SHA-1` hasher initialized with the FIPS 180-4 IV.
    pub const fn new() -> Self {
        Self {
            state: SHA1_IV,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    /// Computes the 20-byte `SHA-1` digest of `data` in one shot.
    #[inline]
    pub fn digest(data: &[u8]) -> [u8; 20] {
        sha1(data)
    }

    fn compress_block(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        let mut i = 0usize;
        while i < 16 {
            let j = i * 4;
            w[i] = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
            i += 1;
        }
        while i < 80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            i += 1;
        }

        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];

        let mut r = 0usize;
        while r < 80 {
            let (f, k) = match r {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdcu32),
                _ => (b ^ c ^ d, 0xca62_c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[r]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
            r += 1;
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
    }

    /// Feeds bytes into the running `SHA-1` hash state.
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

    /// Finalizes the hash and returns the 20-byte big-endian `SHA-1` digest.
    pub fn finalize(mut self) -> [u8; 20] {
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

        let mut out = [0u8; 20];
        let mut i = 0usize;
        while i < 5 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.state[i].to_be_bytes());
            i += 1;
        }
        out
    }
}

/// Computes the 20-byte FIPS 180-4 `SHA-1` digest of `data`.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(data);
    h.finalize()
}

// ============================================================================
// 2. RFC 2104 HMAC-SHA1 & RFC 6070 PBKDF2-HMAC-SHA1
// ============================================================================

#[inline]
fn hmac_sha1_init(key: &[u8]) -> (Sha1, Sha1) {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let hk = sha1(key);
        k_pad[..20].copy_from_slice(&hk);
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
    let mut inner = Sha1::new();
    inner.update(&ipad);
    let mut outer = Sha1::new();
    outer.update(&opad);
    (inner, outer)
}

/// Computes the 20-byte RFC 2104 `HMAC-SHA1` tag for `(key, msg)`.
pub fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let (mut inner, mut outer) = hmac_sha1_init(key);
    inner.update(msg);
    let inner_digest = inner.finalize();
    outer.update(&inner_digest);
    outer.finalize()
}

/// Derives a key of length `out.len()` using RFC 6070 `PBKDF2-HMAC-SHA1`.
///
/// Returns `false` if `iterations == 0` or the derived block counter overflows `u32`.
pub fn pbkdf2_hmac_sha1(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> bool {
    if iterations == 0 {
        return false;
    }
    if out.is_empty() {
        return true;
    }

    let (inner_base, outer_base) = hmac_sha1_init(password);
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
            while j < 20 {
                t[j] ^= u[j];
                j += 1;
            }
            iter += 1;
        }

        let take = (out.len() - offset).min(20);
        out[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        if offset < out.len() {
            block_num = match block_num.checked_add(1) {
                Some(next) => next,
                None => return false,
            };
        }
    }

    true
}

// ============================================================================
// 3. RFC 9562 (RFC 4122) Uuid128 & Apple GPT Mixed-Endian GUID Conversion
// ============================================================================

/// RFC 9562 DNS namespace UUID (`6ba7b810-9dad-11d1-80b4-00c04fd430c8`).
pub const UUID_NAMESPACE_DNS: Uuid128 = Uuid128([
    0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
]);

/// RFC 9562 URL namespace UUID (`6ba7b811-9dad-11d1-80b4-00c04fd430c8`).
pub const UUID_NAMESPACE_URL: Uuid128 = Uuid128([
    0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
]);

/// RFC 9562 OID namespace UUID (`6ba7b812-9dad-11d1-80b4-00c04fd430c8`).
pub const UUID_NAMESPACE_OID: Uuid128 = Uuid128([
    0x6b, 0xa7, 0xb8, 0x12, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
]);

/// RFC 9562 X.500 namespace UUID (`6ba7b814-9dad-11d1-80b4-00c04fd430c8`).
pub const UUID_NAMESPACE_X500: Uuid128 = Uuid128([
    0x6b, 0xa7, 0xb8, 0x14, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
]);

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

#[inline]
const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// 128-bit RFC 9562 / RFC 4122 Universally Unique Identifier stored in big-endian
/// network byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uuid128(pub [u8; 16]);

impl Uuid128 {
    /// RFC 9562 Nil UUID (`00000000-0000-0000-0000-000000000000`).
    pub const NIL: Self = Self([0u8; 16]);

    /// RFC 9562 Max UUID (`ffffffff-ffff-ffff-ffff-ffffffffffff`).
    pub const MAX: Self = Self([0xffu8; 16]);

    /// Wraps raw big-endian 16 bytes into a `Uuid128`.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns a reference to the underlying big-endian 16 bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Returns the 4-bit UUID version field (`bytes[6] >> 4`).
    #[inline]
    pub const fn version(&self) -> u8 {
        self.0[6] >> 4
    }

    /// Returns the top 2 variant bits (`bytes[8] >> 6`; `2` indicates RFC 4122/9562).
    #[inline]
    pub const fn variant(&self) -> u8 {
        self.0[8] >> 6
    }

    /// Constructs an RFC 9562 UUIDv4 from 16 random bytes, masking version and variant bits.
    #[inline]
    pub const fn v4_from_random_bytes(mut bytes: [u8; 16]) -> Self {
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Self(bytes)
    }

    /// Constructs an RFC 9562 UUIDv5 (name-based SHA-1) for `(namespace, name)`.
    pub fn v5_sha1(namespace: &Uuid128, name: &[u8]) -> Self {
        let mut h = Sha1::new();
        h.update(&namespace.0);
        h.update(name);
        let digest = h.finalize();
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&digest[..16]);
        bytes[6] = (bytes[6] & 0x0f) | 0x50;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Self(bytes)
    }

    /// Constructs an RFC 9562 UUIDv7 (Unix-ms sortable timestamp + 10 random bytes).
    #[inline]
    pub const fn v7_from_unix_ms(unix_ts_ms: u64, rand: [u8; 10]) -> Self {
        let ts = unix_ts_ms.to_be_bytes();
        Self([
            ts[2],
            ts[3],
            ts[4],
            ts[5],
            ts[6],
            ts[7],
            0x70 | (rand[0] & 0x0f),
            rand[1],
            0x80 | (rand[2] & 0x3f),
            rand[3],
            rand[4],
            rand[5],
            rand[6],
            rand[7],
            rand[8],
            rand[9],
        ])
    }

    fn format_hyphenated_with(&self, alphabet: &[u8; 16]) -> [u8; 36] {
        let mut out = [b'-'; 36];
        let mut pos = 0usize;
        let mut i = 0usize;
        while i < 16 {
            if i == 4 || i == 6 || i == 8 || i == 10 {
                pos += 1;
            }
            let b = self.0[i];
            out[pos] = alphabet[(b >> 4) as usize];
            out[pos + 1] = alphabet[(b & 0x0f) as usize];
            pos += 2;
            i += 1;
        }
        out
    }

    /// Formats the UUID as 36 lowercase hyphenated ASCII bytes.
    #[inline]
    pub fn format_hyphenated_lower(&self) -> [u8; 36] {
        self.format_hyphenated_with(HEX_LOWER)
    }

    /// Formats the UUID as 36 uppercase hyphenated ASCII bytes.
    #[inline]
    pub fn format_hyphenated_upper(&self) -> [u8; 36] {
        self.format_hyphenated_with(HEX_UPPER)
    }

    /// Parses either a 36-byte hyphenated (`8-4-4-4-12`) or 32-byte raw hex ASCII UUID.
    pub fn parse_ascii(input: &[u8]) -> Option<Self> {
        let mut bytes = [0u8; 16];
        match input.len() {
            32 => {
                let mut i = 0usize;
                while i < 16 {
                    let hi = hex_val(input[i * 2])?;
                    let lo = hex_val(input[i * 2 + 1])?;
                    bytes[i] = (hi << 4) | lo;
                    i += 1;
                }
                Some(Self(bytes))
            }
            36 => {
                if input[8] != b'-' || input[13] != b'-' || input[18] != b'-' || input[23] != b'-' {
                    return None;
                }
                let mut pos = 0usize;
                let mut i = 0usize;
                while i < 16 {
                    if i == 4 || i == 6 || i == 8 || i == 10 {
                        pos += 1;
                    }
                    let hi = hex_val(input[pos])?;
                    let lo = hex_val(input[pos + 1])?;
                    bytes[i] = (hi << 4) | lo;
                    pos += 2;
                    i += 1;
                }
                Some(Self(bytes))
            }
            _ => None,
        }
    }

    /// Converts RFC 9562 big-endian bytes to Apple/UEFI GPT mixed-endian GUID layout.
    #[inline]
    pub const fn to_gpt_mixed_endian(&self) -> [u8; 16] {
        let b = self.0;
        [
            b[3], b[2], b[1], b[0],
            b[5], b[4],
            b[7], b[6],
            b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
        ]
    }

    /// Converts Apple/UEFI GPT mixed-endian GUID bytes back to RFC 9562 big-endian layout.
    #[inline]
    pub const fn from_gpt_mixed_endian(gpt: [u8; 16]) -> Self {
        Self(Self(gpt).to_gpt_mixed_endian())
    }
}
