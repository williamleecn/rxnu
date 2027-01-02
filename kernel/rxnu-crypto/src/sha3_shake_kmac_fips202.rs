#![forbid(unsafe_code)]

//! Pure Safe Zero-`alloc` (`#![no_std]`) NIST FIPS 202 `Keccak-f[1600]`
//! (`SHA3-224`, `SHA3-256`, `SHA3-384`, `SHA3-512`, `SHAKE128`, `SHAKE256`)
//! and NIST SP 800-185 (`cSHAKE128`, `cSHAKE256`, `KMAC128`, `KMAC256`).
//! Mirrors Apple `corecrypto` FIPS POST (`fipspost_post_shake`) parity.

// ============================================================================
// 1. Keccak-f[1600] 24-Round Permutation (NIST FIPS 202 Section 3.3)
// ============================================================================

/// Keccak-f[1600] round constants (`RC[0..24]`) from FIPS 202 Section 3.2.5.
pub const KECCAK_F1600_RC: [u64; 24] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a,
    0x8000_0000_8000_8000, 0x0000_0000_0000_808b, 0x0000_0000_8000_0001,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8009, 0x0000_0000_0000_008a,
    0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
    0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089,
    0x8000_0000_0000_8003, 0x8000_0000_0000_8002, 0x8000_0000_0000_0080,
    0x0000_0000_0000_800a, 0x8000_0000_8000_000a, 0x8000_0000_8000_8081,
    0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
];

/// Rotation offsets for the `ρ` step indexed by lane `i = x + 5*y`.
const KECCAK_ROT: [u32; 25] = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
];

/// Destination lane indices for the `π` step: `b[(y) + 5*((2x+3y)%5)] = rot(a[x+5y])`.
const KECCAK_PI: [usize; 25] = [
    0, 10, 20, 5, 15,
    16, 1, 11, 21, 6,
    7, 17, 2, 12, 22,
    23, 8, 18, 3, 13,
    14, 24, 9, 19, 4,
];

/// Executes the full 24-round NIST FIPS 202 `Keccak-f[1600]` permutation in place
/// (`θ`, `ρ`, `π`, `χ`, `ι`).
pub fn keccak_f1600(state: &mut [u64; 25]) {
    let mut round = 0usize;
    while round < 24 {
        // θ (theta)
        let mut c = [0u64; 5];
        let mut x = 0usize;
        while x < 5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
            x += 1;
        }
        x = 0;
        while x < 5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            let mut y = 0usize;
            while y < 25 {
                state[x + y] ^= d;
                y += 5;
            }
            x += 1;
        }

        // ρ (rho) and π (pi)
        let mut b = [0u64; 25];
        let mut i = 0usize;
        while i < 25 {
            b[KECCAK_PI[i]] = state[i].rotate_left(KECCAK_ROT[i]);
            i += 1;
        }

        // χ (chi)
        let mut y = 0usize;
        while y < 25 {
            let b0 = b[y];
            let b1 = b[y + 1];
            let b2 = b[y + 2];
            let b3 = b[y + 3];
            let b4 = b[y + 4];
            state[y] = b0 ^ ((!b1) & b2);
            state[y + 1] = b1 ^ ((!b2) & b3);
            state[y + 2] = b2 ^ ((!b3) & b4);
            state[y + 3] = b3 ^ ((!b4) & b0);
            state[y + 4] = b4 ^ ((!b0) & b1);
            y += 5;
        }

        // ι (iota)
        state[0] ^= KECCAK_F1600_RC[round];
        round += 1;
    }
}

// ============================================================================
// 2. Generic Zero-Alloc Keccak Sponge Core
// ============================================================================

/// Generic fixed-rate Keccak sponge (`state` = 200 bytes = 25 × `u64` LE lanes).
#[derive(Clone, Copy)]
struct KeccakSponge {
    state: [u64; 25],
    pos: usize,
    rate: usize,
    squeezing: bool,
}

impl KeccakSponge {
    #[inline]
    const fn new(rate: usize) -> Self {
        Self { state: [0u64; 25], pos: 0, rate, squeezing: false }
    }

    #[inline]
    fn xor_byte(&mut self, idx: usize, val: u8) {
        let lane = idx >> 3;
        let shift = (idx & 7) << 3;
        self.state[lane] ^= (val as u64) << shift;
    }

    #[inline]
    fn get_byte(&self, idx: usize) -> u8 {
        let lane = idx >> 3;
        let shift = (idx & 7) << 3;
        (self.state[lane] >> shift) as u8
    }

    fn absorb(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            let need = self.rate - self.pos;
            let take = need.min(input.len());
            let mut i = 0usize;
            while i < take {
                self.xor_byte(self.pos + i, input[i]);
                i += 1;
            }
            self.pos += take;
            input = &input[take..];
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    fn pad_to_rate_zero(&mut self) {
        if self.pos != 0 {
            keccak_f1600(&mut self.state);
            self.pos = 0;
        }
    }

    fn finalize_absorb(&mut self, domain_pad: u8) {
        if !self.squeezing {
            self.xor_byte(self.pos, domain_pad);
            self.xor_byte(self.rate - 1, 0x80);
            keccak_f1600(&mut self.state);
            self.pos = 0;
            self.squeezing = true;
        }
    }

    fn squeeze(&mut self, domain_pad: u8, out: &mut [u8]) {
        if !self.squeezing {
            self.finalize_absorb(domain_pad);
        }
        let mut written = 0usize;
        while written < out.len() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            let avail = self.rate - self.pos;
            let take = avail.min(out.len() - written);
            let mut i = 0usize;
            while i < take {
                out[written + i] = self.get_byte(self.pos + i);
                i += 1;
            }
            self.pos += take;
            written += take;
        }
    }
}

// ============================================================================
// 3. NIST FIPS 202 SHA3-224 / SHA3-256 / SHA3-384 / SHA3-512
// ============================================================================

pub const SHA3_224_RATE: usize = 144;
pub const SHA3_256_RATE: usize = 136;
pub const SHA3_384_RATE: usize = 104;
pub const SHA3_512_RATE: usize = 72;
pub const SHAKE128_RATE: usize = 168;
pub const SHAKE256_RATE: usize = 136;

pub const SHA3_DOMAIN_PAD: u8 = 0x06;
pub const SHAKE_DOMAIN_PAD: u8 = 0x1f;
pub const CSHAKE_DOMAIN_PAD: u8 = 0x04;

macro_rules! define_sha3 {
    ($name:ident, $rate:expr, $out_len:expr, $fn_name:ident, $doc:expr) => {
        #[doc = $doc]
        #[derive(Clone, Copy)]
        pub struct $name {
            sponge: KeccakSponge,
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl $name {
            #[inline]
            pub const fn new() -> Self {
                Self { sponge: KeccakSponge::new($rate) }
            }

            #[inline]
            pub fn update(&mut self, data: &[u8]) {
                self.sponge.absorb(data);
            }

            #[inline]
            pub fn finalize(mut self) -> [u8; $out_len] {
                let mut out = [0u8; $out_len];
                self.sponge.squeeze(SHA3_DOMAIN_PAD, &mut out);
                out
            }

            #[inline]
            pub fn digest(data: &[u8]) -> [u8; $out_len] {
                let mut h = Self::new();
                h.update(data);
                h.finalize()
            }
        }

        #[inline]
        pub fn $fn_name(data: &[u8]) -> [u8; $out_len] {
            $name::digest(data)
        }
    };
}

define_sha3!(Sha3_224, SHA3_224_RATE, 28, sha3_224, "Streaming NIST FIPS 202 `SHA3-224` (rate 144B, pad `0x06`).");
define_sha3!(Sha3_256, SHA3_256_RATE, 32, sha3_256, "Streaming NIST FIPS 202 `SHA3-256` (rate 136B, pad `0x06`).");
define_sha3!(Sha3_384, SHA3_384_RATE, 48, sha3_384, "Streaming NIST FIPS 202 `SHA3-384` (rate 104B, pad `0x06`).");
define_sha3!(Sha3_512, SHA3_512_RATE, 64, sha3_512, "Streaming NIST FIPS 202 `SHA3-512` (rate 72B, pad `0x06`).");

// ============================================================================
// 4. NIST FIPS 202 SHAKE128 / SHAKE256 Extendable-Output Functions (XOF)
// ============================================================================

macro_rules! define_shake {
    ($name:ident, $rate:expr, $fn_name:ident, $doc:expr) => {
        #[doc = $doc]
        #[derive(Clone, Copy)]
        pub struct $name {
            sponge: KeccakSponge,
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl $name {
            #[inline]
            pub const fn new() -> Self {
                Self { sponge: KeccakSponge::new($rate) }
            }

            #[inline]
            pub fn absorb(&mut self, data: &[u8]) {
                self.sponge.absorb(data);
            }

            #[inline]
            pub fn update(&mut self, data: &[u8]) {
                self.sponge.absorb(data);
            }

            #[inline]
            pub fn squeeze(&mut self, out: &mut [u8]) {
                self.sponge.squeeze(SHAKE_DOMAIN_PAD, out);
            }
        }

        #[inline]
        pub fn $fn_name(data: &[u8], out: &mut [u8]) {
            let mut xof = $name::new();
            xof.absorb(data);
            xof.squeeze(out);
        }
    };
}

define_shake!(Shake128, SHAKE128_RATE, shake128, "Streaming NIST FIPS 202 `SHAKE128` XOF (rate 168B, pad `0x1F`).");
define_shake!(Shake256, SHAKE256_RATE, shake256, "Streaming NIST FIPS 202 `SHAKE256` XOF (rate 136B, pad `0x1F`).");

// ============================================================================
// 5. NIST SP 800-185 cSHAKE128 / cSHAKE256 / KMAC128 / KMAC256
// ============================================================================

/// Encodes `x` per NIST SP 800-185 `left_encode(x)` into `buf`, returning byte length.
pub fn sp800_185_left_encode(mut x: u64, buf: &mut [u8; 9]) -> usize {
    let mut tmp = [0u8; 8];
    let mut n = 0usize;
    if x == 0 {
        buf[0] = 1;
        buf[1] = 0;
        return 2;
    }
    while x > 0 {
        tmp[n] = (x & 0xff) as u8;
        x >>= 8;
        n += 1;
    }
    buf[0] = n as u8;
    let mut i = 0usize;
    while i < n {
        buf[1 + i] = tmp[n - 1 - i];
        i += 1;
    }
    1 + n
}

/// Encodes `x` per NIST SP 800-185 `right_encode(x)` into `buf`, returning byte length.
pub fn sp800_185_right_encode(mut x: u64, buf: &mut [u8; 9]) -> usize {
    let mut tmp = [0u8; 8];
    let mut n = 0usize;
    if x == 0 {
        buf[0] = 0;
        buf[1] = 1;
        return 2;
    }
    while x > 0 {
        tmp[n] = (x & 0xff) as u8;
        x >>= 8;
        n += 1;
    }
    let mut i = 0usize;
    while i < n {
        buf[i] = tmp[n - 1 - i];
        i += 1;
    }
    buf[n] = n as u8;
    n + 1
}

#[inline]
fn absorb_encode_string(sponge: &mut KeccakSponge, s: &[u8]) {
    let mut enc = [0u8; 9];
    let bit_len = (s.len() as u64).wrapping_mul(8);
    let n = sp800_185_left_encode(bit_len, &mut enc);
    sponge.absorb(&enc[..n]);
    sponge.absorb(s);
}

#[inline]
fn cshake_init(rate: usize, func_name: &[u8], custom: &[u8]) -> (KeccakSponge, u8) {
    let mut sponge = KeccakSponge::new(rate);
    if func_name.is_empty() && custom.is_empty() {
        return (sponge, SHAKE_DOMAIN_PAD);
    }
    let mut w_enc = [0u8; 9];
    let wn = sp800_185_left_encode(rate as u64, &mut w_enc);
    sponge.absorb(&w_enc[..wn]);
    absorb_encode_string(&mut sponge, func_name);
    absorb_encode_string(&mut sponge, custom);
    sponge.pad_to_rate_zero();
    (sponge, CSHAKE_DOMAIN_PAD)
}

/// Computes NIST SP 800-185 `cSHAKE128(X, L, N, S)` into `out` (`L = out.len() * 8`).
pub fn cshake128(func_name: &[u8], custom: &[u8], input: &[u8], out: &mut [u8]) {
    let (mut sponge, pad) = cshake_init(SHAKE128_RATE, func_name, custom);
    sponge.absorb(input);
    sponge.squeeze(pad, out);
}

/// Computes NIST SP 800-185 `cSHAKE256(X, L, N, S)` into `out` (`L = out.len() * 8`).
pub fn cshake256(func_name: &[u8], custom: &[u8], input: &[u8], out: &mut [u8]) {
    let (mut sponge, pad) = cshake_init(SHAKE256_RATE, func_name, custom);
    sponge.absorb(input);
    sponge.squeeze(pad, out);
}

#[inline]
fn kmac_core(rate: usize, key: &[u8], msg: &[u8], custom: &[u8], out: &mut [u8], xof: bool) {
    let (mut sponge, pad) = cshake_init(rate, b"KMAC", custom);
    let mut w_enc = [0u8; 9];
    let wn = sp800_185_left_encode(rate as u64, &mut w_enc);
    sponge.absorb(&w_enc[..wn]);
    absorb_encode_string(&mut sponge, key);
    sponge.pad_to_rate_zero();
    sponge.absorb(msg);
    let out_bits = if xof { 0u64 } else { (out.len() as u64).wrapping_mul(8) };
    let mut r_enc = [0u8; 9];
    let rn = sp800_185_right_encode(out_bits, &mut r_enc);
    sponge.absorb(&r_enc[..rn]);
    sponge.squeeze(pad, out);
}

/// Computes NIST SP 800-185 `KMAC128(K, X, L, S)` into `out` (`L = out.len() * 8`).
#[inline]
pub fn kmac128(key: &[u8], msg: &[u8], custom: &[u8], out: &mut [u8]) {
    kmac_core(SHAKE128_RATE, key, msg, custom, out, false);
}

/// Computes NIST SP 800-185 `KMAC256(K, X, L, S)` into `out` (`L = out.len() * 8`).
#[inline]
pub fn kmac256(key: &[u8], msg: &[u8], custom: &[u8], out: &mut [u8]) {
    kmac_core(SHAKE256_RATE, key, msg, custom, out, false);
}

/// Computes NIST SP 800-185 `KMACXOF128(K, X, L, S)` into `out`.
#[inline]
pub fn kmacxof128(key: &[u8], msg: &[u8], custom: &[u8], out: &mut [u8]) {
    kmac_core(SHAKE128_RATE, key, msg, custom, out, true);
}

/// Computes NIST SP 800-185 `KMACXOF256(K, X, L, S)` into `out`.
#[inline]
pub fn kmacxof256(key: &[u8], msg: &[u8], custom: &[u8], out: &mut [u8]) {
    kmac_core(SHAKE256_RATE, key, msg, custom, out, true);
}
