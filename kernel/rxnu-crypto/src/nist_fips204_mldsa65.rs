#![forbid(unsafe_code)]

//! Pure Safe (`#![no_std]` + `alloc::boxed::Box` workspace) NIST FIPS 204
//! (August 2024 Final Standard) `ML-DSA-65` Lattice Digital Signature Algorithm.
//!
//! Parameters: `q = 8_380_417`, `n = 256`, `d = 13`, `tau = 49`,
//! `gamma_1 = 2^19 = 524_288`, `gamma_2 = (q - 1) / 32 = 261_888`,
//! `(k, l) = (6, 5)`, `eta = 4`, `beta = 196`, `omega = 55`,
//! `c_tilde = 48 B`, `pk = 1952 B`, `sk = 4032 B`, `sig = 3309 B`.
//!
//! Reuses NIST FIPS 202 `Shake128` / `Shake256` from `crate::sha3_shake_kmac_fips202`.
//! Mirrors Apple Darwin 25 `corecrypto` PQ Code-Signing / TLS parity.

extern crate alloc;
use alloc::boxed::Box;
use crate::sha3_shake_kmac_fips202::{shake256, Shake128, Shake256};

// 1. NIST FIPS 204 ML-DSA-65 Parameters & Error Types

pub const MLDSA_N: usize = 256;
pub const MLDSA_Q: i32 = 8_380_417;
pub const MLDSA_Q_I64: i64 = 8_380_417;
pub const MLDSA_D: usize = 13;
pub const MLDSA_F_INV: i32 = 8_347_681; // 256^-1 mod q
pub const MLDSA65_K: usize = 6;
pub const MLDSA65_L: usize = 5;
pub const MLDSA65_ETA: i32 = 4;
pub const MLDSA65_TAU: usize = 49;
pub const MLDSA65_BETA: i32 = 196; // tau * eta
pub const MLDSA65_GAMMA1: i32 = 524_288; // 2^19
pub const MLDSA65_GAMMA2: i32 = 261_888; // (q - 1) / 32
pub const MLDSA65_OMEGA: usize = 55;
pub const MLDSA65_CTILDE_LEN: usize = 48;
pub const MLDSA65_PK_LEN: usize = 1952; // 32 + k * 320
pub const MLDSA65_SK_LEN: usize = 4032; // 32 + 32 + 64 + l*128 + k*128 + k*416
pub const MLDSA65_SIG_LEN: usize = 3309; // 48 + l*640 + omega + k
pub const MLDSA65_SEED_LEN: usize = 32;
pub const MLDSA65_RND_LEN: usize = 32;
pub const MLDSA65_TR_LEN: usize = 64;
pub const MLDSA65_W1_LEN: usize = MLDSA65_K * 128; // 768
pub const MLDSA65_HINT_LEN: usize = MLDSA65_OMEGA + MLDSA65_K; // 61
pub const MLDSA65_MAX_CTX_LEN: usize = 255;

/// Degree-255 polynomial over `Z_q` (`q = 8_380_417`).
pub type Poly = [i32; MLDSA_N];

/// Errors returned by `ML-DSA-65` pure APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaError {
    /// Context string exceeds FIPS 204 maximum of 255 bytes.
    InvalidContextLength,
}

/// 256-element FIPS 204 twiddle table: `ZETAS[i] = 1753^BitRev_8(i) mod 8_380_417`.
pub const ZETAS: [i32; MLDSA_N] = [
    1,4808194,3765607,3761513,5178923,5496691,5234739,5178987,7778734,3542485,2682288,2129892,3764867,7375178,557458,7159240,
    5010068,4317364,2663378,6705802,4855975,7946292,676590,7044481,5152541,1714295,2453983,1460718,7737789,4795319,2815639,2283733,
    3602218,3182878,2740543,4793971,5269599,2101410,3704823,1159875,394148,928749,1095468,4874037,2071829,4361428,3241972,2156050,
    3415069,1759347,7562881,4805951,3756790,6444618,6663429,4430364,5483103,3192354,556856,3870317,2917338,1853806,3345963,1858416,
    3073009,1277625,5744944,3852015,4183372,5157610,5258977,8106357,2508980,2028118,1937570,4564692,2811291,5396636,7270901,4158088,
    1528066,482649,1148858,5418153,7814814,169688,2462444,5046034,4213992,4892034,1987814,5183169,1736313,235407,5130263,3258457,
    5801164,1787943,5989328,6125690,3482206,4197502,7080401,6018354,7062739,2461387,3035980,621164,3901472,7153756,2925816,3374250,
    1356448,5604662,2683270,5601629,4912752,2312838,7727142,7921254,348812,8052569,1011223,6026202,4561790,6458164,6143691,1744507,
    1753,6444997,5720892,6924527,2660408,6600190,8321269,2772600,1182243,87208,636927,4415111,4423672,6084020,5095502,4663471,
    8352605,822541,1009365,5926272,6400920,1596822,4423473,4620952,6695264,4969849,2678278,4611469,4829411,635956,8129971,5925040,
    4234153,6607829,2192938,6653329,2387513,4768667,8111961,5199961,3747250,2296099,1239911,4541938,3195676,2642980,1254190,8368000,
    2998219,141835,8291116,2513018,7025525,613238,7070156,6161950,7921677,6458423,4040196,4908348,2039144,6500539,7561656,6201452,
    6757063,2105286,6006015,6346610,586241,7200804,527981,5637006,6903432,1994046,2491325,6987258,507927,7192532,7655613,6545891,
    5346675,8041997,2647994,3009748,5767564,4148469,749577,4357667,3980599,2569011,6764887,1723229,1665318,2028038,1163598,5011144,
    3994671,8368538,7009900,3020393,3363542,214880,545376,7609976,3105558,7277073,508145,7826699,860144,3430436,140244,6866265,
    6195333,3123762,2358373,6187330,5365997,6663603,2926054,7987710,8077412,3531229,4405932,4606686,1900052,7598542,1054478,7648983,
];

// 2. Modular Arithmetic, Power2Round, Decompose, MakeHint, UseHint

/// Returns `a mod q` in `0..MLDSA_Q`.
#[inline]
pub const fn mod_q(a: i32) -> i32 {
    let r = a % MLDSA_Q;
    if r < 0 { r + MLDSA_Q } else { r }
}

/// Centered remainder `r mod+- alpha` in `(-alpha/2, alpha/2]`.
#[inline]
pub const fn mod_pm(r: i32, alpha: i32) -> i32 {
    let mut rp = r % alpha;
    if rp < 0 { rp += alpha; }
    if rp > alpha / 2 { rp -= alpha; }
    rp
}

#[inline]
const fn fq_add(a: i32, b: i32) -> i32 {
    let s = a + b;
    if s >= MLDSA_Q { s - MLDSA_Q } else { s }
}

#[inline]
const fn fq_sub(a: i32, b: i32) -> i32 {
    let d = a - b;
    if d < 0 { d + MLDSA_Q } else { d }
}

#[inline]
const fn fq_mul(a: i32, b: i32) -> i32 {
    ((a as i64 * b as i64) % MLDSA_Q_I64) as i32
}

/// FIPS 204 Algorithm 35: `Power2Round(r)` with `d = 13`.
#[inline]
pub const fn power2round(r: i32) -> (i32, i32) {
    let rp = mod_q(r);
    let r0 = mod_pm(rp, 1 << MLDSA_D);
    ((rp - r0) >> MLDSA_D, r0)
}

/// FIPS 204 Algorithm 36: `Decompose(r)` for `gamma_2 = (q - 1) / 32 = 261_888`.
#[inline]
pub const fn decompose(r: i32) -> (i32, i32) {
    let rp = mod_q(r);
    let alpha = 2 * MLDSA65_GAMMA2;
    let r0 = mod_pm(rp, alpha);
    if rp - r0 == MLDSA_Q - 1 { (0, r0 - 1) } else { ((rp - r0) / alpha, r0) }
}

/// FIPS 204 Algorithm 37: `HighBits(r)`.
#[inline]
pub const fn high_bits(r: i32) -> i32 { decompose(r).0 }

/// FIPS 204 Algorithm 38: `LowBits(r)`.
#[inline]
pub const fn low_bits(r: i32) -> i32 { decompose(r).1 }

/// FIPS 204 Algorithm 39: `MakeHint(z, r)`.
#[inline]
pub const fn make_hint(z: i32, r: i32) -> u8 {
    if high_bits(r) != high_bits(fq_add(mod_q(r), mod_q(z))) { 1 } else { 0 }
}

/// FIPS 204 Algorithm 40: `UseHint(h, r)`.
#[inline]
pub const fn use_hint(h: u8, r: i32) -> i32 {
    let (r1, r0) = decompose(r);
    if h == 0 { return r1; }
    if r0 > 0 { if r1 == 15 { 0 } else { r1 + 1 } } else { if r1 == 0 { 15 } else { r1 - 1 } }
}

/// Returns the infinity norm `||poly||_inf` using centered representation mod `q`.
pub fn poly_norm_inf(p: &Poly) -> i32 {
    let mut m = 0i32;
    for &c in p {
        let a = mod_pm(c, MLDSA_Q).abs();
        if a > m { m = a; }
    }
    m
}

// 3. Number-Theoretic Transform (FIPS 204 Algorithms 41 & 42)

/// FIPS 204 Algorithm 41: Forward `NTT` in place.
pub fn ntt(w: &mut Poly) {
    for c in w.iter_mut() { *c = mod_q(*c); }
    let mut m = 0usize;
    let mut len = 128usize;
    while len >= 1 {
        let mut start = 0usize;
        while start < MLDSA_N {
            m += 1;
            let z = ZETAS[m];
            for j in start..start + len {
                let t = fq_mul(z, w[j + len]);
                w[j + len] = fq_sub(w[j], t);
                w[j] = fq_add(w[j], t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// FIPS 204 Algorithm 42: Inverse `NTT^-1` in place (`f = 8_347_681`).
pub fn inv_ntt(w: &mut Poly) {
    for c in w.iter_mut() { *c = mod_q(*c); }
    let mut m = MLDSA_N;
    let mut len = 1usize;
    while len < MLDSA_N {
        let mut start = 0usize;
        while start < MLDSA_N {
            m -= 1;
            let z = if ZETAS[m] == 0 { 0 } else { MLDSA_Q - ZETAS[m] };
            for j in start..start + len {
                let t = w[j];
                w[j] = fq_add(t, w[j + len]);
                w[j + len] = fq_mul(z, fq_sub(t, w[j + len]));
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for c in w.iter_mut() { *c = fq_mul(MLDSA_F_INV, *c); }
}

/// Pointwise multiplication in the NTT domain (`MultiplyNTTs`).
pub fn multiply_ntts(a: &Poly, b: &Poly, out: &mut Poly) {
    for i in 0..MLDSA_N { out[i] = fq_mul(a[i], b[i]); }
}

fn poly_acc_ntt_mul(acc: &mut Poly, a: &Poly, b: &Poly) {
    for i in 0..MLDSA_N { acc[i] = fq_add(acc[i], fq_mul(a[i], b[i])); }
}

// 4. Sampling: RejNTTPoly, RejBoundedPoly, SampleInBall, ExpandMask

/// FIPS 204 Algorithm 30: `RejNTTPoly(rho || s || r)`.
pub fn rej_ntt_poly(rho: &[u8; 32], s: u8, r: u8, out: &mut Poly) {
    let mut xof = Shake128::new();
    xof.absorb(rho);
    xof.absorb(&[s, r]);
    let mut buf = [0u8; 168];
    let mut j = 0usize;
    while j < MLDSA_N {
        xof.squeeze(&mut buf);
        for chunk in buf.chunks_exact(3) {
            if j >= MLDSA_N { break; }
            let val = (chunk[0] as i32) | ((chunk[1] as i32) << 8) | (((chunk[2] & 0x7f) as i32) << 16);
            if val < MLDSA_Q { out[j] = val; j += 1; }
        }
    }
}

/// FIPS 204 Algorithm 31: `RejBoundedPoly(rho' || LE16(r))` for `eta = 4`.
pub fn rej_bounded_poly(rho_p: &[u8; 64], r: u16, out: &mut Poly) {
    let mut xof = Shake256::new();
    xof.absorb(rho_p);
    xof.absorb(&r.to_le_bytes());
    let mut buf = [0u8; 136];
    let mut j = 0usize;
    while j < MLDSA_N {
        xof.squeeze(&mut buf);
        for &byte in &buf {
            if j >= MLDSA_N { break; }
            let (n0, n1) = ((byte & 0x0f) as i32, (byte >> 4) as i32);
            if n0 < 9 { out[j] = MLDSA65_ETA - n0; j += 1; }
            if n1 < 9 && j < MLDSA_N { out[j] = MLDSA65_ETA - n1; j += 1; }
        }
    }
}

/// FIPS 204 Algorithm 29: `SampleInBall(c_tilde)` with `tau = 49`.
pub fn sample_in_ball(c_tilde: &[u8; MLDSA65_CTILDE_LEN], out: &mut Poly) {
    *out = [0i32; MLDSA_N];
    let mut xof = Shake256::new();
    xof.absorb(c_tilde);
    let mut h_bytes = [0u8; 8];
    xof.squeeze(&mut h_bytes);
    let h_bits = u64::from_le_bytes(h_bytes);
    let (mut buf, mut pos, mut bit) = ([0u8; 136], 136usize, 0usize);
    for i in (MLDSA_N - MLDSA65_TAU)..MLDSA_N {
        let j = loop {
            if pos >= 136 { xof.squeeze(&mut buf); pos = 0; }
            let cand = buf[pos] as usize;
            pos += 1;
            if cand <= i { break cand; }
        };
        out[i] = out[j];
        out[j] = if (h_bits >> bit) & 1 == 0 { 1 } else { MLDSA_Q - 1 };
        bit += 1;
    }
}

/// FIPS 204 Algorithm 34: `ExpandMask(rho'', mu)` for `gamma_1 = 2^19`.
pub fn expand_mask_poly(rho_pp: &[u8; 64], idx: u16, out: &mut Poly) {
    let mut xof = Shake256::new();
    xof.absorb(rho_pp);
    xof.absorb(&idx.to_le_bytes());
    let mut v = [0u8; 640];
    xof.squeeze(&mut v);
    bitunpack_z(&v, out);
}

// 5. Wire Bit-Packing / Unpacking

pub fn bitpack_t1(p: &Poly, out: &mut [u8]) {
    for i in 0..64 {
        let (c0, c1, c2, c3) = (p[4*i] as u32, p[4*i+1] as u32, p[4*i+2] as u32, p[4*i+3] as u32);
        let o = i * 5;
        out[o] = c0 as u8;
        out[o+1] = ((c0 >> 8) | (c1 << 2)) as u8;
        out[o+2] = ((c1 >> 6) | (c2 << 4)) as u8;
        out[o+3] = ((c2 >> 4) | (c3 << 6)) as u8;
        out[o+4] = (c3 >> 2) as u8;
    }
}

pub fn bitunpack_t1(b: &[u8], out: &mut Poly) {
    for i in 0..64 {
        let o = i * 5;
        out[4*i]   = (((b[o] as u32) | ((b[o+1] as u32) << 8)) & 0x3ff) as i32;
        out[4*i+1] = ((((b[o+1] as u32) >> 2) | ((b[o+2] as u32) << 6)) & 0x3ff) as i32;
        out[4*i+2] = ((((b[o+2] as u32) >> 4) | ((b[o+3] as u32) << 4)) & 0x3ff) as i32;
        out[4*i+3] = ((((b[o+3] as u32) >> 6) | ((b[o+4] as u32) << 2)) & 0x3ff) as i32;
    }
}

pub fn bitpack_t0(p: &Poly, out: &mut [u8]) {
    let base = 1i32 << (MLDSA_D - 1);
    for i in 0..32 {
        let w = [
            (base - p[8*i]) as u32, (base - p[8*i+1]) as u32,
            (base - p[8*i+2]) as u32, (base - p[8*i+3]) as u32,
            (base - p[8*i+4]) as u32, (base - p[8*i+5]) as u32,
            (base - p[8*i+6]) as u32, (base - p[8*i+7]) as u32,
        ];
        let o = i * 13;
        out[o] = w[0] as u8;
        out[o+1] = ((w[0] >> 8) | (w[1] << 5)) as u8;
        out[o+2] = (w[1] >> 3) as u8;
        out[o+3] = ((w[1] >> 11) | (w[2] << 2)) as u8;
        out[o+4] = ((w[2] >> 6) | (w[3] << 7)) as u8;
        out[o+5] = (w[3] >> 1) as u8;
        out[o+6] = ((w[3] >> 9) | (w[4] << 4)) as u8;
        out[o+7] = (w[4] >> 4) as u8;
        out[o+8] = ((w[4] >> 12) | (w[5] << 1)) as u8;
        out[o+9] = ((w[5] >> 7) | (w[6] << 6)) as u8;
        out[o+10] = (w[6] >> 2) as u8;
        out[o+11] = ((w[6] >> 10) | (w[7] << 3)) as u8;
        out[o+12] = (w[7] >> 5) as u8;
    }
}

pub fn bitunpack_t0(b: &[u8], out: &mut Poly) {
    let base = 1i32 << (MLDSA_D - 1);
    for i in 0..32 {
        let o = i * 13;
        let g = |idx: usize| b[o + idx] as u32;
        out[8*i]   = base - ((g(0) | (g(1) << 8)) & 0x1fff) as i32;
        out[8*i+1] = base - (((g(1) >> 5) | (g(2) << 3) | (g(3) << 11)) & 0x1fff) as i32;
        out[8*i+2] = base - (((g(3) >> 2) | (g(4) << 6)) & 0x1fff) as i32;
        out[8*i+3] = base - (((g(4) >> 7) | (g(5) << 1) | (g(6) << 9)) & 0x1fff) as i32;
        out[8*i+4] = base - (((g(6) >> 4) | (g(7) << 4) | (g(8) << 12)) & 0x1fff) as i32;
        out[8*i+5] = base - (((g(8) >> 1) | (g(9) << 7)) & 0x1fff) as i32;
        out[8*i+6] = base - (((g(9) >> 6) | (g(10) << 2) | (g(11) << 10)) & 0x1fff) as i32;
        out[8*i+7] = base - (((g(11) >> 3) | (g(12) << 5)) & 0x1fff) as i32;
    }
}

pub fn bitpack_eta4(p: &Poly, out: &mut [u8]) {
    for i in 0..128 {
        let a = (MLDSA65_ETA - p[2*i]) as u8;
        let b = (MLDSA65_ETA - p[2*i+1]) as u8;
        out[i] = (a & 0x0f) | ((b & 0x0f) << 4);
    }
}

pub fn bitunpack_eta4(b: &[u8], out: &mut Poly) {
    for i in 0..128 {
        out[2*i] = MLDSA65_ETA - (b[i] & 0x0f) as i32;
        out[2*i+1] = MLDSA65_ETA - (b[i] >> 4) as i32;
    }
}

pub fn bitpack_z(p: &Poly, out: &mut [u8]) {
    for i in 0..64 {
        let w = [
            (MLDSA65_GAMMA1 - p[4*i]) as u32, (MLDSA65_GAMMA1 - p[4*i+1]) as u32,
            (MLDSA65_GAMMA1 - p[4*i+2]) as u32, (MLDSA65_GAMMA1 - p[4*i+3]) as u32,
        ];
        let o = i * 10;
        out[o] = w[0] as u8;
        out[o+1] = (w[0] >> 8) as u8;
        out[o+2] = ((w[0] >> 16) | (w[1] << 4)) as u8;
        out[o+3] = (w[1] >> 4) as u8;
        out[o+4] = (w[1] >> 12) as u8;
        out[o+5] = w[2] as u8;
        out[o+6] = (w[2] >> 8) as u8;
        out[o+7] = ((w[2] >> 16) | (w[3] << 4)) as u8;
        out[o+8] = (w[3] >> 4) as u8;
        out[o+9] = (w[3] >> 12) as u8;
    }
}

pub fn bitunpack_z(b: &[u8], out: &mut Poly) {
    for i in 0..64 {
        let o = i * 10;
        let g = |idx: usize| b[o + idx] as u32;
        out[4*i]   = MLDSA65_GAMMA1 - (g(0) | (g(1) << 8) | ((g(2) & 0x0f) << 16)) as i32;
        out[4*i+1] = MLDSA65_GAMMA1 - ((g(2) >> 4) | (g(3) << 4) | (g(4) << 12)) as i32;
        out[4*i+2] = MLDSA65_GAMMA1 - (g(5) | (g(6) << 8) | ((g(7) & 0x0f) << 16)) as i32;
        out[4*i+3] = MLDSA65_GAMMA1 - ((g(7) >> 4) | (g(8) << 4) | (g(9) << 12)) as i32;
    }
}

fn w1_encode_poly(w1: &Poly, out: &mut [u8]) {
    for i in 0..128 {
        out[i] = ((w1[2*i] & 0x0f) | ((w1[2*i+1] & 0x0f) << 4)) as u8;
    }
}

pub fn hint_bitpack(h: &[[u8; MLDSA_N]; MLDSA65_K], out: &mut [u8; MLDSA65_HINT_LEN]) {
    *out = [0u8; MLDSA65_HINT_LEN];
    let mut idx = 0usize;
    for i in 0..MLDSA65_K {
        for j in 0..MLDSA_N {
            if h[i][j] != 0 { out[idx] = j as u8; idx += 1; }
        }
        out[MLDSA65_OMEGA + i] = idx as u8;
    }
}

pub fn hint_bitunpack(y: &[u8; MLDSA65_HINT_LEN], h: &mut [[u8; MLDSA_N]; MLDSA65_K]) -> bool {
    *h = [[0u8; MLDSA_N]; MLDSA65_K];
    let mut idx = 0usize;
    for i in 0..MLDSA65_K {
        let end = y[MLDSA65_OMEGA + i] as usize;
        if end < idx || end > MLDSA65_OMEGA { return false; }
        let first = idx;
        while idx < end {
            if idx > first && y[idx] <= y[idx - 1] { return false; }
            h[i][y[idx] as usize] = 1;
            idx += 1;
        }
    }
    y[idx..MLDSA65_OMEGA].iter().all(|&b| b == 0)
}

// 6. ML-DSA-65 KeyGen, Sign, Verify (FIPS 204 Algorithms 1–8)

fn compute_mu(tr: &[u8; MLDSA65_TR_LEN], prefix: Option<&[u8]>, msg: &[u8]) -> [u8; 64] {
    let mut xof = Shake256::new();
    xof.absorb(tr);
    if let Some(ctx) = prefix {
        xof.absorb(&[0x00, ctx.len() as u8]);
        xof.absorb(ctx);
    }
    xof.absorb(msg);
    let mut mu = [0u8; 64];
    xof.squeeze(&mut mu);
    mu
}

/// FIPS 204 Algorithm 6: `ML-DSA.KeyGen_internal(xi)` for `ML-DSA-65`.
pub fn mldsa65_keygen_internal(xi: &[u8; MLDSA65_SEED_LEN]) -> ([u8; MLDSA65_PK_LEN], [u8; MLDSA65_SK_LEN]) {
    let mut seed_in = [0u8; 34];
    seed_in[..32].copy_from_slice(xi);
    seed_in[32] = MLDSA65_K as u8;
    seed_in[33] = MLDSA65_L as u8;
    let mut seed_exp = [0u8; 128];
    shake256(&seed_in, &mut seed_exp);
    let (mut rho, mut rho_p, mut key) = ([0u8; 32], [0u8; 64], [0u8; 32]);
    rho.copy_from_slice(&seed_exp[..32]);
    rho_p.copy_from_slice(&seed_exp[32..96]);
    key.copy_from_slice(&seed_exp[96..128]);

    let (mut pk, mut sk) = ([0u8; MLDSA65_PK_LEN], [0u8; MLDSA65_SK_LEN]);
    pk[..32].copy_from_slice(&rho);
    sk[..32].copy_from_slice(&rho);
    sk[32..64].copy_from_slice(&key);

    let mut s1_hat = Box::new([[0i32; MLDSA_N]; MLDSA65_L]);
    let mut poly = Box::new([0i32; MLDSA_N]);
    let mut a_ij = Box::new([0i32; MLDSA_N]);
    let mut t_i = Box::new([0i32; MLDSA_N]);
    let mut t1_p = Box::new([0i32; MLDSA_N]);
    let mut t0_p = Box::new([0i32; MLDSA_N]);

    for j in 0..MLDSA65_L {
        rej_bounded_poly(&rho_p, j as u16, &mut poly);
        let so = 128 + j * 128;
        bitpack_eta4(&poly, &mut sk[so..so + 128]);
        s1_hat[j] = *poly;
        ntt(&mut s1_hat[j]);
    }
    let s2_base = 128 + MLDSA65_L * 128;
    let t0_base = s2_base + MLDSA65_K * 128;
    for i in 0..MLDSA65_K {
        rej_bounded_poly(&rho_p, (MLDSA65_L + i) as u16, &mut poly);
        bitpack_eta4(&poly, &mut sk[s2_base + i * 128..s2_base + (i + 1) * 128]);
        *t_i = [0i32; MLDSA_N];
        for j in 0..MLDSA65_L {
            rej_ntt_poly(&rho, j as u8, i as u8, &mut a_ij);
            poly_acc_ntt_mul(&mut t_i, &a_ij, &s1_hat[j]);
        }
        inv_ntt(&mut t_i);
        for x in 0..MLDSA_N {
            let (r1, r0) = power2round(fq_add(t_i[x], mod_q(poly[x])));
            t1_p[x] = r1;
            t0_p[x] = r0;
        }
        bitpack_t1(&t1_p, &mut pk[32 + i * 320..32 + (i + 1) * 320]);
        bitpack_t0(&t0_p, &mut sk[t0_base + i * 416..t0_base + (i + 1) * 416]);
    }
    let mut tr = [0u8; MLDSA65_TR_LEN];
    shake256(&pk, &mut tr);
    sk[64..128].copy_from_slice(&tr);
    (pk, sk)
}

fn sign_core(sk: &[u8; MLDSA65_SK_LEN], prefix: Option<&[u8]>, msg: &[u8], rnd: &[u8; MLDSA65_RND_LEN]) -> [u8; MLDSA65_SIG_LEN] {
    let (mut rho, mut key, mut tr) = ([0u8; 32], [0u8; 32], [0u8; 64]);
    rho.copy_from_slice(&sk[..32]);
    key.copy_from_slice(&sk[32..64]);
    tr.copy_from_slice(&sk[64..128]);
    let mu = compute_mu(&tr, prefix, msg);
    let mut rhopp_xof = Shake256::new();
    rhopp_xof.absorb(&key);
    rhopp_xof.absorb(rnd);
    rhopp_xof.absorb(&mu);
    let mut rho_pp = [0u8; 64];
    rhopp_xof.squeeze(&mut rho_pp);

    let mut s1_hat = Box::new([[0i32; MLDSA_N]; MLDSA65_L]);
    let mut s2_hat = Box::new([[0i32; MLDSA_N]; MLDSA65_K]);
    let mut t0_hat = Box::new([[0i32; MLDSA_N]; MLDSA65_K]);
    let mut y = Box::new([[0i32; MLDSA_N]; MLDSA65_L]);
    let mut w = Box::new([[0i32; MLDSA_N]; MLDSA65_K]);
    let mut z = Box::new([[0i32; MLDSA_N]; MLDSA65_L]);
    let mut h = Box::new([[0u8; MLDSA_N]; MLDSA65_K]);
    let mut cs2 = Box::new([[0i32; MLDSA_N]; MLDSA65_K]);
    let mut tmp = Box::new([0i32; MLDSA_N]);
    let mut a_ij = Box::new([0i32; MLDSA_N]);
    let mut c_hat = Box::new([0i32; MLDSA_N]);
    let mut w1_enc = Box::new([0u8; MLDSA65_W1_LEN]);

    let mut off = 128usize;
    for j in 0..MLDSA65_L { bitunpack_eta4(&sk[off..off+128], &mut s1_hat[j]); ntt(&mut s1_hat[j]); off += 128; }
    for i in 0..MLDSA65_K { bitunpack_eta4(&sk[off..off+128], &mut s2_hat[i]); ntt(&mut s2_hat[i]); off += 128; }
    for i in 0..MLDSA65_K { bitunpack_t0(&sk[off..off+416], &mut t0_hat[i]); ntt(&mut t0_hat[i]); off += 416; }

    let mut kappa = 0u16;
    loop {
        for j in 0..MLDSA65_L { expand_mask_poly(&rho_pp, kappa + j as u16, &mut y[j]); }
        kappa = kappa.wrapping_add(MLDSA65_L as u16);
        for wi in w.iter_mut() { *wi = [0i32; MLDSA_N]; }
        for j in 0..MLDSA65_L {
            *tmp = y[j];
            ntt(&mut tmp);
            for i in 0..MLDSA65_K {
                rej_ntt_poly(&rho, j as u8, i as u8, &mut a_ij);
                poly_acc_ntt_mul(&mut w[i], &a_ij, &tmp);
            }
        }
        for i in 0..MLDSA65_K {
            inv_ntt(&mut w[i]);
            for x in 0..MLDSA_N { tmp[x] = high_bits(w[i][x]); }
            w1_encode_poly(&tmp, &mut w1_enc[i*128..(i+1)*128]);
        }
        let mut cxof = Shake256::new();
        cxof.absorb(&mu);
        cxof.absorb(&*w1_enc);
        let mut c_tilde = [0u8; MLDSA65_CTILDE_LEN];
        cxof.squeeze(&mut c_tilde);
        sample_in_ball(&c_tilde, &mut c_hat);
        ntt(&mut c_hat);

        let mut z_bad = false;
        for j in 0..MLDSA65_L {
            multiply_ntts(&c_hat, &s1_hat[j], &mut tmp);
            inv_ntt(&mut tmp);
            for x in 0..MLDSA_N {
                let zv = mod_pm(fq_add(mod_q(y[j][x]), tmp[x]), MLDSA_Q);
                z[j][x] = zv;
                if zv.abs() >= MLDSA65_GAMMA1 - MLDSA65_BETA { z_bad = true; }
            }
            if z_bad { break; }
        }
        if z_bad { continue; }

        let mut r0_bad = false;
        for i in 0..MLDSA65_K {
            multiply_ntts(&c_hat, &s2_hat[i], &mut cs2[i]);
            inv_ntt(&mut cs2[i]);
            if (0..MLDSA_N).any(|x| low_bits(fq_sub(w[i][x], cs2[i][x])).abs() >= MLDSA65_GAMMA2 - MLDSA65_BETA) {
                r0_bad = true;
                break;
            }
        }
        if r0_bad { continue; }

        let (mut ct0_bad, mut ones) = (false, 0usize);
        for i in 0..MLDSA65_K {
            multiply_ntts(&c_hat, &t0_hat[i], &mut tmp);
            inv_ntt(&mut tmp);
            if poly_norm_inf(&tmp) >= MLDSA65_GAMMA2 { ct0_bad = true; break; }
            for x in 0..MLDSA_N {
                let r_val = fq_add(fq_sub(w[i][x], cs2[i][x]), tmp[x]);
                let z_val = if tmp[x] == 0 { 0 } else { MLDSA_Q - tmp[x] };
                let bit = make_hint(z_val, r_val);
                h[i][x] = bit;
                ones += bit as usize;
            }
        }
        if ct0_bad || ones > MLDSA65_OMEGA { continue; }

        let mut sig = [0u8; MLDSA65_SIG_LEN];
        sig[..MLDSA65_CTILDE_LEN].copy_from_slice(&c_tilde);
        for j in 0..MLDSA65_L {
            let so = MLDSA65_CTILDE_LEN + j * 640;
            bitpack_z(&z[j], &mut sig[so..so + 640]);
        }
        let mut hint_buf = [0u8; MLDSA65_HINT_LEN];
        hint_bitpack(&h, &mut hint_buf);
        sig[MLDSA65_CTILDE_LEN + MLDSA65_L * 640..].copy_from_slice(&hint_buf);
        return sig;
    }
}

/// FIPS 204 Algorithm 7: `ML-DSA.Sign_internal(sk, M', rnd)` for `ML-DSA-65`.
pub fn mldsa65_sign_internal(sk: &[u8; MLDSA65_SK_LEN], msg: &[u8], rnd: &[u8; MLDSA65_RND_LEN]) -> [u8; MLDSA65_SIG_LEN] {
    sign_core(sk, None, msg, rnd)
}

/// FIPS 204 Algorithm 2: Pure `ML-DSA.Sign(sk, M, ctx)` for `ML-DSA-65`.
pub fn mldsa65_sign(sk: &[u8; MLDSA65_SK_LEN], msg: &[u8], ctx: &[u8], rnd: &[u8; MLDSA65_RND_LEN]) -> Result<[u8; MLDSA65_SIG_LEN], MlDsaError> {
    if ctx.len() > MLDSA65_MAX_CTX_LEN { return Err(MlDsaError::InvalidContextLength); }
    Ok(sign_core(sk, Some(ctx), msg, rnd))
}

fn verify_core(pk: &[u8; MLDSA65_PK_LEN], prefix: Option<&[u8]>, msg: &[u8], sig: &[u8; MLDSA65_SIG_LEN]) -> bool {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk[..32]);
    let mut c_tilde = [0u8; MLDSA65_CTILDE_LEN];
    c_tilde.copy_from_slice(&sig[..MLDSA65_CTILDE_LEN]);
    let mut hint_bytes = [0u8; MLDSA65_HINT_LEN];
    hint_bytes.copy_from_slice(&sig[MLDSA65_CTILDE_LEN + MLDSA65_L * 640..]);
    let mut h = Box::new([[0u8; MLDSA_N]; MLDSA65_K]);
    if !hint_bitunpack(&hint_bytes, &mut h) { return false; }

    let mut z_hat = Box::new([[0i32; MLDSA_N]; MLDSA65_L]);
    for j in 0..MLDSA65_L {
        let so = MLDSA65_CTILDE_LEN + j * 640;
        bitunpack_z(&sig[so..so + 640], &mut z_hat[j]);
        if poly_norm_inf(&z_hat[j]) >= MLDSA65_GAMMA1 - MLDSA65_BETA { return false; }
        ntt(&mut z_hat[j]);
    }
    let mut tr = [0u8; MLDSA65_TR_LEN];
    shake256(pk, &mut tr);
    let mu = compute_mu(&tr, prefix, msg);
    let mut c_hat = Box::new([0i32; MLDSA_N]);
    sample_in_ball(&c_tilde, &mut c_hat);
    ntt(&mut c_hat);

    let mut acc = Box::new([0i32; MLDSA_N]);
    let mut a_ij = Box::new([0i32; MLDSA_N]);
    let mut t1_p = Box::new([0i32; MLDSA_N]);
    let mut w1_enc = Box::new([0u8; MLDSA65_W1_LEN]);
    for i in 0..MLDSA65_K {
        *acc = [0i32; MLDSA_N];
        for j in 0..MLDSA65_L {
            rej_ntt_poly(&rho, j as u8, i as u8, &mut a_ij);
            poly_acc_ntt_mul(&mut acc, &a_ij, &z_hat[j]);
        }
        bitunpack_t1(&pk[32 + i * 320..32 + (i + 1) * 320], &mut t1_p);
        for c in t1_p.iter_mut() { *c = mod_q(*c << MLDSA_D); }
        ntt(&mut t1_p);
        for x in 0..MLDSA_N { acc[x] = fq_sub(acc[x], fq_mul(c_hat[x], t1_p[x])); }
        inv_ntt(&mut acc);
        for x in 0..MLDSA_N { t1_p[x] = use_hint(h[i][x], acc[x]); }
        w1_encode_poly(&t1_p, &mut w1_enc[i * 128..(i + 1) * 128]);
    }
    let mut cxof = Shake256::new();
    cxof.absorb(&mu);
    cxof.absorb(&*w1_enc);
    let mut c_tilde_p = [0u8; MLDSA65_CTILDE_LEN];
    cxof.squeeze(&mut c_tilde_p);
    crate::ct_eq_slice(&c_tilde, &c_tilde_p)
}

/// FIPS 204 Algorithm 8: `ML-DSA.Verify_internal(pk, M', sig)` for `ML-DSA-65`.
pub fn mldsa65_verify_internal(pk: &[u8; MLDSA65_PK_LEN], msg: &[u8], sig: &[u8; MLDSA65_SIG_LEN]) -> bool {
    verify_core(pk, None, msg, sig)
}

/// FIPS 204 Algorithm 3: Pure `ML-DSA.Verify(pk, M, sig, ctx)` for `ML-DSA-65`.
pub fn mldsa65_verify(pk: &[u8; MLDSA65_PK_LEN], msg: &[u8], sig: &[u8; MLDSA65_SIG_LEN], ctx: &[u8]) -> bool {
    if ctx.len() > MLDSA65_MAX_CTX_LEN { return false; }
    verify_core(pk, Some(ctx), msg, sig)
}
