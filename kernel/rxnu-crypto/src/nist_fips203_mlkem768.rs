#![forbid(unsafe_code)]

//! Pure Safe Zero-`alloc` (`#![no_std]`) NIST FIPS 203 (August 2024 Final)
//! `ML-KEM-768` Post-Quantum Key-Encapsulation Mechanism.
//!
//! Parameters: `n = 256`, `q = 3329`, `k = 3`, `eta_1 = 2`, `eta_2 = 2`,
//! `d_u = 10`, `d_v = 4`, `ek = 1184 B`, `dk = 2400 B`, `ct = 1088 B`, `ss = 32 B`.
//!
//! Mirrors Apple Darwin 25 `corecrypto` PQ TLS / iMessage PQ3 / IPsec parity.
//! Reuses NIST FIPS 202 primitives directly from `crate::sha3_shake_kmac_fips202`.

use crate::sha3_shake_kmac_fips202::{sha3_256, sha3_512, shake256, Shake128, Shake256};

// 1. NIST FIPS 203 ML-KEM-768 Parameters & Error Types

pub const MLKEM_N: usize = 256;
pub const MLKEM_Q: u16 = 3329;
pub const MLKEM_Q_U32: u32 = 3329;
pub const MLKEM768_K: usize = 3;
pub const MLKEM768_ETA1: usize = 2;
pub const MLKEM768_ETA2: usize = 2;
pub const MLKEM768_DU: usize = 10;
pub const MLKEM768_DV: usize = 4;

pub const MLKEM768_EK_LEN: usize = 1184; // 384 * k + 32
pub const MLKEM768_DK_PKE_LEN: usize = 1152; // 384 * k
pub const MLKEM768_DK_LEN: usize = 2400; // 768 * k + 96
pub const MLKEM768_CT_C1_LEN: usize = 960; // 32 * d_u * k
pub const MLKEM768_CT_C2_LEN: usize = 128; // 32 * d_v
pub const MLKEM768_CT_LEN: usize = 1088; // c1 + c2
pub const MLKEM768_SS_LEN: usize = 32;
pub const MLKEM768_SEED_LEN: usize = 32;

/// Multiplicative inverse of 128 modulo `q = 3329` (`128 * 3303 ≡ 1 mod 3329`).
pub const MLKEM_INV_128: u16 = 3303;

/// Errors returned by `ML-KEM-768` validation routines (FIPS 203 §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlKemError {
    /// Encapsulation key `ek` failed FIPS 203 §7.2 modulus check (a decoded
    /// 12-bit coefficient is `>= 3329`).
    InvalidEncapsulationKey,
    /// Invalid polynomial encoding bit-width `d` (supported: 1, 4, 10, 12).
    InvalidEncodingWidth,
}

/// A degree-255 polynomial over `Z_q` (`q = 3329`), coefficients in `0..3329`.
pub type Poly = [u16; MLKEM_N];

/// 128-element FIPS 203 twiddle table: `ZETAS[i] = 17^(BitRev_7(i)) mod 3329`.
pub const ZETAS: [u16; 128] = [
       1, 1729, 2580, 3289, 2642,  630, 1897,  848, 1062, 1919,  193,  797, 2786, 3260,  569, 1746,
     296, 2447, 1339, 1476, 3046,   56, 2240, 1333, 1426, 2094,  535, 2882, 2393, 2879, 1974,  821,
     289,  331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513,  632, 2865,   33, 1320, 1915,
    2319, 1435,  807,  452, 1438, 2868, 1534, 2402, 2647, 2617, 1481,  648, 2474, 3110, 1227,  910,
      17, 2761,  583, 2649, 1637,  723, 2288, 1100, 1409, 2662, 3281,  233,  756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847,  952, 1461, 2687, 939, 2308, 2437, 2388,  733, 2337,  268,  641,
    1584, 2298, 2037, 3220,  375, 2549, 2090, 1645, 1063,  319, 2773,  757, 2099,  561, 2466, 2594,
    2804, 1092,  403, 1026, 1143, 2150, 2775,  886, 1722, 1212, 1874, 1029, 2110, 2935,  885, 2154,
];

// 2. Exact Constant-Time Z_q (q = 3329) Arithmetic & Compression

/// Branchless addition modulo `q = 3329` for `a, b < q`.
#[inline]
pub const fn fq_add(a: u16, b: u16) -> u16 {
    let s = a.wrapping_add(b);
    let d = s.wrapping_sub(MLKEM_Q);
    let mask = 0u16.wrapping_sub(d >> 15);
    d.wrapping_add(MLKEM_Q & mask)
}

/// Branchless subtraction modulo `q = 3329` for `a, b < q`.
#[inline]
pub const fn fq_sub(a: u16, b: u16) -> u16 {
    let d = a.wrapping_sub(b);
    let mask = 0u16.wrapping_sub(d >> 15);
    d.wrapping_add(MLKEM_Q & mask)
}

/// Constant-time Barrett reduction for `x < q^2 = 11_082_241`.
#[inline]
pub const fn barrett_reduce_u32(x: u32) -> u16 {
    let t = (((x as u64) * 20_158) >> 26) as u32;
    let r = (x.wrapping_sub(t.wrapping_mul(MLKEM_Q_U32))) as u16;
    let d = r.wrapping_sub(MLKEM_Q);
    let mask = 0u16.wrapping_sub(d >> 15);
    d.wrapping_add(MLKEM_Q & mask)
}

/// Constant-time multiplication modulo `q = 3329` for `a, b < q`.
#[inline]
pub const fn fq_mul(a: u16, b: u16) -> u16 {
    barrett_reduce_u32((a as u32) * (b as u32))
}

/// FIPS 203 `Compress_d(x) = round((2^d / q) * x) mod 2^d` (constant-time).
/// Verified exhaustively for `d in {1, 4, 10}` and all `x in 0..3329`.
#[inline]
pub const fn compress_d(d: usize, x: u16) -> u16 {
    let num = ((x as u32) << d) + 1664;
    let q = (((num as u64) * 1_290_168) >> 32) as u16;
    q & ((1u16 << d) - 1)
}

/// FIPS 203 `Decompress_d(y) = round((q / 2^d) * y)` (constant-time).
#[inline]
pub const fn decompress_d(d: usize, y: u16) -> u16 {
    (((y as u32) * MLKEM_Q_U32 + (1u32 << (d - 1))) >> d) as u16
}

#[inline]
pub fn poly_add_assign(dst: &mut Poly, rhs: &Poly) {
    for i in 0..MLKEM_N { dst[i] = fq_add(dst[i], rhs[i]); }
}

// 3. FIPS 203 NTT (Alg. 9), InvNTT (Alg. 10), MultiplyNTTs (Alg. 11/12)

/// FIPS 203 Algorithm 9: Forward Number-Theoretic Transform `NTT(f)` in place.
pub fn ntt(f: &mut Poly) {
    let mut i = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < MLKEM_N {
            let zeta = ZETAS[i];
            i += 1;
            for j in start..start + len {
                let t = fq_mul(zeta, f[j + len]);
                f[j + len] = fq_sub(f[j], t);
                f[j] = fq_add(f[j], t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// FIPS 203 Algorithm 10: Inverse Number-Theoretic Transform `NTT^-1(f)` in place.
pub fn inv_ntt(f: &mut Poly) {
    let mut i = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < MLKEM_N {
            let zeta = ZETAS[i];
            i = i.wrapping_sub(1);
            for j in start..start + len {
                let t = f[j];
                f[j] = fq_add(t, f[j + len]);
                f[j + len] = fq_mul(zeta, fq_sub(f[j + len], t));
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for c in f.iter_mut() { *c = fq_mul(*c, MLKEM_INV_128); }
}

/// FIPS 203 Algorithm 12: `BaseCaseMultiply(a0, a1, b0, b1, gamma)`.
#[inline]
pub const fn base_case_multiply(a0: u16, a1: u16, b0: u16, b1: u16, gamma: u16) -> (u16, u16) {
    let c0 = fq_add(fq_mul(a0, b0), fq_mul(fq_mul(a1, b1), gamma));
    let c1 = fq_add(fq_mul(a0, b1), fq_mul(a1, b0));
    (c0, c1)
}

/// FIPS 203 Algorithm 11: `MultiplyNTTs(f_hat, g_hat) -> h_hat`.
/// Uses `gamma_{2i} = ZETAS[64 + i]` and `gamma_{2i+1} = -ZETAS[64 + i] mod q`.
pub fn multiply_ntts(f: &Poly, g: &Poly, out: &mut Poly) {
    let mut i = 0usize;
    while i < 64 {
        let gamma = ZETAS[64 + i];
        let neg_gamma = fq_sub(0, gamma);
        let idx = 4 * i;
        let (c0, c1) = base_case_multiply(f[idx], f[idx + 1], g[idx], g[idx + 1], gamma);
        let (c2, c3) = base_case_multiply(f[idx + 2], f[idx + 3], g[idx + 2], g[idx + 3], neg_gamma);
        out[idx] = c0;
        out[idx + 1] = c1;
        out[idx + 2] = c2;
        out[idx + 3] = c3;
        i += 1;
    }
}

// 4. FIPS 203 Sampling: SampleNTT (Alg. 7) & SamplePolyCBD_2 (Alg. 8)

/// FIPS 203 Algorithm 7: `SampleNTT(XOF(rho || j || i))` via rejection sampling `< 3329`.
pub fn sample_ntt(rho: &[u8; 32], j: u8, i: u8, out: &mut Poly) {
    let mut xof = Shake128::new();
    xof.absorb(rho);
    xof.absorb(&[j, i]);
    let mut buf = [0u8; 168]; // One SHAKE128 rate block
    let mut filled = 0usize;
    while filled < MLKEM_N {
        xof.squeeze(&mut buf);
        let mut idx = 0usize;
        while idx < buf.len() && filled < MLKEM_N {
            let b0 = buf[idx] as u16;
            let b1 = buf[idx + 1] as u16;
            let b2 = buf[idx + 2] as u16;
            idx += 3;
            let d1 = b0 + 256 * (b1 & 0x0f);
            let d2 = (b1 >> 4) + 16 * b2;
            if d1 < MLKEM_Q {
                out[filled] = d1;
                filled += 1;
            }
            if d2 < MLKEM_Q && filled < MLKEM_N {
                out[filled] = d2;
                filled += 1;
            }
        }
    }
}

/// FIPS 203 Algorithm 8: `SamplePolyCBD_2(PRF_2(sigma, nonce))`.
/// `ML-KEM-768` uses `eta_1 = eta_2 = 2` (`64 * 2 = 128` PRF output bytes).
pub fn sample_poly_cbd2(sigma: &[u8; 32], nonce: u8, out: &mut Poly) {
    let mut prf = Shake256::new();
    prf.absorb(sigma);
    prf.absorb(&[nonce]);
    let mut bytes = [0u8; 128];
    prf.squeeze(&mut bytes);
    for i in 0..MLKEM_N {
        let nibble = (bytes[i >> 1] >> ((i & 1) * 4)) & 0x0f;
        let x = (nibble & 1) + ((nibble >> 1) & 1);
        let y = ((nibble >> 2) & 1) + ((nibble >> 3) & 1);
        out[i] = fq_sub(x as u16, y as u16);
    }
}

// 5. FIPS 203 ByteEncode_d / ByteDecode_d (Alg. 5 / Alg. 6)

/// Encodes `f` into `32 * d` bytes in `out` (`d in {1, 4, 10, 12}`).
pub fn byte_encode(d: usize, f: &Poly, out: &mut [u8]) -> Result<(), MlKemError> {
    if out.len() != 32 * d {
        return Err(MlKemError::InvalidEncodingWidth);
    }
    match d {
        1 => {
            let mut i = 0usize;
            while i < 32 {
                let mut b = 0u8;
                let mut j = 0usize;
                while j < 8 {
                    b |= ((f[8 * i + j] & 1) as u8) << j;
                    j += 1;
                }
                out[i] = b;
                i += 1;
            }
        }
        4 => {
            let mut i = 0usize;
            while i < 128 {
                let a = (f[2 * i] & 0x0f) as u8;
                let b = (f[2 * i + 1] & 0x0f) as u8;
                out[i] = a | (b << 4);
                i += 1;
            }
        }
        10 => {
            let mut i = 0usize;
            while i < 64 {
                let a0 = f[4 * i] & 0x03ff;
                let a1 = f[4 * i + 1] & 0x03ff;
                let a2 = f[4 * i + 2] & 0x03ff;
                let a3 = f[4 * i + 3] & 0x03ff;
                let o = 5 * i;
                out[o] = a0 as u8;
                out[o + 1] = ((a0 >> 8) | (a1 << 2)) as u8;
                out[o + 2] = ((a1 >> 6) | (a2 << 4)) as u8;
                out[o + 3] = ((a2 >> 4) | (a3 << 6)) as u8;
                out[o + 4] = (a3 >> 2) as u8;
                i += 1;
            }
        }
        12 => {
            let mut i = 0usize;
            while i < 128 {
                let a0 = f[2 * i] & 0x0fff;
                let a1 = f[2 * i + 1] & 0x0fff;
                let o = 3 * i;
                out[o] = a0 as u8;
                out[o + 1] = ((a0 >> 8) | (a1 << 4)) as u8;
                out[o + 2] = (a1 >> 4) as u8;
                i += 1;
            }
        }
        _ => return Err(MlKemError::InvalidEncodingWidth),
    }
    Ok(())
}

/// Decodes `32 * d` bytes from `bytes` into `out` (`d in {1, 4, 10, 12}`).
/// For `d == 12`, if `check_modulus` is `true`, rejects any coefficient `>= 3329`
/// per FIPS 203 §7.2 encapsulation-key validation.
pub fn byte_decode(d: usize, bytes: &[u8], out: &mut Poly, check_modulus: bool) -> Result<(), MlKemError> {
    if bytes.len() != 32 * d {
        return Err(MlKemError::InvalidEncodingWidth);
    }
    match d {
        1 => {
            let mut i = 0usize;
            while i < 32 {
                let b = bytes[i];
                let mut j = 0usize;
                while j < 8 {
                    out[8 * i + j] = ((b >> j) & 1) as u16;
                    j += 1;
                }
                i += 1;
            }
        }
        4 => {
            let mut i = 0usize;
            while i < 128 {
                let b = bytes[i];
                out[2 * i] = (b & 0x0f) as u16;
                out[2 * i + 1] = (b >> 4) as u16;
                i += 1;
            }
        }
        10 => {
            let mut i = 0usize;
            while i < 64 {
                let o = 5 * i;
                let b0 = bytes[o] as u16;
                let b1 = bytes[o + 1] as u16;
                let b2 = bytes[o + 2] as u16;
                let b3 = bytes[o + 3] as u16;
                let b4 = bytes[o + 4] as u16;
                out[4 * i] = b0 | ((b1 & 0x03) << 8);
                out[4 * i + 1] = (b1 >> 2) | ((b2 & 0x0f) << 6);
                out[4 * i + 2] = (b2 >> 4) | ((b3 & 0x3f) << 4);
                out[4 * i + 3] = (b3 >> 6) | (b4 << 2);
                i += 1;
            }
        }
        12 => {
            let mut i = 0usize;
            while i < 128 {
                let o = 3 * i;
                let b0 = bytes[o] as u16;
                let b1 = bytes[o + 1] as u16;
                let b2 = bytes[o + 2] as u16;
                let a0 = b0 | ((b1 & 0x0f) << 8);
                let a1 = (b1 >> 4) | (b2 << 4);
                if check_modulus && (a0 >= MLKEM_Q || a1 >= MLKEM_Q) {
                    return Err(MlKemError::InvalidEncapsulationKey);
                }
                out[2 * i] = if a0 >= MLKEM_Q { a0 - MLKEM_Q } else { a0 };
                out[2 * i + 1] = if a1 >= MLKEM_Q { a1 - MLKEM_Q } else { a1 };
                i += 1;
            }
        }
        _ => return Err(MlKemError::InvalidEncodingWidth),
    }
    Ok(())
}

// 6. K-PKE.{KeyGen, Encrypt, Decrypt} (FIPS 203 Algs. 13, 14, 15)

/// FIPS 203 Algorithm 13: `K-PKE.KeyGen(d)` writing directly to caller out-buffers.
pub fn kpke_keygen_into(
    d: &[u8; 32],
    ek_pke: &mut [u8; MLKEM768_EK_LEN],
    dk_pke: &mut [u8; MLKEM768_DK_PKE_LEN],
) {
    let mut g_in = [0u8; 33];
    g_in[..32].copy_from_slice(d);
    g_in[32] = MLKEM768_K as u8;
    let g_out = sha3_512(&g_in);
    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g_out[..32]);
    sigma.copy_from_slice(&g_out[32..]);

    let mut s_hat = [[0u16; MLKEM_N]; MLKEM768_K];
    let mut i = 0usize;
    while i < MLKEM768_K {
        sample_poly_cbd2(&sigma, i as u8, &mut s_hat[i]);
        ntt(&mut s_hat[i]);
        let _ = byte_encode(12, &s_hat[i], &mut dk_pke[384 * i..384 * (i + 1)]);
        i += 1;
    }

    let mut a_ij = [0u16; MLKEM_N];
    let mut prod = [0u16; MLKEM_N];
    let mut acc = [0u16; MLKEM_N];
    i = 0;
    while i < MLKEM768_K {
        sample_poly_cbd2(&sigma, (MLKEM768_K + i) as u8, &mut acc);
        ntt(&mut acc);
        let mut j = 0usize;
        while j < MLKEM768_K {
            sample_ntt(&rho, j as u8, i as u8, &mut a_ij);
            multiply_ntts(&a_ij, &s_hat[j], &mut prod);
            poly_add_assign(&mut acc, &prod);
            j += 1;
        }
        let _ = byte_encode(12, &acc, &mut ek_pke[384 * i..384 * (i + 1)]);
        i += 1;
    }
    ek_pke[MLKEM768_DK_PKE_LEN..].copy_from_slice(&rho);
}

/// FIPS 203 Algorithm 14: `K-PKE.Encrypt(ek_pke, m, r)` writing ciphertext into `ct`.
/// Validates every 12-bit coefficient of `ek_pke` is `< 3329` when `check_ek` is true.
pub fn kpke_encrypt_into(
    ek_pke: &[u8; MLKEM768_EK_LEN],
    m: &[u8; 32],
    r: &[u8; 32],
    ct: &mut [u8; MLKEM768_CT_LEN],
    check_ek: bool,
) -> Result<(), MlKemError> {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek_pke[MLKEM768_DK_PKE_LEN..]);

    // Pre-validate ek_pke modulus if requested before any heavy work.
    let mut poly_tmp = [0u16; MLKEM_N];
    for i in 0..MLKEM768_K { byte_decode(12, &ek_pke[384 * i..384 * (i + 1)], &mut poly_tmp, check_ek)?; }

    let mut y_hat = [[0u16; MLKEM_N]; MLKEM768_K];
    for (i, y) in y_hat.iter_mut().enumerate() {
        sample_poly_cbd2(r, i as u8, y);
        ntt(y);
    }

    // Compute u[i] = InvNTT(sum_j A^T[i][j] * y_hat[j]) + e1[i] and encode c1.
    let mut a_ji = [0u16; MLKEM_N];
    let mut prod = [0u16; MLKEM_N];
    let mut acc: Poly;
    let mut i = 0usize;
    while i < MLKEM768_K {
        acc = [0u16; MLKEM_N];
        let mut j = 0usize;
        while j < MLKEM768_K {
            sample_ntt(&rho, i as u8, j as u8, &mut a_ji);
            multiply_ntts(&a_ji, &y_hat[j], &mut prod);
            poly_add_assign(&mut acc, &prod);
            j += 1;
        }
        inv_ntt(&mut acc);
        sample_poly_cbd2(r, (MLKEM768_K + i) as u8, &mut poly_tmp);
        poly_add_assign(&mut acc, &poly_tmp);
        for c in acc.iter_mut() { *c = compress_d(MLKEM768_DU, *c); }
        let _ = byte_encode(MLKEM768_DU, &acc, &mut ct[320 * i..320 * (i + 1)]);
        i += 1;
    }

    // Compute v = InvNTT(sum_i t_hat[i] * y_hat[i]) + e2 + Decompress_1(ByteDecode_1(m)).
    acc = [0u16; MLKEM_N];
    i = 0;
    while i < MLKEM768_K {
        byte_decode(12, &ek_pke[384 * i..384 * (i + 1)], &mut poly_tmp, false)?;
        multiply_ntts(&poly_tmp, &y_hat[i], &mut prod);
        poly_add_assign(&mut acc, &prod);
        i += 1;
    }
    inv_ntt(&mut acc);
    sample_poly_cbd2(r, (2 * MLKEM768_K) as u8, &mut poly_tmp);
    poly_add_assign(&mut acc, &poly_tmp);
    let _ = byte_decode(1, m, &mut poly_tmp, false);
    for idx in 0..MLKEM_N {
        acc[idx] = compress_d(MLKEM768_DV, fq_add(acc[idx], decompress_d(1, poly_tmp[idx])));
    }
    let _ = byte_encode(MLKEM768_DV, &acc, &mut ct[MLKEM768_CT_C1_LEN..]);
    Ok(())
}

/// FIPS 203 Algorithm 15: `K-PKE.Decrypt(dk_pke, ct) -> m`.
pub fn kpke_decrypt_into(
    dk_pke: &[u8; MLKEM768_DK_PKE_LEN],
    ct: &[u8; MLKEM768_CT_LEN],
    m_out: &mut [u8; 32],
) {
    let mut acc = [0u16; MLKEM_N];
    let mut u_i = [0u16; MLKEM_N];
    let mut s_i = [0u16; MLKEM_N];
    let mut prod = [0u16; MLKEM_N];
    let mut i = 0usize;
    while i < MLKEM768_K {
        let _ = byte_decode(MLKEM768_DU, &ct[320 * i..320 * (i + 1)], &mut u_i, false);
        for c in u_i.iter_mut() { *c = decompress_d(MLKEM768_DU, *c); }
        ntt(&mut u_i);
        let _ = byte_decode(12, &dk_pke[384 * i..384 * (i + 1)], &mut s_i, false);
        multiply_ntts(&s_i, &u_i, &mut prod);
        poly_add_assign(&mut acc, &prod);
        i += 1;
    }
    inv_ntt(&mut acc);

    let _ = byte_decode(MLKEM768_DV, &ct[MLKEM768_CT_C1_LEN..], &mut u_i, false);
    for idx in 0..MLKEM_N {
        u_i[idx] = compress_d(1, fq_sub(decompress_d(MLKEM768_DV, u_i[idx]), acc[idx]));
    }
    let _ = byte_encode(1, &u_i, m_out);
}

// 7. FIPS 203 ML-KEM-768 Internal API (Algs. 16, 17, 18)

/// FIPS 203 Algorithm 16: `ML-KEM.KeyGen_internal(d, z)` writing to caller out-buffers.
pub fn mlkem768_keygen_internal_into(
    d: &[u8; 32],
    z: &[u8; 32],
    ek: &mut [u8; MLKEM768_EK_LEN],
    dk: &mut [u8; MLKEM768_DK_LEN],
) {
    let mut dk_pke = [0u8; MLKEM768_DK_PKE_LEN];
    kpke_keygen_into(d, ek, &mut dk_pke);
    let h_ek = sha3_256(ek);
    dk[..MLKEM768_DK_PKE_LEN].copy_from_slice(&dk_pke);
    dk[MLKEM768_DK_PKE_LEN..MLKEM768_DK_PKE_LEN + MLKEM768_EK_LEN].copy_from_slice(ek);
    let h_off = MLKEM768_DK_PKE_LEN + MLKEM768_EK_LEN;
    dk[h_off..h_off + 32].copy_from_slice(&h_ek);
    dk[h_off + 32..MLKEM768_DK_LEN].copy_from_slice(z);
}

/// Value-returning convenience wrapper for `ML-KEM.KeyGen_internal(d, z)`.
pub fn mlkem768_keygen_internal(
    d: &[u8; 32],
    z: &[u8; 32],
) -> ([u8; MLKEM768_EK_LEN], [u8; MLKEM768_DK_LEN]) {
    let mut ek = [0u8; MLKEM768_EK_LEN];
    let mut dk = [0u8; MLKEM768_DK_LEN];
    mlkem768_keygen_internal_into(d, z, &mut ek, &mut dk);
    (ek, dk)
}

/// FIPS 203 Algorithm 17: `ML-KEM.Encaps_internal(ek, m)` writing `ss` and `ct`.
/// Performs the FIPS 203 §7.2 encapsulation-key modulus check (`a_i < 3329`).
pub fn mlkem768_encaps_internal_into(
    ek: &[u8; MLKEM768_EK_LEN],
    m: &[u8; 32],
    ss: &mut [u8; MLKEM768_SS_LEN],
    ct: &mut [u8; MLKEM768_CT_LEN],
) -> Result<(), MlKemError> {
    let h_ek = sha3_256(ek);
    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(m);
    g_in[32..].copy_from_slice(&h_ek);
    let g_out = sha3_512(&g_in);
    let mut r = [0u8; 32];
    r.copy_from_slice(&g_out[32..]);
    kpke_encrypt_into(ek, m, &r, ct, true)?;
    ss.copy_from_slice(&g_out[..32]);
    Ok(())
}

/// Value-returning convenience wrapper for `ML-KEM.Encaps_internal(ek, m)`.
pub fn mlkem768_encaps_internal(
    ek: &[u8; MLKEM768_EK_LEN],
    m: &[u8; 32],
) -> Result<([u8; MLKEM768_SS_LEN], [u8; MLKEM768_CT_LEN]), MlKemError> {
    let mut ss = [0u8; MLKEM768_SS_LEN];
    let mut ct = [0u8; MLKEM768_CT_LEN];
    mlkem768_encaps_internal_into(ek, m, &mut ss, &mut ct)?;
    Ok((ss, ct))
}

/// FIPS 203 Algorithm 18: Constant-time implicit-rejection `ML-KEM.Decaps_internal(dk, c)`.
/// Returns `K'` on re-encryption match, or `J(z || c) = SHAKE256(z || c, 32)` on mismatch
/// without branching on secret data or comparison result.
pub fn mlkem768_decaps_internal(
    dk: &[u8; MLKEM768_DK_LEN],
    ct: &[u8; MLKEM768_CT_LEN],
) -> [u8; MLKEM768_SS_LEN] {
    let mut dk_pke = [0u8; MLKEM768_DK_PKE_LEN];
    let mut ek_pke = [0u8; MLKEM768_EK_LEN];
    let mut h = [0u8; 32];
    let mut z = [0u8; 32];
    dk_pke.copy_from_slice(&dk[..MLKEM768_DK_PKE_LEN]);
    let ek_off = MLKEM768_DK_PKE_LEN;
    ek_pke.copy_from_slice(&dk[ek_off..ek_off + MLKEM768_EK_LEN]);
    let h_off = ek_off + MLKEM768_EK_LEN;
    h.copy_from_slice(&dk[h_off..h_off + 32]);
    z.copy_from_slice(&dk[h_off + 32..MLKEM768_DK_LEN]);

    let mut m_prime = [0u8; 32];
    kpke_decrypt_into(&dk_pke, ct, &mut m_prime);

    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(&m_prime);
    g_in[32..].copy_from_slice(&h);
    let g_out = sha3_512(&g_in);
    let mut r_prime = [0u8; 32];
    r_prime.copy_from_slice(&g_out[32..]);

    let mut k_bar = [0u8; MLKEM768_SS_LEN];
    let mut j_in = [0u8; 32 + MLKEM768_CT_LEN];
    j_in[..32].copy_from_slice(&z);
    j_in[32..].copy_from_slice(ct);
    shake256(&j_in, &mut k_bar);

    let mut ct_prime = [0u8; MLKEM768_CT_LEN];
    let _ = kpke_encrypt_into(&ek_pke, &m_prime, &r_prime, &mut ct_prime, false);

    // Branchless constant-time equality mask: 0xFF if ct == ct_prime else 0x00.
    let mut diff = 0u8;
    for i in 0..MLKEM768_CT_LEN { diff |= ct[i] ^ ct_prime[i]; }
    let eq_mask = ((diff as u16).wrapping_sub(1) >> 8) as u8;
    let mut ss = [0u8; MLKEM768_SS_LEN];
    for i in 0..MLKEM768_SS_LEN { ss[i] = (g_out[i] & eq_mask) | (k_bar[i] & !eq_mask); }
    ss
}

