#![forbid(unsafe_code)]

//! GF(2^255 - 19) 51-Bit Limb Field Arithmetic & RFC 7748 X25519 ECDH Key Agreement
//! (re-exporting RFC 8032 Ed25519 Digital Signatures).

#[path = "ed25519.rs"]
mod ed25519;
pub use ed25519::{ed25519_public_key, ed25519_sign, ed25519_verify};

use crate::consts::MASK51;

#[derive(Clone, Copy)]
pub(super) struct Fe25519(pub(super) [u64; 5]);

impl Fe25519 {
    pub(super) const ZERO: Self = Self([0, 0, 0, 0, 0]);
    pub(super) const ONE: Self = Self([1, 0, 0, 0, 0]);

    fn load_u64_le(s: &[u8]) -> u64 {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    }

    pub(super) fn from_bytes(b: &[u8; 32]) -> Self {
        let l0 = Self::load_u64_le(&b[0..8]) & MASK51;
        let l1 = (Self::load_u64_le(&b[6..14]) >> 3) & MASK51;
        let l2 = (Self::load_u64_le(&b[12..20]) >> 6) & MASK51;
        let l3 = (Self::load_u64_le(&b[19..27]) >> 1) & MASK51;
        let l4 = ((Self::load_u64_le(&b[24..32]) & 0x7fff_ffff_ffff_ffff) >> 12) & MASK51;
        Self([l0, l1, l2, l3, l4])
    }

    pub(super) fn to_bytes(self) -> [u8; 32] {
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
    pub(super) fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    #[inline]
    pub(super) fn sub(self, rhs: Self) -> Self {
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
    pub(super) fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    pub(super) fn mul_small(self, k: u64) -> Self {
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

    pub(super) fn mul(self, rhs: Self) -> Self {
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
    pub(super) fn sq(self) -> Self {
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
    pub(super) fn pow_2_252_minus_3(self) -> Self {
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
    pub(super) fn invert(self) -> Self {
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
