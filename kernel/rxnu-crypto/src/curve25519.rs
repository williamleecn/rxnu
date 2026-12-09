//! RFC 7748 X25519 ECDH & RFC 8032 Ed25519 Digital Signatures.

use crate::consts::{ED25519_L, MASK51};
use crate::{sha512, Sha512};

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
