#![forbid(unsafe_code)]

//! RFC 8032 Pure Ed25519 Digital Signatures over Twisted Edwards Curve25519.

use super::Fe25519;
use crate::consts::ED25519_L;
use crate::{sha512, Sha512};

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

    #[inline]
    fn ct_select(a: Self, b: Self, choice: u8) -> Self {
        let mask = ((choice & 1) as u64).wrapping_neg();
        let sel_fe = |fa: Fe25519, fb: Fe25519| -> Fe25519 {
            let mut limbs = [0u64; 5];
            let mut k = 0;
            while k < 5 {
                limbs[k] = fa.0[k] ^ (mask & (fa.0[k] ^ fb.0[k]));
                k += 1;
            }
            Fe25519(limbs)
        };
        Self {
            x: sel_fe(a.x, b.x),
            y: sel_fe(a.y, b.y),
            z: sel_fe(a.z, b.z),
            t: sel_fe(a.t, b.t),
        }
    }

    fn scalar_mul(self, scalar: &[u8; 32]) -> Self {
        let mut res = Self::IDENTITY;
        let mut i = 256usize;
        while i > 0 {
            i -= 1;
            res = res.double();
            let cand = res.add(self);
            let bit = (scalar[i >> 3] >> (i & 7)) & 1;
            res = Self::ct_select(res, cand, bit);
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
