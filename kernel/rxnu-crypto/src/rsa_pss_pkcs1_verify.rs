#![forbid(unsafe_code)]

//! Pure Safe Zero-`alloc` (`#![no_std]`) RFC 8017 `RSA-2048` / `RSA-4096`
//! Montgomery Modular Exponentiation (`RSAVP1`), `RSASSA-PKCS1-v1_5`
//! (`SHA-256` / `SHA-384`), `RSASSA-PSS` (`MGF1-SHA256`), ASN.1 DER
//! `RSAPublicKey` / `SPKI` parser, and Apple `.chunklist` (`REV1`) verifier.
//!
//! Note: `bsd/kern/chunklist.h` specifies `CHUNKLIST_SIGNATURE_METHOD_REV1 = 1`
//! with a 256-byte RSA-2048 modulus and signature (`e = 65537`). This module
//! verifies the standard big-endian RFC 8017 representation over
//! `chunklist_bytes[..cl_sig_offset]`.

use crate::aes_gcm_chunklist::{ChunklistHdrWire, CHUNKLIST_REV1_SIG_LEN, CHUNKLIST_SIGNATURE_METHOD_REV1};
use crate::{ct_eq_slice, sha256, sha384, Sha256};

/// Maximum RSA modulus limbs (`64 * 64 = 4096` bits).
pub const RSA_MAX_LIMBS: usize = 64;
/// Maximum RSA modulus byte length (`4096 / 8 = 512` bytes).
pub const RSA_MAX_BYTES: usize = 512;
/// Minimum accepted RSA modulus bit length.
pub const RSA_MIN_MODULUS_BITS: usize = 1024;
/// Standard RSA public exponent `e = 65537` in big-endian bytes.
pub const RSA_E_65537: [u8; 3] = [0x01, 0x00, 0x01];

const DIGEST_INFO_SHA256: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    0x05, 0x00, 0x04, 0x20,
];
const DIGEST_INFO_SHA384: [u8; 19] = [
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
    0x05, 0x00, 0x04, 0x30,
];
/// DER TLV for `rsaEncryption` OID `1.2.840.113549.1.1.1`.
const SPKI_RSA_OID_TLV: [u8; 11] = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

// ============================================================================
// 1. Fixed-Limb Montgomery Modular Exponentiation (up to 4096-bit)
// ============================================================================

#[inline]
fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let mut i = 0usize;
    while i < bytes.len() && bytes[i] == 0 {
        i += 1;
    }
    &bytes[i..]
}

#[inline]
fn be_bytes_to_limbs(bytes: &[u8], out: &mut [u64; RSA_MAX_LIMBS]) {
    *out = [0u64; RSA_MAX_LIMBS];
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        let b = bytes[len - 1 - i] as u64;
        out[i / 8] |= b << ((i % 8) * 8);
        i += 1;
    }
}

#[inline]
fn limbs_to_be_bytes(limbs: &[u64; RSA_MAX_LIMBS], k: usize, out: &mut [u8; RSA_MAX_BYTES]) {
    *out = [0u8; RSA_MAX_BYTES];
    let mut i = 0usize;
    while i < k {
        out[k - 1 - i] = (limbs[i / 8] >> ((i % 8) * 8)) as u8;
        i += 1;
    }
}

#[inline]
fn limbs_ge(a: &[u64; RSA_MAX_LIMBS], b: &[u64; RSA_MAX_LIMBS], len: usize) -> bool {
    let mut i = len;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

#[inline]
fn limbs_sub(a: &mut [u64; RSA_MAX_LIMBS], b: &[u64; RSA_MAX_LIMBS], len: usize) {
    let mut borrow = 0u64;
    let mut i = 0usize;
    while i < len {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        a[i] = d2;
        borrow = (b1 as u64) | (b2 as u64);
        i += 1;
    }
}

/// Computes `-n0^{-1} mod 2^64` for odd `n0` using Newton's method.
#[inline]
fn neg_mod_inv_u64(n0: u64) -> u64 {
    let mut x = 1u64;
    let mut i = 0usize;
    while i < 6 {
        x = x.wrapping_mul(2u64.wrapping_sub(n0.wrapping_mul(x)));
        i += 1;
    }
    x.wrapping_neg()
}

/// CIOS Montgomery multiplication: `a * b * R^{-1} mod n` where `R = 2^{64*len}`.
fn mont_mul(
    a: &[u64; RSA_MAX_LIMBS],
    b: &[u64; RSA_MAX_LIMBS],
    n: &[u64; RSA_MAX_LIMBS],
    n0_inv: u64,
    len: usize,
) -> [u64; RSA_MAX_LIMBS] {
    let mut t = [0u64; RSA_MAX_LIMBS + 2];
    let mut i = 0usize;
    while i < len {
        let mut carry = 0u128;
        let bi = b[i] as u128;
        let mut j = 0usize;
        while j < len {
            let sum = (t[j] as u128) + (a[j] as u128) * bi + carry;
            t[j] = sum as u64;
            carry = sum >> 64;
            j += 1;
        }
        let sum = (t[len] as u128) + carry;
        t[len] = sum as u64;
        t[len + 1] = (sum >> 64) as u64;

        let m = t[0].wrapping_mul(n0_inv) as u128;
        let mut carry = ((t[0] as u128) + m * (n[0] as u128)) >> 64;
        let mut j = 1usize;
        while j < len {
            let sum = (t[j] as u128) + m * (n[j] as u128) + carry;
            t[j - 1] = sum as u64;
            carry = sum >> 64;
            j += 1;
        }
        let sum = (t[len] as u128) + carry;
        t[len - 1] = sum as u64;
        t[len] = t[len + 1].wrapping_add((sum >> 64) as u64);
        t[len + 1] = 0;
        i += 1;
    }

    let mut out = [0u64; RSA_MAX_LIMBS];
    out[..len].copy_from_slice(&t[..len]);
    if t[len] != 0 || limbs_ge(&out, n, len) {
        limbs_sub(&mut out, n, len);
    }
    out
}

/// Computes `R^2 mod n` where `R = 2^{64 * len}`.
fn mont_r2(n: &[u64; RSA_MAX_LIMBS], len: usize) -> [u64; RSA_MAX_LIMBS] {
    let mut r = [0u64; RSA_MAX_LIMBS];
    r[0] = 1;
    let total_bits = 2 * len * 64;
    let mut b = 0usize;
    while b < total_bits {
        let mut carry = 0u64;
        let mut i = 0usize;
        while i < len {
            let next = r[i] >> 63;
            r[i] = (r[i] << 1) | carry;
            carry = next;
            i += 1;
        }
        if carry != 0 || limbs_ge(&r, n, len) {
            limbs_sub(&mut r, n, len);
        }
        b += 1;
    }
    r
}

#[inline]
fn bit_len(bytes: &[u8]) -> usize {
    let s = strip_leading_zeros(bytes);
    if s.is_empty() {
        return 0;
    }
    (s.len() - 1) * 8 + (8 - s[0].leading_zeros() as usize)
}

fn validate_key_parts(mod_stripped: &[u8], exp_stripped: &[u8]) -> Option<usize> {
    if mod_stripped.is_empty() || mod_stripped.len() > RSA_MAX_BYTES {
        return None;
    }
    let bits = bit_len(mod_stripped);
    if !(RSA_MIN_MODULUS_BITS..=RSA_MAX_BYTES * 8).contains(&bits) {
        return None;
    }
    if (mod_stripped[mod_stripped.len() - 1] & 1) == 0 {
        return None;
    }
    if exp_stripped.is_empty() || exp_stripped.len() > RSA_MAX_BYTES {
        return None;
    }
    if (exp_stripped[exp_stripped.len() - 1] & 1) == 0 {
        return None;
    }
    if exp_stripped.len() == 1 && exp_stripped[0] < 3 {
        return None;
    }
    Some(bits)
}

/// Evaluates `RSAVP1`: `sig^exp mod modulus` via Montgomery exponentiation.
/// Rejects `sig >= modulus`, even modulus, `exp < 3`, or even `exp`.
pub fn rsa_modexp_mont(
    sig_be: &[u8],
    exp_be: &[u8],
    mod_be: &[u8],
) -> Option<([u8; RSA_MAX_BYTES], usize)> {
    let mod_s = strip_leading_zeros(mod_be);
    let exp_s = strip_leading_zeros(exp_be);
    let _bits = validate_key_parts(mod_s, exp_s)?;
    let k = mod_s.len();
    if sig_be.len() > k {
        return None;
    }
    let len = (k + 7) / 8;
    let mut n = [0u64; RSA_MAX_LIMBS];
    let mut s = [0u64; RSA_MAX_LIMBS];
    be_bytes_to_limbs(mod_s, &mut n);
    be_bytes_to_limbs(sig_be, &mut s);
    if limbs_ge(&s, &n, len) {
        return None;
    }

    let n0_inv = neg_mod_inv_u64(n[0]);
    let r2 = mont_r2(&n, len);
    let one = {
        let mut o = [0u64; RSA_MAX_LIMBS];
        o[0] = 1;
        o
    };
    let s_mont = mont_mul(&s, &r2, &n, n0_inv, len);
    let mut acc = mont_mul(&one, &r2, &n, n0_inv, len);

    let mut bi = 0usize;
    while bi < exp_s.len() {
        let byte = exp_s[bi];
        let mut bit = 8usize;
        while bit > 0 {
            bit -= 1;
            acc = mont_mul(&acc, &acc, &n, n0_inv, len);
            if ((byte >> bit) & 1) != 0 {
                acc = mont_mul(&acc, &s_mont, &n, n0_inv, len);
            }
        }
        bi += 1;
    }

    let res = mont_mul(&acc, &one, &n, n0_inv, len);
    let mut out = [0u8; RSA_MAX_BYTES];
    limbs_to_be_bytes(&res, k, &mut out);
    Some((out, k))
}

// ============================================================================
// 2. ASN.1 DER RSAPublicKey (PKCS#1) & SubjectPublicKeyInfo Parser
// ============================================================================

/// Zero-copy validated reference to an RSA public key `(n, e)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaPublicKeyRef<'a> {
    pub modulus_be: &'a [u8],
    pub exponent_be: &'a [u8],
}

fn read_der_tlv<'a>(input: &'a [u8], expected_tag: u8) -> Option<(&'a [u8], &'a [u8])> {
    if input.len() < 2 || input[0] != expected_tag {
        return None;
    }
    let (len, hdr_len) = match input[1] {
        l if l < 0x80 => (l as usize, 2usize),
        0x81 if input.len() >= 3 && input[2] >= 0x80 => (input[2] as usize, 3usize),
        0x82 if input.len() >= 4 => {
            let l = ((input[2] as usize) << 8) | (input[3] as usize);
            if l < 256 {
                return None;
            }
            (l, 4usize)
        }
        _ => return None,
    };
    let end = hdr_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((&input[hdr_len..end], &input[end..]))
}

fn parse_der_positive_int<'a>(input: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
    let (body, rest) = read_der_tlv(input, 0x02)?;
    if body.is_empty() || (body[0] & 0x80) != 0 {
        return None;
    }
    if body.len() > 1 && body[0] == 0x00 && (body[1] & 0x80) == 0 {
        return None;
    }
    let trimmed = if body[0] == 0x00 { &body[1..] } else { body };
    Some((trimmed, rest))
}

impl<'a> RsaPublicKeyRef<'a> {
    /// Builds a validated key reference from raw big-endian `(modulus, exponent)`.
    pub fn from_modulus_exponent(modulus_be: &'a [u8], exponent_be: &'a [u8]) -> Option<Self> {
        let m = strip_leading_zeros(modulus_be);
        let e = strip_leading_zeros(exponent_be);
        validate_key_parts(m, e)?;
        Some(Self { modulus_be: m, exponent_be: e })
    }

    /// Returns the modulus length in bits.
    #[inline]
    pub fn modulus_bits(&self) -> usize {
        bit_len(self.modulus_be)
    }

    /// Parses either PKCS#1 `RSAPublicKey` or X.509 `SubjectPublicKeyInfo` DER.
    pub fn from_der(der: &'a [u8]) -> Option<Self> {
        let (outer, trailing) = read_der_tlv(der, 0x30)?;
        if !trailing.is_empty() || outer.is_empty() {
            return None;
        }
        let pkcs1_body = if outer[0] == 0x02 {
            outer
        } else if outer[0] == 0x30 {
            let (alg_id, after_alg) = read_der_tlv(outer, 0x30)?;
            if alg_id.len() < SPKI_RSA_OID_TLV.len()
                || &alg_id[..SPKI_RSA_OID_TLV.len()] != &SPKI_RSA_OID_TLV
            {
                return None;
            }
            let (bit_str, after_bs) = read_der_tlv(after_alg, 0x03)?;
            if !after_bs.is_empty() || bit_str.len() < 2 || bit_str[0] != 0x00 {
                return None;
            }
            let (inner_seq, inner_trail) = read_der_tlv(&bit_str[1..], 0x30)?;
            if !inner_trail.is_empty() {
                return None;
            }
            inner_seq
        } else {
            return None;
        };
        let (n, rest) = parse_der_positive_int(pkcs1_body)?;
        let (e, rest2) = parse_der_positive_int(rest)?;
        if !rest2.is_empty() {
            return None;
        }
        Self::from_modulus_exponent(n, e)
    }
}

// ============================================================================
// 3. RFC 8017 RSASSA-PKCS1-v1_5, RSASSA-PSS & Apple Chunklist Verifiers
// ============================================================================

fn verify_pkcs1_v15_digest(
    pubkey: &RsaPublicKeyRef<'_>,
    sig: &[u8],
    digest_info: &[u8],
    digest: &[u8],
) -> bool {
    let k = pubkey.modulus_be.len();
    if sig.len() != k {
        return false;
    }
    let t_len = digest_info.len() + digest.len();
    if k < t_len + 11 {
        return false;
    }
    let (em, out_k) = match rsa_modexp_mont(sig, pubkey.exponent_be, pubkey.modulus_be) {
        Some(v) => v,
        None => return false,
    };
    if out_k != k || em[0] != 0x00 || em[1] != 0x01 {
        return false;
    }
    let sep = k - t_len - 1;
    if sep < 10 || em[sep] != 0x00 {
        return false;
    }
    let mut pad_diff = 0u8;
    let mut i = 2usize;
    while i < sep {
        pad_diff |= em[i] ^ 0xFF;
        i += 1;
    }
    let di_ok = ct_eq_slice(&em[sep + 1..sep + 1 + digest_info.len()], digest_info);
    let dg_ok = ct_eq_slice(&em[sep + 1 + digest_info.len()..k], digest);
    pad_diff == 0 && di_ok && dg_ok
}

/// Verifies an RFC 8017 `RSASSA-PKCS1-v1_5` signature with `SHA-256`.
pub fn rsa_pkcs1_v15_sha256_verify(
    pubkey: &RsaPublicKeyRef<'_>,
    msg: &[u8],
    sig: &[u8],
) -> bool {
    let d = sha256(msg);
    verify_pkcs1_v15_digest(pubkey, sig, &DIGEST_INFO_SHA256, &d)
}

/// Verifies an RFC 8017 `RSASSA-PKCS1-v1_5` signature with `SHA-384`.
pub fn rsa_pkcs1_v15_sha384_verify(
    pubkey: &RsaPublicKeyRef<'_>,
    msg: &[u8],
    sig: &[u8],
) -> bool {
    let d = sha384(msg);
    verify_pkcs1_v15_digest(pubkey, sig, &DIGEST_INFO_SHA384, &d)
}

fn mgf1_sha256(seed: &[u8], out: &mut [u8]) {
    let mut counter = 0u32;
    let mut pos = 0usize;
    while pos < out.len() {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(&counter.to_be_bytes());
        let blk = h.finalize();
        let take = (out.len() - pos).min(32);
        out[pos..pos + take].copy_from_slice(&blk[..take]);
        pos += take;
        counter = counter.wrapping_add(1);
    }
}

/// Verifies an RFC 8017 `RSASSA-PSS` signature using `SHA-256` and `MGF1-SHA256`.
pub fn rsa_pss_sha256_verify(
    pubkey: &RsaPublicKeyRef<'_>,
    msg: &[u8],
    sig: &[u8],
    salt_len: usize,
) -> bool {
    let k = pubkey.modulus_be.len();
    if sig.len() != k {
        return false;
    }
    let em_bits = match pubkey.modulus_bits().checked_sub(1) {
        Some(v) => v,
        None => return false,
    };
    let em_len = (em_bits + 7) / 8;
    if em_len < 32 + salt_len + 2 || em_len > k {
        return false;
    }
    let (em_raw, out_k) = match rsa_modexp_mont(sig, pubkey.exponent_be, pubkey.modulus_be) {
        Some(v) => v,
        None => return false,
    };
    if out_k != k {
        return false;
    }
    let pad = k - em_len;
    let mut lead = 0u8;
    let mut i = 0usize;
    while i < pad {
        lead |= em_raw[i];
        i += 1;
    }
    if lead != 0 {
        return false;
    }
    let em = &em_raw[pad..k];
    if em[em_len - 1] != 0xBC {
        return false;
    }
    let db_len = em_len - 32 - 1;
    let top_zero_bits = 8 * em_len - em_bits;
    let top_mask = if top_zero_bits == 0 { 0xFFu8 } else { 0xFFu8 >> top_zero_bits };
    if (em[0] & !top_mask) != 0 {
        return false;
    }
    let masked_db = &em[..db_len];
    let h = &em[db_len..db_len + 32];

    let mut db = [0u8; RSA_MAX_BYTES];
    mgf1_sha256(h, &mut db[..db_len]);
    let mut i = 0usize;
    while i < db_len {
        db[i] ^= masked_db[i];
        i += 1;
    }
    db[0] &= top_mask;

    let ps_len = db_len - salt_len - 1;
    let mut ps_diff = 0u8;
    let mut i = 0usize;
    while i < ps_len {
        ps_diff |= db[i];
        i += 1;
    }
    if ps_diff != 0 || db[ps_len] != 0x01 {
        return false;
    }

    let m_hash = sha256(msg);
    let mut h_ctx = Sha256::new();
    h_ctx.update(&[0u8; 8]);
    h_ctx.update(&m_hash);
    h_ctx.update(&db[ps_len + 1..db_len]);
    let h_prime = h_ctx.finalize();
    ct_eq_slice(&h_prime, h)
}

/// Verifies an Apple `.chunklist` (`CHUNKLIST_SIGNATURE_METHOD_REV1 = 1`)
/// 256-byte RSA-2048-PKCS1v1.5-SHA256 signature (`e = 65537`) over
/// `chunklist_bytes[..cl_sig_offset]`.
pub fn verify_apple_chunklist_rsa2048(
    chunklist_bytes: &[u8],
    modulus_256_be: &[u8; 256],
) -> bool {
    let hdr = match ChunklistHdrWire::decode_and_validate(chunklist_bytes) {
        Ok(h) => h,
        Err(_) => return false,
    };
    if hdr.cl_sig_method != CHUNKLIST_SIGNATURE_METHOD_REV1 {
        return false;
    }
    let sig_off = hdr.cl_sig_offset as usize;
    if sig_off + CHUNKLIST_REV1_SIG_LEN != chunklist_bytes.len() {
        return false;
    }
    let pk = match RsaPublicKeyRef::from_modulus_exponent(modulus_256_be, &RSA_E_65537) {
        Some(k) => k,
        None => return false,
    };
    rsa_pkcs1_v15_sha256_verify(
        &pk,
        &chunklist_bytes[..sig_off],
        &chunklist_bytes[sig_off..sig_off + CHUNKLIST_REV1_SIG_LEN],
    )
}
