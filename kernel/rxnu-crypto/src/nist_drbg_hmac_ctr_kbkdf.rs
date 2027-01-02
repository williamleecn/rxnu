#![forbid(unsafe_code)]

//! Pure Safe Zero-`alloc` (`#![no_std]`) NIST SP 800-90A Rev. 1
//! `HMAC_DRBG` (`SHA-256` / `SHA-512`) & `CTR_DRBG` (`AES-256`, `no_df` and
//! `Block_Cipher_df`), plus NIST SP 800-108 §5.1 Counter-Mode `KBKDF`
//! (`HMAC-SHA256`, `AES-128-CMAC`, `AES-256-CMAC`) for Apple `corecrypto`
//! FIPS POST parity (`fipspost_post_drbg_hmac`, `fipspost_post_drbg_ctr`,
//! `fipspost_post_kdf_ctr`, `fipspost_post_kdf_ctr_cmac`).

use crate::aes_xts::{aes_encrypt_block, expand_key};
use crate::{Sha256, Sha512};

/// Default SP 800-90A reseed interval limit for DRBG instances.
pub const DEFAULT_RESEED_LIMIT: u64 = 10_000;
/// `CTR_DRBG` (`AES-256`) seed length in bytes (`32B key + 16B V`).
pub const CTR_DRBG_AES256_SEEDLEN: usize = 48;

/// Errors returned by SP 800-90A DRBG operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrbgError {
    /// `reseed_counter > reseed_limit`; caller must call `reseed` before generating.
    ReseedRequired,
    /// Output request exceeded the supported per-call limit.
    OutputTooLarge,
}

// ============================================================================
// 1. Zero-Alloc Streaming HMAC Helpers (reusing crate::Sha256 / crate::Sha512)
// ============================================================================

fn hmac_sha256_slices(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let hk = Sha256::digest(key);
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
    for p in parts {
        inner.update(p);
    }
    let ih = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&ih);
    outer.finalize()
}

fn hmac_sha512_slices(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut k_pad = [0u8; 128];
    if key.len() > 128 {
        let hk = crate::sha512(key);
        k_pad[..64].copy_from_slice(&hk);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 128];
    let mut opad = [0x5cu8; 128];
    let mut i = 0usize;
    while i < 128 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
        i += 1;
    }
    let mut inner = Sha512::new();
    inner.update(&ipad);
    for p in parts {
        inner.update(p);
    }
    let ih = inner.finalize();
    let mut outer = Sha512::new();
    outer.update(&opad);
    outer.update(&ih);
    outer.finalize()
}

// ============================================================================
// 2. NIST SP 800-90A Rev. 1 §10.1.2 HMAC_DRBG (SHA-256 & SHA-512)
// ============================================================================

macro_rules! define_hmac_drbg {
    ($name:ident, $out_len:expr, $hmac_fn:ident, $doc:expr) => {
        #[doc = $doc]
        #[derive(Clone, Copy)]
        pub struct $name {
            key: [u8; $out_len],
            v: [u8; $out_len],
            reseed_counter: u64,
            reseed_limit: u64,
        }

        impl $name {
            fn update_state(&mut self, data: &[&[u8]]) {
                let any_non_empty = data.iter().any(|s| !s.is_empty());
                let mut parts: [&[u8]; 5] = [&[], &[], &[], &[], &[]];
                let v_prev = self.v;
                parts[0] = &v_prev;
                parts[1] = &[0x00];
                let mut idx = 2usize;
                for d in data {
                    if idx < 5 && !d.is_empty() {
                        parts[idx] = d;
                        idx += 1;
                    }
                }
                self.key = $hmac_fn(&self.key, &parts[..idx]);
                self.v = $hmac_fn(&self.key, &[&self.v]);
                if any_non_empty {
                    let v_mid = self.v;
                    parts[0] = &v_mid;
                    parts[1] = &[0x01];
                    self.key = $hmac_fn(&self.key, &parts[..idx]);
                    self.v = $hmac_fn(&self.key, &[&self.v]);
                }
            }

            /// Instantiates the DRBG per SP 800-90A §10.1.2.3.
            pub fn instantiate(entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Self {
                let mut st = Self {
                    key: [0x00u8; $out_len],
                    v: [0x01u8; $out_len],
                    reseed_counter: 1,
                    reseed_limit: DEFAULT_RESEED_LIMIT,
                };
                st.update_state(&[entropy, nonce, personalization]);
                st
            }

            /// Reseeds the DRBG per SP 800-90A §10.1.2.4.
            pub fn reseed(&mut self, entropy: &[u8], additional_input: &[u8]) {
                self.update_state(&[entropy, additional_input]);
                self.reseed_counter = 1;
            }

            /// Generates pseudorandom bytes into `out` per SP 800-90A §10.1.2.5.
            pub fn generate(&mut self, additional_input: &[u8], out: &mut [u8]) -> Result<(), DrbgError> {
                if self.reseed_counter > self.reseed_limit {
                    return Err(DrbgError::ReseedRequired);
                }
                if !additional_input.is_empty() {
                    self.update_state(&[additional_input]);
                }
                let mut written = 0usize;
                while written < out.len() {
                    self.v = $hmac_fn(&self.key, &[&self.v]);
                    let take = ($out_len).min(out.len() - written);
                    out[written..written + take].copy_from_slice(&self.v[..take]);
                    written += take;
                }
                self.update_state(&[additional_input]);
                self.reseed_counter = self.reseed_counter.saturating_add(1);
                Ok(())
            }

            #[inline]
            pub fn reseed_counter(&self) -> u64 {
                self.reseed_counter
            }

            #[inline]
            pub fn set_reseed_limit(&mut self, limit: u64) {
                self.reseed_limit = limit;
            }
        }
    };
}

define_hmac_drbg!(HmacDrbgSha256, 32, hmac_sha256_slices, "NIST SP 800-90A Rev. 1 `HMAC_DRBG` using `SHA-256`.");
define_hmac_drbg!(HmacDrbgSha512, 64, hmac_sha512_slices, "NIST SP 800-90A Rev. 1 `HMAC_DRBG` using `SHA-512`.");

// ============================================================================
// 3. NIST SP 800-90A Rev. 1 §10.2.1 CTR_DRBG (AES-256, no_df & Block_Cipher_df)
// ============================================================================

#[inline]
fn inc_be128(v: &mut [u8; 16]) {
    let mut i = 16usize;
    while i > 0 {
        i -= 1;
        let (next, overflow) = v[i].overflowing_add(1);
        v[i] = next;
        if !overflow {
            break;
        }
    }
}

#[inline]
fn aes256_enc_blk(key: &[u8; 32], block: &[u8; 16]) -> [u8; 16] {
    let rks = expand_key::<8, 14>(key);
    aes_encrypt_block(&rks, 14, block)
}

/// Fixed `AES-256` key used by SP 800-90A §10.3.2 `Block_Cipher_df`.
const DF_AES256_KEY: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

/// Streaming zero-alloc `BCC(key, iv || L || N || inputs || 0x80 || 0x00...)`.
fn bcc_df_aes256(iv_u32: u32, total_len: u32, inputs: &[&[u8]]) -> [u8; 16] {
    let rks = expand_key::<8, 14>(&DF_AES256_KEY);
    let mut chain = [0u8; 16];
    let mut blk = [0u8; 16];
    let mut pos = 0usize;

    let feed_byte = |b: u8, chain: &mut [u8; 16], blk: &mut [u8; 16], pos: &mut usize| {
        blk[*pos] = b;
        *pos += 1;
        if *pos == 16 {
            let mut x = [0u8; 16];
            let mut k = 0usize;
            while k < 16 {
                x[k] = chain[k] ^ blk[k];
                k += 1;
            }
            *chain = aes_encrypt_block(&rks, 14, &x);
            *pos = 0;
        }
    };

    for b in iv_u32.to_be_bytes() {
        feed_byte(b, &mut chain, &mut blk, &mut pos);
    }
    for _ in 0..12 {
        feed_byte(0x00, &mut chain, &mut blk, &mut pos);
    }
    for b in total_len.to_be_bytes() {
        feed_byte(b, &mut chain, &mut blk, &mut pos);
    }
    for b in (CTR_DRBG_AES256_SEEDLEN as u32).to_be_bytes() {
        feed_byte(b, &mut chain, &mut blk, &mut pos);
    }
    for slice in inputs {
        for &b in *slice {
            feed_byte(b, &mut chain, &mut blk, &mut pos);
        }
    }
    feed_byte(0x80, &mut chain, &mut blk, &mut pos);
    while pos != 0 {
        feed_byte(0x00, &mut chain, &mut blk, &mut pos);
    }
    chain
}

/// Computes NIST SP 800-90A §10.3.2 `Block_Cipher_df` for `AES-256` (`48` bytes output).
pub fn block_cipher_df_aes256(inputs: &[&[u8]]) -> [u8; CTR_DRBG_AES256_SEEDLEN] {
    let mut total_len = 0u32;
    for s in inputs {
        total_len = total_len.wrapping_add(s.len() as u32);
    }
    // 3 BCC blocks (48 bytes = 32B K + 16B X)
    let mut temp = [0u8; 48];
    temp[0..16].copy_from_slice(&bcc_df_aes256(0, total_len, inputs));
    temp[16..32].copy_from_slice(&bcc_df_aes256(1, total_len, inputs));
    temp[32..48].copy_from_slice(&bcc_df_aes256(2, total_len, inputs));

    let mut k = [0u8; 32];
    k.copy_from_slice(&temp[0..32]);
    let mut x = [0u8; 16];
    x.copy_from_slice(&temp[32..48]);

    let rks = expand_key::<8, 14>(&k);
    let mut out = [0u8; CTR_DRBG_AES256_SEEDLEN];
    x = aes_encrypt_block(&rks, 14, &x);
    out[0..16].copy_from_slice(&x);
    x = aes_encrypt_block(&rks, 14, &x);
    out[16..32].copy_from_slice(&x);
    x = aes_encrypt_block(&rks, 14, &x);
    out[32..48].copy_from_slice(&x);
    out
}

/// NIST SP 800-90A Rev. 1 §10.2.1 `CTR_DRBG` using `AES-256` (`seedlen = 48`).
#[derive(Clone, Copy)]
pub struct CtrDrbgAes256 {
    key: [u8; 32],
    v: [u8; 16],
    reseed_counter: u64,
    reseed_limit: u64,
}

impl CtrDrbgAes256 {
    fn update(&mut self, provided: &[u8; CTR_DRBG_AES256_SEEDLEN]) {
        let rks = expand_key::<8, 14>(&self.key);
        let mut temp = [0u8; CTR_DRBG_AES256_SEEDLEN];
        let mut off = 0usize;
        while off < CTR_DRBG_AES256_SEEDLEN {
            inc_be128(&mut self.v);
            let blk = aes_encrypt_block(&rks, 14, &self.v);
            temp[off..off + 16].copy_from_slice(&blk);
            off += 16;
        }
        let mut i = 0usize;
        while i < CTR_DRBG_AES256_SEEDLEN {
            temp[i] ^= provided[i];
            i += 1;
        }
        self.key.copy_from_slice(&temp[0..32]);
        self.v.copy_from_slice(&temp[32..48]);
    }

    /// Instantiates `CTR_DRBG` (`AES-256`) without a derivation function (`no_df`).
    pub fn instantiate_no_df(seed_material: &[u8; CTR_DRBG_AES256_SEEDLEN]) -> Self {
        let mut st = Self {
            key: [0u8; 32],
            v: [0u8; 16],
            reseed_counter: 1,
            reseed_limit: DEFAULT_RESEED_LIMIT,
        };
        st.update(seed_material);
        st
    }

    /// Reseeds `CTR_DRBG` (`AES-256`) without a derivation function (`no_df`).
    pub fn reseed_no_df(&mut self, seed_material: &[u8; CTR_DRBG_AES256_SEEDLEN]) {
        self.update(seed_material);
        self.reseed_counter = 1;
    }

    /// Generates bytes into `out` in `no_df` mode.
    pub fn generate_no_df(
        &mut self,
        additional: Option<&[u8; CTR_DRBG_AES256_SEEDLEN]>,
        out: &mut [u8],
    ) -> Result<(), DrbgError> {
        if self.reseed_counter > self.reseed_limit {
            return Err(DrbgError::ReseedRequired);
        }
        let add = match additional {
            Some(a) => {
                self.update(a);
                *a
            }
            None => [0u8; CTR_DRBG_AES256_SEEDLEN],
        };
        let mut written = 0usize;
        while written < out.len() {
            inc_be128(&mut self.v);
            let blk = aes256_enc_blk(&self.key, &self.v);
            let take = 16usize.min(out.len() - written);
            out[written..written + take].copy_from_slice(&blk[..take]);
            written += take;
        }
        self.update(&add);
        self.reseed_counter = self.reseed_counter.saturating_add(1);
        Ok(())
    }

    /// Instantiates `CTR_DRBG` (`AES-256`) using `Block_Cipher_df`.
    pub fn instantiate_with_df(entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Self {
        let seed = block_cipher_df_aes256(&[entropy, nonce, personalization]);
        Self::instantiate_no_df(&seed)
    }

    /// Reseeds `CTR_DRBG` (`AES-256`) using `Block_Cipher_df`.
    pub fn reseed_with_df(&mut self, entropy: &[u8], additional_input: &[u8]) {
        let seed = block_cipher_df_aes256(&[entropy, additional_input]);
        self.reseed_no_df(&seed);
    }

    /// Generates bytes into `out` using `Block_Cipher_df` for `additional_input`.
    pub fn generate_with_df(
        &mut self,
        additional_input: &[u8],
        out: &mut [u8],
    ) -> Result<(), DrbgError> {
        if !additional_input.is_empty() {
            let add = block_cipher_df_aes256(&[additional_input]);
            self.generate_no_df(Some(&add), out)
        } else {
            self.generate_no_df(None, out)
        }
    }

    #[inline]
    pub fn reseed_counter(&self) -> u64 {
        self.reseed_counter
    }

    #[inline]
    pub fn set_reseed_limit(&mut self, limit: u64) {
        self.reseed_limit = limit;
    }
}

// ============================================================================
// 4. NIST SP 800-108 §5.1 Counter-Mode KBKDF (HMAC-SHA256 & AES-128/256-CMAC)
// ============================================================================

#[inline]
fn cmac_left_shift_one(src: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    let mut i = 16usize;
    while i > 0 {
        i -= 1;
        out[i] = (src[i] << 1) | carry;
        carry = (src[i] >> 7) & 1;
    }
    out
}

/// Zero-alloc streaming RFC 4493 `AES-CMAC` over a slice of message fragments.
fn aes_cmac_slices(rks: &[[u8; 16]; 15], rounds: usize, parts: &[&[u8]]) -> [u8; 16] {
    let l = aes_encrypt_block(rks, rounds, &[0u8; 16]);
    let mut k1 = cmac_left_shift_one(&l);
    if (l[0] & 0x80) != 0 {
        k1[15] ^= 0x87;
    }
    let mut k2 = cmac_left_shift_one(&k1);
    if (k1[0] & 0x80) != 0 {
        k2[15] ^= 0x87;
    }

    let mut total = 0usize;
    for p in parts {
        total += p.len();
    }

    let mut state = [0u8; 16];
    let mut buf = [0u8; 16];
    let mut pos = 0usize;
    let mut processed = 0usize;

    for p in parts {
        for &b in *p {
            buf[pos] = b;
            pos += 1;
            processed += 1;
            if pos == 16 && processed < total {
                let mut x = [0u8; 16];
                let mut k = 0usize;
                while k < 16 {
                    x[k] = state[k] ^ buf[k];
                    k += 1;
                }
                state = aes_encrypt_block(rks, rounds, &x);
                pos = 0;
            }
        }
    }

    let mut last = [0u8; 16];
    if total > 0 && pos == 16 {
        let mut k = 0usize;
        while k < 16 {
            last[k] = buf[k] ^ k1[k];
            k += 1;
        }
    } else {
        last[..pos].copy_from_slice(&buf[..pos]);
        last[pos] = 0x80;
        let mut k = 0usize;
        while k < 16 {
            last[k] ^= k2[k];
            k += 1;
        }
    }
    let mut x = [0u8; 16];
    let mut k = 0usize;
    while k < 16 {
        x[k] = state[k] ^ last[k];
        k += 1;
    }
    aes_encrypt_block(rks, rounds, &x)
}

/// NIST SP 800-108 §5.1 `KBKDF` in counter mode using `HMAC-SHA256`:
/// `K(i) = HMAC-SHA256(KI, [i]_2 || Label || 0x00 || Context || [L]_2)`.
pub fn kbkdf_ctr_hmac_sha256(ki: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) {
    let l_bits = ((out.len() as u64).wrapping_mul(8) as u32).to_be_bytes();
    let mut counter = 1u32;
    let mut written = 0usize;
    while written < out.len() {
        let ctr_be = counter.to_be_bytes();
        let block = hmac_sha256_slices(ki, &[&ctr_be, label, &[0x00], context, &l_bits]);
        let take = 32usize.min(out.len() - written);
        out[written..written + take].copy_from_slice(&block[..take]);
        written += take;
        counter = counter.wrapping_add(1);
    }
}

/// NIST SP 800-108 §5.1 `KBKDF` in counter mode using `AES-128-CMAC`.
pub fn kbkdf_ctr_cmac_aes128(ki: &[u8; 16], label: &[u8], context: &[u8], out: &mut [u8]) {
    let rks = expand_key::<4, 10>(ki);
    let l_bits = ((out.len() as u64).wrapping_mul(8) as u32).to_be_bytes();
    let mut counter = 1u32;
    let mut written = 0usize;
    while written < out.len() {
        let ctr_be = counter.to_be_bytes();
        let block = aes_cmac_slices(&rks, 10, &[&ctr_be, label, &[0x00], context, &l_bits]);
        let take = 16usize.min(out.len() - written);
        out[written..written + take].copy_from_slice(&block[..take]);
        written += take;
        counter = counter.wrapping_add(1);
    }
}

/// NIST SP 800-108 §5.1 `KBKDF` in counter mode using `AES-256-CMAC`.
pub fn kbkdf_ctr_cmac_aes256(ki: &[u8; 32], label: &[u8], context: &[u8], out: &mut [u8]) {
    let rks = expand_key::<8, 14>(ki);
    let l_bits = ((out.len() as u64).wrapping_mul(8) as u32).to_be_bytes();
    let mut counter = 1u32;
    let mut written = 0usize;
    while written < out.len() {
        let ctr_be = counter.to_be_bytes();
        let block = aes_cmac_slices(&rks, 14, &[&ctr_be, label, &[0x00], context, &l_bits]);
        let take = 16usize.min(out.len() - written);
        out[written..written + take].copy_from_slice(&block[..take]);
        written += take;
        counter = counter.wrapping_add(1);
    }
}
