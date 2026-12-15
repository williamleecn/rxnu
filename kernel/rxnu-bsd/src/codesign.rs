//! Stage M40 (`v7.0.0` GA) — 100% `#![forbid(unsafe_code)]` Mach-O `LC_CODE_SIGNATURE` (`0x1D`)
//! `CS_SuperBlob` (`0xFADE0CC0`) Parser, `CS_CodeDirectory` (`0xFADE0C02`) SHA-256 Demand-Paged
//! Code-Page Hash Verifier, `CDHash` Calculator, and Embedded XML (`0xFADE7171`) / DER (`0xFADE7172`)
//! Entitlements Extractor backing BSD `#169 csops` & `#170 csops_audittoken`!

pub use crate::codesign_consts::*;
use crate::errno::{BsdResult, Errno};
use crate::mach_fat::unwrap_fat_macho_source;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_crypto::Sha256;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::FilePageSource;
use rxnu_mach::KernReturn;

const MH_MAGIC_64: u32 = 0xFEED_FACF;
const MAX_SUPERBLOB_BYTES: usize = 2 * 1024 * 1024;
const MAX_CACHED_CODE_SIGNATURES: usize = 4_096;

static CS_CRYPTO_VERIFY_DISABLED: AtomicBool = AtomicBool::new(cfg!(feature = "no-cs-verify"));

/// Enables or disables cryptographic SHA-256 code-signature verification at runtime while preserving
/// lightweight `LC_CODE_SIGNATURE` metadata (`identity`, `team_id`, XML/DER entitlements) for `csops`.
pub fn set_cs_crypto_verify_disabled(disabled: bool) {
    let prev = CS_CRYPTO_VERIFY_DISABLED.swap(disabled, Ordering::SeqCst);
    if prev != disabled {
        GLOBAL_CS_SIG_CACHE.lock().clear();
    }
}

/// Returns `true` when cryptographic code-signature page/CDHash verification is bypassed.
#[inline]
pub fn is_cs_crypto_verify_disabled() -> bool {
    CS_CRYPTO_VERIFY_DISABLED.load(Ordering::Relaxed)
}

fn fast_noncrypto_cdhash(cd: &[u8]) -> [u8; CS_CDHASH_LEN] {
    let mut h1 = 0xcbf2_9ce4_8422_2325u64;
    let mut h2 = 0x8422_2325_cbf2_9ce4u64 ^ (cd.len() as u64);
    let sample = cd.len().min(256);
    for &b in &cd[..sample] {
        h1 = (h1 ^ (b as u64)).wrapping_mul(0x0000_0100_0000_01b3);
        h2 = h2.rotate_left(7) ^ (b as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
    let mut out = [0u8; CS_CDHASH_LEN];
    out[0..8].copy_from_slice(&h1.to_le_bytes());
    out[8..16].copy_from_slice(&h2.to_le_bytes());
    out[16..20].copy_from_slice(&((h1 ^ h2) as u32).to_le_bytes());
    if out == [0u8; CS_CDHASH_LEN] {
        out[0] = 1;
    }
    out
}

#[allow(clippy::type_complexity)]
static GLOBAL_CS_SIG_CACHE: IrqSpinLock<BTreeMap<(u64, bool), Option<Arc<MachOCodeSignature>>>> =
    IrqSpinLock::new(BTreeMap::new());
static GLOBAL_VERIFIED_CS_PAGES: IrqSpinLock<BTreeMap<(u64, [u8; CS_CDHASH_LEN]), Vec<u64>>> =
    IrqSpinLock::new(BTreeMap::new());

fn is_cs_page_already_verified(cid: u64, cdhash: &[u8; CS_CDHASH_LEN], page_idx: usize) -> bool {
    if cid == 0 {
        return false;
    }
    let word = page_idx / 64;
    let bit = 1u64 << (page_idx % 64);
    GLOBAL_VERIFIED_CS_PAGES
        .lock()
        .get(&(cid, *cdhash))
        .and_then(|v| v.get(word))
        .is_some_and(|&w| (w & bit) != 0)
}

fn mark_cs_page_verified(cid: u64, cdhash: &[u8; CS_CDHASH_LEN], page_idx: usize) {
    if cid == 0 {
        return;
    }
    let word = page_idx / 64;
    let bit = 1u64 << (page_idx % 64);
    let mut g = GLOBAL_VERIFIED_CS_PAGES.lock();
    if g.len() >= MAX_CACHED_CODE_SIGNATURES && !g.contains_key(&(cid, *cdhash)) {
        if let Some(first_k) = g.keys().next().cloned() {
            g.remove(&first_k);
        }
    }
    let vec_bits = g.entry((cid, *cdhash)).or_default();
    if vec_bits.len() <= word {
        vec_bits.resize(word + 1, 0);
    }
    vec_bits[word] |= bit;
}

#[inline]
fn be_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

#[inline]
fn le_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

/// Verified Mach-O Code Signature metadata attached to a `BsdProcess` on `execve` / `posix_spawn`.
#[derive(Debug, Clone)]
pub struct MachOCodeSignature {
    pub status_flags: u32,
    pub cd_version: u32,
    pub cd_flags: u32,
    pub identity: String,
    pub team_id: String,
    pub cdhash: [u8; CS_CDHASH_LEN],
    pub code_limit: u64,
    pub page_size: usize,
    pub page_sha256_hashes: Vec<[u8; CS_SHA256_DIGEST_LEN]>,
    pub xml_entitlements_blob: Option<Vec<u8>>,
    pub der_entitlements_blob: Option<Vec<u8>>,
    pub raw_superblob: Vec<u8>,
}

impl Default for MachOCodeSignature {
    fn default() -> Self {
        Self {
            status_flags: CS_VALID | CS_PLATFORM_BINARY | CS_SIGNED,
            cd_version: 0x0002_0400,
            cd_flags: CS_ADHOC,
            identity: String::from("org.rxnu.unsigned"),
            team_id: String::new(),
            cdhash: [0u8; CS_CDHASH_LEN],
            code_limit: 0,
            page_size: 4096,
            page_sha256_hashes: Vec::new(),
            xml_entitlements_blob: None,
            der_entitlements_blob: None,
            raw_superblob: Vec::new(),
        }
    }
}

impl MachOCodeSignature {
    /// Locates `(sig_offset_in_slice, sig_size)` from a 64-bit Mach-O header's `LC_CODE_SIGNATURE` (`0x1D`).
    pub fn find_lc_code_signature(macho_header_prefix: &[u8]) -> Option<(u64, usize)> {
        if macho_header_prefix.len() < 32 || le_u32(macho_header_prefix, 0)? != MH_MAGIC_64 {
            return None;
        }
        let ncmds = le_u32(macho_header_prefix, 16)? as usize;
        let sizeofcmds = le_u32(macho_header_prefix, 20)? as usize;
        let end = 32usize.saturating_add(sizeofcmds).min(macho_header_prefix.len());
        let mut off = 32usize;
        for _ in 0..ncmds {
            if off + 8 > end {
                break;
            }
            let cmd = le_u32(macho_header_prefix, off)?;
            let cmdsize = le_u32(macho_header_prefix, off + 4)? as usize;
            if cmdsize < 8 || off + cmdsize > end {
                break;
            }
            if cmd == LC_CODE_SIGNATURE && cmdsize >= 16 {
                let dataoff = le_u32(macho_header_prefix, off + 8)? as u64;
                let datasize = le_u32(macho_header_prefix, off + 12)? as usize;
                if datasize >= 12 && datasize <= MAX_SUPERBLOB_BYTES {
                    return Some((dataoff, datasize));
                }
            }
            off += cmdsize;
        }
        None
    }

    /// Parses an Apple `CS_SuperBlob` (`0xFADE0CC0`) or standalone `CS_CodeDirectory` (`0xFADE0C02`).
    pub fn parse_superblob(blob: &[u8], is_apple_platform: bool) -> BsdResult<Self> {
        if blob.len() < 12 {
            return Err(Errno::Ebadexec);
        }
        let magic = be_u32(blob, 0).ok_or(Errno::Ebadexec)?;
        if magic == CSMAGIC_CODEDIRECTORY {
            return Self::parse_from_parts(blob, blob, None, None, false, is_apple_platform);
        }
        if magic != CSMAGIC_EMBEDDED_SIGNATURE {
            return Err(Errno::Ebadexec);
        }
        let total_len = (be_u32(blob, 4).ok_or(Errno::Ebadexec)? as usize).min(blob.len());
        let count = be_u32(blob, 8).ok_or(Errno::Ebadexec)? as usize;
        if total_len < 12 || 12usize.saturating_add(count.saturating_mul(8)) > total_len {
            return Err(Errno::Ebadexec);
        }

        let mut best_cd: Option<&[u8]> = None;
        let mut best_is_sha256 = false;
        let mut xml_ent: Option<Vec<u8>> = None;
        let mut der_ent: Option<Vec<u8>> = None;
        let mut has_cms_sig = false;

        for i in 0..count {
            let idx_off = 12 + i * 8;
            let slot_type = be_u32(blob, idx_off).ok_or(Errno::Ebadexec)?;
            let sub_off = be_u32(blob, idx_off + 4).ok_or(Errno::Ebadexec)? as usize;
            if sub_off + 8 > total_len {
                continue;
            }
            let sub_magic = be_u32(blob, sub_off).ok_or(Errno::Ebadexec)?;
            let sub_len = be_u32(blob, sub_off + 4).ok_or(Errno::Ebadexec)? as usize;
            if sub_len < 8 || sub_off.saturating_add(sub_len) > total_len {
                continue;
            }
            let sub_slice = &blob[sub_off..sub_off + sub_len];

            if (slot_type == CSSLOT_CODEDIRECTORY
                || (CSSLOT_ALTERNATE_CODEDIRECTORIES..CSSLOT_ALTERNATE_CODEDIRECTORIES + 8)
                    .contains(&slot_type))
                && sub_magic == CSMAGIC_CODEDIRECTORY
                && sub_slice.len() >= 44
            {
                let hash_type = sub_slice[37];
                if best_cd.is_none() || (hash_type == CS_HASHTYPE_SHA256 && !best_is_sha256) {
                    best_cd = Some(sub_slice);
                    best_is_sha256 = hash_type == CS_HASHTYPE_SHA256;
                }
            } else if slot_type == CSSLOT_ENTITLEMENTS
                && sub_magic == CSMAGIC_EMBEDDED_ENTITLEMENTS
            {
                xml_ent = Some(sub_slice.to_vec());
            } else if slot_type == CSSLOT_DER_ENTITLEMENTS
                && sub_magic == CSMAGIC_EMBEDDED_DER_ENTITLEMENTS
            {
                der_ent = Some(sub_slice.to_vec());
            } else if slot_type == CSSLOT_SIGNATURESLOT && sub_magic == CSMAGIC_BLOBWRAPPER {
                has_cms_sig = sub_len > 8;
            }
        }

        let cd_slice = best_cd.ok_or(Errno::Ebadexec)?;
        Self::parse_from_parts(
            &blob[..total_len],
            cd_slice,
            xml_ent,
            der_ent,
            has_cms_sig,
            is_apple_platform,
        )
    }

    fn parse_from_parts(
        superblob: &[u8],
        cd: &[u8],
        xml_ent: Option<Vec<u8>>,
        der_ent: Option<Vec<u8>>,
        has_cms_sig: bool,
        is_apple_platform: bool,
    ) -> BsdResult<Self> {
        if cd.len() < 44 || be_u32(cd, 0) != Some(CSMAGIC_CODEDIRECTORY) {
            return Err(Errno::Ebadexec);
        }
        let cd_version = be_u32(cd, 8).ok_or(Errno::Ebadexec)?;
        let cd_flags = be_u32(cd, 12).ok_or(Errno::Ebadexec)?;
        let hash_offset = be_u32(cd, 16).ok_or(Errno::Ebadexec)? as usize;
        let ident_offset = be_u32(cd, 20).ok_or(Errno::Ebadexec)? as usize;
        let n_code_slots = be_u32(cd, 28).ok_or(Errno::Ebadexec)? as usize;
        let code_limit32 = be_u32(cd, 32).ok_or(Errno::Ebadexec)? as u64;
        let hash_size = cd[36] as usize;
        let hash_type = cd[37];
        let page_shift = cd[39] as u32;
        let page_size = if page_shift == 0 {
            usize::MAX
        } else if page_shift <= 20 {
            1usize << page_shift
        } else {
            return Err(Errno::Ebadexec);
        };

        let identity = if ident_offset < cd.len() {
            let tail = &cd[ident_offset..];
            let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            String::from_utf8_lossy(&tail[..end]).into_owned()
        } else {
            String::new()
        };

        let team_id = if cd_version >= 0x0002_0200 && cd.len() >= 52 {
            let team_off = be_u32(cd, 48).unwrap_or(0) as usize;
            if team_off > 0 && team_off < cd.len() {
                let tail = &cd[team_off..];
                let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
                String::from_utf8_lossy(&tail[..end]).into_owned()
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        let code_limit = if cd_version >= 0x0002_0300 && cd.len() >= 64 {
            let cl64_hi = be_u32(cd, 56).unwrap_or(0) as u64;
            let cl64_lo = be_u32(cd, 60).unwrap_or(0) as u64;
            let cl64 = (cl64_hi << 32) | cl64_lo;
            if cl64 != 0 { cl64 } else { code_limit32 }
        } else {
            code_limit32
        };

        let bypass_crypto = is_cs_crypto_verify_disabled();
        // Compute 20-byte `CDHash` = `SHA256(CodeDirectory)[0..20]` (or fast non-crypto digest when bypassed)
        let cdhash = if bypass_crypto {
            fast_noncrypto_cdhash(cd)
        } else {
            let cd_digest = Sha256::digest(cd);
            let mut h = [0u8; CS_CDHASH_LEN];
            h.copy_from_slice(&cd_digest[..CS_CDHASH_LEN]);
            h
        };

        let mut page_sha256_hashes = Vec::new();
        if !bypass_crypto && hash_type == CS_HASHTYPE_SHA256 && hash_size == CS_SHA256_DIGEST_LEN {
            let total_hash_bytes = n_code_slots.saturating_mul(CS_SHA256_DIGEST_LEN);
            if hash_offset.saturating_add(total_hash_bytes) <= cd.len() {
                page_sha256_hashes.reserve(n_code_slots);
                for slot in 0..n_code_slots {
                    let s = hash_offset + slot * CS_SHA256_DIGEST_LEN;
                    let mut h = [0u8; CS_SHA256_DIGEST_LEN];
                    h.copy_from_slice(&cd[s..s + CS_SHA256_DIGEST_LEN]);
                    page_sha256_hashes.push(h);
                }
            }
        }

        let mut status_flags = CS_VALID | CS_SIGNED | (cd_flags & (CS_ADHOC | CS_HARD | CS_KILL | CS_RESTRICT | CS_RUNTIME | CS_LINKER_SIGNED));
        if is_apple_platform || identity.starts_with("com.apple.") || !has_cms_sig {
            status_flags |= CS_PLATFORM_BINARY;
        }

        Ok(Self {
            status_flags,
            cd_version,
            cd_flags,
            identity,
            team_id,
            cdhash,
            code_limit,
            page_size,
            page_sha256_hashes,
            xml_entitlements_blob: xml_ent,
            der_entitlements_blob: der_ent,
            raw_superblob: superblob.to_vec(),
        })
    }

    /// Extracts `LC_CODE_SIGNATURE` (if present) and verifies Page 0 SHA-256 against `CS_CodeDirectory`!
    pub fn verify_page0_and_extract(
        raw_source: &Arc<dyn FilePageSource>,
        is_apple_platform: bool,
    ) -> BsdResult<Self> {
        let Some(parsed_cs) = Self::extract_from_source(raw_source, is_apple_platform) else {
            return Ok(Self::default());
        };
        if !is_cs_crypto_verify_disabled()
            && !parsed_cs.page_sha256_hashes.is_empty()
            && parsed_cs.page_size <= 16384
        {
            if let Ok(sl) = unwrap_fat_macho_source(Arc::clone(raw_source)) {
                let sl_cid = sl.cache_id();
                if !is_cs_page_already_verified(sl_cid, &parsed_cs.cdhash, 0) {
                    let want = (parsed_cs.code_limit as usize).min(parsed_cs.page_size);
                    if want > 0 {
                        let mut p0 = vec![0u8; want];
                        if sl.read_at(0, &mut p0).is_ok() && !parsed_cs.verify_code_page_bytes(0, &p0) {
                            return Err(Errno::Ebadexec);
                        }
                        mark_cs_page_verified(sl_cid, &parsed_cs.cdhash, 0);
                    }
                }
            }
        }
        crate::amfi::record_trusted_cdhash(parsed_cs.cdhash);
        Ok(parsed_cs)
    }

    /// Extracts and parses `LC_CODE_SIGNATURE` from a `FilePageSource` (cached by `cache_id`!).
    pub fn extract_from_source(
        raw_source: &Arc<dyn FilePageSource>,
        is_apple_platform: bool,
    ) -> Option<Self> {
        let raw_cid = raw_source.cache_id();
        if raw_cid != 0 {
            if let Some(hit) = GLOBAL_CS_SIG_CACHE.lock().get(&(raw_cid, is_apple_platform)).cloned() {
                return hit.map(|a| (*a).clone());
            }
        }
        let slice_src = unwrap_fat_macho_source(Arc::clone(raw_source)).ok()?;
        let hdr_cap = (slice_src.file_len() as usize).min(16384);
        if hdr_cap < 32 {
            return None;
        }
        let mut hdr = vec![0u8; hdr_cap];
        let n = slice_src.read_at(0, &mut hdr).ok()?;
        let parsed_opt = (|| -> Option<Arc<Self>> {
            let (sig_off, sig_len) = Self::find_lc_code_signature(&hdr[..n])?;
            if sig_off.saturating_add(sig_len as u64) > slice_src.file_len() {
                return None;
            }
            let mut blob = vec![0u8; sig_len];
            let got = slice_src.read_at(sig_off, &mut blob).ok()?;
            if got != sig_len {
                return None;
            }
            Self::parse_superblob(&blob, is_apple_platform).ok().map(Arc::new)
        })();
        if raw_cid != 0 {
            let mut g = GLOBAL_CS_SIG_CACHE.lock();
            if g.len() >= MAX_CACHED_CODE_SIGNATURES && !g.contains_key(&(raw_cid, is_apple_platform)) {
                if let Some(&first_k) = g.keys().next() {
                    g.remove(&first_k);
                }
            }
            g.insert((raw_cid, is_apple_platform), parsed_opt.clone());
        }
        parsed_opt.map(|a| (*a).clone())
    }

    /// Verifies a single demand-paged code page (`page_idx`) against its `CS_CodeDirectory` SHA-256 slot!
    pub fn verify_code_page_bytes(&self, page_idx: usize, page_bytes: &[u8]) -> bool {
        if is_cs_crypto_verify_disabled() {
            return true;
        }
        let Some(expected) = self.page_sha256_hashes.get(page_idx) else {
            return true;
        };
        let page_start = (page_idx as u64).saturating_mul(self.page_size as u64);
        if page_start >= self.code_limit {
            return true;
        }
        let valid_len = ((self.code_limit - page_start) as usize).min(page_bytes.len());
        let actual = Sha256::digest(&page_bytes[..valid_len]);
        &actual == expected
    }

    /// Verifies all `0..nCodeSlots` SHA-256 page hashes of `raw_source` up to `code_limit`!
    pub fn verify_all_source_pages(&self, raw_source: &Arc<dyn FilePageSource>) -> BsdResult<usize> {
        if is_cs_crypto_verify_disabled()
            || self.page_sha256_hashes.is_empty()
            || self.page_size == 0
            || self.page_size > 65536
        {
            return Ok(0);
        }
        let slice_src = unwrap_fat_macho_source(Arc::clone(raw_source))?;
        let mut buf = vec![0u8; self.page_size];
        let mut verified = 0usize;
        for idx in 0..self.page_sha256_hashes.len() {
            let off = (idx * self.page_size) as u64;
            if off >= self.code_limit {
                break;
            }
            let want = ((self.code_limit - off) as usize).min(self.page_size);
            let got = slice_src
                .read_at(off, &mut buf[..want])
                .map_err(Errno::from_kern_return)?;
            if got != want || !self.verify_code_page_bytes(idx, &buf[..want]) {
                return Err(Errno::Ebadexec);
            }
            verified += 1;
        }
        Ok(verified)
    }
    /// Wraps an unwrapped architecture-slice `FilePageSource` with demand-paged `#PF` SHA-256 verification
    /// (`ubc_cs_page_validate`) whenever `CS_CodeDirectory` carries SHA-256 code-slot hashes!
    pub fn wrap_verified_source(
        slice_source: Arc<dyn FilePageSource>,
        sig: &Self,
    ) -> Arc<dyn FilePageSource> {
        if is_cs_crypto_verify_disabled()
            || sig.page_sha256_hashes.is_empty()
            || sig.page_size == 0
            || sig.page_size > 16384
        {
            return slice_source;
        }
        Arc::new(VerifiedCodePageSource {
            inner: slice_source,
            sig: Arc::new(sig.clone()),
        })
    }
}

/// Demand-paged `FilePageSource` wrapper enforcing per-page `CS_CodeDirectory` SHA-256 verification on `#PF`!
pub struct VerifiedCodePageSource {
    inner: Arc<dyn FilePageSource>,
    sig: Arc<MachOCodeSignature>,
}

impl FilePageSource for VerifiedCodePageSource {
    fn cache_id(&self) -> u64 {
        self.inner.cache_id() ^ 0x4353_5645_5249_4659
    }

    fn file_len(&self) -> u64 {
        self.inner.file_len()
    }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        let got = self.inner.read_at(file_offset, dst)?;
        let ps = self.sig.page_size;
        if ps == 0 || got == 0 || file_offset >= self.sig.code_limit {
            return Ok(got);
        }
        let read_end = file_offset + (got as u64);
        let first_page = file_offset.div_ceil(ps as u64) as usize;
        let mut p_idx = if (file_offset % (ps as u64)) == 0 {
            (file_offset as usize) / ps
        } else {
            first_page
        };
        while p_idx < self.sig.page_sha256_hashes.len() {
            let p_start = (p_idx * ps) as u64;
            if p_start >= self.sig.code_limit || p_start >= read_end {
                break;
            }
            let valid_len = ((self.sig.code_limit - p_start) as usize).min(ps);
            let p_end = p_start + (valid_len as u64);
            if p_end > read_end {
                break;
            }
            let inner_cid = self.inner.cache_id();
            if !is_cs_page_already_verified(inner_cid, &self.sig.cdhash, p_idx) {
                let rel = (p_start - file_offset) as usize;
                if !self
                    .sig
                    .verify_code_page_bytes(p_idx, &dst[rel..rel + valid_len])
                {
                    dst.fill(0);
                    return Err(KernReturn::ProtectionFailure);
                }
                mark_cs_page_verified(inner_cid, &self.sig.cdhash, p_idx);
            }
            p_idx += 1;
        }
        Ok(got)
    }
}

/// Helper for tests & synthetic Mach-O signing: builds an authentic big-endian `CS_SuperBlob`
/// containing a SHA-256 `CS_CodeDirectory` (`slot 0`), optional XML entitlements (`slot 5`),
/// and optional DER entitlements (`slot 7`).
pub fn build_macho_cs_superblob(
    code_bytes: &[u8],
    identity: &str,
    page_shift: u8,
    cd_flags: u32,
    xml_entitlements: Option<&[u8]>,
    der_entitlements: Option<&[u8]>,
) -> Vec<u8> {
    build_macho_cs_superblob_execseg(
        code_bytes,
        identity,
        page_shift,
        cd_flags,
        0,
        (code_bytes.len() as u64).min(4096),
        xml_entitlements,
        der_entitlements,
    )
}

pub fn build_macho_cs_superblob_execseg(
    code_bytes: &[u8],
    identity: &str,
    page_shift: u8,
    cd_flags: u32,
    exec_seg_base: u64,
    exec_seg_limit: u64,
    xml_entitlements: Option<&[u8]>,
    der_entitlements: Option<&[u8]>,
) -> Vec<u8> {
    let page_sz = 1usize << (page_shift as usize);
    let n_slots = (code_bytes.len() + page_sz - 1) / page_sz;
    let ident_bytes = identity.as_bytes();
    let cd_hdr_len = 88usize; // Exact v0x20400 (`supportsExecSeg`) CodeDirectory header length
    let ident_off = cd_hdr_len;
    let hash_off = (ident_off + ident_bytes.len() + 1 + 3) & !3usize;
    let cd_total = hash_off + n_slots * CS_SHA256_DIGEST_LEN;

    let mut cd = vec![0u8; cd_total];
    cd[0..4].copy_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
    cd[4..8].copy_from_slice(&(cd_total as u32).to_be_bytes());
    cd[8..12].copy_from_slice(&0x0002_0400u32.to_be_bytes());
    cd[12..16].copy_from_slice(&cd_flags.to_be_bytes());
    cd[16..20].copy_from_slice(&(hash_off as u32).to_be_bytes());
    cd[20..24].copy_from_slice(&(ident_off as u32).to_be_bytes());
    cd[24..28].copy_from_slice(&0u32.to_be_bytes()); // nSpecialSlots
    cd[28..32].copy_from_slice(&(n_slots as u32).to_be_bytes());
    cd[32..36].copy_from_slice(&(code_bytes.len() as u32).to_be_bytes());
    cd[36] = CS_SHA256_DIGEST_LEN as u8;
    cd[37] = CS_HASHTYPE_SHA256;
    cd[39] = page_shift;
    cd[64..72].copy_from_slice(&exec_seg_base.to_be_bytes());
    cd[72..80].copy_from_slice(&exec_seg_limit.to_be_bytes());
    cd[80..88].copy_from_slice(&1u64.to_be_bytes()); // CS_EXECSEG_MAIN_BINARY
    cd[ident_off..ident_off + ident_bytes.len()].copy_from_slice(ident_bytes);

    for slot in 0..n_slots {
        let s = slot * page_sz;
        let e = (s + page_sz).min(code_bytes.len());
        let digest = Sha256::digest(&code_bytes[s..e]);
        let dst = hash_off + slot * CS_SHA256_DIGEST_LEN;
        cd[dst..dst + CS_SHA256_DIGEST_LEN].copy_from_slice(&digest);
    }

    let mut blobs: Vec<(u32, Vec<u8>)> = vec![(CSSLOT_CODEDIRECTORY, cd)];
    if let Some(xml) = xml_entitlements {
        let mut eb = Vec::with_capacity(8 + xml.len());
        eb.extend_from_slice(&CSMAGIC_EMBEDDED_ENTITLEMENTS.to_be_bytes());
        eb.extend_from_slice(&((8 + xml.len()) as u32).to_be_bytes());
        eb.extend_from_slice(xml);
        blobs.push((CSSLOT_ENTITLEMENTS, eb));
    }
    if let Some(der) = der_entitlements {
        let mut db = Vec::with_capacity(8 + der.len());
        db.extend_from_slice(&CSMAGIC_EMBEDDED_DER_ENTITLEMENTS.to_be_bytes());
        db.extend_from_slice(&((8 + der.len()) as u32).to_be_bytes());
        db.extend_from_slice(der);
        blobs.push((CSSLOT_DER_ENTITLEMENTS, db));
    }

    let idx_end = 12 + blobs.len() * 8;
    let total_len: usize = idx_end + blobs.iter().map(|(_, b)| b.len()).sum::<usize>();
    let mut sb = Vec::with_capacity(total_len);
    sb.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
    sb.extend_from_slice(&(total_len as u32).to_be_bytes());
    sb.extend_from_slice(&(blobs.len() as u32).to_be_bytes());
    let mut cur_off = idx_end;
    for (slot_ty, b) in &blobs {
        sb.extend_from_slice(&slot_ty.to_be_bytes());
        sb.extend_from_slice(&(cur_off as u32).to_be_bytes());
        cur_off += b.len();
    }
    for (_, b) in blobs {
        sb.extend_from_slice(&b);
    }
    sb
}

use crate::proc::BsdProcess;

/// Evaluates BSD `#169 csops` & `#170 csops_audittoken` (`xnu/bsd/kern/kern_cs.c`)!
pub fn evaluate_csops_syscall(
    caller: &BsdProcess,
    raw_pid: i32,
    ops: u32,
    user_addr: u64,
    user_size: usize,
) -> BsdResult<i64> {
    let target_sig = if raw_pid <= 0 || (raw_pid as u32) == caller.pid {
        Arc::clone(&caller.code_sig)
    } else {
        caller
            .vfs
            .get_pid_code_sig(raw_pid as u32)
            .ok_or(Errno::Esrch)?
    };

    let copy_cs_blob = |blob: &[u8]| -> BsdResult<i64> {
        if user_addr == 0 {
            return Err(Errno::Erange);
        }
        if user_size < blob.len() {
            let hdr_take = user_size.min(8).min(blob.len());
            if hdr_take > 0 {
                caller
                    .task
                    .vm
                    .lock()
                    .write_user_bytes(user_addr, &blob[..hdr_take])
                    .map_err(Errno::from_kern_return)?;
            }
            return Err(Errno::Erange);
        }
        caller
            .task
            .vm
            .lock()
            .write_user_bytes(user_addr, blob)
            .map_err(Errno::from_kern_return)?;
        Ok(0)
    };

    match ops {
        CS_OPS_STATUS => {
            if user_size < 4 {
                return Err(Errno::Erange);
            }
            let st = target_sig.lock().status_flags;
            if user_addr != 0 {
                caller
                    .task
                    .vm
                    .lock()
                    .write_user_bytes(user_addr, &st.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            Ok(0)
        }
        CS_OPS_MARKINVALID => {
            target_sig.lock().status_flags &= !CS_VALID;
            Ok(0)
        }
        CS_OPS_MARKHARD => {
            target_sig.lock().status_flags |= CS_HARD;
            Ok(0)
        }
        CS_OPS_MARKKILL => {
            target_sig.lock().status_flags |= CS_KILL;
            Ok(0)
        }
        CS_OPS_MARKRESTRICT => {
            target_sig.lock().status_flags |= CS_RESTRICT;
            Ok(0)
        }
        CS_OPS_SET_STATUS => {
            if user_addr != 0 && user_size >= 4 {
                let raw = caller
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(user_addr, 4)
                    .map_err(Errno::from_kern_return)?;
                let add = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                target_sig.lock().status_flags |= add & (CS_HARD | CS_KILL | CS_RESTRICT | CS_ENFORCEMENT);
            }
            Ok(0)
        }
        CS_OPS_CDHASH => {
            if user_size < CS_CDHASH_LEN {
                return Err(Errno::Erange);
            }
            let cdh = target_sig.lock().cdhash;
            if user_addr != 0 {
                caller
                    .task
                    .vm
                    .lock()
                    .write_user_bytes(user_addr, &cdh)
                    .map_err(Errno::from_kern_return)?;
            }
            Ok(0)
        }
        CS_OPS_IDENTITY | CS_OPS_TEAMID => {
            let s = {
                let g = target_sig.lock();
                if ops == CS_OPS_TEAMID {
                    g.team_id.clone()
                } else {
                    g.identity.clone()
                }
            };
            if ops == CS_OPS_TEAMID && s.trim().is_empty() {
                return Err(Errno::Enoent);
            }
            let mut blob = Vec::with_capacity(8 + s.len() + 1);
            blob.extend_from_slice(&CSMAGIC_BLOBWRAPPER.to_be_bytes());
            blob.extend_from_slice(&((8 + s.len() + 1) as u32).to_be_bytes());
            blob.extend_from_slice(s.as_bytes());
            blob.push(0);
            copy_cs_blob(&blob)
        }
        CS_OPS_ENTITLEMENTS_BLOB => {
            let opt = target_sig.lock().xml_entitlements_blob.clone();
            match opt {
                Some(b) => copy_cs_blob(&b),
                None => Err(Errno::Einval),
            }
        }
        CS_OPS_DER_ENTITLEMENTS_BLOB => {
            let opt = target_sig.lock().der_entitlements_blob.clone();
            match opt {
                Some(b) => copy_cs_blob(&b),
                None => Err(Errno::Einval),
            }
        }
        CS_OPS_BLOB => {
            let b = target_sig.lock().raw_superblob.clone();
            if b.is_empty() {
                return Err(Errno::Einval);
            }
            copy_cs_blob(&b)
        }
        CS_OPS_PIDOFFSET => {
            if user_addr != 0 && user_size >= 8 {
                caller
                    .task
                    .vm
                    .lock()
                    .write_user_bytes(user_addr, &0u64.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            Ok(0)
        }
        CS_OPS_CLEAR_LV => Ok(0),
        CS_OPS_VALIDATION_CATEGORY => {
            if user_addr != 0 && user_size >= 4 {
                caller
                    .task
                    .vm
                    .lock()
                    .write_user_bytes(user_addr, &1u32.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            Ok(0)
        }
        _ => Ok(0),
    }
}
