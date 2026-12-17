#![forbid(unsafe_code)]

//! Stage M40 (`v7.0.0` GA) & Wave 14 (`M249`) — 100% `#![forbid(unsafe_code)]` Mach-O `LC_CODE_SIGNATURE`
//! (`0x1D`) `CS_SuperBlob` (`0xFADE0CC0`) Parser, `CS_CodeDirectory` (`0xFADE0C02`) SHA-256 Demand-Paged
//! Code-Page Hash Verifier with Unified Page-Cache Sharing (`GLOBAL_FILE_PAGE_CACHE` / `dylib_cache`),
//! `CDHash` Calculator, and Embedded XML (`0xFADE7171`) / DER (`0xFADE7172`) Entitlements Extractor!

mod verified_csops;

pub use self::verified_csops::*;
pub use crate::codesign_consts::*;
use crate::dylib_cache::read_source_reusing_caches;
use crate::errno::{BsdResult, Errno};
use crate::mach_fat::{query_x86_64_slice_range, select_x86_64_fat_slice, unwrap_fat_macho_source};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_crypto::Sha256;
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
use rxnu_mach::vm::FilePageSource;

const MH_MAGIC_64: u32 = 0xFEED_FACF;
const MAX_SUPERBLOB_BYTES: usize = 2 * 1024 * 1024;
/// Parsed `MachOCodeSignature` cache capacity covering 9 GUI apps + WebKit + system frameworks.
pub const MAX_CACHED_CODE_SIGNATURES: usize = 16_384;
/// Verified `(cache_id, CDHash)` page-bitmap capacity (`32,768` images) so verified pages across
/// 9 GUI apps + WebKit + system daemons never evict and re-hash `Sha256` under TCG.
pub const MAX_VERIFIED_CS_PAGE_ENTRIES: usize = 32_768;
pub(super) const CS_VERIFIED_CACHE_ID_TAG: u64 = 0x4353_5645_5249_4659;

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

#[allow(clippy::type_complexity)]
static GLOBAL_CS_SIG_CACHE: IrqSpinLock<BTreeMap<(u64, bool), Option<Arc<MachOCodeSignature>>>> =
    IrqSpinLock::new(BTreeMap::new());
static GLOBAL_VERIFIED_CS_PAGES: IrqRwLock<BTreeMap<(u64, [u8; CS_CDHASH_LEN]), Vec<u64>>> =
    IrqRwLock::new(BTreeMap::new());
static GLOBAL_FAT_SLICE_PARENTS: IrqRwLock<BTreeMap<u64, (u64, u64, u64)>> =
    IrqRwLock::new(BTreeMap::new());

fn record_fat_slice_parent(slice_cid: u64, raw_cid: u64, slice_off: u64, raw_flen: u64) {
    if slice_cid == 0 || raw_cid == 0 || slice_cid == raw_cid {
        return;
    }
    if GLOBAL_FAT_SLICE_PARENTS.read().contains_key(&slice_cid) {
        return;
    }
    let mut g = GLOBAL_FAT_SLICE_PARENTS.write();
    if g.len() >= MAX_VERIFIED_CS_PAGE_ENTRIES && !g.contains_key(&slice_cid) {
        if let Some(&first_k) = g.keys().next() {
            g.remove(&first_k);
        }
    }
    g.insert(slice_cid, (raw_cid, slice_off, raw_flen));
}

#[inline]
fn lookup_fat_slice_parent(slice_cid: u64) -> Option<(u64, u64, u64)> {
    (slice_cid != 0).then(|| GLOBAL_FAT_SLICE_PARENTS.read().get(&slice_cid).copied()).flatten()
}

/// Unwraps Universal Fat (`0xCAFEBABE`/`0xCAFEBABF`) sources while probing Page 0 through
/// `GLOBAL_FILE_PAGE_CACHE` / `GLOBAL_DYLIB_PREAD_CACHE` first so thin Mach-Os avoid uncached reads!
fn unwrap_fat_source_reusing_caches(
    raw_source: &Arc<dyn FilePageSource>,
) -> BsdResult<Arc<dyn FilePageSource>> {
    let total = raw_source.file_len();
    let probe_len = (total as usize).min(1032);
    if probe_len < 8 {
        return Ok(Arc::clone(raw_source));
    }
    let mut probe = [0u8; 1032];
    let n = read_source_reusing_caches(raw_source, None, 0, &mut probe[..probe_len])
        .map_err(Errno::from_kern_return)?;
    if select_x86_64_fat_slice(&probe[..n], total)?.is_none() {
        return Ok(Arc::clone(raw_source));
    }
    unwrap_fat_macho_source(Arc::clone(raw_source))
}

pub(super) fn is_cs_page_already_verified(cid: u64, cdhash: &[u8; CS_CDHASH_LEN], page_idx: usize) -> bool {
    if cid == 0 {
        return false;
    }
    let (word, bit) = (page_idx / 64, 1u64 << (page_idx % 64));
    GLOBAL_VERIFIED_CS_PAGES
        .read()
        .get(&(cid, *cdhash))
        .and_then(|v| v.get(word))
        .is_some_and(|&w| (w & bit) != 0)
}

pub(super) fn mark_cs_page_verified(cid: u64, cdhash: &[u8; CS_CDHASH_LEN], page_idx: usize) {
    if cid == 0 {
        return;
    }
    let (word, bit) = (page_idx / 64, 1u64 << (page_idx % 64));
    let mut g = GLOBAL_VERIFIED_CS_PAGES.write();
    if g.len() >= MAX_VERIFIED_CS_PAGE_ENTRIES && !g.contains_key(&(cid, *cdhash)) {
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

/// Returns `true` ONLY when every single `CS_CodeDirectory` SHA-256 code slot covering
/// `0..sig.code_limit` for `(cid, sig.cdhash)` has already passed cryptographic SHA-256 validation.
pub(super) fn are_all_cs_pages_verified(cid: u64, sig: &MachOCodeSignature) -> bool {
    if cid == 0 || sig.page_size == 0 || sig.code_limit == 0 || sig.page_sha256_hashes.is_empty() {
        return false;
    }
    let limit_slots = sig.code_limit.div_ceil(sig.page_size as u64) as usize;
    if limit_slots == 0 || sig.page_sha256_hashes.len() < limit_slots {
        return false;
    }
    let (full_words, rem_bits) = (limit_slots / 64, limit_slots % 64);
    let needed_words = full_words + usize::from(rem_bits > 0);
    let g = GLOBAL_VERIFIED_CS_PAGES.read();
    let Some(vec_bits) = g.get(&(cid, sig.cdhash)) else { return false };
    if vec_bits.len() < needed_words || !vec_bits[..full_words].iter().all(|&w| w == u64::MAX) {
        return false;
    }
    rem_bits == 0 || {
        let mask = (1u64 << rem_bits) - 1;
        (vec_bits[full_words] & mask) == mask
    }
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
                if (12..=MAX_SUPERBLOB_BYTES).contains(&datasize) {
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

        let (mut best_cd, mut best_is_sha256, mut has_cms_sig) = (None, false, false);
        let (mut xml_ent, mut der_ent) = (None, None);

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
            } else if slot_type == CSSLOT_ENTITLEMENTS && sub_magic == CSMAGIC_EMBEDDED_ENTITLEMENTS {
                xml_ent = Some(sub_slice.to_vec());
            } else if slot_type == CSSLOT_DER_ENTITLEMENTS && sub_magic == CSMAGIC_EMBEDDED_DER_ENTITLEMENTS {
                der_ent = Some(sub_slice.to_vec());
            } else if slot_type == CSSLOT_SIGNATURESLOT && sub_magic == CSMAGIC_BLOBWRAPPER {
                has_cms_sig = sub_len > 8;
            }
        }

        let cd_slice = best_cd.ok_or(Errno::Ebadexec)?;
        Self::parse_from_parts(&blob[..total_len], cd_slice, xml_ent, der_ent, has_cms_sig, is_apple_platform)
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
        let (hash_size, hash_type, page_shift) = (cd[36] as usize, cd[37], cd[39] as u32);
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
            let cl64 = ((be_u32(cd, 56).unwrap_or(0) as u64) << 32) | (be_u32(cd, 60).unwrap_or(0) as u64);
            if cl64 != 0 { cl64 } else { code_limit32 }
        } else {
            code_limit32
        };

        let cd_digest = Sha256::digest(cd);
        let mut cdhash = [0u8; CS_CDHASH_LEN];
        cdhash.copy_from_slice(&cd_digest[..CS_CDHASH_LEN]);

        let mut page_sha256_hashes = Vec::new();
        if !is_cs_crypto_verify_disabled() && hash_type == CS_HASHTYPE_SHA256 && hash_size == CS_SHA256_DIGEST_LEN {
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

        let mut status_flags = CS_VALID
            | CS_SIGNED
            | (cd_flags & (CS_ADHOC | CS_HARD | CS_KILL | CS_RESTRICT | CS_RUNTIME | CS_LINKER_SIGNED));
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
            if let Ok(sl) = unwrap_fat_source_reusing_caches(raw_source) {
                let sl_cid = sl.cache_id();
                if !is_cs_page_already_verified(sl_cid, &parsed_cs.cdhash, 0) {
                    let want = (parsed_cs.code_limit as usize).min(parsed_cs.page_size);
                    if want > 0 {
                        let mut p0 = vec![0u8; want];
                        let parent = lookup_fat_slice_parent(sl_cid);
                        if read_source_reusing_caches(&sl, parent, 0, &mut p0).is_ok()
                            && !parsed_cs.verify_code_page_bytes(0, &p0)
                        {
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
        let slice_src = unwrap_fat_source_reusing_caches(raw_source).ok()?;
        let slice_cid = slice_src.cache_id();
        let parent = if raw_cid != 0 && slice_cid != 0 && slice_cid != raw_cid {
            query_x86_64_slice_range(raw_source).ok().flatten().map(|sl| {
                let raw_flen = raw_source.file_len();
                record_fat_slice_parent(slice_cid, raw_cid, sl.offset, raw_flen);
                (raw_cid, sl.offset, raw_flen)
            })
        } else {
            None
        };
        let flen = slice_src.file_len() as usize;
        if flen < 32 {
            return None;
        }
        let p0_cap = flen.min(4096);
        let mut hdr = vec![0u8; p0_cap];
        let mut n = read_source_reusing_caches(&slice_src, parent, 0, &mut hdr).ok()?;
        if n >= 24 && le_u32(&hdr, 0) == Some(MH_MAGIC_64) {
            let needed = 32usize.saturating_add(le_u32(&hdr, 20).unwrap_or(0) as usize).min(flen).min(16384);
            if needed > n {
                hdr.resize(needed, 0);
                if let Ok(extra) = read_source_reusing_caches(&slice_src, parent, n as u64, &mut hdr[n..needed]) {
                    n += extra;
                }
            }
        }
        let parsed_opt = (|| -> Option<Arc<Self>> {
            let (sig_off, sig_len) = Self::find_lc_code_signature(&hdr[..n])?;
            if sig_off.saturating_add(sig_len as u64) > slice_src.file_len() {
                return None;
            }
            let mut blob = vec![0u8; sig_len];
            let got = read_source_reusing_caches(&slice_src, parent, sig_off, &mut blob).ok()?;
            (got == sig_len)
                .then(|| Self::parse_superblob(&blob, is_apple_platform).ok().map(Arc::new))
                .flatten()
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
        let Some(expected) = self.page_sha256_hashes.get(page_idx) else { return true };
        let page_start = (page_idx as u64).saturating_mul(self.page_size as u64);
        if page_start >= self.code_limit {
            return true;
        }
        let valid_len = ((self.code_limit - page_start) as usize).min(page_bytes.len());
        &Sha256::digest(&page_bytes[..valid_len]) == expected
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
        let slice_src = unwrap_fat_source_reusing_caches(raw_source)?;
        let slice_cid = slice_src.cache_id();
        let parent = lookup_fat_slice_parent(slice_cid);
        let mut buf = vec![0u8; self.page_size];
        let mut verified = 0usize;
        for idx in 0..self.page_sha256_hashes.len() {
            let off = (idx * self.page_size) as u64;
            if off >= self.code_limit {
                break;
            }
            if !is_cs_page_already_verified(slice_cid, &self.cdhash, idx) {
                let want = ((self.code_limit - off) as usize).min(self.page_size);
                let got = read_source_reusing_caches(&slice_src, parent, off, &mut buf[..want])
                    .map_err(Errno::from_kern_return)?;
                if got != want || !self.verify_code_page_bytes(idx, &buf[..want]) {
                    return Err(Errno::Ebadexec);
                }
                mark_cs_page_verified(slice_cid, &self.cdhash, idx);
            }
            verified += 1;
        }
        Ok(verified)
    }

    /// Alias for `verify_all_source_pages`: verifies all `0..nCodeSlots` SHA-256 code pages and records
    /// them in `GLOBAL_VERIFIED_CS_PAGES` so `VerifiedCodePageSource::cache_id()` unifies with `base_id`.
    #[inline]
    pub fn verify_all_code_pages(&self, raw_source: &Arc<dyn FilePageSource>) -> BsdResult<usize> {
        self.verify_all_source_pages(raw_source)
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
        let outer_fat_parent = lookup_fat_slice_parent(slice_source.cache_id());
        Arc::new(VerifiedCodePageSource {
            inner: slice_source,
            sig: Arc::new(sig.clone()),
            outer_fat_parent,
        })
    }
}
