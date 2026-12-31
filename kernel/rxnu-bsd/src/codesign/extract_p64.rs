#![forbid(unsafe_code)]

//! Cached `FilePageSource` `LC_CODE_SIGNATURE` extraction and Page-0 SHA-256 demand verification
//! for `MachOCodeSignature`.

use alloc::sync::Arc;
use alloc::vec;
use rxnu_mach::vm::FilePageSource;

use super::{
    is_cs_crypto_verify_disabled, is_cs_page_already_verified, le_u32, lookup_fat_slice_parent,
    mark_cs_page_verified, record_fat_slice_parent, unwrap_fat_source_reusing_caches,
    MachOCodeSignature, GLOBAL_CS_SIG_CACHE, MAX_CACHED_CODE_SIGNATURES, MH_MAGIC_64,
};
use crate::dylib_cache::read_source_reusing_caches;
use crate::errno::{BsdResult, Errno};
use crate::mach_fat::query_x86_64_slice_range;

impl MachOCodeSignature {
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
            // macOS 26 system binaries (e.g. ControlCenter: 168 cmds, sizeofcmds=18264) routinely
            // exceed 16 KiB of load commands with LC_CODE_SIGNATURE at the very end; allow up to
            // 128 KiB so entitlements are never truncated.
            let needed = 32usize
                .saturating_add(le_u32(&hdr, 20).unwrap_or(0) as usize)
                .min(flen)
                .min(128 * 1024);
            if needed > n {
                hdr.resize(needed, 0);
                while n < needed {
                    match read_source_reusing_caches(&slice_src, parent, n as u64, &mut hdr[n..needed]) {
                        Ok(0) | Err(_) => break,
                        Ok(extra) => n += extra,
                    }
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
}
