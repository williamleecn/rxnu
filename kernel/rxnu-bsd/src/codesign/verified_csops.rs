#![forbid(unsafe_code)]

//! Demand-paged `VerifiedCodePageSource`, `MachOCodeSignature` page-hash verifiers,
//! synthetic `CS_SuperBlob` builders, and Darwin 25 `#169/#170 csops` (`CS_OPS_CLEAR_LV`,
//! `CS_OPS_VALIDATION_CATEGORY`).

use super::{
    are_all_cs_pages_verified, is_cs_crypto_verify_disabled, is_cs_page_already_verified,
    lookup_fat_slice_parent, mark_cs_page_verified, unwrap_fat_source_reusing_caches,
    MachOCodeSignature, CS_VERIFIED_CACHE_ID_TAG,
};
use crate::codesign_consts::*;
use crate::dylib_cache::read_source_reusing_caches;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use rxnu_crypto::Sha256;
use rxnu_mach::vm::FilePageSource;
use rxnu_mach::KernReturn;

/// Demand-paged `FilePageSource` wrapper enforcing per-page `CS_CodeDirectory` SHA-256 verification on `#PF`
/// while reusing already-cached `GLOBAL_FILE_PAGE_CACHE` / `GLOBAL_DYLIB_PREAD_CACHE` pages to eliminate
/// redundant HFS+ `decmpfs` decompression and unifying physical-frame `cache_id` once all slots are verified!
pub struct VerifiedCodePageSource {
    pub(super) inner: Arc<dyn FilePageSource>,
    pub(super) sig: Arc<MachOCodeSignature>,
    pub(super) outer_fat_parent: Option<(u64, u64, u64)>,
}

impl FilePageSource for VerifiedCodePageSource {
    fn cache_id(&self) -> u64 {
        let base_id = self.inner.cache_id();
        if base_id == 0 {
            return 0;
        }
        let verified_cid = base_id ^ CS_VERIFIED_CACHE_ID_TAG;
        if are_all_cs_pages_verified(base_id, &self.sig)
            && (rxnu_mach::vm::is_global_page_cached(base_id, 0).0
                || !rxnu_mach::vm::is_global_page_cached(verified_cid, 0).0)
        {
            base_id
        } else {
            verified_cid
        }
    }

    fn file_len(&self) -> u64 { self.inner.file_len() }

    fn is_immutable_backing(&self) -> bool { self.inner.is_immutable_backing() }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        let got = read_source_reusing_caches(&self.inner, self.outer_fat_parent, file_offset, dst)?;
        let ps = self.sig.page_size;
        if is_cs_crypto_verify_disabled() || ps == 0 || got == 0 || file_offset >= self.sig.code_limit {
            return Ok(got);
        }
        let read_end = file_offset + (got as u64);
        let mut p_idx = if (file_offset % (ps as u64)) == 0 {
            (file_offset as usize) / ps
        } else {
            file_offset.div_ceil(ps as u64) as usize
        };
        let inner_cid = self.inner.cache_id();
        while p_idx < self.sig.page_sha256_hashes.len() {
            let p_start = (p_idx * ps) as u64;
            if p_start >= self.sig.code_limit || p_start >= read_end {
                break;
            }
            let valid_len = ((self.sig.code_limit - p_start) as usize).min(ps);
            if p_start + (valid_len as u64) > read_end {
                break;
            }
            if !is_cs_page_already_verified(inner_cid, &self.sig.cdhash, p_idx) {
                let rel = (p_start - file_offset) as usize;
                if !self.sig.verify_code_page_bytes(p_idx, &dst[rel..rel + valid_len]) {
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

impl MachOCodeSignature {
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
        &Sha256::digest(&page_bytes[..valid_len]) == expected
    }

    /// Verifies all `0..nCodeSlots` SHA-256 page hashes of `raw_source` up to `code_limit`!
    pub fn verify_all_source_pages(
        &self,
        raw_source: &Arc<dyn FilePageSource>,
    ) -> BsdResult<usize> {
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
        code_bytes, identity, page_shift, cd_flags, 0,
        (code_bytes.len() as u64).min(4096), xml_entitlements, der_entitlements,
    )
}

#[allow(clippy::too_many_arguments)]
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
    let n_slots = code_bytes.len().div_ceil(page_sz);
    let ident_bytes = identity.as_bytes();
    let ident_off = 88usize; // Exact v0x20400 (`supportsExecSeg`) CodeDirectory header length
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

/// Evaluates BSD `#169 csops` & `#170 csops_audittoken` (`xnu/bsd/kern/kern_cs.c`).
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
        caller.vfs.get_pid_code_sig(raw_pid as u32).ok_or(Errno::Esrch)?
    };

    let write_user = |bytes: &[u8]| -> BsdResult<()> {
        if user_addr == 0 {
            return Err(Errno::Efault);
        }
        caller.task.vm.lock().write_user_bytes(user_addr, bytes).map_err(Errno::from_kern_return)
    };

    let is_self_or_root = raw_pid == 0
        || (raw_pid as u32) == caller.pid
        || caller.euid.load(core::sync::atomic::Ordering::Acquire) == 0;

    let copy_cs_blob = |blob: &[u8]| -> BsdResult<i64> {
        if user_addr == 0 {
            return Err(if user_size >= blob.len() { Errno::Efault } else { Errno::Erange });
        }
        if user_size < blob.len() {
            let hdr_take = user_size.min(8).min(blob.len());
            if hdr_take > 0 {
                write_user(&blob[..hdr_take])?;
            }
            return Err(Errno::Erange);
        }
        write_user(blob)?;
        Ok(0)
    };

    match ops {
        CS_OPS_STATUS => {
            if user_size < 4 {
                return Err(Errno::Erange);
            }
            let st = target_sig.lock().status_flags;
            write_user(&st.to_le_bytes())?;
            Ok(0)
        }
        CS_OPS_MARKINVALID => { if !is_self_or_root { return Err(Errno::Eperm); } target_sig.lock().status_flags &= !CS_VALID; Ok(0) }
        CS_OPS_MARKHARD => { if !is_self_or_root { return Err(Errno::Eperm); } target_sig.lock().status_flags |= CS_HARD; Ok(0) }
        CS_OPS_MARKKILL => { if !is_self_or_root { return Err(Errno::Eperm); } target_sig.lock().status_flags |= CS_KILL; Ok(0) }
        CS_OPS_MARKRESTRICT => { if !is_self_or_root { return Err(Errno::Eperm); } target_sig.lock().status_flags |= CS_RESTRICT; Ok(0) }
        CS_OPS_SET_STATUS => {
            if !is_self_or_root { return Err(Errno::Eperm); }
            if user_addr != 0 && user_size >= 4 {
                let raw = caller.task.vm.lock().read_user_bytes(user_addr, 4).map_err(Errno::from_kern_return)?;
                let add = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                target_sig.lock().status_flags |= add
                    & (CS_HARD
                        | CS_EXEC_SET_HARD
                        | CS_KILL
                        | CS_EXEC_SET_KILL
                        | CS_RESTRICT
                        | CS_ENFORCEMENT
                        | CS_EXEC_SET_ENFORCEMENT
                        | CS_REQUIRE_LV);
            }
            Ok(0)
        }
        CS_OPS_CDHASH => {
            if user_size < CS_CDHASH_LEN {
                return Err(Errno::Erange);
            }
            let cdh = target_sig.lock().cdhash;
            write_user(&cdh)?;
            Ok(0)
        }
        CS_OPS_IDENTITY | CS_OPS_TEAMID => {
            let s = {
                let g = target_sig.read();
                if ops == CS_OPS_TEAMID { g.team_id.clone() } else { g.identity.clone() }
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
        CS_OPS_ENTITLEMENTS_BLOB => match target_sig.lock().xml_entitlements_blob.clone() {
            Some(b) => copy_cs_blob(&b),
            None => Err(Errno::Einval),
        },
        CS_OPS_DER_ENTITLEMENTS_BLOB => match target_sig.lock().der_entitlements_blob.as_ref().map(Arc::clone) {
            Some(b) => copy_cs_blob(&b),
            None => Err(Errno::Einval),
        },
        CS_OPS_BLOB => {
            let b = Arc::clone(&target_sig.lock().raw_superblob);
            if b.is_empty() { Err(Errno::Einval) } else { copy_cs_blob(&b) }
        }
        CS_OPS_PIDOFFSET => {
            if user_size < 8 { return Err(Errno::Erange); }
            write_user(&0u64.to_le_bytes())?;
            Ok(0)
        }
        CS_OPS_CLEARINSTALLER => {
            if !is_self_or_root {
                return Err(Errno::Eperm);
            }
            target_sig.lock().status_flags &=
                !(CS_INSTALLER | CS_DATAVAULT_CONTROLLER | CS_EXEC_INHERIT_SIP);
            Ok(0)
        }
        CS_OPS_CLEARPLATFORM => { if !is_self_or_root { return Err(Errno::Eperm); } target_sig.lock().status_flags &= !CS_PLATFORM_BINARY; Ok(0) }
        CS_OPS_CLEAR_LV => { if !is_self_or_root { return Err(Errno::Eperm); } target_sig.lock().status_flags &= !CS_REQUIRE_LV; Ok(0) }
        CS_OPS_VALIDATION_CATEGORY => {
            if user_size < 4 { return Err(Errno::Erange); }
            let st = target_sig.lock().status_flags;
            let cat: u32 = if (st & CS_PLATFORM_BINARY) != 0 {
                CS_VALIDATION_CATEGORY_PLATFORM
            } else if (st & CS_DEV_CODE) != 0 {
                CS_VALIDATION_CATEGORY_DEVELOPMENT
            } else if (st & CS_ADHOC) != 0 {
                CS_VALIDATION_CATEGORY_NONE
            } else {
                CS_VALIDATION_CATEGORY_DEVELOPER_ID
            };
            write_user(&cat.to_le_bytes())?;
            Ok(0)
        }
        CS_OPS_CDHASH_WITH_INFO => {
            if user_size < CS_CDHASH_LEN + 4 { return Err(Errno::Erange); }
            let mut out = [0u8; CS_CDHASH_LEN + 4];
            out[..CS_CDHASH_LEN].copy_from_slice(&target_sig.lock().cdhash);
            out[CS_CDHASH_LEN..].copy_from_slice(&(CS_HASHTYPE_SHA256 as u32).to_le_bytes());
            write_user(&out)?;
            Ok(0)
        }
        _ => Err(Errno::Einval),
    }
}
