//! Stage M51 (`v9.1.0`) & Wave 13 (`M244`) — System-Wide Pre-Warmed Shared Dylib, Cryptex/Apps
//! `FilePageSource`, `VfsStatInfo`, & Negative `ENOENT` Accelerator:
//! 1. Canonical immutable HFS+ `VfsEntry::StreamingApfsFile` source cache (`GLOBAL_HFS_SOURCE_CACHE`)
//!    covering `/System/Library`, `/usr/lib`, `/System/Cryptexes`, `/System/Applications`, `/Applications`,
//!    and `/Library/Apple` with zero-allocation `&str` read-lock lookups!
//! 2. `O(1)` immutable HFS+ `VfsStatInfo` metadata cache (`GLOBAL_HFS_STAT_CACHE`, capped at `4,096`)
//!    and negative `ENOENT` / resolved-miss caches (`GLOBAL_HFS_NEGATIVE_CACHE`, `GLOBAL_HFS_RESOLVE_MISS_CACHE`).
//! 3. `4 KiB` slice-cached `StreamingApfsFile` `pread`/`read` fast-path (`GLOBAL_DYLIB_PREAD_CACHE`)
//!    and boot-time core Darwin 24 dylib pre-warmer (`prewarm_core_system_dylibs`).

use crate::dylib_cache_consts::*;
use crate::mach_fat::{fat_slice_cache_hits, query_x86_64_slice_range, unwrap_fat_macho_source};
use crate::vfs::{RamFs, VfsEntry, VfsStatInfo};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::vm::{
    eager_mmap_prefault_stats, global_page_cache_stats, warm_file_page_cache_range, FilePageSource,
};
use rxnu_mach::KernReturn;

static GLOBAL_HFS_SOURCE_CACHE: IrqRwLock<BTreeMap<usize, BTreeMap<String, VfsEntry>>> =
    IrqRwLock::new(BTreeMap::new());
static GLOBAL_HFS_STAT_CACHE: IrqRwLock<BTreeMap<usize, BTreeMap<String, VfsStatInfo>>> =
    IrqRwLock::new(BTreeMap::new());
static GLOBAL_HFS_NEGATIVE_CACHE: IrqRwLock<BTreeMap<usize, BTreeSet<String>>> =
    IrqRwLock::new(BTreeMap::new());
static GLOBAL_HFS_RESOLVE_MISS_CACHE: IrqRwLock<BTreeMap<(usize, bool), BTreeMap<String, String>>> =
    IrqRwLock::new(BTreeMap::new());
static GLOBAL_DYLIB_PREAD_CACHE: IrqRwLock<BTreeMap<(u64, u64), Arc<Vec<u8>>>> =
    IrqRwLock::new(BTreeMap::new());

static PREWARMED_DYLIBS_COUNT: AtomicU64 = AtomicU64::new(0);
static HFS_SOURCE_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static HFS_STAT_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static HFS_NEGATIVE_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static DYLIB_PREAD_PAGE_HITS: AtomicU64 = AtomicU64::new(0);
static DYLIB_PREAD_PAGE_MISSES: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn is_cacheable_immutable_hfs_path(norm_path: &str) -> bool {
    norm_path.starts_with("/usr/lib/")
        || norm_path.starts_with("/System/Library/")
        || norm_path.starts_with("/System/Cryptexes/")
        || norm_path.starts_with("/System/Applications/")
        || norm_path.starts_with("/Applications/")
        || norm_path.starts_with("/Library/Apple/")
        || norm_path.starts_with("/bin/")
        || norm_path.starts_with("/sbin/")
        || norm_path.starts_with("/usr/bin/")
        || norm_path.starts_with("/usr/sbin/")
        || norm_path.starts_with("/usr/libexec/")
        || norm_path.starts_with("/System/Installation/")
        || norm_path.starts_with("/usr/local/")
}

pub fn lookup_cached_hfs_entry(hfs_vol_key: usize, norm_path: &str) -> Option<VfsEntry> {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(norm_path) {
        return None;
    }
    let hit = GLOBAL_HFS_SOURCE_CACHE
        .read()
        .get(&hfs_vol_key)
        .and_then(|m| m.get(norm_path))
        .cloned();
    if hit.is_some() {
        HFS_SOURCE_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
    }
    hit
}

pub fn insert_cached_hfs_entry(hfs_vol_key: usize, norm_path: &str, entry: &VfsEntry) {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(norm_path) {
        return;
    }
    if !matches!(
        entry,
        VfsEntry::StreamingApfsFile { .. } | VfsEntry::Symlink { .. }
    ) {
        return;
    }
    let mut g = GLOBAL_HFS_SOURCE_CACHE.write();
    if g.get(&hfs_vol_key)
        .map_or(false, |m| m.contains_key(norm_path))
    {
        return;
    }
    let total: usize = g.values().map(|m| m.len()).sum();
    if total >= MAX_CACHED_HFS_SOURCES {
        if let Some(sub) = g.values_mut().find(|m| !m.is_empty()) {
            if let Some(first_k) = sub.keys().next().cloned() {
                sub.remove(first_k.as_str());
            }
        }
    }
    g.entry(hfs_vol_key)
        .or_default()
        .insert(String::from(norm_path), entry.clone());
}

pub fn lookup_cached_hfs_stat(hfs_vol_key: usize, norm_path: &str) -> Option<VfsStatInfo> {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(norm_path) {
        return None;
    }
    let hit = GLOBAL_HFS_STAT_CACHE
        .read()
        .get(&hfs_vol_key)
        .and_then(|m| m.get(norm_path))
        .copied();
    if hit.is_some() {
        HFS_STAT_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
    }
    hit
}

pub fn insert_cached_hfs_stat(hfs_vol_key: usize, norm_path: &str, stat: VfsStatInfo) {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(norm_path) {
        return;
    }
    let mut g = GLOBAL_HFS_STAT_CACHE.write();
    if g.get(&hfs_vol_key)
        .map_or(false, |m| m.contains_key(norm_path))
    {
        return;
    }
    let total: usize = g.values().map(|m| m.len()).sum();
    if total >= MAX_CACHED_HFS_STATS {
        if let Some(sub) = g.values_mut().find(|m| !m.is_empty()) {
            if let Some(first_k) = sub.keys().next().cloned() {
                sub.remove(first_k.as_str());
            }
        }
    }
    g.entry(hfs_vol_key)
        .or_default()
        .insert(String::from(norm_path), stat);
}

pub fn is_cached_hfs_negative_path(hfs_vol_key: usize, norm_path: &str) -> bool {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(norm_path) {
        return false;
    }
    let hit = GLOBAL_HFS_NEGATIVE_CACHE
        .read()
        .get(&hfs_vol_key)
        .map_or(false, |s| s.contains(norm_path));
    if hit {
        HFS_NEGATIVE_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
    }
    hit
}

pub fn insert_cached_hfs_negative_path(hfs_vol_key: usize, norm_path: &str) {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(norm_path) {
        return;
    }
    let mut g = GLOBAL_HFS_NEGATIVE_CACHE.write();
    if g.get(&hfs_vol_key).map_or(false, |s| s.contains(norm_path)) {
        return;
    }
    let total: usize = g.values().map(|s| s.len()).sum();
    if total >= MAX_CACHED_HFS_NEGATIVE_PATHS {
        if let Some(sub) = g.values_mut().find(|s| !s.is_empty()) {
            if let Some(first_k) = sub.iter().next().cloned() {
                sub.remove(first_k.as_str());
            }
        }
    }
    g.entry(hfs_vol_key)
        .or_default()
        .insert(String::from(norm_path));
}

pub fn lookup_cached_hfs_resolved_miss(
    hfs_vol_key: usize,
    follow_leaf: bool,
    path: &str,
) -> Option<String> {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(path) {
        return None;
    }
    let hit = GLOBAL_HFS_RESOLVE_MISS_CACHE
        .read()
        .get(&(hfs_vol_key, follow_leaf))
        .and_then(|m| m.get(path))
        .cloned();
    if hit.is_some() {
        HFS_NEGATIVE_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
    }
    hit
}

pub fn insert_cached_hfs_resolved_miss(
    hfs_vol_key: usize,
    follow_leaf: bool,
    path: &str,
    resolved_norm: &str,
) {
    if hfs_vol_key == 0
        || !is_cacheable_immutable_hfs_path(path)
        || !is_cacheable_immutable_hfs_path(resolved_norm)
    {
        return;
    }
    let mut g = GLOBAL_HFS_RESOLVE_MISS_CACHE.write();
    if g.get(&(hfs_vol_key, follow_leaf))
        .map_or(false, |m| m.contains_key(path))
    {
        return;
    }
    let total: usize = g.values().map(|m| m.len()).sum();
    if total >= MAX_CACHED_HFS_RESOLVE_MISSES {
        if let Some(sub) = g.values_mut().find(|m| !m.is_empty()) {
            if let Some(first_k) = sub.keys().next().cloned() {
                sub.remove(first_k.as_str());
            }
        }
    }
    g.entry((hfs_vol_key, follow_leaf))
        .or_default()
        .insert(String::from(path), String::from(resolved_norm));
}

#[inline]
fn path_equals_or_is_under(candidate: &str, base: &str) -> bool {
    candidate == base
        || (candidate.len() > base.len()
            && candidate.starts_with(base)
            && candidate.as_bytes().get(base.len()) == Some(&b'/'))
}

pub fn invalidate_cached_hfs_path(norm_path: &str) {
    {
        let mut g = GLOBAL_HFS_SOURCE_CACHE.write();
        for sub in g.values_mut() {
            sub.remove(norm_path);
        }
    }
    {
        let mut g = GLOBAL_HFS_STAT_CACHE.write();
        for sub in g.values_mut() {
            sub.remove(norm_path);
        }
    }
    {
        let mut g = GLOBAL_HFS_NEGATIVE_CACHE.write();
        for sub in g.values_mut() {
            sub.retain(|k| !path_equals_or_is_under(k.as_str(), norm_path));
        }
    }
    {
        let mut g = GLOBAL_HFS_RESOLVE_MISS_CACHE.write();
        for sub in g.values_mut() {
            sub.retain(|k, v| {
                !path_equals_or_is_under(k.as_str(), norm_path)
                    && !path_equals_or_is_under(v.as_str(), norm_path)
            });
        }
    }
}

/// Serves `StreamingApfsFile` `pread`/`read` requests (`<= 64 KiB`, `cache_id != 0`) from
/// `GLOBAL_DYLIB_PREAD_CACHE` in `4 KiB` slices so `dyld` Mach-O header & `__LINKEDIT` reads
/// avoid redundant HFS+ B-Tree / `decmpfs` I/O across processes!
pub fn cached_streaming_read_at(
    source: &Arc<dyn FilePageSource>,
    file_offset: u64,
    dst: &mut [u8],
) -> Result<usize, KernReturn> {
    if dst.is_empty() {
        return Ok(0);
    }
    let flen = source.file_len();
    if file_offset >= flen {
        return Ok(0);
    }
    let cid = source.cache_id();
    if cid == 0 || dst.len() > MAX_DYLIB_PREAD_CACHE_REQ_BYTES {
        return source.read_at(file_offset, dst);
    }

    let max_avail = ((flen - file_offset) as usize).min(dst.len());
    let mut copied = 0usize;
    while copied < max_avail {
        let cur_off = file_offset + (copied as u64);
        let page_off = cur_off & !((DYLIB_CACHE_PAGE_BYTES as u64) - 1);
        let in_page_off = (cur_off - page_off) as usize;
        let page_valid = ((flen - page_off) as usize).min(DYLIB_CACHE_PAGE_BYTES);
        if in_page_off >= page_valid {
            break;
        }
        let want_in_page = (page_valid - in_page_off).min(max_avail - copied);
        if want_in_page == 0 {
            break;
        }
        if let Some(hit) = GLOBAL_DYLIB_PREAD_CACHE.read().get(&(cid, page_off)).cloned() {
            DYLIB_PREAD_PAGE_HITS.fetch_add(1, Ordering::Relaxed);
            if in_page_off >= hit.len() {
                break;
            }
            let take = (hit.len() - in_page_off).min(max_avail - copied);
            if take == 0 {
                break;
            }
            dst[copied..copied + take].copy_from_slice(&hit[in_page_off..in_page_off + take]);
            copied += take;
            if take < want_in_page {
                break;
            }
            continue;
        }

        if let Some(hw_got) = rxnu_mach::vm::read_cached_hw_page_slice(
            cid,
            page_off,
            in_page_off,
            &mut dst[copied..copied + want_in_page],
        ) {
            if hw_got > 0 {
                DYLIB_PREAD_PAGE_HITS.fetch_add(1, Ordering::Relaxed);
                copied += hw_got;
                if hw_got < want_in_page {
                    break;
                }
                continue;
            }
        }

        let mut tmp = vec![0u8; page_valid];
        let got = source.read_at(page_off, &mut tmp)?;
        tmp.truncate(got);
        let page_arc = Arc::new(tmp);
        if got > 0 {
            let mut g = GLOBAL_DYLIB_PREAD_CACHE.write();
            if !g.contains_key(&(cid, page_off)) && g.len() >= MAX_CACHED_DYLIB_PREAD_PAGES {
                if let Some(&first_k) = g.keys().next() {
                    g.remove(&first_k);
                }
            }
            g.entry((cid, page_off)).or_insert_with(|| Arc::clone(&page_arc));
            DYLIB_PREAD_PAGE_MISSES.fetch_add(1, Ordering::Relaxed);
        }

        if in_page_off >= page_arc.len() {
            break;
        }
        let take = (page_arc.len() - in_page_off).min(max_avail - copied);
        if take == 0 {
            break;
        }
        dst[copied..copied + take].copy_from_slice(&page_arc[in_page_off..in_page_off + take]);
        copied += take;
    }
    Ok(copied)
}

/// Pre-warms a single Mach-O executable or `.dylib` at `path` inside `vfs` into `GLOBAL_CS_SIG_CACHE`,
/// `GLOBAL_DYLIB_PREAD_CACHE`, and `GLOBAL_FILE_PAGE_CACHE`!
pub fn prewarm_macho_path(
    vfs: &RamFs,
    path: &str,
    max_pages: usize,
    use_hw_frames: bool,
) -> bool {
    let Ok(raw_source) = vfs.open_file_page_source(path) else {
        return false;
    };
    if !crate::codesign::is_cs_crypto_verify_disabled() {
        let _ = crate::amfi::verify_and_cache_macho_path(vfs, path);
    }

    let mut hdr_probe = [0u8; 4096];
    let _ = cached_streaming_read_at(&raw_source, 0, &mut hdr_probe);

    let slice_off = match query_x86_64_slice_range(&raw_source) {
        Ok(Some(sl)) => sl.offset,
        Ok(None) => 0,
        Err(_) => return false,
    };
    if slice_off > 0 {
        let mut slice_hdr = [0u8; 8192];
        let _ = cached_streaming_read_at(&raw_source, slice_off, &mut slice_hdr);
    }

    if max_pages > 0 {
        let _ = warm_file_page_cache_range(&raw_source, slice_off, max_pages, use_hw_frames);
        if slice_off > 0
            && (path == "/usr/lib/dyld"
                || path.starts_with("/bin/")
                || path.starts_with("/sbin/"))
        {
            if let Ok(unwrapped) = unwrap_fat_macho_source(raw_source) {
                let _ = warm_file_page_cache_range(&unwrapped, 0, max_pages, use_hw_frames);
            }
        }
    }
    PREWARMED_DYLIBS_COUNT.fetch_add(1, Ordering::Relaxed);
    true
}

/// Pre-warms all core Darwin 24 / macOS 15.2 `BaseSystem` dylibs & `/usr/lib/dyld` present in `vfs`.
pub fn prewarm_core_system_dylibs(vfs: &RamFs, use_hw_frames: bool) -> usize {
    let mut count = 0usize;
    for &path in CORE_PREWARM_DYLIB_PATHS {
        if prewarm_macho_path(vfs, path, PREWARM_PAGES_PER_CORE_DYLIB, use_hw_frames) {
            count += 1;
        }
    }
    count
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DylibCacheStats {
    pub prewarmed_dylibs: u64,
    pub hfs_source_hits: u64,
    pub hfs_stat_hits: u64,
    pub hfs_negative_hits: u64,
    pub pread_page_hits: u64,
    pub pread_page_misses: u64,
    pub fat_slice_hits: u64,
    pub eager_mmap_calls: u64,
    pub eager_mmap_ptes: u64,
    pub page_cache_pages: usize,
    pub page_cache_hits: u64,
}

pub fn dylib_cache_stats() -> DylibCacheStats {
    let (eager_calls, eager_ptes) = eager_mmap_prefault_stats();
    let (pc_pages, pc_hits, _) = global_page_cache_stats();
    DylibCacheStats {
        prewarmed_dylibs: PREWARMED_DYLIBS_COUNT.load(Ordering::Acquire),
        hfs_source_hits: HFS_SOURCE_CACHE_HITS.load(Ordering::Acquire),
        hfs_stat_hits: HFS_STAT_CACHE_HITS.load(Ordering::Acquire),
        hfs_negative_hits: HFS_NEGATIVE_CACHE_HITS.load(Ordering::Acquire),
        pread_page_hits: DYLIB_PREAD_PAGE_HITS.load(Ordering::Acquire),
        pread_page_misses: DYLIB_PREAD_PAGE_MISSES.load(Ordering::Acquire),
        fat_slice_hits: fat_slice_cache_hits(),
        eager_mmap_calls: eager_calls,
        eager_mmap_ptes: eager_ptes,
        page_cache_pages: pc_pages,
        page_cache_hits: pc_hits,
    }
}

pub fn dylib_cache_telemetry_summary() -> String {
    let s = dylib_cache_stats();
    format!(
        "prewarmed={} source_hits={} stat_hits={} neg_hits={} pread_hits={} fat_hits={} eager_mmaps={} eager_ptes={} page_cache_pages={} page_cache_hits={}",
        s.prewarmed_dylibs,
        s.hfs_source_hits,
        s.hfs_stat_hits,
        s.hfs_negative_hits,
        s.pread_page_hits,
        s.fat_slice_hits,
        s.eager_mmap_calls,
        s.eager_mmap_ptes,
        s.page_cache_pages,
        s.page_cache_hits
    )
}
