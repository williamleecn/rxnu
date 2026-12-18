//! `4 KiB` Slice-Cached `pread`/`read` Fast-Path, Boot-Time Core Dylib Pre-Warmer, & Telemetry.

use super::{
    DYLIB_PREAD_PAGE_HITS, DYLIB_PREAD_PAGE_MISSES, GLOBAL_DYLIB_PREAD_CACHE,
    HFS_NEGATIVE_CACHE_HITS, HFS_SOURCE_CACHE_HITS, HFS_STAT_CACHE_HITS, PREWARMED_DYLIBS_COUNT,
};
use crate::dylib_cache_consts::*;
use crate::mach_fat::{fat_slice_cache_hits, query_x86_64_slice_range, unwrap_fat_macho_source};
use crate::vfs::RamFs;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use core::sync::atomic::Ordering;
use rxnu_mach::vm::{
    eager_mmap_prefault_stats, global_page_cache_stats, warm_file_page_cache_range, FilePageSource,
};
use rxnu_mach::KernReturn;

/// Copies `[file_offset .. file_offset + max_avail)` directly from `GLOBAL_FILE_PAGE_CACHE` /
/// `IMMUTABLE_RO_HW_POOL` (`read_cached_hw_page_slice`) or `GLOBAL_DYLIB_PREAD_CACHE` when every
/// overlapping 4 KiB page is already resident in RAM, without allocating or mutating caches on a miss.
pub fn try_copy_cached_source_range(
    cid: u64,
    file_len: u64,
    file_offset: u64,
    dst: &mut [u8],
) -> Option<usize> {
    if cid == 0 {
        return None;
    }
    if dst.is_empty() || file_offset >= file_len {
        return Some(0);
    }
    let max_avail = ((file_len - file_offset) as usize).min(dst.len());
    let mut copied = 0usize;
    while copied < max_avail {
        let cur_off = file_offset + (copied as u64);
        let page_off = cur_off & !((DYLIB_CACHE_PAGE_BYTES as u64) - 1);
        let in_page_off = (cur_off - page_off) as usize;
        let page_valid = ((file_len - page_off) as usize).min(DYLIB_CACHE_PAGE_BYTES);
        if in_page_off >= page_valid {
            return None;
        }
        let want_in_page = (page_valid - in_page_off).min(max_avail - copied);
        if want_in_page == 0 {
            break;
        }
        if let Some(hw_got) = rxnu_mach::vm::read_cached_hw_page_slice(
            cid,
            page_off,
            in_page_off,
            &mut dst[copied..copied + want_in_page],
        ) {
            if hw_got == want_in_page {
                DYLIB_PREAD_PAGE_HITS.fetch_add(1, Ordering::Relaxed);
                copied += hw_got;
                continue;
            }
        }
        let pread_hit = {
            let g = GLOBAL_DYLIB_PREAD_CACHE.read();
            g.get(&(cid, page_off)).and_then(|hit| {
                let end = in_page_off.checked_add(want_in_page)?;
                let slice = hit.get(in_page_off..end)?;
                dst[copied..copied + want_in_page].copy_from_slice(slice);
                Some(want_in_page)
            })
        };
        if let Some(got) = pread_hit {
            DYLIB_PREAD_PAGE_HITS.fetch_add(1, Ordering::Relaxed);
            copied += got;
            continue;
        }
        return None;
    }
    Some(copied)
}

/// Reads from `source` at `file_offset` into `dst`, first reusing any 4 KiB pages already cached
/// under `source.cache_id()` (or `alt_parent = Some((raw_cid, slice_offset, raw_file_len))` for
/// Universal Fat `0xCAFEBABE` slices) in `GLOBAL_FILE_PAGE_CACHE` or `GLOBAL_DYLIB_PREAD_CACHE`,
/// and coalescing contiguous cache misses into minimal underlying `source.read_at` calls!
pub fn read_source_reusing_caches(
    source: &Arc<dyn FilePageSource>,
    alt_parent: Option<(u64, u64, u64)>,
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
    if cid == 0 && alt_parent.is_none() {
        return source.read_at(file_offset, dst);
    }
    let max_avail = ((flen - file_offset) as usize).min(dst.len());
    let mut cursor = 0usize;
    let mut pending_miss: Option<(usize, usize)> = None;

    while cursor < max_avail {
        let cur_off = file_offset + (cursor as u64);
        let page_off = cur_off & !((DYLIB_CACHE_PAGE_BYTES as u64) - 1);
        let in_page_off = (cur_off - page_off) as usize;
        let page_valid = ((flen - page_off) as usize).min(DYLIB_CACHE_PAGE_BYTES);
        let chunk_len = (page_valid - in_page_off).min(max_avail - cursor);
        if chunk_len == 0 {
            break;
        }
        let hit = {
            let chunk_dst = &mut dst[cursor..cursor + chunk_len];
            try_copy_cached_source_range(cid, flen, cur_off, chunk_dst) == Some(chunk_len)
                || alt_parent.is_some_and(|(raw_cid, slice_off, raw_flen)| {
                    slice_off.checked_add(cur_off).is_some_and(|phys_off| {
                        try_copy_cached_source_range(raw_cid, raw_flen, phys_off, chunk_dst)
                            == Some(chunk_len)
                    })
                })
        };
        if hit {
            if let Some((m_start, m_end)) = pending_miss.take() {
                let got = source.read_at(file_offset + (m_start as u64), &mut dst[m_start..m_end])?;
                if got < (m_end - m_start) {
                    return Ok(m_start + got);
                }
            }
        } else {
            match pending_miss {
                Some((_, ref mut m_end)) => *m_end = cursor + chunk_len,
                None => pending_miss = Some((cursor, cursor + chunk_len)),
            }
        }
        cursor += chunk_len;
    }

    if let Some((m_start, m_end)) = pending_miss.take() {
        let got = source.read_at(file_offset + (m_start as u64), &mut dst[m_start..m_end])?;
        if got < (m_end - m_start) {
            return Ok(m_start + got);
        }
    }
    Ok(max_avail)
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
