#![forbid(unsafe_code)]

//! Parsed `dyld` Shared Cache Slide Metadata (`v2`, `v3`, Legacy), Zero-Allocation Per-Page
//! Pointer-Chain Rebasing Engine, `__LINKEDIT` `sms_slide_start` Backing Resolver, and
//! Demand-Paged `FilePageSource` Adapters (`SharedRegionSlidePageSource`).

use super::SharedFileMappingSlideNp;
use crate::errno::{BsdResult, Errno};
use crate::shared_region_consts::{
    DYLD_CACHE_SLIDE_PAGE_ATTR_END, DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA,
    DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE, DYLD_CACHE_SLIDE_PAGE_OFFSET_SHIFT,
    DYLD_CACHE_SLIDE_PAGE_VALUE, DYLD_CACHE_SLIDE_V3_PAGE_ATTR_NO_REBASE,
    MAX_LEGACY_SLIDE_BYTES, PAGE_SIZE_FOR_SR_SLIDE, SLIDE_INFO_V2_HEADER_SIZE,
    SLIDE_INFO_V3_HEADER_SIZE, SLIDE_INFO_VERSION_2, SLIDE_INFO_VERSION_3, SLIDE_V3_AUTH_BIT,
    SLIDE_V3_BIND_BIT, SLIDE_V3_BOT43_MASK, SLIDE_V3_DELTA_MASK, SLIDE_V3_DELTA_SHIFT,
    SLIDE_V3_TOP8_MASK, VM_PROT_ZF,
};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_mach::vm::{alloc_file_page_cache_id, FilePageSource, TaskVmSpace};
use rxnu_mach::KernReturn;

// ---------------------------------------------------------------------------
// Parsed Slide Metadata (v2, v3, Legacy) & Zero-Alloc Per-Page Rebase Engine
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum ParsedSlideInfo {
    V2 {
        page_starts_offset: usize,
        page_starts_count: usize,
        page_extras_offset: usize,
        page_extras_count: usize,
        delta_mask: u64,
        value_add: u64,
        raw: Arc<[u8]>,
    },
    V3 {
        page_starts_count: usize,
        value_add: u64,
        raw: Arc<[u8]>,
    },
    Legacy {
        offsets: Arc<[u64]>,
    },
}

impl ParsedSlideInfo {
    pub fn parse_v2(slide_info: Vec<u8>, num_pages: usize) -> BsdResult<Self> {
        if slide_info.len() < SLIDE_INFO_V2_HEADER_SIZE {
            return Err(Errno::Einval);
        }
        let rd_u32 = |o: usize| u32::from_le_bytes(slide_info[o..o + 4].try_into().unwrap());
        let rd_u64 = |o: usize| u64::from_le_bytes(slide_info[o..o + 8].try_into().unwrap());

        let version = rd_u32(0);
        let page_size = rd_u32(4) as usize;
        let page_starts_offset = rd_u32(8) as usize;
        let page_starts_count = rd_u32(12) as usize;
        let page_extras_offset = rd_u32(16) as usize;
        let page_extras_count = rd_u32(20) as usize;
        let delta_mask = rd_u64(24);
        let value_add = rd_u64(32);

        if version != SLIDE_INFO_VERSION_2 || page_size != PAGE_SIZE_FOR_SR_SLIDE || delta_mask == 0
        {
            return Err(Errno::Einval);
        }
        let starts_bytes = page_starts_count.checked_mul(2).ok_or(Errno::Einval)?;
        let extras_bytes = page_extras_count.checked_mul(2).ok_or(Errno::Einval)?;
        if page_starts_offset
            .checked_add(starts_bytes)
            .ok_or(Errno::Einval)?
            > slide_info.len()
        {
            return Err(Errno::Einval);
        }
        if page_extras_count > 0
            && page_extras_offset
                .checked_add(extras_bytes)
                .ok_or(Errno::Einval)?
                > slide_info.len()
        {
            return Err(Errno::Einval);
        }
        if num_pages > page_starts_count {
            return Err(Errno::Einval);
        }
        Ok(Self::V2 {
            page_starts_offset,
            page_starts_count,
            page_extras_offset,
            page_extras_count,
            delta_mask,
            value_add,
            raw: Arc::from(slide_info),
        })
    }

    pub fn parse_v3(slide_info: Vec<u8>, num_pages: usize) -> BsdResult<Self> {
        if slide_info.len() < SLIDE_INFO_V3_HEADER_SIZE {
            return Err(Errno::Einval);
        }
        let version = u32::from_le_bytes(slide_info[0..4].try_into().unwrap());
        let page_size = u32::from_le_bytes(slide_info[4..8].try_into().unwrap()) as usize;
        let page_starts_count = u32::from_le_bytes(slide_info[8..12].try_into().unwrap()) as usize;
        let value_add = u64::from_le_bytes(slide_info[16..24].try_into().unwrap());

        if version != SLIDE_INFO_VERSION_3 || page_size != PAGE_SIZE_FOR_SR_SLIDE {
            return Err(Errno::Einval);
        }
        let required = SLIDE_INFO_V3_HEADER_SIZE
            .checked_add(page_starts_count.checked_mul(2).ok_or(Errno::Einval)?)
            .ok_or(Errno::Einval)?;
        if required > slide_info.len() || num_pages > page_starts_count {
            return Err(Errno::Einval);
        }
        Ok(Self::V3 {
            page_starts_count,
            value_add,
            raw: Arc::from(slide_info),
        })
    }

    pub fn parse_legacy(slide_raw: &[u8], seg_len: u64) -> BsdResult<Self> {
        if (slide_raw.len() & 7) != 0 || slide_raw.len() > MAX_LEGACY_SLIDE_BYTES {
            return Err(Errno::Einval);
        }
        let mut offsets = Vec::with_capacity(slide_raw.len() / 8);
        for chunk in slide_raw.chunks_exact(8) {
            let rel_off = u64::from_le_bytes(chunk.try_into().unwrap());
            if rel_off.saturating_add(8) > seg_len {
                return Err(Errno::Einval);
            }
            offsets.push(rel_off);
        }
        offsets.sort_unstable();
        Ok(Self::Legacy {
            offsets: Arc::from(offsets),
        })
    }

    /// Rebase a single 4 KiB page (`page_idx`) in-place with zero heap allocations!
    pub fn slide_page(&self, page_idx: usize, page: &mut [u8], slide: u32) -> BsdResult<u64> {
        match self {
            Self::V2 {
                page_starts_offset,
                page_starts_count,
                page_extras_offset,
                page_extras_count,
                delta_mask,
                value_add,
                raw,
            } => {
                if page_idx >= *page_starts_count {
                    return Err(Errno::Einval);
                }
                let rd_u16 = |off: usize| -> BsdResult<u16> {
                    let s = raw.get(off..off + 2).ok_or(Errno::Einval)?;
                    Ok(u16::from_le_bytes([s[0], s[1]]))
                };
                let page_entry = rd_u16(page_starts_offset + page_idx * 2)?;
                if page_entry == DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE {
                    return Ok(0);
                }
                let is_64 = (*delta_mask >> 32) != 0;
                let ctz = delta_mask.trailing_zeros();
                let mut rebased = 0u64;
                if (page_entry & DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA) != 0 {
                    let mut chain_idx = (page_entry & DYLD_CACHE_SLIDE_PAGE_VALUE) as usize;
                    loop {
                        if chain_idx >= *page_extras_count {
                            return Err(Errno::Einval);
                        }
                        let info = rd_u16(page_extras_offset + chain_idx * 2)?;
                        let start_off = ((info & DYLD_CACHE_SLIDE_PAGE_VALUE) as usize)
                            << DYLD_CACHE_SLIDE_PAGE_OFFSET_SHIFT;
                        rebased += rebase_v2_chain(
                            page,
                            start_off,
                            slide,
                            is_64,
                            *delta_mask,
                            ctz,
                            *value_add,
                        )?;
                        if (info & DYLD_CACHE_SLIDE_PAGE_ATTR_END) != 0 {
                            break;
                        }
                        chain_idx += 1;
                    }
                } else {
                    let start_off = ((page_entry & DYLD_CACHE_SLIDE_PAGE_VALUE) as usize)
                        << DYLD_CACHE_SLIDE_PAGE_OFFSET_SHIFT;
                    rebased += rebase_v2_chain(
                        page,
                        start_off,
                        slide,
                        is_64,
                        *delta_mask,
                        ctz,
                        *value_add,
                    )?;
                }
                Ok(rebased)
            }
            Self::V3 {
                page_starts_count,
                value_add,
                raw,
            } => {
                if page_idx >= *page_starts_count {
                    return Err(Errno::Einval);
                }
                let s_off = SLIDE_INFO_V3_HEADER_SIZE + page_idx * 2;
                let page_entry = u16::from_le_bytes([raw[s_off], raw[s_off + 1]]);
                if page_entry == DYLD_CACHE_SLIDE_V3_PAGE_ATTR_NO_REBASE {
                    return Ok(0);
                }
                let mut rebased = 0u64;
                let mut loc = 0usize;
                let mut delta = page_entry as usize;
                loop {
                    loc = loc.checked_add(delta).ok_or(Errno::Einval)?;
                    if loc.checked_add(8).ok_or(Errno::Einval)? > page.len() {
                        return Err(Errno::Einval);
                    }
                    let word = u64::from_le_bytes(page[loc..loc + 8].try_into().unwrap());
                    if (word & SLIDE_V3_BIND_BIT) != 0 {
                        return Err(Errno::Einval);
                    }
                    delta = (((word & SLIDE_V3_DELTA_MASK) >> SLIDE_V3_DELTA_SHIFT) as usize) * 8;
                    let new_val = if (word & SLIDE_V3_AUTH_BIT) != 0 {
                        (word & 0xFFFF_FFFF)
                            .wrapping_add(*value_add)
                            .wrapping_add(slide as u64)
                    } else {
                        let top8 = word & SLIDE_V3_TOP8_MASK;
                        let bot43 = word & SLIDE_V3_BOT43_MASK;
                        let target = (top8 << 13) | bot43;
                        if target != 0 {
                            target.wrapping_add(*value_add).wrapping_add(slide as u64)
                        } else {
                            0
                        }
                    };
                    page[loc..loc + 8].copy_from_slice(&new_val.to_le_bytes());
                    rebased += 1;
                    if delta == 0 {
                        break;
                    }
                }
                Ok(rebased)
            }
            Self::Legacy { offsets } => {
                let page_start = (page_idx as u64) * (PAGE_SIZE_FOR_SR_SLIDE as u64);
                let page_end = page_start + (page.len() as u64);
                let first = offsets.partition_point(|&o| o < page_start);
                let mut rebased = 0u64;
                for &rel_off in &offsets[first..] {
                    if rel_off >= page_end {
                        break;
                    }
                    let in_page = (rel_off - page_start) as usize;
                    if in_page + 8 <= page.len() {
                        let orig =
                            u64::from_le_bytes(page[in_page..in_page + 8].try_into().unwrap());
                        let slid = orig.wrapping_add(slide as u64);
                        page[in_page..in_page + 8].copy_from_slice(&slid.to_le_bytes());
                        rebased += 1;
                    }
                }
                Ok(rebased)
            }
        }
    }
}

/// Applies Apple XNU `vm_shared_region_slide_page_v2` pointer-chain rebasing across `seg_buf`.
/// Returns the total number of pointers rebased across all 4 KiB pages in `seg_buf`.
pub fn apply_slide_info_v2(seg_buf: &mut [u8], slide_info: &[u8], slide: u32) -> BsdResult<u64> {
    let num_pages = seg_buf.len().div_ceil(PAGE_SIZE_FOR_SR_SLIDE);
    let parsed = ParsedSlideInfo::parse_v2(slide_info.to_vec(), num_pages)?;
    let mut total_rebased = 0u64;
    for page_idx in 0..num_pages {
        let page_start = page_idx * PAGE_SIZE_FOR_SR_SLIDE;
        let page_end = (page_start + PAGE_SIZE_FOR_SR_SLIDE).min(seg_buf.len());
        total_rebased += parsed.slide_page(page_idx, &mut seg_buf[page_start..page_end], slide)?;
    }
    Ok(total_rebased)
}

fn rebase_v2_chain(
    page: &mut [u8],
    start_offset: usize,
    slide_amount: u32,
    is_64: bool,
    delta_mask: u64,
    ctz: u32,
    value_add: u64,
) -> BsdResult<u64> {
    let mut count = 0u64;
    if is_64 {
        if page.len() < 8 {
            return Err(Errno::Einval);
        }
        let last_off = page.len() - 8;
        let value_mask = !delta_mask;
        let mut page_off = start_offset;
        let mut delta = 1usize;
        while delta != 0 && page_off <= last_off {
            let mut raw = u64::from_le_bytes(page[page_off..page_off + 8].try_into().unwrap());
            delta = (((raw & delta_mask) >> ctz) as usize) << DYLD_CACHE_SLIDE_PAGE_OFFSET_SHIFT;
            raw &= value_mask;
            if raw != 0 {
                raw = raw
                    .wrapping_add(value_add)
                    .wrapping_add(slide_amount as u64);
            }
            page[page_off..page_off + 8].copy_from_slice(&raw.to_le_bytes());
            count += 1;
            page_off = page_off.checked_add(delta).ok_or(Errno::Einval)?;
        }
        if delta != 0 || page_off > last_off {
            return Err(Errno::Einval);
        }
    } else {
        if page.len() < 4 {
            return Err(Errno::Einval);
        }
        let last_off = page.len() - 4;
        let mask32 = delta_mask as u32;
        let vmask32 = !mask32;
        let vadd32 = value_add as u32;
        let ctz32 = mask32.trailing_zeros();
        let mut page_off = start_offset;
        let mut delta = 1usize;
        while delta != 0 && page_off <= last_off {
            let mut raw = u32::from_le_bytes(page[page_off..page_off + 4].try_into().unwrap());
            delta = (((raw & mask32) >> ctz32) as usize) << DYLD_CACHE_SLIDE_PAGE_OFFSET_SHIFT;
            raw &= vmask32;
            if raw != 0 {
                raw = raw.wrapping_add(vadd32).wrapping_add(slide_amount);
            }
            page[page_off..page_off + 4].copy_from_slice(&raw.to_le_bytes());
            count += 1;
            page_off = page_off.checked_add(delta).ok_or(Errno::Einval)?;
        }
        if page_off > last_off {
            return Err(Errno::Einval);
        }
    }
    Ok(count)
}

/// Applies Apple XNU `vm_shared_region_slide_page_v3` pointer-chain rebasing across `seg_buf`.
/// Supports both plain 51-bit threaded pointers (`bit 63 == 0`) and authenticated/offset32
/// rebase entries (`bit 63 == 1`), while rejecting `isBind` (`bit 62 == 1`) with `EINVAL`.
pub fn apply_slide_info_v3(seg_buf: &mut [u8], slide_info: &[u8], slide: u32) -> BsdResult<u64> {
    let num_pages = seg_buf.len().div_ceil(PAGE_SIZE_FOR_SR_SLIDE);
    let parsed = ParsedSlideInfo::parse_v3(slide_info.to_vec(), num_pages)?;
    let mut total_rebased = 0u64;
    for page_idx in 0..num_pages {
        let page_start = page_idx * PAGE_SIZE_FOR_SR_SLIDE;
        let page_end = (page_start + PAGE_SIZE_FOR_SR_SLIDE).min(seg_buf.len());
        total_rebased += parsed.slide_page(page_idx, &mut seg_buf[page_start..page_end], slide)?;
    }
    Ok(total_rebased)
}

// ---------------------------------------------------------------------------
// Zero-Copy Demand-Paged `FilePageSource` Adapters
// ---------------------------------------------------------------------------

/// Immutable in-memory `FilePageSource` backing `dyld4` `DynamicRegion` (`sf_fd == -1`).
pub(super) struct StaticSharedRegionPageSource {
    cache_id: u64,
    data: Arc<[u8]>,
}

impl StaticSharedRegionPageSource {
    pub(super) fn new(bytes: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            cache_id: alloc_file_page_cache_id(),
            data: Arc::from(bytes),
        })
    }
}

impl FilePageSource for StaticSharedRegionPageSource {
    #[inline]
    fn cache_id(&self) -> u64 {
        self.cache_id
    }

    #[inline]
    fn file_len(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        let off = file_offset as usize;
        if off >= self.data.len() || dst.is_empty() {
            return Ok(0);
        }
        let take = (self.data.len() - off).min(dst.len());
        dst[..take].copy_from_slice(&self.data[off..off + take]);
        Ok(take)
    }
}

/// Demand-paged `FilePageSource` that reads backing cache pages on `#PF` and applies single-page
/// `Slide v2` / `v3` / legacy pointer rebasing in-place before `GLOBAL_FILE_PAGE_CACHE` caches the
/// slid frame for cross-`CR3` sharing and per-process CoW.
pub struct SharedRegionSlidePageSource {
    cache_id: u64,
    backing: Arc<dyn FilePageSource>,
    backing_offset: u64,
    segment_size: u64,
    slide_amount: u32,
    slide_info: Arc<ParsedSlideInfo>,
    rebased_counter: Option<Arc<AtomicU64>>,
}

impl SharedRegionSlidePageSource {
    pub fn new(
        backing: Arc<dyn FilePageSource>,
        backing_offset: u64,
        segment_size: u64,
        slide_amount: u32,
        slide_info: Arc<ParsedSlideInfo>,
    ) -> Arc<Self> {
        Arc::new(Self {
            cache_id: alloc_file_page_cache_id(),
            backing,
            backing_offset,
            segment_size,
            slide_amount,
            slide_info,
            rebased_counter: None,
        })
    }

    fn read_backing_zero_padded(&self, rel_off: u64, dst: &mut [u8]) -> Result<(), KernReturn> {
        let got = self
            .backing
            .read_at(self.backing_offset.saturating_add(rel_off), dst)?;
        if got < dst.len() {
            dst[got..].fill(0);
        }
        Ok(())
    }
}

impl FilePageSource for SharedRegionSlidePageSource {
    #[inline]
    fn cache_id(&self) -> u64 {
        self.cache_id
    }

    #[inline]
    fn file_len(&self) -> u64 {
        self.segment_size
    }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        if file_offset >= self.segment_size || dst.is_empty() {
            return Ok(0);
        }
        let want = ((self.segment_size - file_offset) as usize).min(dst.len());
        let pgsz = PAGE_SIZE_FOR_SR_SLIDE;

        // Zero-allocation fast path for 4 KiB page-aligned `#PF` & cluster read-ahead requests.
        if (file_offset & 0xFFF) == 0 && (want & 0xFFF) == 0 {
            self.read_backing_zero_padded(file_offset, &mut dst[..want])?;
            let first_page = (file_offset / (pgsz as u64)) as usize;
            let page_cnt = want / pgsz;
            for p in 0..page_cnt {
                let slice = &mut dst[p * pgsz..(p + 1) * pgsz];
                let n = self
                    .slide_info
                    .slide_page(first_page + p, slice, self.slide_amount)
                    .map_err(|_| KernReturn::InvalidArgument)?;
                if let Some(ref c) = self.rebased_counter {
                    c.fetch_add(n, Ordering::Relaxed);
                }
            }
            return Ok(want);
        }

        // General unaligned or partial-tail fallback using stack 4 KiB page scratch.
        let mut copied = 0usize;
        let mut page_buf = [0u8; PAGE_SIZE_FOR_SR_SLIDE];
        while copied < want {
            let cur_off = file_offset + (copied as u64);
            let page_base = cur_off & !0xFFFu64;
            let in_page = (cur_off & 0xFFFu64) as usize;
            let page_idx = (page_base / (pgsz as u64)) as usize;
            let page_len = ((self.segment_size - page_base) as usize).min(pgsz);
            let page_slice = &mut page_buf[..page_len];
            self.read_backing_zero_padded(page_base, page_slice)?;
            let n = self
                .slide_info
                .slide_page(page_idx, page_slice, self.slide_amount)
                .map_err(|_| KernReturn::InvalidArgument)?;
            if let Some(ref c) = self.rebased_counter {
                c.fetch_add(n, Ordering::Relaxed);
            }
            let take = (page_len - in_page).min(want - copied);
            dst[copied..copied + take].copy_from_slice(&page_slice[in_page..in_page + take]);
            copied += take;
        }
        Ok(copied)
    }
}

/// Resolves `sms_slide_start` bytes:
/// 1. First checks whether `sms_slide_start` falls inside another non-ZF mapping of the same file
///    (exact `dyld-1387.2` ABI: unslid VA inside `__LINKEDIT`, which is not yet mapped in `caller_vm`),
///    reading directly from `file_src` at `other.sms_file_offset + rel_off`.
/// 2. Falls back to `caller_vm.read_user_bytes(sms_slide_start, slide_sz)` for user-buffer callers.
pub(super) fn read_slide_info_bytes(
    caller_vm: &mut TaskVmSpace,
    file_src: &Arc<dyn FilePageSource>,
    file_maps: &[SharedFileMappingSlideNp],
    region_slide: u64,
    slide_start: u64,
    slide_sz: usize,
) -> BsdResult<Vec<u8>> {
    for other in file_maps {
        if (other.sms_max_prot & VM_PROT_ZF) != 0 || other.sms_size == 0 {
            continue;
        }
        // Check unslid VA first (dyld4 standard), then slid VA.
        let bases = [
            other.sms_address,
            other.sms_address.wrapping_add(region_slide),
        ];
        for base in bases {
            if let Some(end) = base.checked_add(other.sms_size) {
                if slide_start >= base
                    && slide_start
                        .checked_add(slide_sz as u64)
                        .map_or(false, |se| se <= end)
                {
                    let rel = slide_start - base;
                    let backing_off = other
                        .sms_file_offset
                        .checked_add(rel)
                        .ok_or(Errno::Einval)?;
                    let mut buf = vec![0u8; slide_sz];
                    let got = file_src
                        .read_at(backing_off, &mut buf)
                        .map_err(Errno::from_kern_return)?;
                    if got != slide_sz {
                        return Err(Errno::Einval);
                    }
                    return Ok(buf);
                }
            }
        }
    }
    caller_vm
        .read_user_bytes(slide_start, slide_sz)
        .map_err(Errno::from_kern_return)
}
