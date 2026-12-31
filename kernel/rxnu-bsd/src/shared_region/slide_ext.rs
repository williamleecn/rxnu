#![forbid(unsafe_code)]

//! Slide v3 Batch Rebasing Helper, Zero-Copy Demand-Paged `FilePageSource` Adapters
//! (`StaticSharedRegionPageSource`, `SharedRegionSlidePageSource`), and `__LINKEDIT`
//! `sms_slide_start` Backing Resolver (`slide_ext`).

use super::ParsedSlideInfo;
use crate::errno::{BsdResult, Errno};
use crate::shared_region::SharedFileMappingSlideNp;
use crate::shared_region_consts::{PAGE_SIZE_FOR_SR_SLIDE, VM_PROT_ZF};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_mach::vm::{alloc_file_page_cache_id, FilePageSource, TaskVmSpace};
use rxnu_mach::KernReturn;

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
pub(in crate::shared_region) struct StaticSharedRegionPageSource {
    cache_id: u64,
    data: Arc<[u8]>,
}

impl StaticSharedRegionPageSource {
    pub(in crate::shared_region) fn new(bytes: Vec<u8>) -> Arc<Self> {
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
pub(in crate::shared_region) fn read_slide_info_bytes(
    caller_vm: &mut TaskVmSpace,
    file_src: &Arc<dyn FilePageSource>,
    file_maps: &[SharedFileMappingSlideNp],
    region_slide: u64,
    slide_start: u64,
    slide_sz: usize,
    dsc_tracker: Option<&crate::sched::boot_audit::DscSubcacheTracker>,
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
                    if let Some(tr) = dsc_tracker {
                        tr.mark_direct_read_range(backing_off, slide_sz as u64);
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
