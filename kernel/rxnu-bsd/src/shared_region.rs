//! Stage M60 (`v11.0.0` GA) & macOS 26.7.3 Zero-Copy Lazy Shared Region Engine —
//! Authoritative Apple XNU `x86_64` `dyld` Shared Region & Multi-Mapping On-Demand
//! Slide v2/v3 Pointer-Chain Rebasing Engine (`0x0000_7FF8_0000_0000`), implementing BSD `#294`
//! (`shared_region_check_np`) and `#536` (`shared_region_map_and_slide_2_np`):
//! - Zero upfront backing-file heap copy (`fds.get_file_page_source`), supporting `947 MiB+` split
//!   `dyld_shared_cache_x86_64` + `.01` caches on `2 GiB` guests without OOM.
//! - `SharedRegionSlidePageSource`: per-page on-`#PF` `vm_shared_region_slide_page_v2` / `v3` / legacy
//!   rebasing directly into `GLOBAL_FILE_PAGE_CACHE` for cross-`CR3` read-only sharing and automatic
//!   `SharedHw { cow_writable: true }` per-process CoW on `VM_PROT_COW` (`__DATA`) writes.
//! - Full `dyld4` (`dyld-1387.2`) ABI support: `dyld_v1  x86_64\0` & `dyld_v1 x86_64h\0` header validation,
//!   `sf_fd == -1` `DynamicRegion` config capture, `__LINKEDIT`-based `sms_slide_start` backing resolution,
//!   and uniform split-cache `region_slide` bounded by `max_slide`.

use crate::errno::{BsdResult, Errno};
pub use crate::shared_region_consts::*;
use crate::vfs::FdTable;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_mach::vm::{alloc_file_page_cache_id, FilePageSource, TaskVmSpace, VmProt};
use rxnu_mach::KernReturn;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldCacheHeaderSummary {
    pub is_haswell_x86_64h: bool,
    pub mapping_offset: u32,
    pub mapping_count: u32,
    pub uuid: [u8; 16],
}

/// Validates an Apple `dyld_cache_header` (`"dyld_v1  x86_64\0"`, `"dyld_v1 x86_64h\0"`, or legacy
/// `"dyld_v1  x86_64h"`) if the file begins with `"dyld_v1 "`. Rejects malformed or foreign-architecture
/// `dyld_v1` headers with `EINVAL`.
pub fn inspect_dyld_cache_header(file_bytes: &[u8]) -> BsdResult<Option<DyldCacheHeaderSummary>> {
    if file_bytes.len() < 8 || &file_bytes[0..8] != b"dyld_v1 " {
        return Ok(None);
    }
    if file_bytes.len() < DYLD_CACHE_HEADER_MIN_SIZE {
        return Err(Errno::Einval);
    }
    let magic: &[u8; 16] = file_bytes[0..16].try_into().unwrap();
    let is_haswell = if magic == DYLD_CACHE_MAGIC_X86_64H || magic == DYLD_CACHE_MAGIC_X86_64H_NUL {
        true
    } else if magic == DYLD_CACHE_MAGIC_X86_64 {
        false
    } else {
        return Err(Errno::Einval);
    };
    let mapping_offset = u32::from_le_bytes(
        file_bytes[DYLD_CACHE_HEADER_MAPPING_OFFSET_POS..DYLD_CACHE_HEADER_MAPPING_OFFSET_POS + 4]
            .try_into()
            .unwrap(),
    );
    let mapping_count = u32::from_le_bytes(
        file_bytes[DYLD_CACHE_HEADER_MAPPING_COUNT_POS..DYLD_CACHE_HEADER_MAPPING_COUNT_POS + 4]
            .try_into()
            .unwrap(),
    );
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(
        &file_bytes[DYLD_CACHE_HEADER_UUID_POS..DYLD_CACHE_HEADER_UUID_POS + 16],
    );
    Ok(Some(DyldCacheHeaderSummary {
        is_haswell_x86_64h: is_haswell,
        mapping_offset,
        mapping_count,
        uuid,
    }))
}

#[derive(Debug, Default)]
pub struct SharedRegionTelemetry {
    pub check_calls: AtomicU64,
    pub map_calls: AtomicU64,
    pub validated_headers: AtomicU64,
    pub mapped_segments: AtomicU64,
    pub v2_slid_segments: AtomicU64,
    pub v3_slid_segments: AtomicU64,
    pub legacy_slid_segments: AtomicU64,
    pub zero_fill_segments: AtomicU64,
    pub rebased_pointers: AtomicU64,
}

impl SharedRegionTelemetry {
    pub const fn new() -> Self {
        Self {
            check_calls: AtomicU64::new(0),
            map_calls: AtomicU64::new(0),
            validated_headers: AtomicU64::new(0),
            mapped_segments: AtomicU64::new(0),
            v2_slid_segments: AtomicU64::new(0),
            v3_slid_segments: AtomicU64::new(0),
            legacy_slid_segments: AtomicU64::new(0),
            zero_fill_segments: AtomicU64::new(0),
            rebased_pointers: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn record_check(&self) {
        self.check_calls.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SharedFileNp {
    pub sf_fd: i32,
    pub sf_mappings_count: u32,
    pub sf_slide: u32,
}

impl SharedFileNp {
    pub const SIZE: usize = 12;

    pub fn decode(b: &[u8]) -> BsdResult<Self> {
        if b.len() < Self::SIZE {
            return Err(Errno::Efault);
        }
        Ok(Self {
            sf_fd: i32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            sf_mappings_count: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            sf_slide: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SharedFileMappingSlideNp {
    pub sms_address: u64,
    pub sms_size: u64,
    pub sms_file_offset: u64,
    pub sms_slide_size: u64,
    pub sms_slide_start: u64,
    pub sms_max_prot: i32,
    pub sms_init_prot: i32,
}

impl SharedFileMappingSlideNp {
    pub const SIZE: usize = 48;

    pub fn decode(b: &[u8]) -> BsdResult<Self> {
        if b.len() < Self::SIZE {
            return Err(Errno::Efault);
        }
        let u64_at = |o: usize| {
            u64::from_le_bytes([
                b[o],
                b[o + 1],
                b[o + 2],
                b[o + 3],
                b[o + 4],
                b[o + 5],
                b[o + 6],
                b[o + 7],
            ])
        };
        Ok(Self {
            sms_address: u64_at(0),
            sms_size: u64_at(8),
            sms_file_offset: u64_at(16),
            sms_slide_size: u64_at(24),
            sms_slide_start: u64_at(32),
            sms_max_prot: i32::from_le_bytes([b[40], b[41], b[42], b[43]]),
            sms_init_prot: i32::from_le_bytes([b[44], b[45], b[46], b[47]]),
        })
    }
}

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
        if page_off + 4 == PAGE_SIZE_FOR_SR_SLIDE && page_off + 4 <= page.len() {
            let lo = u32::from_le_bytes(page[page_off..page_off + 4].try_into().unwrap());
            let slid_lo = lo.wrapping_add(slide_amount);
            page[page_off..page_off + 4].copy_from_slice(&slid_lo.to_le_bytes());
            count += 1;
        } else if page_off > last_off {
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
struct StaticSharedRegionPageSource {
    cache_id: u64,
    data: Arc<[u8]>,
}

impl StaticSharedRegionPageSource {
    fn new(bytes: Vec<u8>) -> Arc<Self> {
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

// ---------------------------------------------------------------------------
// Lazy Shared Region Bundle & `SharedRegionState`
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub enum LazySharedSegmentBacking {
    AnonymousZero,
    File {
        source: Arc<dyn FilePageSource>,
        file_offset: u64,
        valid_bytes: u64,
    },
}

#[derive(Clone)]
pub struct LazySharedSegment {
    pub target_va: u64,
    pub size_bytes: usize,
    pub prot: VmProt,
    pub backing: LazySharedSegmentBacking,
}

#[derive(Clone)]
pub struct LazySharedRegionBundle {
    pub lowest_mapped: u64,
    pub primary_slide: u64,
    pub cache_uuid: [u8; 16],
    pub has_header: bool,
    pub segments: Arc<[LazySharedSegment]>,
}

/// Attaches a `LazySharedRegionBundle` into `target_vm` with ZERO upfront physical frame allocations!
/// Already-resident read-only frames in `GLOBAL_FILE_PAGE_CACHE` are shared automatically across `CR3`s,
/// and writable (`VM_PROT_COW`) mappings fault privately per process on first write.
pub fn attach_lazy_shared_region_bundle(
    target_vm: &mut TaskVmSpace,
    bundle: &LazySharedRegionBundle,
) -> BsdResult<()> {
    for seg in bundle.segments.iter() {
        match &seg.backing {
            LazySharedSegmentBacking::AnonymousZero => {
                target_vm
                    .map_mmap_anonymous_lazy(seg.target_va, true, seg.size_bytes, seg.prot)
                    .map_err(Errno::from_kern_return)?;
            }
            LazySharedSegmentBacking::File {
                source,
                file_offset,
                valid_bytes,
            } => {
                target_vm
                    .map_mmap_file_lazy(
                        seg.target_va,
                        true,
                        seg.size_bytes,
                        seg.prot,
                        Arc::clone(source),
                        *file_offset,
                        *valid_bytes,
                    )
                    .map_err(Errno::from_kern_return)?;
            }
        }
    }
    Ok(())
}

#[derive(Clone, Default)]
pub struct SharedRegionState {
    pub mapped_start_address: Option<u64>,
    pub slide_bytes: u64,
    pub cache_uuid: [u8; 16],
    pub has_validated_header: bool,
    pub segment_count: u32,
    pub rebased_pointers: u64,
    pub bundle: Option<Arc<LazySharedRegionBundle>>,
}

impl core::fmt::Debug for SharedRegionState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SharedRegionState")
            .field("mapped_start_address", &self.mapped_start_address)
            .field("slide_bytes", &self.slide_bytes)
            .field("has_validated_header", &self.has_validated_header)
            .field("segment_count", &self.segment_count)
            .field("rebased_pointers", &self.rebased_pointers)
            .field("has_bundle", &self.bundle.is_some())
            .finish()
    }
}

/// Resolves `sms_slide_start` bytes:
/// 1. First checks whether `sms_slide_start` falls inside another non-ZF mapping of the same file
///    (exact `dyld-1387.2` ABI: unslid VA inside `__LINKEDIT`, which is not yet mapped in `caller_vm`),
///    reading directly from `file_src` at `other.sms_file_offset + rel_off`.
/// 2. Falls back to `caller_vm.read_user_bytes(sms_slide_start, slide_sz)` for user-buffer callers.
fn read_slide_info_bytes(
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

impl SharedRegionState {
    pub fn check_np(&self, caller_vm: &mut TaskVmSpace, start_addr_uptr: u64) -> BsdResult<()> {
        let Some(base) = self.mapped_start_address else {
            return Err(Errno::Einval);
        };
        caller_vm
            .write_user_bytes(start_addr_uptr, &base.to_le_bytes())
            .map_err(Errno::from_kern_return)?;
        Ok(())
    }

    pub fn build_lazy_bundle(
        caller_vm: &mut TaskVmSpace,
        fds: &FdTable,
        files_count: u32,
        files_uptr: u64,
        mappings_count: u32,
        mappings_uptr: u64,
        telemetry: Option<&SharedRegionTelemetry>,
    ) -> BsdResult<Arc<LazySharedRegionBundle>> {
        if files_count == 0
            || files_count > MAX_SHARED_REGION_FILES
            || mappings_count == 0
            || mappings_count > MAX_SHARED_REGION_MAPPINGS
        {
            return Err(Errno::Einval);
        }
        let files_raw = caller_vm
            .read_user_bytes(files_uptr, (files_count as usize) * SharedFileNp::SIZE)
            .map_err(Errno::from_kern_return)?;
        let mappings_raw = caller_vm
            .read_user_bytes(
                mappings_uptr,
                (mappings_count as usize) * SharedFileMappingSlideNp::SIZE,
            )
            .map_err(Errno::from_kern_return)?;

        let mut files = Vec::with_capacity(files_count as usize);
        let mut total_declared_maps = 0usize;
        for f_idx in 0..(files_count as usize) {
            let sf = SharedFileNp::decode(
                &files_raw[f_idx * SharedFileNp::SIZE..(f_idx + 1) * SharedFileNp::SIZE],
            )?;
            total_declared_maps = total_declared_maps
                .checked_add(sf.sf_mappings_count as usize)
                .ok_or(Errno::Einval)?;
            files.push(sf);
        }
        if total_declared_maps != (mappings_count as usize) {
            return Err(Errno::Einval);
        }

        let mut all_maps = Vec::with_capacity(mappings_count as usize);
        let mut max_unslid_end = SHARED_REGION_BASE_X86_64;
        for m_idx in 0..(mappings_count as usize) {
            let m = SharedFileMappingSlideNp::decode(
                &mappings_raw[m_idx * SharedFileMappingSlideNp::SIZE
                    ..(m_idx + 1) * SharedFileMappingSlideNp::SIZE],
            )?;
            if m.sms_size == 0 || (m.sms_address & 0xFFF) != 0 {
                return Err(Errno::Einval);
            }
            let end = m.sms_address.checked_add(m.sms_size).ok_or(Errno::Einval)?;
            if end > max_unslid_end {
                max_unslid_end = end;
            }
            all_maps.push(m);
        }

        let is_split_or_dynamic = files.len() > 1
            || files.iter().any(|sf| sf.sf_fd == SF_FD_DYNAMIC_CONFIG);
        let region_limit = SHARED_REGION_BASE_X86_64 + SHARED_REGION_SIZE_X86_64;
        let region_slide: u64 = if !is_split_or_dynamic {
            if (files[0].sf_slide & 0xFFF) != 0 {
                return Err(Errno::Einval);
            }
            files[0].sf_slide as u64
        } else {
            // In `dyld4` (`mapSplitCacheSystemWide`), `files[0].sf_slide` is `hdr->maxSlide`
            // (a maximum ASLR slide budget), while subcaches and `DynamicRegion` carry `sf_slide = 0`.
            // Choose one uniform slide `<= maxSlide` applied across ALL files and `DynamicRegion`!
            let headroom = region_limit.saturating_sub(max_unslid_end);
            let budget = (files[0].sf_slide as u64).min(headroom);
            if budget >= SHARED_REGION_NESTING_MIN_X86_64 {
                SHARED_REGION_NESTING_MIN_X86_64
            } else {
                budget & !0xFFFu64
            }
        };

        let mut map_cursor = 0usize;
        let mut lowest_mapped: Option<u64> = None;
        let mut cache_uuid = [0u8; 16];
        let mut has_header = false;
        let mut segments = Vec::with_capacity(mappings_count as usize);

        for (f_idx, sf) in files.iter().enumerate() {
            let m_cnt = sf.sf_mappings_count as usize;
            let file_maps = &all_maps[map_cursor..map_cursor + m_cnt];
            map_cursor += m_cnt;

            if sf.sf_fd == SF_FD_DYNAMIC_CONFIG {
                for m in file_maps {
                    let target_va = m
                        .sms_address
                        .checked_add(region_slide)
                        .ok_or(Errno::Einval)?;
                    let end_va = target_va.checked_add(m.sms_size).ok_or(Errno::Einval)?;
                    if target_va < SHARED_REGION_BASE_X86_64 || end_va > region_limit {
                        return Err(Errno::Einval);
                    }
                    let init_bits = m.sms_init_prot & 0x07;
                    let max_bits = m.sms_max_prot & 0x07;
                    if (init_bits & !max_bits) != 0 {
                        return Err(Errno::Einval);
                    }
                    let prot = VmProt::from_mach_prot(init_bits).map_err(Errno::from_kern_return)?;
                    let backing = if (m.sms_max_prot & VM_PROT_ZF) != 0 {
                        if let Some(t) = telemetry {
                            t.zero_fill_segments.fetch_add(1, Ordering::Relaxed);
                        }
                        LazySharedSegmentBacking::AnonymousZero
                    } else {
                        let dyn_sz = m.sms_size as usize;
                        if dyn_sz > MAX_DYNAMIC_CONFIG_BYTES {
                            return Err(Errno::Einval);
                        }
                        let dyn_bytes = caller_vm
                            .read_user_bytes(m.sms_file_offset, dyn_sz)
                            .map_err(Errno::from_kern_return)?;
                        let src: Arc<dyn FilePageSource> =
                            StaticSharedRegionPageSource::new(dyn_bytes);
                        LazySharedSegmentBacking::File {
                            source: src,
                            file_offset: 0,
                            valid_bytes: m.sms_size,
                        }
                    };
                    lowest_mapped = Some(match lowest_mapped {
                        Some(cur) => cur.min(target_va),
                        None => target_va,
                    });
                    segments.push(LazySharedSegment {
                        target_va,
                        size_bytes: m.sms_size as usize,
                        prot,
                        backing,
                    });
                }
                continue;
            }

            let file_src = fds.get_file_page_source(sf.sf_fd)?;
            let file_len = file_src.file_len();
            let mut hdr_probe = [0u8; DYLD_CACHE_HEADER_MIN_SIZE];
            let hdr_n = file_src
                .read_at(0, &mut hdr_probe)
                .map_err(Errno::from_kern_return)?;
            if let Some(hdr) = inspect_dyld_cache_header(&hdr_probe[..hdr_n])? {
                if f_idx == 0 {
                    cache_uuid = hdr.uuid;
                    has_header = true;
                }
                if let Some(t) = telemetry {
                    t.validated_headers.fetch_add(1, Ordering::Relaxed);
                }
            }

            for m in file_maps {
                let target_va = m
                    .sms_address
                    .checked_add(region_slide)
                    .ok_or(Errno::Einval)?;
                let end_va = target_va.checked_add(m.sms_size).ok_or(Errno::Einval)?;
                if target_va < SHARED_REGION_BASE_X86_64 || end_va > region_limit {
                    return Err(Errno::Einval);
                }
                let init_bits = m.sms_init_prot & 0x07;
                let max_bits = m.sms_max_prot & 0x07;
                if (init_bits & !max_bits) != 0 {
                    return Err(Errno::Einval);
                }
                let prot = VmProt::from_mach_prot(init_bits).map_err(Errno::from_kern_return)?;
                let is_zf = (m.sms_max_prot & VM_PROT_ZF) != 0;

                let backing = if is_zf {
                    if let Some(t) = telemetry {
                        t.zero_fill_segments.fetch_add(1, Ordering::Relaxed);
                    }
                    LazySharedSegmentBacking::AnonymousZero
                } else {
                    if (m.sms_file_offset & 0xFFF) != 0 {
                        return Err(Errno::Einval);
                    }
                    let file_limit = if is_split_or_dynamic {
                        (file_len.saturating_add(0xFFF)) & !0xFFFu64
                    } else {
                        file_len
                    };
                    if m.sms_file_offset
                        .checked_add(m.sms_size)
                        .map_or(true, |end| end > file_limit)
                    {
                        return Err(Errno::Einval);
                    }

                    if (m.sms_max_prot & VM_PROT_SLIDE) != 0
                        && m.sms_slide_start != 0
                        && m.sms_slide_size >= 8
                    {
                        let slide_sz = m.sms_slide_size as usize;
                        if slide_sz > MAX_SLIDE_INFO_BYTES {
                            return Err(Errno::Einval);
                        }
                        let slide_raw = read_slide_info_bytes(
                            caller_vm,
                            &file_src,
                            file_maps,
                            region_slide,
                            m.sms_slide_start,
                            slide_sz,
                        )?;
                        let maybe_ver = u32::from_le_bytes(slide_raw[0..4].try_into().unwrap());
                        let maybe_pgsz = if slide_raw.len() >= 8 {
                            u32::from_le_bytes(slide_raw[4..8].try_into().unwrap()) as usize
                        } else {
                            0
                        };
                        let num_pages = (m.sms_size as usize).div_ceil(PAGE_SIZE_FOR_SR_SLIDE);

                        let parsed_slide = if maybe_ver == SLIDE_INFO_VERSION_2
                            && maybe_pgsz == PAGE_SIZE_FOR_SR_SLIDE
                        {
                            let p = ParsedSlideInfo::parse_v2(slide_raw, num_pages)?;
                            if let Some(t) = telemetry {
                                t.v2_slid_segments.fetch_add(1, Ordering::Relaxed);
                            }
                            p
                        } else if maybe_ver == SLIDE_INFO_VERSION_3
                            && maybe_pgsz == PAGE_SIZE_FOR_SR_SLIDE
                        {
                            let p = ParsedSlideInfo::parse_v3(slide_raw, num_pages)?;
                            if let Some(t) = telemetry {
                                t.v3_slid_segments.fetch_add(1, Ordering::Relaxed);
                            }
                            p
                        } else {
                            let p = ParsedSlideInfo::parse_legacy(&slide_raw, m.sms_size)?;
                            if let Some(t) = telemetry {
                                t.legacy_slid_segments.fetch_add(1, Ordering::Relaxed);
                            }
                            p
                        };

                        let slide_src: Arc<dyn FilePageSource> = SharedRegionSlidePageSource::new(
                            Arc::clone(&file_src),
                            m.sms_file_offset,
                            m.sms_size,
                            region_slide as u32,
                            Arc::new(parsed_slide),
                        );
                        LazySharedSegmentBacking::File {
                            source: slide_src,
                            file_offset: 0,
                            valid_bytes: m.sms_size,
                        }
                    } else {
                        LazySharedSegmentBacking::File {
                            source: Arc::clone(&file_src),
                            file_offset: m.sms_file_offset,
                            valid_bytes: m.sms_size,
                        }
                    }
                };

                lowest_mapped = Some(match lowest_mapped {
                    Some(cur) => cur.min(target_va),
                    None => target_va,
                });
                segments.push(LazySharedSegment {
                    target_va,
                    size_bytes: m.sms_size as usize,
                    prot,
                    backing,
                });
            }
        }

        if let Some(t) = telemetry {
            t.map_calls.fetch_add(1, Ordering::Relaxed);
            t.mapped_segments
                .fetch_add(segments.len() as u64, Ordering::Relaxed);
        }

        let lowest = lowest_mapped.ok_or(Errno::Einval)?;
        Ok(Arc::new(LazySharedRegionBundle {
            lowest_mapped: lowest,
            primary_slide: region_slide,
            cache_uuid,
            has_header,
            segments: Arc::from(segments),
        }))
    }

    pub fn install_bundle_into(
        &mut self,
        target_vm: &mut TaskVmSpace,
        bundle: Arc<LazySharedRegionBundle>,
    ) -> BsdResult<()> {
        attach_lazy_shared_region_bundle(target_vm, &bundle)?;
        self.mapped_start_address = Some(bundle.lowest_mapped);
        self.slide_bytes = bundle.primary_slide;
        self.cache_uuid = bundle.cache_uuid;
        self.has_validated_header = bundle.has_header;
        self.segment_count = bundle.segments.len() as u32;
        self.bundle = Some(bundle);
        Ok(())
    }

    /// Lazily maps & registers shared cache segments directly into `caller_vm` (`0` upfront frames!).
    pub fn map_and_slide_2_np_direct(
        &mut self,
        caller_vm: &mut TaskVmSpace,
        fds: &FdTable,
        files_count: u32,
        files_uptr: u64,
        mappings_count: u32,
        mappings_uptr: u64,
        telemetry: Option<&SharedRegionTelemetry>,
    ) -> BsdResult<()> {
        if self.mapped_start_address.is_some() {
            return Ok(());
        }
        let bundle = Self::build_lazy_bundle(
            caller_vm,
            fds,
            files_count,
            files_uptr,
            mappings_count,
            mappings_uptr,
            telemetry,
        )?;
        self.install_bundle_into(caller_vm, bundle)
    }

    /// Maps & slides shared cache pages lazily into `shared_region_vm` while reading input
    /// descriptors from `caller_vm`!
    #[allow(clippy::too_many_arguments)]
    pub fn map_and_slide_2_np_into(
        &mut self,
        caller_vm: &mut TaskVmSpace,
        shared_region_vm: &mut TaskVmSpace,
        fds: &FdTable,
        files_count: u32,
        files_uptr: u64,
        mappings_count: u32,
        mappings_uptr: u64,
    ) -> BsdResult<()> {
        self.map_and_slide_2_np_into_with_telemetry(
            caller_vm,
            shared_region_vm,
            fds,
            files_count,
            files_uptr,
            mappings_count,
            mappings_uptr,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn map_and_slide_2_np_into_with_telemetry(
        &mut self,
        caller_vm: &mut TaskVmSpace,
        shared_region_vm: &mut TaskVmSpace,
        fds: &FdTable,
        files_count: u32,
        files_uptr: u64,
        mappings_count: u32,
        mappings_uptr: u64,
        telemetry: Option<&SharedRegionTelemetry>,
    ) -> BsdResult<()> {
        if self.mapped_start_address.is_some() {
            return Ok(());
        }
        let bundle = Self::build_lazy_bundle(
            caller_vm,
            fds,
            files_count,
            files_uptr,
            mappings_count,
            mappings_uptr,
            telemetry,
        )?;
        self.install_bundle_into(shared_region_vm, bundle)
    }

    pub fn map_and_slide_2_np(
        &mut self,
        vm: &mut TaskVmSpace,
        fds: &FdTable,
        files_count: u32,
        files_uptr: u64,
        mappings_count: u32,
        mappings_uptr: u64,
    ) -> BsdResult<()> {
        self.map_and_slide_2_np_direct(
            vm,
            fds,
            files_count,
            files_uptr,
            mappings_count,
            mappings_uptr,
            None,
        )
    }
}
