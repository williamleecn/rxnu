#![forbid(unsafe_code)]

//! Parsed `dyld` Shared Cache Slide Metadata (`v2`, `v3`, Legacy), Zero-Allocation Per-Page
//! Pointer-Chain Rebasing Engine, `__LINKEDIT` `sms_slide_start` Backing Resolver, and
//! Demand-Paged `FilePageSource` Adapters (`SharedRegionSlidePageSource`).

#[path = "slide_ext.rs"]
mod slide_ext;

pub use self::slide_ext::*;
pub(super) use self::slide_ext::{read_slide_info_bytes, StaticSharedRegionPageSource};

use crate::errno::{BsdResult, Errno};
use crate::shared_region_consts::{
    DYLD_CACHE_SLIDE_PAGE_ATTR_END, DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA,
    DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE, DYLD_CACHE_SLIDE_PAGE_OFFSET_SHIFT,
    DYLD_CACHE_SLIDE_PAGE_VALUE, DYLD_CACHE_SLIDE_V3_PAGE_ATTR_NO_REBASE,
    MAX_LEGACY_SLIDE_BYTES, PAGE_SIZE_FOR_SR_SLIDE, SLIDE_INFO_V2_HEADER_SIZE,
    SLIDE_INFO_V3_HEADER_SIZE, SLIDE_INFO_VERSION_2, SLIDE_INFO_VERSION_3, SLIDE_V3_AUTH_BIT,
    SLIDE_V3_BIND_BIT, SLIDE_V3_BOT43_MASK, SLIDE_V3_DELTA_MASK, SLIDE_V3_DELTA_SHIFT,
    SLIDE_V3_TOP8_MASK,
};
use alloc::sync::Arc;
use alloc::vec::Vec;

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
        if delta != 0 || page_off > last_off {
            return Err(Errno::Einval);
        }
    }
    Ok(count)
}
