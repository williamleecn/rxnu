//! Stage M60 (`v11.0.0` GA) — Authoritative Apple XNU `x86_64` `dyld` Shared Region & Multi-Mapping
//! Slide v2/v3 Pointer-Chain Rebasing Engine (`0x0000_7FF8_0000_0000`), implementing BSD `#294`
//! (`shared_region_check_np`) and `#536` (`shared_region_map_and_slide_2_np`) with `dyld_v1  x86_64` /
//! `dyld_v1  x86_64h` header validation, `VM_PROT_COW`/`VM_PROT_ZF`/`VM_PROT_SLIDE`/`VM_PROT_NOAUTH`,
//! `vm_shared_region_slide_page_v2`, `vm_shared_region_slide_page_v3`, and legacy offset-table fallback.

use crate::errno::{BsdResult, Errno};
pub use crate::shared_region_consts::*;
use crate::vfs::FdTable;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_mach::vm::{TaskVmSpace, VmProt};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldCacheHeaderSummary {
    pub is_haswell_x86_64h: bool,
    pub mapping_offset: u32,
    pub mapping_count: u32,
    pub uuid: [u8; 16],
}

/// Validates an Apple `dyld_cache_header` (`"dyld_v1  x86_64\0"` or `"dyld_v1  x86_64h"`) if the file
/// begins with `"dyld_v1 "`. Rejects malformed or foreign-architecture `dyld_v1` headers with `EINVAL`.
pub fn inspect_dyld_cache_header(file_bytes: &[u8]) -> BsdResult<Option<DyldCacheHeaderSummary>> {
    if file_bytes.len() < 8 || &file_bytes[0..8] != b"dyld_v1 " {
        return Ok(None);
    }
    if file_bytes.len() < DYLD_CACHE_HEADER_MIN_SIZE {
        return Err(Errno::Einval);
    }
    let magic: &[u8; 16] = file_bytes[0..16].try_into().unwrap();
    let is_haswell = if magic == DYLD_CACHE_MAGIC_X86_64H {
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

/// Applies Apple XNU `vm_shared_region_slide_page_v2` pointer-chain rebasing across `seg_buf`.
/// Returns the total number of pointers rebased across all 4 KiB pages in `seg_buf`.
pub fn apply_slide_info_v2(seg_buf: &mut [u8], slide_info: &[u8], slide: u32) -> BsdResult<u64> {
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

    if version != SLIDE_INFO_VERSION_2 || page_size != PAGE_SIZE_FOR_SR_SLIDE || delta_mask == 0 {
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

    let num_pages = (seg_buf.len() + PAGE_SIZE_FOR_SR_SLIDE - 1) / PAGE_SIZE_FOR_SR_SLIDE;
    if num_pages > page_starts_count {
        return Err(Errno::Einval);
    }

    let is_64 = (delta_mask >> 32) != 0;
    let ctz = delta_mask.trailing_zeros();
    let rd_u16 = |off: usize| -> BsdResult<u16> {
        let s = slide_info.get(off..off + 2).ok_or(Errno::Einval)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    };

    let mut total_rebased = 0u64;
    for page_idx in 0..num_pages {
        let page_start = page_idx * PAGE_SIZE_FOR_SR_SLIDE;
        let page_end = (page_start + PAGE_SIZE_FOR_SR_SLIDE).min(seg_buf.len());
        let page_slice = &mut seg_buf[page_start..page_end];
        let page_entry = rd_u16(page_starts_offset + page_idx * 2)?;

        if page_entry == DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE {
            continue;
        }
        if (page_entry & DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA) != 0 {
            let mut chain_idx = (page_entry & DYLD_CACHE_SLIDE_PAGE_VALUE) as usize;
            loop {
                if chain_idx >= page_extras_count {
                    return Err(Errno::Einval);
                }
                let info = rd_u16(page_extras_offset + chain_idx * 2)?;
                let start_off =
                    ((info & DYLD_CACHE_SLIDE_PAGE_VALUE) as usize) << DYLD_CACHE_SLIDE_PAGE_OFFSET_SHIFT;
                total_rebased += rebase_v2_chain(
                    page_slice,
                    start_off,
                    slide,
                    is_64,
                    delta_mask,
                    ctz,
                    value_add,
                )?;
                if (info & DYLD_CACHE_SLIDE_PAGE_ATTR_END) != 0 {
                    break;
                }
                chain_idx += 1;
            }
        } else {
            let start_off =
                ((page_entry & DYLD_CACHE_SLIDE_PAGE_VALUE) as usize) << DYLD_CACHE_SLIDE_PAGE_OFFSET_SHIFT;
            total_rebased += rebase_v2_chain(
                page_slice,
                start_off,
                slide,
                is_64,
                delta_mask,
                ctz,
                value_add,
            )?;
        }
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
    if required > slide_info.len() {
        return Err(Errno::Einval);
    }
    let num_pages = (seg_buf.len() + PAGE_SIZE_FOR_SR_SLIDE - 1) / PAGE_SIZE_FOR_SR_SLIDE;
    if num_pages > page_starts_count {
        return Err(Errno::Einval);
    }

    let mut total_rebased = 0u64;
    for page_idx in 0..num_pages {
        let s_off = SLIDE_INFO_V3_HEADER_SIZE + page_idx * 2;
        let page_entry = u16::from_le_bytes([slide_info[s_off], slide_info[s_off + 1]]);
        if page_entry == DYLD_CACHE_SLIDE_V3_PAGE_ATTR_NO_REBASE {
            continue;
        }
        let page_start = page_idx * PAGE_SIZE_FOR_SR_SLIDE;
        let page_end = (page_start + PAGE_SIZE_FOR_SR_SLIDE).min(seg_buf.len());
        let page = &mut seg_buf[page_start..page_end];

        let mut loc = 0usize;
        let mut delta = page_entry as usize;
        loop {
            loc = loc.checked_add(delta).ok_or(Errno::Einval)?;
            if loc.checked_add(8).ok_or(Errno::Einval)? > page.len() {
                return Err(Errno::Einval);
            }
            let raw = u64::from_le_bytes(page[loc..loc + 8].try_into().unwrap());
            if (raw & SLIDE_V3_BIND_BIT) != 0 {
                return Err(Errno::Einval);
            }
            delta = (((raw & SLIDE_V3_DELTA_MASK) >> SLIDE_V3_DELTA_SHIFT) as usize) * 8;
            let new_val = if (raw & SLIDE_V3_AUTH_BIT) != 0 {
                (raw & 0xFFFF_FFFF)
                    .wrapping_add(value_add)
                    .wrapping_add(slide as u64)
            } else {
                let top8 = raw & SLIDE_V3_TOP8_MASK;
                let bot43 = raw & SLIDE_V3_BOT43_MASK;
                let target = (top8 << 13) | bot43;
                if target != 0 {
                    target.wrapping_add(value_add).wrapping_add(slide as u64)
                } else {
                    0
                }
            };
            page[loc..loc + 8].copy_from_slice(&new_val.to_le_bytes());
            total_rebased += 1;
            if delta == 0 {
                break;
            }
        }
    }
    Ok(total_rebased)
}

struct PreparedSlidSegment {
    target_va: u64,
    size_bytes: usize,
    bytes: Vec<u8>,
    prot: VmProt,
}

struct PreparedSharedRegionPlan {
    lowest_mapped: Option<u64>,
    primary_slide: u64,
    cache_uuid: [u8; 16],
    has_header: bool,
    segments: Vec<PreparedSlidSegment>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SharedRegionState {
    pub mapped_start_address: Option<u64>,
    pub slide_bytes: u64,
    pub cache_uuid: [u8; 16],
    pub has_validated_header: bool,
    pub segment_count: u32,
    pub rebased_pointers: u64,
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

    fn build_plan(
        caller_vm: &mut TaskVmSpace,
        fds: &FdTable,
        files_count: u32,
        files_uptr: u64,
        mappings_count: u32,
        mappings_uptr: u64,
        telemetry: Option<&SharedRegionTelemetry>,
    ) -> BsdResult<(PreparedSharedRegionPlan, u64)> {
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

        let mut map_cursor = 0usize;
        let mut lowest_mapped: Option<u64> = None;
        let mut primary_slide = 0u64;
        let mut cache_uuid = [0u8; 16];
        let mut has_header = false;
        let mut total_rebased = 0u64;
        let mut segments = Vec::with_capacity(mappings_count as usize);

        for f_idx in 0..(files_count as usize) {
            let sf = SharedFileNp::decode(
                &files_raw[f_idx * SharedFileNp::SIZE..(f_idx + 1) * SharedFileNp::SIZE],
            )?;
            if (sf.sf_slide & 0xFFF) != 0 {
                return Err(Errno::Einval);
            }
            let file_bytes = fds.get_regular_file_bytes(sf.sf_fd)?;
            if let Some(hdr) = inspect_dyld_cache_header(&file_bytes)? {
                if f_idx == 0 {
                    cache_uuid = hdr.uuid;
                    has_header = true;
                }
                if let Some(t) = telemetry {
                    t.validated_headers.fetch_add(1, Ordering::Relaxed);
                }
            }

            let slide = sf.sf_slide as u64;
            if f_idx == 0 {
                primary_slide = slide;
            }

            for _ in 0..(sf.sf_mappings_count as usize) {
                if map_cursor >= (mappings_count as usize) {
                    return Err(Errno::Einval);
                }
                let m = SharedFileMappingSlideNp::decode(
                    &mappings_raw[map_cursor * SharedFileMappingSlideNp::SIZE
                        ..(map_cursor + 1) * SharedFileMappingSlideNp::SIZE],
                )?;
                map_cursor += 1;

                if m.sms_size == 0 || (m.sms_address & 0xFFF) != 0 {
                    return Err(Errno::Einval);
                }
                let target_va = m.sms_address.checked_add(slide).ok_or(Errno::Einval)?;
                let end_va = target_va.checked_add(m.sms_size).ok_or(Errno::Einval)?;
                if target_va < SHARED_REGION_BASE_X86_64
                    || end_va > SHARED_REGION_BASE_X86_64 + SHARED_REGION_SIZE_X86_64
                {
                    return Err(Errno::Einval);
                }

                let m_sz = m.sms_size as usize;
                let is_zf = (m.sms_max_prot & VM_PROT_ZF) != 0;
                let mut seg_buf = if is_zf {
                    if let Some(t) = telemetry {
                        t.zero_fill_segments.fetch_add(1, Ordering::Relaxed);
                    }
                    vec![0u8; m_sz]
                } else {
                    let f_off = m.sms_file_offset as usize;
                    if f_off.checked_add(m_sz).ok_or(Errno::Einval)? > file_bytes.len() {
                        return Err(Errno::Einval);
                    }
                    file_bytes[f_off..f_off + m_sz].to_vec()
                };

                if (m.sms_max_prot & VM_PROT_SLIDE) != 0
                    && m.sms_slide_start != 0
                    && m.sms_slide_size >= 8
                {
                    let slide_sz = m.sms_slide_size as usize;
                    if slide_sz > MAX_SLIDE_INFO_BYTES {
                        return Err(Errno::Einval);
                    }
                    let slide_raw = caller_vm
                        .read_user_bytes(m.sms_slide_start, slide_sz)
                        .map_err(Errno::from_kern_return)?;
                    let maybe_ver = u32::from_le_bytes(slide_raw[0..4].try_into().unwrap());
                    let maybe_pgsz = if slide_raw.len() >= 8 {
                        u32::from_le_bytes(slide_raw[4..8].try_into().unwrap()) as usize
                    } else {
                        0
                    };

                    if maybe_ver == SLIDE_INFO_VERSION_2 && maybe_pgsz == PAGE_SIZE_FOR_SR_SLIDE {
                        let n = apply_slide_info_v2(&mut seg_buf, &slide_raw, sf.sf_slide)?;
                        total_rebased += n;
                        if let Some(t) = telemetry {
                            t.v2_slid_segments.fetch_add(1, Ordering::Relaxed);
                            t.rebased_pointers.fetch_add(n, Ordering::Relaxed);
                        }
                    } else if maybe_ver == SLIDE_INFO_VERSION_3
                        && maybe_pgsz == PAGE_SIZE_FOR_SR_SLIDE
                    {
                        let n = apply_slide_info_v3(&mut seg_buf, &slide_raw, sf.sf_slide)?;
                        total_rebased += n;
                        if let Some(t) = telemetry {
                            t.v3_slid_segments.fetch_add(1, Ordering::Relaxed);
                            t.rebased_pointers.fetch_add(n, Ordering::Relaxed);
                        }
                    } else {
                        if (slide_sz & 7) != 0 || slide_sz > MAX_LEGACY_SLIDE_BYTES {
                            return Err(Errno::Einval);
                        }
                        let mut n = 0u64;
                        for chunk in slide_raw.chunks_exact(8) {
                            let rel_off = u64::from_le_bytes(chunk.try_into().unwrap()) as usize;
                            if rel_off.saturating_add(8) > seg_buf.len() {
                                return Err(Errno::Einval);
                            }
                            let orig_ptr = u64::from_le_bytes(
                                seg_buf[rel_off..rel_off + 8].try_into().unwrap(),
                            );
                            let slid_ptr = orig_ptr.wrapping_add(slide);
                            seg_buf[rel_off..rel_off + 8].copy_from_slice(&slid_ptr.to_le_bytes());
                            n += 1;
                        }
                        total_rebased += n;
                        if let Some(t) = telemetry {
                            t.legacy_slid_segments.fetch_add(1, Ordering::Relaxed);
                            t.rebased_pointers.fetch_add(n, Ordering::Relaxed);
                        }
                    }
                }

                let init_bits = m.sms_init_prot & 0x07;
                let max_bits = m.sms_max_prot & 0x07;
                if (init_bits & !max_bits) != 0 {
                    return Err(Errno::Einval);
                }
                let prot = VmProt::from_mach_prot(init_bits).map_err(Errno::from_kern_return)?;
                lowest_mapped = Some(match lowest_mapped {
                    Some(cur) => cur.min(target_va),
                    None => target_va,
                });
                segments.push(PreparedSlidSegment {
                    target_va,
                    size_bytes: m_sz,
                    bytes: seg_buf,
                    prot,
                });
            }
        }

        if map_cursor != (mappings_count as usize) {
            return Err(Errno::Einval);
        }

        if let Some(t) = telemetry {
            t.map_calls.fetch_add(1, Ordering::Relaxed);
            t.mapped_segments
                .fetch_add(segments.len() as u64, Ordering::Relaxed);
        }

        Ok((
            PreparedSharedRegionPlan {
                lowest_mapped,
                primary_slide,
                cache_uuid,
                has_header,
                segments,
            },
            total_rebased,
        ))
    }

    fn commit_plan(&mut self, target_vm: &mut TaskVmSpace, plan: PreparedSharedRegionPlan, rebased: u64) -> BsdResult<()> {
        let seg_cnt = plan.segments.len() as u32;
        for seg in plan.segments {
            target_vm
                .map_fixed_range(seg.target_va, seg.size_bytes, &seg.bytes, seg.prot)
                .map_err(Errno::from_kern_return)?;
        }
        self.mapped_start_address = plan.lowest_mapped;
        self.slide_bytes = plan.primary_slide;
        self.cache_uuid = plan.cache_uuid;
        self.has_validated_header = plan.has_header;
        self.segment_count = seg_cnt;
        self.rebased_pointers = rebased;
        Ok(())
    }

    /// Maps & slides shared cache pages directly into `caller_vm` (used for task-tree-scoped native `#536` calls
    /// so unmodified BaseSystem binaries retain `EINVAL` on `#294` while the caller and its `fork()`ed children
    /// execute live slid segments at `0x0000_7FF8_0000_0000 + slide`).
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
        let (plan, rebased) = Self::build_plan(
            caller_vm,
            fds,
            files_count,
            files_uptr,
            mappings_count,
            mappings_uptr,
            telemetry,
        )?;
        self.commit_plan(caller_vm, plan, rebased)
    }

    /// Maps & slides shared cache pages into `shared_region_vm` (system-wide or task-local) while
    /// reading input descriptors from `caller_vm`!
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
        let (plan, rebased) = Self::build_plan(
            caller_vm,
            fds,
            files_count,
            files_uptr,
            mappings_count,
            mappings_uptr,
            telemetry,
        )?;
        self.commit_plan(shared_region_vm, plan, rebased)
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
