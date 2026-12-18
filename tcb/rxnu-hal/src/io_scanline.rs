//! Per-scanline 64-bit word diff, `Rgbx8888`/`Bgrx8888` conversion, 64-bit FNV-1a digest,
//! and 64-pixel dirty-tile mask/bounds extraction for Dual-Head `VirtIO-GPU` scanout mirroring.

use crate::mm::PAGE_SIZE;
use crate::HalError;
use rxnu_boot_proto::PixelFormat;

use super::{transform_gop_u64_to_bgrx, IoMem};

/// 64-bit FNV-1a offset basis used for per-scanline framebuffer digests.
pub const SCANLINE_FNV1A64_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
/// 64-bit FNV-1a prime multiplier used for per-scanline framebuffer digests.
pub const SCANLINE_FNV1A64_PRIME: u64 = 0x0000_0100_0000_01B3;

/// Mixes one transformed 64-bit (`2`-pixel `B8G8R8X8_UNORM`) word into a 64-bit FNV-1a accumulator.
#[inline(always)]
pub const fn fnv1a64_mix_u64(hash: u64, word: u64) -> u64 {
    (hash ^ word).wrapping_mul(SCANLINE_FNV1A64_PRIME)
}

/// Result of diffing, copying, and hashing a single `width_px` scanline in 64-bit (`2`-pixel) words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanlineDiffDigest {
    pub row_hash: u64,
    pub tile_dirty_mask: u32,
    pub tile_min_x: [u16; 32],
    pub tile_max_x: [u16; 32],
    pub dirty_words: u32,
}

impl ScanlineDiffDigest {
    pub const CLEAN_EMPTY: Self = Self {
        row_hash: SCANLINE_FNV1A64_OFFSET_BASIS,
        tile_dirty_mask: 0,
        tile_min_x: [u16::MAX; 32],
        tile_max_x: [0; 32],
        dirty_words: 0,
    };
}

impl IoMem {
    /// Compares every 64-bit (`2`-pixel) word on a `width_px` scanline from `self` at `src_row_off`
    /// directly against `dst_pages` at `dst_row_off + word_idx * 8` (transforming via `format` into
    /// `B8G8R8X8_UNORM`), writing `dst_pages` whenever `cur_word != prev_word` so zero hash-collision
    /// false negatives are possible (`100.0%` pixel-exact parity), while accumulating a 64-bit FNV-1a
    /// row hash and 32 x `64px` dirty-tile horizontal `[min_x, max_x]` bounds.
    pub fn diff_copy_and_hash_scanline_u64(
        &self,
        src_row_off: usize,
        dst_pages: &[IoMem],
        dst_row_off: usize,
        width_px: u32,
        format: PixelFormat,
    ) -> Result<ScanlineDiffDigest, HalError> {
        if self.is_uncacheable_mmio {
            return Err(HalError::InvalidArgument);
        }
        if (src_row_off & 7) != 0 || (dst_row_off & 7) != 0 || (self.base_vaddr & 7) != 0 {
            return Err(HalError::MisalignedAccess);
        }
        let words_per_row = (width_px as usize) / 2;
        let row_bytes = words_per_row.checked_mul(8).ok_or(HalError::OutOfBounds)?;
        let src_end = src_row_off
            .checked_add(row_bytes)
            .ok_or(HalError::OutOfBounds)?;
        if src_end > self.size_bytes {
            return Err(HalError::OutOfBounds);
        }
        if words_per_row == 0 {
            return Ok(ScanlineDiffDigest::CLEAN_EMPTY);
        }

        let dst_end = dst_row_off
            .checked_add(row_bytes)
            .ok_or(HalError::OutOfBounds)?;
        let first_page = dst_row_off / PAGE_SIZE;
        let last_page = (dst_end - 1) / PAGE_SIZE;
        if last_page >= dst_pages.len() {
            return Err(HalError::OutOfBounds);
        }

        let src_addr = self.base_vaddr + src_row_off;
        for dst_page in &dst_pages[first_page..=last_page] {
            if dst_page.is_uncacheable_mmio || dst_page.mmio_unmap_range.is_some() {
                return Err(HalError::InvalidArgument);
            }
            if (dst_page.base_vaddr & 7) != 0 {
                return Err(HalError::MisalignedAccess);
            }
            if dst_page.size_bytes < PAGE_SIZE {
                return Err(HalError::OutOfBounds);
            }
            let dst_addr = dst_page.base_vaddr;
            if src_addr < dst_addr.saturating_add(PAGE_SIZE)
                && dst_addr < src_addr.saturating_add(row_bytes)
            {
                return Err(HalError::InvalidArgument);
            }
        }

        let mut row_hash = SCANLINE_FNV1A64_OFFSET_BASIS;
        let mut tile_dirty_mask: u32 = 0;
        let mut tile_min_x = [u16::MAX; 32];
        let mut tile_max_x = [0u16; 32];
        let mut dirty_words: u32 = 0;

        let src_base_ptr = src_addr as *const u64;
        let mut word_idx = 0usize;
        while word_idx < words_per_row {
            let cur_dst_off = dst_row_off + word_idx * 8;
            let p_idx = cur_dst_off / PAGE_SIZE;
            let p_word_off = (cur_dst_off % PAGE_SIZE) / 8;
            let chunk = (words_per_row - word_idx).min(512 - p_word_off);
            let dst_ptr = unsafe { (dst_pages[p_idx].base_vaddr as *mut u64).add(p_word_off) };
            let src_ptr = unsafe { src_base_ptr.add(word_idx) };

            for k in 0..chunk {
                let raw = unsafe { core::ptr::read_volatile(src_ptr.add(k)) };
                let cur_word = transform_gop_u64_to_bgrx(raw, format);
                row_hash = fnv1a64_mix_u64(row_hash, cur_word);
                let prev_word = unsafe { core::ptr::read_volatile(dst_ptr.add(k)) };
                if cur_word != prev_word {
                    unsafe {
                        core::ptr::write_volatile(dst_ptr.add(k), cur_word);
                    }
                    let w_idx = word_idx + k;
                    let px0 = (w_idx * 2).min((u16::MAX - 1) as usize) as u16;
                    let px1 = px0 + 1;
                    let t = ((px0 as usize) / 64).min(31);
                    tile_dirty_mask |= 1u32 << t;
                    if px0 < tile_min_x[t] {
                        tile_min_x[t] = px0;
                    }
                    if px1 > tile_max_x[t] {
                        tile_max_x[t] = px1;
                    }
                    dirty_words += 1;
                }
            }
            word_idx += chunk;
        }

        Ok(ScanlineDiffDigest {
            row_hash,
            tile_dirty_mask,
            tile_min_x,
            tile_max_x,
            dirty_words,
        })
    }

    /// Computes the 64-bit FNV-1a row hash over an already-copied `B8G8R8X8_UNORM` scanline in `dst_pages`.
    pub fn hash_ram_scanline_u64(
        dst_pages: &[IoMem],
        dst_row_off: usize,
        width_px: u32,
    ) -> Result<u64, HalError> {
        if (dst_row_off & 7) != 0 {
            return Err(HalError::MisalignedAccess);
        }
        let words_per_row = (width_px as usize) / 2;
        if words_per_row == 0 {
            return Ok(SCANLINE_FNV1A64_OFFSET_BASIS);
        }
        let row_bytes = words_per_row.checked_mul(8).ok_or(HalError::OutOfBounds)?;
        let dst_end = dst_row_off
            .checked_add(row_bytes)
            .ok_or(HalError::OutOfBounds)?;
        let first_page = dst_row_off / PAGE_SIZE;
        let last_page = (dst_end - 1) / PAGE_SIZE;
        if last_page >= dst_pages.len() {
            return Err(HalError::OutOfBounds);
        }
        for dst_page in &dst_pages[first_page..=last_page] {
            if dst_page.is_uncacheable_mmio || dst_page.mmio_unmap_range.is_some() {
                return Err(HalError::InvalidArgument);
            }
            if (dst_page.base_vaddr & 7) != 0 {
                return Err(HalError::MisalignedAccess);
            }
            if dst_page.size_bytes < PAGE_SIZE {
                return Err(HalError::OutOfBounds);
            }
        }

        let mut row_hash = SCANLINE_FNV1A64_OFFSET_BASIS;
        let mut word_idx = 0usize;
        while word_idx < words_per_row {
            let cur_dst_off = dst_row_off + word_idx * 8;
            let p_idx = cur_dst_off / PAGE_SIZE;
            let p_word_off = (cur_dst_off % PAGE_SIZE) / 8;
            let chunk = (words_per_row - word_idx).min(512 - p_word_off);
            let dst_ptr = unsafe { (dst_pages[p_idx].base_vaddr as *const u64).add(p_word_off) };
            for k in 0..chunk {
                let word = unsafe { core::ptr::read_volatile(dst_ptr.add(k)) };
                row_hash = fnv1a64_mix_u64(row_hash, word);
            }
            word_idx += chunk;
        }
        Ok(row_hash)
    }
}
