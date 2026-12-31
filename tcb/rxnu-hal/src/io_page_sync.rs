//! 4 KiB page diff-and-copy (`Rgbx8888`/`Bgrx8888`) and direct-mapped RAM shadow synchronization for `IoMem`.

use crate::mm::PAGE_SIZE;
use crate::HalError;
use rxnu_boot_proto::PixelFormat;

use super::{swap_rb_lanes_u64, transform_gop_u64_to_bgrx, IoMem};

impl IoMem {
    #[inline]
    fn validate_page_to_ram_u64(
        &self,
        src_page_offset: usize,
        dst_ram_page: &IoMem,
    ) -> Result<(*const u64, *mut u64), HalError> {
        if self.is_uncacheable_mmio
            || dst_ram_page.is_uncacheable_mmio
            || dst_ram_page.mmio_unmap_range.is_some()
        {
            return Err(HalError::InvalidArgument);
        }
        if (src_page_offset & 7) != 0
            || (self.base_vaddr & 7) != 0
            || (dst_ram_page.base_vaddr & 7) != 0
        {
            return Err(HalError::MisalignedAccess);
        }
        let src_end = src_page_offset
            .checked_add(PAGE_SIZE)
            .ok_or(HalError::OutOfBounds)?;
        if src_end > self.size_bytes || dst_ram_page.size_bytes < PAGE_SIZE {
            return Err(HalError::OutOfBounds);
        }
        let src_addr = self.base_vaddr + src_page_offset;
        let dst_addr = dst_ram_page.base_vaddr;
        if src_addr < dst_addr.saturating_add(PAGE_SIZE)
            && dst_addr < src_addr.saturating_add(PAGE_SIZE)
        {
            return Err(HalError::InvalidArgument);
        }
        Ok((src_addr as *const u64, dst_addr as *mut u64))
    }

    /// Bulk-copies one 4 KiB page (`512` `u64` words) from `self` at `src_page_offset` (Write-Back
    /// GOP BAR0 `map_framebuffer_wb`, direct-mapped RAM, or simulated `IoMem`) into `dst_ram_page`,
    /// transforming pixels into `B8G8R8X8_UNORM` layout according to `format`.
    pub fn copy_page_to_ram_u64(
        &self,
        src_page_offset: usize,
        dst_ram_page: &IoMem,
        format: PixelFormat,
    ) -> Result<(), HalError> {
        let (src_ptr, dst_ptr) = self.validate_page_to_ram_u64(src_page_offset, dst_ram_page)?;
        match format {
            PixelFormat::Bgrx8888 | PixelFormat::None => {
                for idx in 0..512 {
                    let word = unsafe { core::ptr::read_volatile(src_ptr.add(idx)) };
                    unsafe { core::ptr::write_volatile(dst_ptr.add(idx), word) };
                }
            }
            PixelFormat::Rgbx8888 => {
                for idx in 0..512 {
                    let word = unsafe { core::ptr::read_volatile(src_ptr.add(idx)) };
                    unsafe {
                        core::ptr::write_volatile(dst_ptr.add(idx), swap_rb_lanes_u64(word));
                    }
                }
            }
        }
        Ok(())
    }

    /// Fast bounds-checked 4 KiB page diff-and-copy from `self` at `src_page_offset` (Write-Back
    /// GOP BAR0 `map_framebuffer_wb`, direct-mapped RAM, or simulated `IoMem`) into `dst_ram_page`,
    /// transforming pixels into `B8G8R8X8_UNORM` layout (`Bgrx8888 | None` identity, `Rgbx8888`
    /// per-`u32`-lane `R <-> B` swap). Returns `Ok(false)` with zero writes when all 512 `u64`
    /// words match; otherwise updates changed `u64` words in `dst_ram_page` and invokes `on_changed(word_idx)`.
    pub fn diff_and_copy_page_to_ram_u64<F>(
        &self,
        src_page_offset: usize,
        dst_ram_page: &IoMem,
        format: PixelFormat,
        mut on_changed: F,
    ) -> Result<bool, HalError>
    where
        F: FnMut(usize),
    {
        let (src_ptr, dst_ptr) = self.validate_page_to_ram_u64(src_page_offset, dst_ram_page)?;
        let mut any_diff = 0u64;
        let mut i = 0usize;
        match format {
            PixelFormat::Bgrx8888 | PixelFormat::None => {
                while i < 512 {
                    let s0 = unsafe { core::ptr::read_volatile(src_ptr.add(i)) };
                    let s1 = unsafe { core::ptr::read_volatile(src_ptr.add(i + 1)) };
                    let s2 = unsafe { core::ptr::read_volatile(src_ptr.add(i + 2)) };
                    let s3 = unsafe { core::ptr::read_volatile(src_ptr.add(i + 3)) };
                    let d0 = unsafe { core::ptr::read_volatile(dst_ptr.add(i)) };
                    let d1 = unsafe { core::ptr::read_volatile(dst_ptr.add(i + 1)) };
                    let d2 = unsafe { core::ptr::read_volatile(dst_ptr.add(i + 2)) };
                    let d3 = unsafe { core::ptr::read_volatile(dst_ptr.add(i + 3)) };
                    any_diff |= (s0 ^ d0) | (s1 ^ d1) | (s2 ^ d2) | (s3 ^ d3);
                    i += 4;
                }
            }
            PixelFormat::Rgbx8888 => {
                while i < 512 {
                    let s0 = swap_rb_lanes_u64(unsafe { core::ptr::read_volatile(src_ptr.add(i)) });
                    let s1 =
                        swap_rb_lanes_u64(unsafe { core::ptr::read_volatile(src_ptr.add(i + 1)) });
                    let s2 =
                        swap_rb_lanes_u64(unsafe { core::ptr::read_volatile(src_ptr.add(i + 2)) });
                    let s3 =
                        swap_rb_lanes_u64(unsafe { core::ptr::read_volatile(src_ptr.add(i + 3)) });
                    let d0 = unsafe { core::ptr::read_volatile(dst_ptr.add(i)) };
                    let d1 = unsafe { core::ptr::read_volatile(dst_ptr.add(i + 1)) };
                    let d2 = unsafe { core::ptr::read_volatile(dst_ptr.add(i + 2)) };
                    let d3 = unsafe { core::ptr::read_volatile(dst_ptr.add(i + 3)) };
                    any_diff |= (s0 ^ d0) | (s1 ^ d1) | (s2 ^ d2) | (s3 ^ d3);
                    i += 4;
                }
            }
        }
        if any_diff == 0 {
            return Ok(false);
        }
        let mut changed_any = false;
        for word_idx in 0..512 {
            let raw = unsafe { core::ptr::read_volatile(src_ptr.add(word_idx)) };
            let cur = transform_gop_u64_to_bgrx(raw, format);
            let prev = unsafe { core::ptr::read_volatile(dst_ptr.add(word_idx)) };
            if cur != prev {
                unsafe { core::ptr::write_volatile(dst_ptr.add(word_idx), cur) };
                on_changed(word_idx);
                changed_any = true;
            }
        }
        Ok(changed_any)
    }

    /// Copies a 4 KiB direct-mapped RAM page (`from_phys_range`) into `dst` using normal
    /// vectorized loads (never permitted on MMIO apertures mapped via `map_mmio`).
    pub fn copy_ram_page_u64(&self, dst: &mut [u64; 512]) -> Result<(), HalError> {
        if self.mmio_unmap_range.is_some()
            || self.is_uncacheable_mmio
            || self.size_bytes < PAGE_SIZE
            || (self.base_vaddr & 7) != 0
        {
            return Err(HalError::InvalidArgument);
        }
        let src = unsafe { core::slice::from_raw_parts(self.base_vaddr as *const u64, 512) };
        dst.copy_from_slice(src);
        Ok(())
    }

    /// Fast-diffs a 4 KiB direct-mapped RAM page against `shadow` using an explicit 64-bit word
    /// loop (avoiding byte-wise `compiler_builtins::memcmp` under `-sse,-sse2` kernel targets).
    /// Returns immediately with zero callbacks when the page is unchanged; otherwise updates
    /// changed `u64` words in `shadow` and invokes `on_changed(word_index)` for each differing word.
    pub fn diff_and_sync_ram_page_u64<F>(
        &self,
        shadow: &mut [u64; 512],
        mut on_changed: F,
    ) -> Result<bool, HalError>
    where
        F: FnMut(usize),
    {
        if self.mmio_unmap_range.is_some()
            || self.is_uncacheable_mmio
            || self.size_bytes < PAGE_SIZE
            || (self.base_vaddr & 7) != 0
        {
            return Err(HalError::InvalidArgument);
        }
        let src = unsafe { core::slice::from_raw_parts(self.base_vaddr as *const u64, 512) };
        let mut first_dirty: usize = 512;
        let mut i = 0usize;
        while i < 512 {
            let diff = (src[i] ^ shadow[i])
                | (src[i + 1] ^ shadow[i + 1])
                | (src[i + 2] ^ shadow[i + 2])
                | (src[i + 3] ^ shadow[i + 3])
                | (src[i + 4] ^ shadow[i + 4])
                | (src[i + 5] ^ shadow[i + 5])
                | (src[i + 6] ^ shadow[i + 6])
                | (src[i + 7] ^ shadow[i + 7]);
            if diff != 0 {
                first_dirty = i;
                break;
            }
            i += 8;
        }
        if first_dirty == 512 {
            return Ok(false);
        }
        for idx in first_dirty..512 {
            let cur = src[idx];
            if cur != shadow[idx] {
                shadow[idx] = cur;
                on_changed(idx);
            }
        }
        Ok(true)
    }
}
