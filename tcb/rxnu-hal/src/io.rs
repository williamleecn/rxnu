//! Bounds-checked MMIO region (`IoMem`), RAM-excluded dynamic uncacheable/write-back aperture mapper, and `DmaCoherent<T>`.

#[path = "io_dma.rs"]
mod io_dma;
#[path = "io_page_sync.rs"]
mod io_page_sync;
#[path = "io_scanline.rs"]
mod io_scanline;
pub use io_dma::*;
pub use io_scanline::*;

#[cfg(not(feature = "rkext-guest"))]
use crate::mm::{is_protected_kernel_phys_range, PagePerms};
use crate::mm::{
    alloc_frame, dealloc_frame, direct_map_limit, phys_to_virt_ptr, PhysFrame, PAGE_SIZE,
};
use crate::HalError;
use alloc::boxed::Box;
use rxnu_boot_proto::PixelFormat;

/// Marker trait for plain-old-data types safe for DMA / MMIO transfer.
///
/// # Safety
/// Implementors must be `Copy + 'static` with no pointers or invalid bit patterns.
pub unsafe trait Pod: Copy + Send + Sync + 'static {}

unsafe impl Pod for u8 {}
unsafe impl Pod for u16 {}
unsafe impl Pod for u32 {}
unsafe impl Pod for u64 {}
unsafe impl Pod for usize {}
unsafe impl<T: Pod, const N: usize> Pod for [T; N] {}

/// Branchlessly swaps Red (`bits 0..8`) and Blue (`bits 16..24`) in both packed 32-bit lanes
/// of a 64-bit `R8G8B8X8` <-> `B8G8R8X8` framebuffer word.
#[inline(always)]
pub const fn swap_rb_lanes_u64(word: u64) -> u64 {
    (word & 0xFF00_FF00_FF00_FF00)
        | ((word & 0x0000_00FF_0000_00FF) << 16)
        | ((word & 0x00FF_0000_00FF_0000) >> 16)
}

/// Transforms a packed 2-pixel 64-bit UEFI GOP word into `B8G8R8X8_UNORM` layout.
#[inline(always)]
pub const fn transform_gop_u64_to_bgrx(word: u64, format: PixelFormat) -> u64 {
    match format {
        PixelFormat::Rgbx8888 => swap_rb_lanes_u64(word),
        PixelFormat::Bgrx8888 | PixelFormat::None => word,
    }
}

/// Capability-checked MMIO / linear framebuffer / DMA memory window.
pub struct IoMem {
    base_vaddr: usize,
    size_bytes: usize,
    is_uncacheable_mmio: bool,
    owned_backing: Option<PhysFrame>,
    owned_sim_words: Option<Box<[u64]>>,
    mmio_unmap_range: Option<(u64, usize)>,
}

// SAFETY: `IoMem` represents a fixed MMIO or pinned physical/simulated window; accesses are bounds-checked & volatile.
unsafe impl Send for IoMem {}
unsafe impl Sync for IoMem {}

impl IoMem {
    /// Maps a hardware MMIO physical aperture (`PCIe ECAM`, `BAR`, `LAPIC`, `VT-d`)
    /// with uncacheable (`PCD|PWT|NX`) kernel attributes, strictly rejecting any overlap with
    /// usable system RAM or protected kernel text/data/page-table/heap memory!
    pub fn map_mmio(phys_addr: u64, size_bytes: usize) -> Result<Self, HalError> {
        let mut base_va = 0usize;
        let mut page_va = 0u64;
        let mut pages = 0usize;
        #[cfg(not(feature = "rkext-guest"))]
        let rc =
            kmod_shared_map_mmio(phys_addr, size_bytes, &mut base_va, &mut page_va, &mut pages);
        #[cfg(feature = "rkext-guest")]
        let rc = unsafe {
            io_dma::__rxnu_sym_map_mmio(
                phys_addr,
                size_bytes,
                &mut base_va,
                &mut page_va,
                &mut pages,
            )
        };
        if rc != 0 {
            return Err(HalError::InvalidArgument);
        }
        Ok(Self {
            base_vaddr: base_va,
            size_bytes,
            is_uncacheable_mmio: true,
            owned_backing: None,
            owned_sim_words: None,
            mmio_unmap_range: Some((page_va, pages)),
        })
    }

    /// Maps a linear framebuffer physical aperture (`UEFI GOP VRAM`) into `[MMIO_VM_BASE..MMIO_VM_LIMIT)`
    /// with cacheable Write-Back (`PagePerms::KERNEL_RW`) attributes — matching `WindowServer`'s
    /// `PagePerms::USER_RW` mapping and eliminating uncacheable MMIO traps on software cursor blits —
    /// while enforcing identical RAM/protected-kernel-range exclusion and `Drop` unmap cleanup.
    pub fn map_framebuffer_wb(phys_addr: u64, size_bytes: usize) -> Result<Self, HalError> {
        #[cfg(feature = "rkext-guest")]
        {
            let mut io = Self::map_mmio(phys_addr, size_bytes)?;
            io.is_uncacheable_mmio = false;
            return Ok(io);
        }
        #[cfg(not(feature = "rkext-guest"))]
        {
            let mut base_va = 0usize;
            let mut page_va = 0u64;
            let mut pages = 0usize;
            let rc = io_dma::map_aperture_with_perms(
                phys_addr,
                size_bytes,
                PagePerms::KERNEL_FB_WC,
                &mut base_va,
                &mut page_va,
                &mut pages,
            );
            if rc != 0 {
                return Err(HalError::InvalidArgument);
            }
            Ok(Self {
                base_vaddr: base_va,
                size_bytes,
                is_uncacheable_mmio: false,
                owned_backing: None,
                owned_sim_words: None,
                mmio_unmap_range: Some((page_va, pages)),
            })
        }
    }

    /// Creates a bounds-checked volatile window over an allocated DMA buffer physical range,
    /// strictly rejecting any overlap with protected static kernel physical ranges
    /// (low 1 MiB, kernel `.text`/`.data`, root `PML4`, initial kernel heap, and boot archive).
    pub fn from_phys_range(phys_addr: u64, size_bytes: usize) -> Result<Self, HalError> {
        if size_bytes == 0 {
            return Err(HalError::InvalidArgument);
        }
        let end = phys_addr
            .checked_add(size_bytes as u64)
            .ok_or(HalError::OutOfBounds)?;
        if end > direct_map_limit() {
            return Err(HalError::OutOfBounds);
        }
        #[cfg(not(feature = "rkext-guest"))]
        if is_protected_kernel_phys_range(phys_addr, size_bytes) {
            return Err(HalError::InvalidArgument);
        }
        Ok(Self {
            base_vaddr: phys_to_virt_ptr(phys_addr) as usize,
            size_bytes,
            is_uncacheable_mmio: false,
            owned_backing: None,
            owned_sim_words: None,
            mmio_unmap_range: None,
        })
    }

    pub fn alloc_ram_backed_test_window(size_bytes: usize) -> Result<Self, HalError> {
        if size_bytes == 0 || size_bytes > PAGE_SIZE {
            return Err(HalError::InvalidArgument);
        }
        let frame = alloc_frame()?;
        let vaddr = phys_to_virt_ptr(frame.phys_addr()) as usize;
        Ok(Self {
            base_vaddr: vaddr,
            size_bytes,
            is_uncacheable_mmio: false,
            owned_backing: Some(frame),
            owned_sim_words: None,
            mmio_unmap_range: None,
        })
    }

    /// Allocates an 8-byte-aligned zeroed simulated `IoMem` buffer (supporting multi-page VRAM apertures in tests).
    pub fn alloc_simulated(size_bytes: usize) -> Result<Self, HalError> {
        if size_bytes == 0 {
            return Err(HalError::InvalidArgument);
        }
        let word_len = size_bytes.div_ceil(8);
        let mut backing = alloc::vec![0u64; word_len].into_boxed_slice();
        let base_vaddr = backing.as_mut_ptr() as usize;
        Ok(Self {
            base_vaddr,
            size_bytes,
            is_uncacheable_mmio: false,
            owned_backing: None,
            owned_sim_words: Some(backing),
            mmio_unmap_range: None,
        })
    }

    #[inline]
    pub(crate) const fn base_vaddr_raw(&self) -> usize {
        self.base_vaddr
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.size_bytes
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.size_bytes == 0
    }

    #[inline]
    fn check_access(&self, offset: usize, width: usize) -> Result<usize, HalError> {
        if (offset & (width - 1)) != 0 {
            return Err(HalError::MisalignedAccess);
        }
        let end = offset.checked_add(width).ok_or(HalError::OutOfBounds)?;
        if end > self.size_bytes {
            return Err(HalError::OutOfBounds);
        }
        Ok(self.base_vaddr + offset)
    }

    pub fn read_u8(&self, offset: usize) -> Result<u8, HalError> {
        let addr = self.check_access(offset, 1)?;
        Ok(unsafe { core::ptr::read_volatile(addr as *const u8) })
    }

    pub fn write_u8(&self, offset: usize, val: u8) -> Result<(), HalError> {
        let addr = self.check_access(offset, 1)?;
        unsafe {
            core::ptr::write_volatile(addr as *mut u8, val);
        }
        Ok(())
    }

    pub fn read_u16(&self, offset: usize) -> Result<u16, HalError> {
        let addr = self.check_access(offset, 2)?;
        Ok(unsafe { core::ptr::read_volatile(addr as *const u16) })
    }

    pub fn write_u16(&self, offset: usize, val: u16) -> Result<(), HalError> {
        let addr = self.check_access(offset, 2)?;
        unsafe {
            core::ptr::write_volatile(addr as *mut u16, val);
        }
        Ok(())
    }

    pub fn read_u32(&self, offset: usize) -> Result<u32, HalError> {
        let addr = self.check_access(offset, 4)?;
        Ok(unsafe { core::ptr::read_volatile(addr as *const u32) })
    }

    pub fn write_u32(&self, offset: usize, val: u32) -> Result<(), HalError> {
        let addr = self.check_access(offset, 4)?;
        unsafe {
            core::ptr::write_volatile(addr as *mut u32, val);
        }
        Ok(())
    }

    /// Bulk bounds- and 4-byte-alignment-checked 32-bit scanline/aperture read across `[offset .. offset + dst.len() * 4)`.
    pub fn read_u32_slice(&self, offset: usize, dst: &mut [u32]) -> Result<(), HalError> {
        if (offset & 3) != 0 || (self.base_vaddr & 3) != 0 {
            return Err(HalError::MisalignedAccess);
        }
        let byte_len = dst.len().checked_mul(4).ok_or(HalError::OutOfBounds)?;
        let end = offset.checked_add(byte_len).ok_or(HalError::OutOfBounds)?;
        if end > self.size_bytes {
            return Err(HalError::OutOfBounds);
        }
        let src_ptr = (self.base_vaddr + offset) as *const u32;
        for (i, slot) in dst.iter_mut().enumerate() {
            *slot = unsafe { core::ptr::read_volatile(src_ptr.add(i)) };
        }
        Ok(())
    }

    /// Bulk bounds- and 4-byte-alignment-checked 32-bit scanline/aperture write across `[offset .. offset + src.len() * 4)`.
    pub fn write_u32_slice(&self, offset: usize, src: &[u32]) -> Result<(), HalError> {
        if (offset & 3) != 0 || (self.base_vaddr & 3) != 0 {
            return Err(HalError::MisalignedAccess);
        }
        let byte_len = src.len().checked_mul(4).ok_or(HalError::OutOfBounds)?;
        let end = offset.checked_add(byte_len).ok_or(HalError::OutOfBounds)?;
        if end > self.size_bytes {
            return Err(HalError::OutOfBounds);
        }
        let dst_ptr = (self.base_vaddr + offset) as *mut u32;
        for (i, &word) in src.iter().enumerate() {
            unsafe {
                core::ptr::write_volatile(dst_ptr.add(i), word);
            }
        }
        Ok(())
    }

    pub fn read_u64(&self, offset: usize) -> Result<u64, HalError> {
        let addr = self.check_access(offset, 8)?;
        Ok(unsafe { core::ptr::read_volatile(addr as *const u64) })
    }

    pub fn write_u64(&self, offset: usize, val: u64) -> Result<(), HalError> {
        let addr = self.check_access(offset, 8)?;
        unsafe {
            core::ptr::write_volatile(addr as *mut u64, val);
        }
        Ok(())
    }

    /// Bulk bounds-checked byte read from a RAM-backed DMA window (`!is_uncacheable_mmio`) with
    /// an acquire memory fence, falling back to volatile byte reads for uncacheable MMIO apertures.
    pub fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), HalError> {
        if dst.is_empty() {
            return Ok(());
        }
        let end = offset.checked_add(dst.len()).ok_or(HalError::OutOfBounds)?;
        if end > self.size_bytes {
            return Err(HalError::OutOfBounds);
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        let src_ptr = (self.base_vaddr + offset) as *const u8;
        if !self.is_uncacheable_mmio {
            unsafe {
                core::ptr::copy_nonoverlapping(src_ptr, dst.as_mut_ptr(), dst.len());
            }
        } else {
            for (i, slot) in dst.iter_mut().enumerate() {
                *slot = unsafe { core::ptr::read_volatile(src_ptr.add(i)) };
            }
        }
        Ok(())
    }

    /// Bulk bounds-checked byte write into a RAM-backed DMA window (`!is_uncacheable_mmio`) with
    /// a trailing release memory fence, falling back to volatile byte writes for MMIO apertures.
    pub fn write_bytes(&self, offset: usize, src: &[u8]) -> Result<(), HalError> {
        if src.is_empty() {
            return Ok(());
        }
        let end = offset.checked_add(src.len()).ok_or(HalError::OutOfBounds)?;
        if end > self.size_bytes {
            return Err(HalError::OutOfBounds);
        }
        let dst_ptr = (self.base_vaddr + offset) as *mut u8;
        if !self.is_uncacheable_mmio {
            unsafe {
                core::ptr::copy_nonoverlapping(src.as_ptr(), dst_ptr, src.len());
            }
        } else {
            for (i, &b) in src.iter().enumerate() {
                unsafe {
                    core::ptr::write_volatile(dst_ptr.add(i), b);
                }
            }
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        Ok(())
    }
}

impl Drop for IoMem {
    fn drop(&mut self) {
        if let Some((vaddr_page, num_pages)) = self.mmio_unmap_range.take() {
            #[cfg(not(feature = "rkext-guest"))]
            kmod_shared_unmap_mmio(vaddr_page, num_pages);
            #[cfg(feature = "rkext-guest")]
            unsafe {
                io_dma::__rxnu_sym_unmap_mmio(vaddr_page, num_pages);
            }
        }
        if let Some(frame) = self.owned_backing.take() {
            dealloc_frame(frame);
        }
        let _ = self.owned_sim_words.take();
    }
}
