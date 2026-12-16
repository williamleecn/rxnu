//! Bounds-checked MMIO region (`IoMem`), RAM-excluded dynamic uncacheable/write-back aperture mapper, and `DmaCoherent<T>`.

#[cfg(not(feature = "rkext-guest"))]
use crate::mm::is_protected_kernel_phys_range;
use crate::mm::{
    alloc_frame, dealloc_frame, direct_map_limit, is_usable_ram_or_protected_phys_range,
    PagePerms, PhysFrame, KERNEL_PMAP, PAGE_SIZE,
};
use crate::HalError;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_boot_proto::PHYS_DIRECT_MAP_BASE;

/// Dedicated kernel virtual address window for dynamic PCIe ECAM, BAR MMIO, and GOP VRAM mappings.
const MMIO_VM_BASE: u64 = 0xFFFF_FF00_0000_0000;
const MMIO_VM_LIMIT: u64 = 0xFFFF_FF7F_0000_0000;
static NEXT_MMIO_VADDR: AtomicU64 = AtomicU64::new(MMIO_VM_BASE);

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

/// Capability-checked MMIO / device register window.
pub struct IoMem {
    base_vaddr: usize,
    size_bytes: usize,
    owned_backing: Option<PhysFrame>,
    mmio_unmap_range: Option<(u64, usize)>,
}

// SAFETY: `IoMem` represents a fixed MMIO or pinned physical window; register accesses are volatile.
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
        let rc =
            unsafe { __rxnu_sym_map_mmio(phys_addr, size_bytes, &mut base_va, &mut page_va, &mut pages) };
        if rc != 0 {
            return Err(HalError::InvalidArgument);
        }
        Ok(Self {
            base_vaddr: base_va,
            size_bytes,
            owned_backing: None,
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
            return Self::map_mmio(phys_addr, size_bytes);
        }
        #[cfg(not(feature = "rkext-guest"))]
        {
            let mut base_va = 0usize;
            let mut page_va = 0u64;
            let mut pages = 0usize;
            let rc = map_aperture_with_perms(
                phys_addr,
                size_bytes,
                PagePerms::KERNEL_RW,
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
                owned_backing: None,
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
            base_vaddr: (PHYS_DIRECT_MAP_BASE + phys_addr) as usize,
            size_bytes,
            owned_backing: None,
            mmio_unmap_range: None,
        })
    }

    pub fn alloc_ram_backed_test_window(size_bytes: usize) -> Result<Self, HalError> {
        if size_bytes == 0 || size_bytes > PAGE_SIZE {
            return Err(HalError::InvalidArgument);
        }
        let frame = alloc_frame()?;
        let vaddr = frame.direct_map_vaddr() as usize;
        Ok(Self {
            base_vaddr: vaddr,
            size_bytes,
            owned_backing: Some(frame),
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

    /// Copies a 4 KiB direct-mapped RAM page (`from_phys_range`) into `dst` using normal
    /// vectorized loads (never permitted on MMIO apertures mapped via `map_mmio`).
    pub fn copy_ram_page_u64(&self, dst: &mut [u64; 512]) -> Result<(), HalError> {
        if self.mmio_unmap_range.is_some() || self.size_bytes < PAGE_SIZE || (self.base_vaddr & 7) != 0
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
        if self.mmio_unmap_range.is_some() || self.size_bytes < PAGE_SIZE || (self.base_vaddr & 7) != 0
        {
            return Err(HalError::InvalidArgument);
        }
        let src = unsafe { core::slice::from_raw_parts(self.base_vaddr as *const u64, 512) };
        let mut any_diff = 0u64;
        let mut i = 0usize;
        while i < 512 {
            any_diff |= (src[i] ^ shadow[i])
                | (src[i + 1] ^ shadow[i + 1])
                | (src[i + 2] ^ shadow[i + 2])
                | (src[i + 3] ^ shadow[i + 3]);
            i += 4;
        }
        if any_diff == 0 {
            return Ok(false);
        }
        for idx in 0..512 {
            let cur = src[idx];
            if cur != shadow[idx] {
                shadow[idx] = cur;
                on_changed(idx);
            }
        }
        Ok(true)
    }
}

impl Drop for IoMem {
    fn drop(&mut self) {
        if let Some((vaddr_page, num_pages)) = self.mmio_unmap_range.take() {
            #[cfg(not(feature = "rkext-guest"))]
            kmod_shared_unmap_mmio(vaddr_page, num_pages);
            #[cfg(feature = "rkext-guest")]
            unsafe {
                __rxnu_sym_unmap_mmio(vaddr_page, num_pages);
            }
        }
        if let Some(frame) = self.owned_backing.take() {
            dealloc_frame(frame);
        }
    }
}

/// Coherent DMA buffer backed by a dedicated zeroed physical frame.
pub struct DmaCoherent<T: Pod> {
    frame: Option<PhysFrame>,
    iova: u64,
    _marker: core::marker::PhantomData<T>,
}

impl<T: Pod> DmaCoherent<T> {
    pub fn alloc_zeroed() -> Result<Self, HalError> {
        if core::mem::size_of::<T>() > PAGE_SIZE || core::mem::align_of::<T>() > PAGE_SIZE {
            return Err(HalError::InvalidArgument);
        }
        let frame = alloc_frame()?;
        let iova = frame.phys_addr();
        Ok(Self {
            frame: Some(frame),
            iova,
            _marker: core::marker::PhantomData,
        })
    }

    #[inline]
    pub const fn iova(&self) -> u64 {
        self.iova
    }

    pub fn read(&self) -> T {
        let vaddr = self.frame.as_ref().unwrap().direct_map_vaddr() as *const T;
        unsafe { core::ptr::read_volatile(vaddr) }
    }

    pub fn write(&mut self, value: T) {
        let vaddr = self.frame.as_ref().unwrap().direct_map_vaddr() as *mut T;
        unsafe {
            core::ptr::write_volatile(vaddr, value);
        }
    }
}

impl<T: Pod> Drop for DmaCoherent<T> {
    fn drop(&mut self) {
        if let Some(f) = self.frame.take() {
            dealloc_frame(f);
        }
    }
}

#[cfg(feature = "rkext-guest")]
extern "sysv64" {
    fn __rxnu_sym_map_mmio(
        phys: u64,
        size: usize,
        out_base_va: *mut usize,
        out_page_va: *mut u64,
        out_pages: *mut usize,
    ) -> i32;
    fn __rxnu_sym_unmap_mmio(page_va: u64, pages: usize);
}

fn map_aperture_with_perms(
    phys_addr: u64,
    size_bytes: usize,
    perms: PagePerms,
    out_base_va: *mut usize,
    out_page_va: *mut u64,
    out_pages: *mut usize,
) -> i32 {
    if size_bytes == 0 || out_base_va.is_null() || out_page_va.is_null() || out_pages.is_null() {
        return -1;
    }
    let phys_page = phys_addr & !0xFFFu64;
    let page_offset = (phys_addr - phys_page) as usize;
    let Some(total_len) = page_offset.checked_add(size_bytes) else {
        return -1;
    };
    let num_pages = (total_len + PAGE_SIZE - 1) / PAGE_SIZE;
    let span_bytes = (num_pages as u64) * (PAGE_SIZE as u64);

    // Block mapping usable system RAM or protected kernel physical memory via `IoMem` aperture mappers!
    if is_usable_ram_or_protected_phys_range(phys_page, span_bytes as usize) {
        return -1;
    }

    let vaddr_page = NEXT_MMIO_VADDR.fetch_add(span_bytes + PAGE_SIZE as u64, Ordering::Relaxed);
    if vaddr_page + span_bytes > MMIO_VM_LIMIT {
        return -1;
    }
    for i in 0..num_pages {
        let off = (i as u64) * (PAGE_SIZE as u64);
        if KERNEL_PMAP
            .map_4k(vaddr_page + off, phys_page + off, perms)
            .is_err()
        {
            return -1;
        }
    }
    unsafe {
        *out_base_va = (vaddr_page as usize) + page_offset;
        *out_page_va = vaddr_page;
        *out_pages = num_pages;
    }
    0
}

pub extern "sysv64" fn kmod_shared_map_mmio(
    phys_addr: u64,
    size_bytes: usize,
    out_base_va: *mut usize,
    out_page_va: *mut u64,
    out_pages: *mut usize,
) -> i32 {
    map_aperture_with_perms(
        phys_addr,
        size_bytes,
        PagePerms::KERNEL_MMIO_UC,
        out_base_va,
        out_page_va,
        out_pages,
    )
}

pub extern "sysv64" fn kmod_shared_unmap_mmio(vaddr_page: u64, num_pages: usize) {
    for i in 0..num_pages {
        let _ = KERNEL_PMAP.unmap_4k(vaddr_page + (i as u64) * (PAGE_SIZE as u64));
    }
}
