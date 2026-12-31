//! Coherent single-frame DMA buffer (`DmaCoherent<T>`) and RAM-excluded MMIO / framebuffer virtual aperture mapper.

use crate::io::Pod;
use crate::mm::{
    alloc_frame, dealloc_frame, is_usable_ram_or_protected_phys_range, phys_to_virt_ptr, PagePerms,
    PhysFrame, KERNEL_PMAP, PAGE_SIZE,
};
use crate::HalError;
use core::sync::atomic::{AtomicU64, Ordering};

/// Dedicated kernel virtual address window for dynamic PCIe ECAM, BAR MMIO, and GOP VRAM mappings.
const MMIO_VM_BASE: u64 = 0xFFFF_FF00_0000_0000;
const MMIO_VM_LIMIT: u64 = 0xFFFF_FF7F_0000_0000;
static NEXT_MMIO_VADDR: AtomicU64 = AtomicU64::new(MMIO_VM_BASE);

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
        let pa = self.frame.as_ref().unwrap().phys_addr();
        let vaddr = phys_to_virt_ptr(pa) as *const T;
        unsafe { core::ptr::read_volatile(vaddr) }
    }

    pub fn write(&mut self, value: T) {
        let pa = self.frame.as_ref().unwrap().phys_addr();
        let vaddr = phys_to_virt_ptr(pa) as *mut T;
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
    pub(super) fn __rxnu_sym_map_mmio(
        phys: u64,
        size: usize,
        out_base_va: *mut usize,
        out_page_va: *mut u64,
        out_pages: *mut usize,
    ) -> i32;
    pub(super) fn __rxnu_sym_unmap_mmio(page_va: u64, pages: usize);
}

pub(super) fn map_aperture_with_perms(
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
            for prev in 0..i {
                let _ = KERNEL_PMAP.unmap_4k(vaddr_page + (prev as u64) * (PAGE_SIZE as u64));
            }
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
