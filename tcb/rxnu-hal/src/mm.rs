//! Physical frame allocator (supporting 1 GiB+ / 64 GiB physical RAM with linear RAII `Drop`),
//! safe 4-level kernel `Pmap`, per-process isolated `UserPmap` (`CR3`), protected RAM/kernel range
//! guards for MMIO isolation, and FFI hooks into `crate::heap`.

use crate::sync::IrqSpinLock;
use crate::HalError;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use rxnu_boot_proto::{RustBootInfo, COMM_PAGE64_BASE_ADDR, PHYS_DIRECT_MAP_BASE};

pub type VirtAddr = u64;
pub type PhysAddr = u64;

pub const PAGE_SIZE: usize = 4096;
const MIN_ALLOC_PHYS_ADDR: u64 = 0x0010_0000;
const INITIAL_KERNEL_HEAP_PAGES: usize = 4096;
const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
const PTE_PRESENT: u64 = 1 << 0;
const PTE_WRITABLE: u64 = 1 << 1;
const PTE_USER: u64 = 1 << 2;
const PTE_PWT: u64 = 1 << 3;
const PTE_PCD: u64 = 1 << 4;
const PTE_ACCESSED_DIRTY_MASK: u64 = (1 << 5) | (1 << 6);
const PTE_HUGE: u64 = 1 << 7;
/// On 4-KiB leaf PTEs bit 7 is `PAT` (selecting `IA32_PAT` PA4 when `PWT=0, PCD=0`).
const PTE_PAT: u64 = 1 << 7;
const PTE_GLOBAL: u64 = 1 << 8;
/// Intel SDM x86_64 4-KiB leaf PTE OS-available bit `Bit 9` (`0x200`) marking non-owned immutable
/// read-only `GLOBAL_FILE_PAGE_CACHE` physical frames (`W^X` enforced: never writable).
pub const PTE_BORROWED_RO: u64 = 1 << 9;
const PTE_NO_EXECUTE: u64 = 1 << 63;

static GLOBAL_COMMPAGE_PHYS: AtomicU64 = AtomicU64::new(0);
static ATM_DIAGNOSTIC_CONFIG: AtomicU32 = AtomicU32::new(0);
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
static HOST_DIRECT_MAP_BASE: AtomicU64 = AtomicU64::new(PHYS_DIRECT_MAP_BASE);

/// Returns the current global XNU `atm_diagnostic_config` value mirrored at CommPage `+0x48`.
#[inline]
pub fn atm_diagnostic_config() -> u32 {
    ATM_DIAGNOSTIC_CONFIG.load(Ordering::Acquire)
}

/// Updates the global XNU `atm_diagnostic_config` value (`host_set_atm_diagnostic_flag`, MIG 225)
/// and mirrors it live into `_COMM_PAGE_ATM_DIAGNOSTIC_CONFIG` (`COMM_PAGE64_BASE_ADDR + 0x48`).
pub fn set_atm_diagnostic_config(flag: u32) {
    ATM_DIAGNOSTIC_CONFIG.store(flag, Ordering::Release);
    let pa = GLOBAL_COMMPAGE_PHYS.load(Ordering::Acquire);
    if pa != 0 {
        unsafe {
            core::ptr::write_volatile(phys_to_virt_ptr(pa + 0x48) as *mut u32, flag);
        }
    }
}

/// Lock-free direct-map write of an 8-byte aligned word inside the global CommPage (`0x0000_7FFF_FFE0_0000`).
/// Bypasses 4-level page-table walks and `FRAME_ALLOCATOR` locking on every syscall/tick.
#[inline]
pub fn write_global_commpage_u64(offset: usize, val: u64) -> bool {
    if (offset & 0x7) != 0 || offset.saturating_add(8) > PAGE_SIZE {
        return false;
    }
    let pa = GLOBAL_COMMPAGE_PHYS.load(Ordering::Acquire);
    if pa == 0 {
        return false;
    }
    unsafe {
        core::ptr::write_volatile(phys_to_virt_ptr(pa + offset as u64) as *mut u64, val);
    }
    true
}

#[inline(always)]
pub(crate) fn phys_to_virt_ptr(phys_addr: u64) -> *mut u8 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        (PHYS_DIRECT_MAP_BASE + phys_addr) as *mut u8
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        HOST_DIRECT_MAP_BASE.load(Ordering::Acquire).wrapping_add(phys_addr) as *mut u8
    }
}

#[inline]
const fn pml4_idxs(vaddr: u64) -> [usize; 4] {
    [
        ((vaddr >> 39) & 0x1FF) as usize,
        ((vaddr >> 30) & 0x1FF) as usize,
        ((vaddr >> 21) & 0x1FF) as usize,
        ((vaddr >> 12) & 0x1FF) as usize,
    ]
}

#[path = "mm_frame_alloc.rs"]
mod mm_frame_alloc;
pub use mm_frame_alloc::{
    alloc_frame, alloc_frames_batch, allocated_frame_count, dealloc_frame, dealloc_frames_batch,
    is_protected_kernel_phys_range, is_usable_ram_or_protected_phys_range,
    kmod_shared_alloc_frame, kmod_shared_dealloc_frame, total_managed_frame_count, PhysFrame,
};
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub use mm_frame_alloc::with_host_frame_arena;
pub(crate) use mm_frame_alloc::{alloc_contiguous_phys, direct_map_limit};
use mm_frame_alloc::FRAME_ALLOCATOR;

#[path = "mm_raw_pml4.rs"]
mod mm_raw_pml4;
pub use mm_raw_pml4::{copy_from_phys, copy_to_phys, PagePerms};
pub(crate) use mm_raw_pml4::raw_translate_in_pml4;
use mm_raw_pml4::{
    raw_copy_from_pml4, raw_copy_to_pml4, raw_map_4k_in_pml4, raw_map_4k_in_pml4_opts,
    raw_unmap_4k_in_pml4, walk_4k_leaf_ptr,
};

/// Safe 4-level kernel page table manager (`Pmap`).
pub struct Pmap {
    pml4_phys: AtomicU64,
}

impl Pmap {
    pub(crate) const fn new() -> Self {
        Self { pml4_phys: AtomicU64::new(0) }
    }

    pub(crate) fn init(&self, pml4_phys: u64) {
        self.pml4_phys.store(pml4_phys, Ordering::Release);
    }

    #[inline]
    pub fn pml4_phys(&self) -> u64 {
        self.pml4_phys.load(Ordering::Acquire)
    }

    pub fn map_4k(&self, vaddr: u64, phys_addr: u64, perms: PagePerms) -> Result<(), HalError> {
        let _pmap_guard = KERNEL_PMAP_LOCK.lock();
        let pml4_pa = self.pml4_phys();
        let _ = unsafe { raw_map_4k_in_pml4(pml4_pa, vaddr, phys_addr, perms, None)? };
        if vaddr == COMM_PAGE64_BASE_ADDR && perms.user {
            GLOBAL_COMMPAGE_PHYS.store(phys_addr, Ordering::Release);
        }
        Ok(())
    }

    pub fn map_4k_user_jit(&self, vaddr: VirtAddr, paddr: PhysAddr, perms: PagePerms) -> Result<(), HalError> {
        let _pmap_guard = KERNEL_PMAP_LOCK.lock();
        let pml4_pa = self.pml4_phys();
        let _ = unsafe { raw_map_4k_in_pml4_opts(pml4_pa, vaddr, paddr, perms, true, None)? };
        Ok(())
    }

    pub fn map_4k_slice(&self, start_vaddr: u64, phys_addrs: &[u64], perms: PagePerms) -> Result<(), HalError> {
        let _pmap_guard = KERNEL_PMAP_LOCK.lock();
        let pml4_pa = self.pml4_phys();
        let _ = unsafe { user_pmap::raw_map_4k_slice_in_pml4(pml4_pa, start_vaddr, phys_addrs, perms, None)? };
        Ok(())
    }

    pub fn map_4k_borrowed_ro_slice(&self, start_vaddr: u64, phys_addrs: &[u64], perms: PagePerms) -> Result<usize, HalError> {
        let _pmap_guard = KERNEL_PMAP_LOCK.lock();
        let pml4_pa = self.pml4_phys();
        let (newly, _) = unsafe { user_pmap::raw_map_4k_borrowed_ro_slice_in_pml4(pml4_pa, start_vaddr, phys_addrs, perms, None)? };
        Ok(newly)
    }

    pub fn translate_borrowed_ro_4k(&self, vaddr: u64) -> Option<u64> {
        unsafe { user_pmap::raw_translate_borrowed_ro_4k_in_pml4(self.pml4_phys(), vaddr) }
    }

    pub fn unmapped_prefix_len(&self, start_vaddr: u64, max_pages: usize) -> usize {
        unsafe { user_pmap::raw_unmapped_prefix_len_in_pml4(self.pml4_phys(), start_vaddr, max_pages) }
    }

    pub fn unmap_range_4k_no_flush(&self, start_vaddr: u64, page_count: usize) -> (usize, Option<(u64, u64)>) {
        let _pmap_guard = KERNEL_PMAP_LOCK.lock();
        unsafe { user_pmap::raw_unmap_range_4k_in_pml4(self.pml4_phys(), start_vaddr, page_count, true) }
    }

    pub fn update_borrowed_ro_range_no_flush(
        &self,
        start_vaddr: u64,
        page_count: usize,
        unmap: bool,
        ro_perms: PagePerms,
    ) -> Result<(usize, Option<(u64, u64)>), HalError> {
        let _pmap_guard = KERNEL_PMAP_LOCK.lock();
        unsafe { user_pmap::raw_update_borrowed_ro_range_in_pml4(self.pml4_phys(), start_vaddr, page_count, unmap, ro_perms) }
    }

    pub fn set_perms_4k(&self, vaddr: u64, perms: PagePerms) -> Result<(), HalError> {
        let _pmap_guard = KERNEL_PMAP_LOCK.lock();
        unsafe { user_pmap::raw_set_perms_4k_in_pml4(self.pml4_phys(), vaddr, perms, true) }
    }

    pub fn set_perms_4k_no_flush(&self, vaddr: u64, perms: PagePerms) -> Result<(), HalError> {
        let _pmap_guard = KERNEL_PMAP_LOCK.lock();
        unsafe { user_pmap::raw_set_perms_4k_in_pml4(self.pml4_phys(), vaddr, perms, false) }
    }

    pub fn set_perms_4k_user_jit_no_shootdown(&self, vaddr: VirtAddr, perms: PagePerms) -> Result<bool, HalError> {
        let _pmap_guard = KERNEL_PMAP_LOCK.lock();
        unsafe { user_pmap::raw_set_perms_4k_user_jit_no_flush_in_pml4(self.pml4_phys(), vaddr, perms) }
    }

    pub fn unmap_4k(&self, vaddr: u64) -> Result<u64, HalError> {
        let _pmap_guard = KERNEL_PMAP_LOCK.lock();
        let pa = unsafe { raw_unmap_4k_in_pml4(self.pml4_phys(), vaddr, true)? };
        if vaddr == COMM_PAGE64_BASE_ADDR {
            GLOBAL_COMMPAGE_PHYS.store(0, Ordering::Release);
        }
        Ok(pa)
    }

    pub fn unmap_4k_no_flush(&self, vaddr: u64) -> Result<u64, HalError> {
        let _pmap_guard = KERNEL_PMAP_LOCK.lock();
        let pa = unsafe { raw_unmap_4k_in_pml4(self.pml4_phys(), vaddr, false)? };
        if vaddr == COMM_PAGE64_BASE_ADDR {
            GLOBAL_COMMPAGE_PHYS.store(0, Ordering::Release);
        }
        Ok(pa)
    }

    pub fn shootdown_tlb_range(&self, start_vaddr: u64, page_count: usize) {
        if page_count > 0 {
            let _ = crate::smp_tlb::shootdown_tlb_for_cr3(self.pml4_phys(), start_vaddr, page_count);
        }
    }

    pub fn translate(&self, vaddr: u64) -> Option<u64> {
        unsafe { raw_translate_in_pml4(self.pml4_phys(), vaddr) }
    }

    pub fn write_u64_checked(&self, vaddr: u64, val: u64) -> Result<(), HalError> {
        if (vaddr & 0x7) != 0 {
            return Err(HalError::MisalignedAccess);
        }
        self.copy_to_mapped_vaddr(vaddr, &val.to_le_bytes())
    }

    pub fn copy_from_mapped_vaddr(&self, vaddr: u64, dst: &mut [u8]) -> Result<(), HalError> {
        unsafe { raw_copy_from_pml4(self.pml4_phys(), vaddr, dst) }
    }

    pub fn copy_to_mapped_vaddr(&self, vaddr: u64, src: &[u8]) -> Result<(), HalError> {
        unsafe { raw_copy_to_pml4(self.pml4_phys(), vaddr, src) }
    }

    pub fn read_u64_checked(&self, vaddr: u64) -> Result<u64, HalError> {
        if (vaddr & 0x7) != 0 {
            return Err(HalError::MisalignedAccess);
        }
        let mut buf = [0u8; 8];
        self.copy_from_mapped_vaddr(vaddr, &mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }
}

#[path = "user_pmap.rs"]
mod user_pmap;
pub use user_pmap::{SimPmap, UserPmap};

#[inline]
pub fn active_cr3() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        let val: u64;
        core::arch::asm!("mov {}, cr3", out(reg) val, options(nomem, nostack, preserves_flags));
        val & PTE_ADDR_MASK
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    0
}

#[inline]
pub fn switch_cr3(pml4_phys: u64) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    if pml4_phys != 0 {
        let cpu = crate::smp_tlb::current_cpu_slot();
        if crate::smp_tlb::cpu_active_cr3(cpu) == pml4_phys {
            return;
        }
        crate::smp_tlb::record_cpu_active_cr3(cpu, pml4_phys);
        if active_cr3() != pml4_phys {
            unsafe {
                core::arch::asm!("mov cr3, {}", in(reg) pml4_phys, options(nostack, preserves_flags));
            }
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    let _ = pml4_phys;
}

#[inline]
pub fn restore_kernel_cr3() {
    let k_cr3 = KERNEL_PMAP.pml4_phys();
    if k_cr3 != 0 {
        switch_cr3(k_cr3);
    }
}

#[inline]
fn flush_tlb_page(vaddr: u64) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    let _ = vaddr;
}

/// Serializes mutating page-table operations on `KERNEL_PMAP` (dropped before any cross-CPU TLB shootdown).
pub static KERNEL_PMAP_LOCK: IrqSpinLock<()> = IrqSpinLock::new(());
pub static KERNEL_PMAP: Pmap = Pmap::new();

#[cfg(all(target_arch = "x86_64", target_os = "none", feature = "rkext-guest"))]
mod guest_heap {
    use core::alloc::{GlobalAlloc, Layout};
    extern "sysv64" {
        fn __rxnu_sym_alloc(size: usize, align: usize) -> *mut u8;
        fn __rxnu_sym_dealloc(ptr: *mut u8, size: usize, align: usize);
    }
    struct RkextGuestHeap;
    unsafe impl GlobalAlloc for RkextGuestHeap {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            __rxnu_sym_alloc(layout.size(), layout.align())
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            __rxnu_sym_dealloc(ptr, layout.size(), layout.align());
        }
    }
    #[global_allocator]
    static GUEST_HEAP: RkextGuestHeap = RkextGuestHeap;
}

pub extern "sysv64" fn kmod_shared_alloc(size: usize, align: usize) -> *mut u8 {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        return crate::heap::raw_heap_alloc(size, align);
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none", feature = "rkext-guest"))]
    {
        let _ = (size, align);
        return core::ptr::null_mut();
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        let Ok(layout) = core::alloc::Layout::from_size_align(size, align) else {
            return core::ptr::null_mut();
        };
        unsafe { alloc::alloc::alloc(layout) }
    }
}

pub extern "sysv64" fn kmod_shared_dealloc(ptr: *mut u8, size: usize, align: usize) {
    if ptr.is_null() {
        return;
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        crate::heap::raw_heap_dealloc(ptr, size, align);
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none", feature = "rkext-guest"))]
    let _ = (ptr, size, align);
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    if let Ok(layout) = core::alloc::Layout::from_size_align(size, align) {
        unsafe { alloc::alloc::dealloc(ptr, layout) };
    }
}

pub(crate) fn init_mm(boot_info: &RustBootInfo) -> Result<(), HalError> {
    FRAME_ALLOCATOR.lock().init(boot_info);
    KERNEL_PMAP.init(boot_info.pml4_phys_addr);
    unsafe {
        let p510_ptr = (PHYS_DIRECT_MAP_BASE + boot_info.pml4_phys_addr + 510 * 8) as *mut u64;
        if (*p510_ptr & 1) == 0 {
            let pdpt = alloc_frame()?;
            *p510_ptr = pdpt.into_raw_phys() | 0x3;
        }
    }
    let total_frames = total_managed_frame_count();
    let init_heap_pages = (total_frames / 16).clamp(INITIAL_KERNEL_HEAP_PAGES, 16_384);
    let heap_phys = alloc_contiguous_phys(init_heap_pages)?;
    FRAME_ALLOCATOR
        .lock()
        .push_protected_range(heap_phys, (init_heap_pages * PAGE_SIZE) as u64);
    let heap_vaddr = (PHYS_DIRECT_MAP_BASE + heap_phys) as usize;
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    crate::heap::init_heap(heap_vaddr, init_heap_pages);
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    let _ = heap_vaddr;
    Ok(())
}

pub fn kernel_heap_stats() -> (usize, usize) {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    {
        let g = crate::heap::GLOBAL_KERNEL_HEAP.0.lock();
        (g.arenas_count, g.total_heap_bytes)
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    (1, INITIAL_KERNEL_HEAP_PAGES * PAGE_SIZE)
}
