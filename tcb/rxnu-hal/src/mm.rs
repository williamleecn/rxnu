//! Physical frame allocator (supporting 1 GiB+ / 64 GiB physical RAM with linear RAII `Drop`),
//! safe 4-level kernel `Pmap`, per-process isolated `UserPmap` (`CR3`), protected RAM/kernel range
//! guards for MMIO isolation, and FFI hooks into `crate::heap`.

use crate::sync::IrqSpinLock;
use crate::HalError;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_boot_proto::{
    RustBootInfo, COMM_PAGE64_BASE_ADDR, PHYS_DIRECT_MAP_BASE,
};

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
const PTE_GLOBAL: u64 = 1 << 8;
/// Intel SDM x86_64 4-KiB leaf PTE OS-available bit `Bit 9` (`0x200`) marking non-owned immutable
/// read-only `GLOBAL_FILE_PAGE_CACHE` physical frames (`W^X` enforced: never writable).
pub const PTE_BORROWED_RO: u64 = 1 << 9;
const PTE_NO_EXECUTE: u64 = 1 << 63;

static GLOBAL_COMMPAGE_PHYS: AtomicU64 = AtomicU64::new(0);
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
static HOST_DIRECT_MAP_BASE: AtomicU64 = AtomicU64::new(PHYS_DIRECT_MAP_BASE);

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
    alloc_frame, allocated_frame_count, dealloc_frame, dealloc_frames_batch,
    is_protected_kernel_phys_range, is_usable_ram_or_protected_phys_range,
    kmod_shared_alloc_frame, kmod_shared_dealloc_frame, total_managed_frame_count, PhysFrame,
};
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub use mm_frame_alloc::with_host_frame_arena;
pub(crate) use mm_frame_alloc::{alloc_contiguous_phys, direct_map_limit};
use mm_frame_alloc::FRAME_ALLOCATOR;

/// Page mapping protection attributes (enforces `W^X` by default; explicit user `MAP_JIT` opts in via `*_user_jit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PagePerms {
    pub writable: bool,
    pub executable: bool,
    pub user: bool,
    pub uncacheable: bool,
}

impl PagePerms {
    pub const KERNEL_RO: Self = Self { writable: false, executable: false, user: false, uncacheable: false };
    pub const KERNEL_RW: Self = Self { writable: true, executable: false, user: false, uncacheable: false };
    pub const KERNEL_RX: Self = Self { writable: false, executable: true, user: false, uncacheable: false };
    pub const KERNEL_MMIO_UC: Self = Self { writable: true, executable: false, user: false, uncacheable: true };
    pub const USER_RO_COMMPAGE: Self = Self { writable: false, executable: true, user: true, uncacheable: false };
    pub const USER_RX: Self = Self { writable: false, executable: true, user: true, uncacheable: false };
    pub const USER_RO: Self = Self { writable: false, executable: false, user: true, uncacheable: false };
    pub const USER_RW: Self = Self { writable: true, executable: false, user: true, uncacheable: false };
    pub const USER_RWX: Self = Self { writable: true, executable: true, user: true, uncacheable: false };

    #[inline]
    pub const fn to_pte_bits(self) -> Result<u64, HalError> {
        self.to_pte_bits_allow_user_jit(false)
    }

    pub const fn to_pte_bits_allow_user_jit(self, allow_user_jit: bool) -> Result<u64, HalError> {
        if self.writable && self.executable && !(allow_user_jit && self.user && !self.uncacheable) {
            return Err(HalError::WxViolation);
        }
        let mut bits = PTE_PRESENT;
        if self.writable {
            bits |= PTE_WRITABLE;
        }
        if self.user {
            bits |= PTE_USER;
        }
        if self.uncacheable {
            bits |= PTE_PWT | PTE_PCD;
        }
        if !self.user {
            bits |= PTE_GLOBAL;
        }
        if !self.executable {
            bits |= PTE_NO_EXECUTE;
        }
        Ok(bits)
    }

    /// Encodes a borrowed immutable user read-only leaf PTE (`PTE_BORROWED_RO = 0x200`).
    pub const fn to_borrowed_ro_pte_bits(self) -> Result<u64, HalError> {
        if self.writable || !self.user || self.uncacheable {
            return Err(HalError::InvalidArgument);
        }
        match self.to_pte_bits() {
            Ok(bits) => Ok(bits | PTE_BORROWED_RO),
            Err(e) => Err(e),
        }
    }

    /// Applies `set_perms` to an existing leaf PTE word, rejecting writable upgrades on `PTE_BORROWED_RO`.
    pub const fn apply_set_perms_to_pte(
        old_pte: u64,
        perms: PagePerms,
        allow_user_jit: bool,
    ) -> Result<u64, HalError> {
        if (old_pte & PTE_PRESENT) == 0 {
            return Err(HalError::NotMapped);
        }
        let leaf_bits = if allow_user_jit {
            if !perms.user {
                return Err(HalError::InvalidArgument);
            }
            match perms.to_pte_bits_allow_user_jit(true) {
                Ok(b) => b,
                Err(e) => return Err(e),
            }
        } else {
            match perms.to_pte_bits() {
                Ok(b) => b,
                Err(e) => return Err(e),
            }
        };
        if (old_pte & PTE_BORROWED_RO) != 0 {
            if perms.writable {
                return Err(HalError::WxViolation);
            }
            return Ok(
                (old_pte & (PTE_ADDR_MASK | PTE_ACCESSED_DIRTY_MASK | PTE_BORROWED_RO)) | leaf_bits,
            );
        }
        Ok((old_pte & (PTE_ADDR_MASK | PTE_ACCESSED_DIRTY_MASK)) | leaf_bits)
    }
}

unsafe fn walk_4k_leaf_ptr(pml4_pa: u64, vaddr: u64, huge_err: HalError) -> Result<*mut u64, HalError> {
    if pml4_pa == 0 {
        return Err(HalError::NotInitialized);
    }
    let idxs = pml4_idxs(vaddr);
    let mut table_pa = pml4_pa;
    for &idx in &idxs[..3] {
        let entry = *(phys_to_virt_ptr(table_pa + (idx as u64) * 8) as *const u64);
        if (entry & PTE_PRESENT) == 0 {
            return Err(HalError::NotMapped);
        }
        if (entry & PTE_HUGE) != 0 {
            return Err(huge_err);
        }
        table_pa = entry & PTE_ADDR_MASK;
    }
    Ok(phys_to_virt_ptr(table_pa + (idxs[3] as u64) * 8) as *mut u64)
}

unsafe fn raw_map_4k_in_pml4_opts(
    pml4_pa: u64,
    vaddr: u64,
    phys_addr: u64,
    perms: PagePerms,
    allow_user_jit: bool,
    mut owned_tables: Option<&mut Vec<PhysFrame>>,
) -> Result<bool, HalError> {
    if (vaddr & 0xFFF) != 0 || (phys_addr & 0xFFF) != 0 {
        return Err(HalError::InvalidArgument);
    }
    let leaf_bits = if allow_user_jit {
        let bits = perms.to_pte_bits_allow_user_jit(true)?;
        if !perms.user {
            return Err(HalError::InvalidArgument);
        }
        bits
    } else {
        perms.to_pte_bits()?
    };
    if pml4_pa == 0 {
        return Err(HalError::NotInitialized);
    }
    let pt_pa = user_pmap::resolve_or_alloc_pt_table(pml4_pa, vaddr, perms.user, &mut owned_tables)?;
    let pte_ptr = phys_to_virt_ptr(pt_pa + (((vaddr >> 12) & 0x1FF) * 8)) as *mut u64;
    let was_present = (*pte_ptr & PTE_PRESENT) != 0;
    *pte_ptr = (phys_addr & PTE_ADDR_MASK) | leaf_bits;
    if was_present {
        flush_tlb_page(vaddr);
    }
    Ok(was_present)
}

#[inline]
unsafe fn raw_map_4k_in_pml4(
    pml4_pa: u64,
    vaddr: u64,
    phys_addr: u64,
    perms: PagePerms,
    owned_tables: Option<&mut Vec<PhysFrame>>,
) -> Result<bool, HalError> {
    raw_map_4k_in_pml4_opts(pml4_pa, vaddr, phys_addr, perms, false, owned_tables)
}

unsafe fn raw_unmap_4k_in_pml4(pml4_pa: u64, vaddr: u64, flush_local: bool) -> Result<u64, HalError> {
    if (vaddr & 0xFFF) != 0 {
        return Err(HalError::InvalidArgument);
    }
    let pte_ptr = walk_4k_leaf_ptr(pml4_pa, vaddr, HalError::NotMapped)?;
    let old = *pte_ptr;
    if (old & PTE_PRESENT) == 0 {
        return Err(HalError::NotMapped);
    }
    *pte_ptr = 0;
    if flush_local {
        flush_tlb_page(vaddr);
    }
    Ok(old & PTE_ADDR_MASK)
}

unsafe fn raw_translate_in_pml4(pml4_pa: u64, vaddr: u64) -> Option<u64> {
    if pml4_pa == 0 {
        return None;
    }
    let idxs = pml4_idxs(vaddr);
    let mut table_pa = pml4_pa;
    for (level, &idx) in idxs.iter().enumerate() {
        let entry = *(phys_to_virt_ptr(table_pa + (idx as u64) * 8) as *const u64);
        if (entry & PTE_PRESENT) == 0 {
            return None;
        }
        if level == 2 && (entry & PTE_HUGE) != 0 {
            return Some((entry & 0x000F_FFFF_FFE0_0000) | (vaddr & 0x1F_FFFF));
        }
        if level == 3 {
            return Some((entry & PTE_ADDR_MASK) | (vaddr & 0xFFF));
        }
        table_pa = entry & PTE_ADDR_MASK;
    }
    None
}

unsafe fn raw_copy_from_pml4(pml4_pa: u64, vaddr: u64, dst: &mut [u8]) -> Result<(), HalError> {
    let mut copied = 0usize;
    let limit = direct_map_limit();
    while copied < dst.len() {
        let cur_va = vaddr.checked_add(copied as u64).ok_or(HalError::OutOfBounds)?;
        let phys = raw_translate_in_pml4(pml4_pa, cur_va).ok_or(HalError::NotMapped)?;
        if phys >= limit {
            return Err(HalError::OutOfBounds);
        }
        let chunk = (dst.len() - copied).min(PAGE_SIZE - ((cur_va as usize) & (PAGE_SIZE - 1)));
        core::ptr::copy_nonoverlapping(phys_to_virt_ptr(phys) as *const u8, dst.as_mut_ptr().add(copied), chunk);
        copied += chunk;
    }
    Ok(())
}

unsafe fn raw_copy_to_pml4(pml4_pa: u64, vaddr: u64, src: &[u8]) -> Result<(), HalError> {
    let mut written = 0usize;
    let limit = direct_map_limit();
    while written < src.len() {
        let cur_va = vaddr.checked_add(written as u64).ok_or(HalError::OutOfBounds)?;
        let phys = raw_translate_in_pml4(pml4_pa, cur_va).ok_or(HalError::NotMapped)?;
        if phys >= limit {
            return Err(HalError::OutOfBounds);
        }
        let chunk = (src.len() - written).min(PAGE_SIZE - ((cur_va as usize) & (PAGE_SIZE - 1)));
        core::ptr::copy_nonoverlapping(src.as_ptr().add(written), phys_to_virt_ptr(phys), chunk);
        written += chunk;
    }
    Ok(())
}

pub fn copy_from_phys(phys_addr: u64, dst: &mut [u8]) -> Result<(), HalError> {
    if dst.is_empty() {
        return Ok(());
    }
    let end = phys_addr.checked_add(dst.len() as u64).ok_or(HalError::OutOfBounds)?;
    let lim = direct_map_limit();
    if end > lim || lim == 0 {
        return Err(HalError::OutOfBounds);
    }
    unsafe { core::ptr::copy_nonoverlapping(phys_to_virt_ptr(phys_addr) as *const u8, dst.as_mut_ptr(), dst.len()) };
    Ok(())
}

pub fn copy_to_phys(phys_addr: u64, src: &[u8]) -> Result<(), HalError> {
    if src.is_empty() {
        return Ok(());
    }
    let end = phys_addr.checked_add(src.len() as u64).ok_or(HalError::OutOfBounds)?;
    let lim = direct_map_limit();
    if end > lim || lim == 0 {
        return Err(HalError::OutOfBounds);
    }
    unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), phys_to_virt_ptr(phys_addr), src.len()) };
    Ok(())
}

/// Safe 4-level kernel page table manager (`Pmap`).
pub struct Pmap {
    pml4_phys: IrqSpinLock<u64>,
}

impl Pmap {
    pub(crate) const fn new() -> Self {
        Self { pml4_phys: IrqSpinLock::new(0) }
    }

    pub(crate) fn init(&self, pml4_phys: u64) {
        *self.pml4_phys.lock() = pml4_phys;
    }

    #[inline]
    pub fn pml4_phys(&self) -> u64 {
        *self.pml4_phys.lock()
    }

    pub fn map_4k(&self, vaddr: u64, phys_addr: u64, perms: PagePerms) -> Result<(), HalError> {
        let pml4_pa = *self.pml4_phys.lock();
        let _ = unsafe { raw_map_4k_in_pml4(pml4_pa, vaddr, phys_addr, perms, None)? };
        if vaddr == COMM_PAGE64_BASE_ADDR && perms.user {
            GLOBAL_COMMPAGE_PHYS.store(phys_addr, Ordering::Release);
        }
        Ok(())
    }

    pub fn map_4k_user_jit(&self, vaddr: VirtAddr, paddr: PhysAddr, perms: PagePerms) -> Result<(), HalError> {
        let pml4_pa = *self.pml4_phys.lock();
        let _ = unsafe { raw_map_4k_in_pml4_opts(pml4_pa, vaddr, paddr, perms, true, None)? };
        Ok(())
    }

    pub fn map_4k_slice(&self, start_vaddr: u64, phys_addrs: &[u64], perms: PagePerms) -> Result<(), HalError> {
        let pml4_pa = *self.pml4_phys.lock();
        let _ = unsafe { user_pmap::raw_map_4k_slice_in_pml4(pml4_pa, start_vaddr, phys_addrs, perms, None)? };
        Ok(())
    }

    pub fn map_4k_borrowed_ro_slice(&self, start_vaddr: u64, phys_addrs: &[u64], perms: PagePerms) -> Result<usize, HalError> {
        let pml4_pa = *self.pml4_phys.lock();
        let (newly, _) = unsafe { user_pmap::raw_map_4k_borrowed_ro_slice_in_pml4(pml4_pa, start_vaddr, phys_addrs, perms, None)? };
        Ok(newly)
    }

    pub fn translate_borrowed_ro_4k(&self, vaddr: u64) -> Option<u64> {
        unsafe { user_pmap::raw_translate_borrowed_ro_4k_in_pml4(*self.pml4_phys.lock(), vaddr) }
    }

    pub fn unmapped_prefix_len(&self, start_vaddr: u64, max_pages: usize) -> usize {
        unsafe { user_pmap::raw_unmapped_prefix_len_in_pml4(*self.pml4_phys.lock(), start_vaddr, max_pages) }
    }

    pub fn unmap_range_4k_no_flush(&self, start_vaddr: u64, page_count: usize) -> (usize, Option<(u64, u64)>) {
        unsafe { user_pmap::raw_unmap_range_4k_in_pml4(*self.pml4_phys.lock(), start_vaddr, page_count, true) }
    }

    pub fn update_borrowed_ro_range_no_flush(
        &self,
        start_vaddr: u64,
        page_count: usize,
        unmap: bool,
        ro_perms: PagePerms,
    ) -> Result<(usize, Option<(u64, u64)>), HalError> {
        unsafe { user_pmap::raw_update_borrowed_ro_range_in_pml4(*self.pml4_phys.lock(), start_vaddr, page_count, unmap, ro_perms) }
    }

    pub fn set_perms_4k(&self, vaddr: u64, perms: PagePerms) -> Result<(), HalError> {
        unsafe { user_pmap::raw_set_perms_4k_in_pml4(*self.pml4_phys.lock(), vaddr, perms, true) }
    }

    pub fn set_perms_4k_no_flush(&self, vaddr: u64, perms: PagePerms) -> Result<(), HalError> {
        unsafe { user_pmap::raw_set_perms_4k_in_pml4(*self.pml4_phys.lock(), vaddr, perms, false) }
    }

    pub fn set_perms_4k_user_jit_no_shootdown(&self, vaddr: VirtAddr, perms: PagePerms) -> Result<bool, HalError> {
        unsafe { user_pmap::raw_set_perms_4k_user_jit_no_flush_in_pml4(*self.pml4_phys.lock(), vaddr, perms) }
    }

    pub fn unmap_4k(&self, vaddr: u64) -> Result<u64, HalError> {
        let pa = unsafe { raw_unmap_4k_in_pml4(*self.pml4_phys.lock(), vaddr, true)? };
        if vaddr == COMM_PAGE64_BASE_ADDR {
            GLOBAL_COMMPAGE_PHYS.store(0, Ordering::Release);
        }
        Ok(pa)
    }

    pub fn unmap_4k_no_flush(&self, vaddr: u64) -> Result<u64, HalError> {
        let pa = unsafe { raw_unmap_4k_in_pml4(*self.pml4_phys.lock(), vaddr, false)? };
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
        unsafe { raw_translate_in_pml4(*self.pml4_phys.lock(), vaddr) }
    }

    pub fn write_u64_checked(&self, vaddr: u64, val: u64) -> Result<(), HalError> {
        if (vaddr & 0x7) != 0 {
            return Err(HalError::MisalignedAccess);
        }
        self.copy_to_mapped_vaddr(vaddr, &val.to_le_bytes())
    }

    pub fn copy_from_mapped_vaddr(&self, vaddr: u64, dst: &mut [u8]) -> Result<(), HalError> {
        unsafe { raw_copy_from_pml4(*self.pml4_phys.lock(), vaddr, dst) }
    }

    pub fn copy_to_mapped_vaddr(&self, vaddr: u64, src: &[u8]) -> Result<(), HalError> {
        unsafe { raw_copy_to_pml4(*self.pml4_phys.lock(), vaddr, src) }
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
        crate::smp_tlb::record_cpu_active_cr3(crate::smp_tlb::current_cpu_slot(), pml4_phys);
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
    let heap_phys = alloc_contiguous_phys(INITIAL_KERNEL_HEAP_PAGES)?;
    FRAME_ALLOCATOR
        .lock()
        .push_protected_range(heap_phys, (INITIAL_KERNEL_HEAP_PAGES * PAGE_SIZE) as u64);
    let heap_vaddr = (PHYS_DIRECT_MAP_BASE + heap_phys) as usize;
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    crate::heap::init_heap(heap_vaddr, INITIAL_KERNEL_HEAP_PAGES);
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
