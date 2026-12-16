//! Physical frame allocator (supporting 1 GiB+ / 64 GiB physical RAM with linear RAII `Drop`),
//! safe 4-level kernel `Pmap`, per-process isolated `UserPmap` (`CR3`), protected RAM/kernel range
//! guards for MMIO isolation, and FFI hooks into `crate::heap`.

use crate::sync::IrqSpinLock;
use crate::HalError;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_boot_proto::{
    PhysMemRegion, RustBootInfo, COMM_PAGE64_BASE_ADDR, MAX_PHYS_MEM_REGIONS,
    PHYS_DIRECT_MAP_BASE,
};

pub type VirtAddr = u64;
pub type PhysAddr = u64;

pub const PAGE_SIZE: usize = 4096;
const MIN_ALLOC_PHYS_ADDR: u64 = 0x0010_0000;
const INITIAL_KERNEL_HEAP_PAGES: usize = 4096; // 16 MiB base arena + dynamic on-demand expansion
const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
const PTE_PRESENT: u64 = 1 << 0;
const PTE_WRITABLE: u64 = 1 << 1;
const PTE_USER: u64 = 1 << 2;
const PTE_PWT: u64 = 1 << 3;
const PTE_PCD: u64 = 1 << 4;
const PTE_ACCESSED_DIRTY_MASK: u64 = (1 << 5) | (1 << 6);
const PTE_HUGE: u64 = 1 << 7;
const PTE_GLOBAL: u64 = 1 << 8;
const PTE_NO_EXECUTE: u64 = 1 << 63;
const PTE_PERM_MASK: u64 =
    PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_PWT | PTE_PCD | PTE_GLOBAL | PTE_NO_EXECUTE;

static GLOBAL_COMMPAGE_PHYS: AtomicU64 = AtomicU64::new(0);

#[inline]
const fn pml4_idxs(vaddr: u64) -> [usize; 4] {
    [
        ((vaddr >> 39) & 0x1FF) as usize,
        ((vaddr >> 30) & 0x1FF) as usize,
        ((vaddr >> 21) & 0x1FF) as usize,
        ((vaddr >> 12) & 0x1FF) as usize,
    ]
}

/// Capability token representing exclusive RAII ownership of a 4KiB physical page frame.
/// Automatically reclaims the underlying physical page back to `FRAME_ALLOCATOR` on `Drop`
/// unless explicitly transferred via `into_raw_phys()` or `dealloc_frame()`.
#[derive(Debug, PartialEq, Eq)]
pub struct PhysFrame {
    phys_addr: u64,
}

impl PhysFrame {
    #[inline]
    pub const fn phys_addr(&self) -> u64 {
        self.phys_addr
    }

    #[inline]
    pub const fn direct_map_vaddr(&self) -> u64 {
        PHYS_DIRECT_MAP_BASE + self.phys_addr
    }

    /// Consumes the `PhysFrame` RAII handle without freeing the underlying physical page
    /// (used strictly for permanent `KERNEL_PMAP` page tables and `.rkext` FFI ownership handoff).
    #[inline]
    pub(crate) fn into_raw_phys(mut self) -> u64 {
        let pa = self.phys_addr;
        self.phys_addr = 0;
        pa
    }
}

impl Drop for PhysFrame {
    fn drop(&mut self) {
        let pa = self.phys_addr;
        if pa != 0 {
            self.phys_addr = 0;
            dealloc_phys_raw(pa);
        }
    }
}

struct RecycledNode {
    next: Option<u64>,
}

const MAX_PROTECTED_RANGES: usize = 8;

struct FrameAllocInner {
    regions: [PhysMemRegion; MAX_PHYS_MEM_REGIONS],
    region_count: usize,
    protected_ranges: [(u64, u64); MAX_PROTECTED_RANGES],
    protected_count: usize,
    cur_region: usize,
    cur_offset: u64,
    recycled_head: Option<u64>,
    direct_map_limit: u64,
    total_managed_frames: usize,
    allocated_frames: usize,
}

impl FrameAllocInner {
    const fn new() -> Self {
        Self {
            regions: [PhysMemRegion::EMPTY; MAX_PHYS_MEM_REGIONS],
            region_count: 0,
            protected_ranges: [(0, 0); MAX_PROTECTED_RANGES],
            protected_count: 0,
            cur_region: 0,
            cur_offset: 0,
            recycled_head: None,
            direct_map_limit: 0,
            total_managed_frames: 0,
            allocated_frames: 0,
        }
    }

    fn push_protected_range(&mut self, start: u64, size: u64) {
        if size == 0 || self.protected_count >= MAX_PROTECTED_RANGES {
            return;
        }
        let s = start & !0xFFFu64;
        let e = (start.saturating_add(size).saturating_add(0xFFF)) & !0xFFFu64;
        if e > s {
            self.protected_ranges[self.protected_count] = (s, e);
            self.protected_count += 1;
        }
    }

    fn init(&mut self, boot_info: &RustBootInfo) {
        self.direct_map_limit = boot_info.phys_direct_map_limit;
        let (norm_regs, cnt, total_frames) =
            crate::sparse_mm::normalize_sparse_usable_regions(boot_info);
        self.regions = norm_regs;
        self.region_count = cnt;
        self.total_managed_frames = total_frames;

        self.protected_count = 0;
        // 1. Low 1 MiB BIOS / SIPI AP trampoline / real-mode tables
        self.push_protected_range(0, MIN_ALLOC_PHYS_ADDR);
        // 2. Kernel ELF `.text`/`.rodata`/`.data`/`.bss`
        self.push_protected_range(boot_info.kernel_phys_base, boot_info.kernel_size_bytes);
        // 3. Root Kernel `PML4` page table
        self.push_protected_range(boot_info.pml4_phys_addr, PAGE_SIZE as u64);
        // 4. Preloaded `\EFI\RXNU\INITRD.RKX` boot archive
        self.push_protected_range(
            boot_info.boot_archive.phys_addr,
            boot_info.boot_archive.size_bytes,
        );
    }

    fn overlaps_protected(&self, phys_start: u64, phys_end: u64) -> bool {
        if self.direct_map_limit == 0 {
            return false;
        }
        for i in 0..self.protected_count {
            let (s, e) = self.protected_ranges[i];
            if phys_start < e && phys_end > s {
                return true;
            }
        }
        false
    }

    fn overlaps_usable_ram(&self, phys_start: u64, phys_end: u64) -> bool {
        if self.direct_map_limit == 0 {
            return false;
        }
        for i in 0..self.region_count {
            let r = self.regions[i];
            let rs = r.phys_start;
            let re = r.phys_end();
            if phys_start < re && phys_end > rs {
                return true;
            }
        }
        false
    }

    fn alloc_one(&mut self) -> Result<PhysFrame, HalError> {
        if let Some(phys) = self.recycled_head {
            let vaddr = (PHYS_DIRECT_MAP_BASE + phys) as *const RecycledNode;
            let next = unsafe { (*vaddr).next };
            self.recycled_head = next;
            unsafe {
                core::ptr::write_bytes((PHYS_DIRECT_MAP_BASE + phys) as *mut u8, 0, PAGE_SIZE);
            }
            self.allocated_frames += 1;
            return Ok(PhysFrame { phys_addr: phys });
        }

        let phys = self.alloc_contiguous_raw(1)?;
        self.allocated_frames += 1;
        Ok(PhysFrame { phys_addr: phys })
    }

    fn alloc_contiguous_raw(&mut self, count: usize) -> Result<u64, HalError> {
        if count == 0 {
            return Err(HalError::InvalidArgument);
        }
        let needed_bytes = (count as u64) * (PAGE_SIZE as u64);
        while self.cur_region < self.region_count {
            let reg = self.regions[self.cur_region];
            let avail_start = reg.phys_start + self.cur_offset;
            let avail_rem = reg.size_bytes.saturating_sub(self.cur_offset);
            if avail_rem >= needed_bytes {
                self.cur_offset += needed_bytes;
                unsafe {
                    core::ptr::write_bytes(
                        (PHYS_DIRECT_MAP_BASE + avail_start) as *mut u8,
                        0,
                        needed_bytes as usize,
                    );
                }
                return Ok(avail_start);
            }
            self.cur_region += 1;
            self.cur_offset = 0;
        }
        Err(HalError::OutOfMemory)
    }

    fn dealloc_raw_pa(&mut self, phys: u64) {
        if phys == 0 || (phys & 0xFFF) != 0 {
            return;
        }
        let node_ptr = (PHYS_DIRECT_MAP_BASE + phys) as *mut RecycledNode;
        unsafe {
            node_ptr.write(RecycledNode {
                next: self.recycled_head,
            });
        }
        self.recycled_head = Some(phys);
        self.allocated_frames = self.allocated_frames.saturating_sub(1);
    }
}

static FRAME_ALLOCATOR: IrqSpinLock<FrameAllocInner> = IrqSpinLock::new(FrameAllocInner::new());

#[cfg(feature = "rkext-guest")]
extern "sysv64" {
    fn __rxnu_sym_alloc_frame(out_pa: *mut u64) -> i32;
    fn __rxnu_sym_dealloc_frame(pa: u64);
}

pub extern "sysv64" fn kmod_shared_alloc_frame(out_pa: *mut u64) -> i32 {
    if out_pa.is_null() {
        return -1;
    }
    match FRAME_ALLOCATOR.lock().alloc_one() {
        Ok(f) => {
            unsafe {
                *out_pa = f.into_raw_phys();
            }
            0
        }
        Err(_) => -1,
    }
}

pub extern "sysv64" fn kmod_shared_dealloc_frame(pa: u64) {
    FRAME_ALLOCATOR.lock().dealloc_raw_pa(pa);
}

pub fn alloc_frame() -> Result<PhysFrame, HalError> {
    #[cfg(not(feature = "rkext-guest"))]
    {
        FRAME_ALLOCATOR.lock().alloc_one()
    }
    #[cfg(feature = "rkext-guest")]
    {
        let mut pa = 0u64;
        let rc = unsafe { __rxnu_sym_alloc_frame(&mut pa) };
        if rc == 0 {
            Ok(PhysFrame { phys_addr: pa })
        } else {
            Err(HalError::OutOfMemory)
        }
    }
}

#[inline]
fn dealloc_phys_raw(pa: u64) {
    #[cfg(not(feature = "rkext-guest"))]
    {
        FRAME_ALLOCATOR.lock().dealloc_raw_pa(pa);
    }
    #[cfg(feature = "rkext-guest")]
    {
        unsafe { __rxnu_sym_dealloc_frame(pa) };
    }
}

pub fn dealloc_frame(mut frame: PhysFrame) {
    let pa = frame.phys_addr;
    frame.phys_addr = 0;
    if pa != 0 {
        dealloc_phys_raw(pa);
    }
}

pub(crate) fn alloc_contiguous_phys(pages: usize) -> Result<u64, HalError> {
    let mut g = FRAME_ALLOCATOR.lock();
    let phys = g.alloc_contiguous_raw(pages)?;
    g.allocated_frames += pages;
    Ok(phys)
}

pub fn allocated_frame_count() -> usize {
    FRAME_ALLOCATOR.lock().allocated_frames
}

pub fn total_managed_frame_count() -> usize {
    FRAME_ALLOCATOR.lock().total_managed_frames
}

pub(crate) fn direct_map_limit() -> u64 {
    FRAME_ALLOCATOR.lock().direct_map_limit
}

/// Returns `true` if `[phys_start, phys_start + size_bytes)` overlaps any protected static kernel
/// region (low 1 MiB, kernel `.text`/`.data`, root `PML4`, initial kernel heap, or boot archive).
pub fn is_protected_kernel_phys_range(phys_start: u64, size_bytes: usize) -> bool {
    if size_bytes == 0 {
        return false;
    }
    let Some(phys_end) = phys_start.checked_add(size_bytes as u64) else {
        return true;
    };
    FRAME_ALLOCATOR.lock().overlaps_protected(phys_start, phys_end)
}

/// Returns `true` if `[phys_start, phys_start + size_bytes)` overlaps EITHER a protected kernel
/// region OR any `PhysMemKind::Usable` system RAM region (used to enforce strict MMIO-only mapping
/// in `IoMem::map_mmio`).
pub fn is_usable_ram_or_protected_phys_range(phys_start: u64, size_bytes: usize) -> bool {
    if size_bytes == 0 {
        return false;
    }
    let Some(phys_end) = phys_start.checked_add(size_bytes as u64) else {
        return true;
    };
    let g = FRAME_ALLOCATOR.lock();
    g.overlaps_protected(phys_start, phys_end) || g.overlaps_usable_ram(phys_start, phys_end)
}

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
            bits |= PTE_GLOBAL; // Global for kernel mappings only (never Global on per-process user PTEs!)
        }
        if !self.executable {
            bits |= PTE_NO_EXECUTE;
        }
        Ok(bits)
    }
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
    let idxs = pml4_idxs(vaddr);
    let inter_flags = (PTE_PRESENT | PTE_WRITABLE) | if perms.user { PTE_USER } else { 0 };

    let mut table_pa = pml4_pa;
    for &idx in &idxs[..3] {
        let entry_ptr = (PHYS_DIRECT_MAP_BASE + table_pa + (idx as u64) * 8) as *mut u64;
        let entry = *entry_ptr;
        if (entry & PTE_PRESENT) != 0 {
            if (entry & PTE_HUGE) != 0 {
                return Err(HalError::AlreadyMappedHugePage);
            }
            if perms.user && (entry & PTE_USER) == 0 {
                *entry_ptr = entry | PTE_USER;
            }
            table_pa = entry & PTE_ADDR_MASK;
        } else {
            let new_pt = alloc_frame()?;
            let new_pa = new_pt.phys_addr();
            if let Some(ref mut list) = owned_tables {
                list.push(new_pt);
            } else {
                let _ = new_pt.into_raw_phys();
            }
            *entry_ptr = new_pa | inter_flags;
            table_pa = new_pa;
        }
    }

    let pte_ptr = (PHYS_DIRECT_MAP_BASE + table_pa + (idxs[3] as u64) * 8) as *mut u64;
    let old_pte = *pte_ptr;
    *pte_ptr = (phys_addr & PTE_ADDR_MASK) | leaf_bits;
    let was_present = (old_pte & PTE_PRESENT) != 0;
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

unsafe fn raw_set_perms_4k_in_pml4(
    pml4_pa: u64,
    vaddr: u64,
    perms: PagePerms,
    flush_local: bool,
) -> Result<(), HalError> {
    if (vaddr & 0xFFF) != 0 {
        return Err(HalError::InvalidArgument);
    }
    let leaf_bits = perms.to_pte_bits()?;
    if pml4_pa == 0 {
        return Err(HalError::NotInitialized);
    }
    let idxs = pml4_idxs(vaddr);
    let mut table_pa = pml4_pa;
    for &idx in &idxs[..3] {
        let entry = *((PHYS_DIRECT_MAP_BASE + table_pa + (idx as u64) * 8) as *const u64);
        if (entry & PTE_PRESENT) == 0 || (entry & PTE_HUGE) != 0 {
            return Err(HalError::NotMapped);
        }
        table_pa = entry & PTE_ADDR_MASK;
    }
    let pte_ptr = (PHYS_DIRECT_MAP_BASE + table_pa + (idxs[3] as u64) * 8) as *mut u64;
    let old = *pte_ptr;
    if (old & PTE_PRESENT) == 0 {
        return Err(HalError::NotMapped);
    }
    *pte_ptr = (old & PTE_ADDR_MASK) | leaf_bits;
    if flush_local {
        flush_tlb_page(vaddr);
    }
    Ok(())
}

unsafe fn raw_set_perms_4k_user_jit_no_flush_in_pml4(
    pml4_pa: u64,
    vaddr: u64,
    perms: PagePerms,
) -> Result<bool, HalError> {
    if (vaddr & 0xFFF) != 0 {
        return Err(HalError::InvalidArgument);
    }
    let leaf_bits = perms.to_pte_bits_allow_user_jit(true)?;
    if !perms.user {
        return Err(HalError::InvalidArgument);
    }
    if pml4_pa == 0 {
        return Err(HalError::NotInitialized);
    }
    let idxs = pml4_idxs(vaddr);
    let mut table_pa = pml4_pa;
    for &idx in &idxs[..3] {
        let entry = *((PHYS_DIRECT_MAP_BASE + table_pa + (idx as u64) * 8) as *const u64);
        if (entry & PTE_PRESENT) == 0 {
            return Ok(false);
        }
        if (entry & PTE_HUGE) != 0 {
            return Err(HalError::AlreadyMappedHugePage);
        }
        table_pa = entry & PTE_ADDR_MASK;
    }
    let pte_ptr = (PHYS_DIRECT_MAP_BASE + table_pa + (idxs[3] as u64) * 8) as *mut u64;
    let old = *pte_ptr;
    if (old & PTE_PRESENT) == 0 || (old & PTE_PERM_MASK) == leaf_bits {
        return Ok(false);
    }
    *pte_ptr = (old & (PTE_ADDR_MASK | PTE_ACCESSED_DIRTY_MASK)) | leaf_bits;
    Ok(true)
}

unsafe fn raw_unmap_4k_in_pml4(
    pml4_pa: u64,
    vaddr: u64,
    flush_local: bool,
) -> Result<u64, HalError> {
    if (vaddr & 0xFFF) != 0 {
        return Err(HalError::InvalidArgument);
    }
    if pml4_pa == 0 {
        return Err(HalError::NotInitialized);
    }
    let idxs = pml4_idxs(vaddr);
    let mut table_pa = pml4_pa;
    for &idx in &idxs[..3] {
        let entry = *((PHYS_DIRECT_MAP_BASE + table_pa + (idx as u64) * 8) as *const u64);
        if (entry & 1) == 0 || (entry & (1 << 7)) != 0 {
            return Err(HalError::NotMapped);
        }
        table_pa = entry & PTE_ADDR_MASK;
    }
    let pte_ptr = (PHYS_DIRECT_MAP_BASE + table_pa + (idxs[3] as u64) * 8) as *mut u64;
    let old = *pte_ptr;
    if (old & 1) == 0 {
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
        let entry = *((PHYS_DIRECT_MAP_BASE + table_pa + (idx as u64) * 8) as *const u64);
        if (entry & 1) == 0 {
            return None;
        }
        if level == 2 && (entry & (1 << 7)) != 0 {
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
        let page_rem = PAGE_SIZE - ((cur_va as usize) & (PAGE_SIZE - 1));
        let chunk = (dst.len() - copied).min(page_rem);
        core::ptr::copy_nonoverlapping(
            (PHYS_DIRECT_MAP_BASE + phys) as *const u8,
            dst.as_mut_ptr().add(copied),
            chunk,
        );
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
        let page_rem = PAGE_SIZE - ((cur_va as usize) & (PAGE_SIZE - 1));
        let chunk = (src.len() - written).min(page_rem);
        core::ptr::copy_nonoverlapping(
            src.as_ptr().add(written),
            (PHYS_DIRECT_MAP_BASE + phys) as *mut u8,
            chunk,
        );
        written += chunk;
    }
    Ok(())
}

/// Copies `dst.len()` bytes directly from physical address `phys_addr` via `PHYS_DIRECT_MAP_BASE`
/// without page-table walks or spinlocks. Returns `Err(HalError::OutOfBounds)` if outside direct map.
pub fn copy_from_phys(phys_addr: u64, dst: &mut [u8]) -> Result<(), HalError> {
    if dst.is_empty() {
        return Ok(());
    }
    let end = phys_addr.checked_add(dst.len() as u64).ok_or(HalError::OutOfBounds)?;
    if end > direct_map_limit() || direct_map_limit() == 0 {
        return Err(HalError::OutOfBounds);
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            (PHYS_DIRECT_MAP_BASE + phys_addr) as *const u8,
            dst.as_mut_ptr(),
            dst.len(),
        );
    }
    Ok(())
}

/// Copies `src.len()` bytes directly to physical address `phys_addr` via `PHYS_DIRECT_MAP_BASE`
/// without page-table walks or spinlocks. Returns `Err(HalError::OutOfBounds)` if outside direct map.
pub fn copy_to_phys(phys_addr: u64, src: &[u8]) -> Result<(), HalError> {
    if src.is_empty() {
        return Ok(());
    }
    let end = phys_addr.checked_add(src.len() as u64).ok_or(HalError::OutOfBounds)?;
    if end > direct_map_limit() || direct_map_limit() == 0 {
        return Err(HalError::OutOfBounds);
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            src.as_ptr(),
            (PHYS_DIRECT_MAP_BASE + phys_addr) as *mut u8,
            src.len(),
        );
    }
    Ok(())
}

/// Safe 4-level kernel page table manager (`Pmap`).
pub struct Pmap {
    pml4_phys: IrqSpinLock<u64>,
}

impl Pmap {
    pub(crate) const fn new() -> Self {
        Self {
            pml4_phys: IrqSpinLock::new(0),
        }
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
        for (i, &pa) in phys_addrs.iter().enumerate() {
            let va = start_vaddr.checked_add((i * PAGE_SIZE) as u64).ok_or(HalError::OutOfBounds)?;
            let _ = unsafe { raw_map_4k_in_pml4(pml4_pa, va, pa, perms, None)? };
        }
        Ok(())
    }

    pub fn set_perms_4k(&self, vaddr: u64, perms: PagePerms) -> Result<(), HalError> {
        let pml4_pa = *self.pml4_phys.lock();
        unsafe { raw_set_perms_4k_in_pml4(pml4_pa, vaddr, perms, true) }
    }

    pub fn set_perms_4k_no_flush(&self, vaddr: u64, perms: PagePerms) -> Result<(), HalError> {
        let pml4_pa = *self.pml4_phys.lock();
        unsafe { raw_set_perms_4k_in_pml4(pml4_pa, vaddr, perms, false) }
    }

    pub fn set_perms_4k_user_jit_no_shootdown(&self, vaddr: VirtAddr, perms: PagePerms) -> Result<bool, HalError> {
        let pml4_pa = *self.pml4_phys.lock();
        unsafe { raw_set_perms_4k_user_jit_no_flush_in_pml4(pml4_pa, vaddr, perms) }
    }

    pub fn unmap_4k(&self, vaddr: u64) -> Result<u64, HalError> {
        let pml4_pa = *self.pml4_phys.lock();
        let pa = unsafe { raw_unmap_4k_in_pml4(pml4_pa, vaddr, true)? };
        if vaddr == COMM_PAGE64_BASE_ADDR {
            GLOBAL_COMMPAGE_PHYS.store(0, Ordering::Release);
        }
        Ok(pa)
    }

    pub fn unmap_4k_no_flush(&self, vaddr: u64) -> Result<u64, HalError> {
        let pml4_pa = *self.pml4_phys.lock();
        let pa = unsafe { raw_unmap_4k_in_pml4(pml4_pa, vaddr, false)? };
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
        let pml4_pa = *self.pml4_phys.lock();
        unsafe { raw_translate_in_pml4(pml4_pa, vaddr) }
    }

    pub fn write_u64_checked(&self, vaddr: u64, val: u64) -> Result<(), HalError> {
        if (vaddr & 0x7) != 0 {
            return Err(HalError::MisalignedAccess);
        }
        self.copy_to_mapped_vaddr(vaddr, &val.to_le_bytes())
    }

    pub fn copy_from_mapped_vaddr(&self, vaddr: u64, dst: &mut [u8]) -> Result<(), HalError> {
        let pml4_pa = *self.pml4_phys.lock();
        unsafe { raw_copy_from_pml4(pml4_pa, vaddr, dst) }
    }

    pub fn copy_to_mapped_vaddr(&self, vaddr: u64, src: &[u8]) -> Result<(), HalError> {
        let pml4_pa = *self.pml4_phys.lock();
        unsafe { raw_copy_to_pml4(pml4_pa, vaddr, src) }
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
pub use user_pmap::UserPmap;

/// Reads the currently active hardware `CR3` register (`PML4` physical address).
#[inline]
pub fn active_cr3() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        let val: u64;
        core::arch::asm!("mov {}, cr3", out(reg) val, options(nomem, nostack, preserves_flags));
        val & PTE_ADDR_MASK
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        0
    }
}

/// Switches hardware `CR3` to `pml4_phys` if different from the currently loaded `CR3`.
#[inline]
pub fn switch_cr3(pml4_phys: u64) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        if pml4_phys != 0 {
            crate::smp_tlb::record_cpu_active_cr3(crate::smp_tlb::current_cpu_slot(), pml4_phys);
            if active_cr3() != pml4_phys {
                unsafe {
                    core::arch::asm!("mov cr3, {}", in(reg) pml4_phys, options(nostack, preserves_flags));
                }
            }
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    let _ = pml4_phys;
}

/// Restores hardware `CR3` to `KERNEL_PMAP`.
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
    {
        let _ = (ptr, size, align);
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        if let Ok(layout) = core::alloc::Layout::from_size_align(size, align) {
            unsafe { alloc::alloc::dealloc(ptr, layout) };
        }
    }
}

pub(crate) fn init_mm(boot_info: &RustBootInfo) -> Result<(), HalError> {
    FRAME_ALLOCATOR.lock().init(boot_info);
    KERNEL_PMAP.init(boot_info.pml4_phys_addr);

    // Pre-populate `PML4[510]` (`0xFFFF_FF00_0000_0000..` MMIO & `.rkext` window) in `KERNEL_PMAP`
    // so every `UserPmap` copying `PML4[256..512]` automatically sees all dynamic MMIO & `.rkext` mappings!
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
    #[cfg(all(target_arch = "x86_64", target_os = "none", feature = "rkext-guest"))]
    let _ = heap_vaddr;
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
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
    {
        (1, INITIAL_KERNEL_HEAP_PAGES * PAGE_SIZE)
    }
}
