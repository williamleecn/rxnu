//! Physical frame allocator (supporting 1 GiB+ / 64 GiB physical RAM), safe 4-level kernel `Pmap`,
//! per-process isolated `UserPmap` (`CR3`), and global kernel slab/bump heap.

use crate::sync::IrqSpinLock;
use crate::HalError;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_boot_proto::{
    PhysMemKind, PhysMemRegion, RustBootInfo, COMM_PAGE64_BASE_ADDR, MAX_PHYS_MEM_REGIONS,
    PHYS_DIRECT_MAP_BASE,
};

pub const PAGE_SIZE: usize = 4096;
const MIN_ALLOC_PHYS_ADDR: u64 = 0x0010_0000;
const INITIAL_KERNEL_HEAP_PAGES: usize = 4096; // 16 MiB base arena + dynamic on-demand expansion
const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

static GLOBAL_COMMPAGE_PHYS: AtomicU64 = AtomicU64::new(0);

/// Capability token representing ownership of a 4KiB physical page frame.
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
}

struct RecycledNode {
    next: Option<u64>,
}

struct FrameAllocInner {
    regions: [PhysMemRegion; MAX_PHYS_MEM_REGIONS],
    region_count: usize,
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
            cur_region: 0,
            cur_offset: 0,
            recycled_head: None,
            direct_map_limit: 0,
            total_managed_frames: 0,
            allocated_frames: 0,
        }
    }

    fn init(&mut self, boot_info: &RustBootInfo) {
        self.direct_map_limit = boot_info.phys_direct_map_limit;
        for r in boot_info.mem_regions() {
            if r.kind != PhysMemKind::Usable {
                continue;
            }
            let start = ((r.phys_start.max(MIN_ALLOC_PHYS_ADDR)) + 0xFFF) & !0xFFFu64;
            let end = (r.phys_end() & !0xFFFu64).min(self.direct_map_limit);
            if end <= start {
                continue;
            }
            if self.region_count < self.regions.len() {
                let sz = end - start;
                self.regions[self.region_count] = PhysMemRegion {
                    phys_start: start,
                    size_bytes: sz,
                    kind: PhysMemKind::Usable,
                    reserved: 0,
                };
                self.total_managed_frames += (sz / (PAGE_SIZE as u64)) as usize;
                self.region_count += 1;
            }
        }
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

    fn dealloc_one(&mut self, frame: PhysFrame) {
        let phys = frame.phys_addr;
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
    match FRAME_ALLOCATOR.lock().alloc_one() {
        Ok(f) => {
            unsafe {
                *out_pa = f.phys_addr();
            }
            0
        }
        Err(_) => -1,
    }
}

pub extern "sysv64" fn kmod_shared_dealloc_frame(pa: u64) {
    FRAME_ALLOCATOR.lock().dealloc_one(PhysFrame { phys_addr: pa });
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

pub fn dealloc_frame(frame: PhysFrame) {
    #[cfg(not(feature = "rkext-guest"))]
    {
        FRAME_ALLOCATOR.lock().dealloc_one(frame);
    }
    #[cfg(feature = "rkext-guest")]
    {
        unsafe { __rxnu_sym_dealloc_frame(frame.phys_addr) };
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

/// Page mapping protection attributes (enforces `W^X`: writable + executable is rejected).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PagePerms {
    pub writable: bool,
    pub executable: bool,
    pub user: bool,
    pub uncacheable: bool,
}

impl PagePerms {
    pub const KERNEL_RO: Self = Self {
        writable: false,
        executable: false,
        user: false,
        uncacheable: false,
    };
    pub const KERNEL_RW: Self = Self {
        writable: true,
        executable: false,
        user: false,
        uncacheable: false,
    };
    pub const KERNEL_RX: Self = Self {
        writable: false,
        executable: true,
        user: false,
        uncacheable: false,
    };
    pub const KERNEL_MMIO_UC: Self = Self {
        writable: true,
        executable: false,
        user: false,
        uncacheable: true,
    };
    pub const USER_RO_COMMPAGE: Self = Self {
        writable: false,
        executable: true,
        user: true,
        uncacheable: false,
    };
    pub const USER_RX: Self = Self {
        writable: false,
        executable: true,
        user: true,
        uncacheable: false,
    };
    pub const USER_RO: Self = Self {
        writable: false,
        executable: false,
        user: true,
        uncacheable: false,
    };
    pub const USER_RW: Self = Self {
        writable: true,
        executable: false,
        user: true,
        uncacheable: false,
    };

    pub(crate) fn to_pte_bits(self) -> Result<u64, HalError> {
        if self.writable && self.executable {
            return Err(HalError::WxViolation);
        }
        let mut bits = 1u64; // Present
        if self.writable {
            bits |= 1 << 1;
        }
        if self.user {
            bits |= 1 << 2;
        }
        if self.uncacheable {
            bits |= (1 << 3) | (1 << 4);
        }
        if !self.user {
            bits |= 1 << 8; // Global for kernel mappings only (never Global on per-process user PTEs!)
        }
        if !self.executable {
            bits |= 1 << 63;
        }
        Ok(bits)
    }
}

unsafe fn raw_map_4k_in_pml4(
    pml4_pa: u64,
    vaddr: u64,
    phys_addr: u64,
    perms: PagePerms,
    mut owned_tables: Option<&mut Vec<PhysFrame>>,
) -> Result<(), HalError> {
    if (vaddr & 0xFFF) != 0 || (phys_addr & 0xFFF) != 0 {
        return Err(HalError::InvalidArgument);
    }
    if pml4_pa == 0 {
        return Err(HalError::NotInitialized);
    }
    let leaf_bits = perms.to_pte_bits()?;
    let idxs = [
        ((vaddr >> 39) & 0x1FF) as usize,
        ((vaddr >> 30) & 0x1FF) as usize,
        ((vaddr >> 21) & 0x1FF) as usize,
        ((vaddr >> 12) & 0x1FF) as usize,
    ];
    let inter_flags = 0x3u64 | if perms.user { 1 << 2 } else { 0 };

    let mut table_pa = pml4_pa;
    for &idx in &idxs[..3] {
        let entry_ptr = (PHYS_DIRECT_MAP_BASE + table_pa + (idx as u64) * 8) as *mut u64;
        let entry = *entry_ptr;
        if (entry & 1) != 0 {
            if (entry & (1 << 7)) != 0 {
                return Err(HalError::AlreadyMappedHugePage);
            }
            if perms.user && (entry & (1 << 2)) == 0 {
                *entry_ptr = entry | (1 << 2);
            }
            table_pa = entry & PTE_ADDR_MASK;
        } else {
            let new_pt = alloc_frame()?;
            let new_pa = new_pt.phys_addr();
            if let Some(ref mut list) = owned_tables {
                list.push(new_pt);
            }
            *entry_ptr = new_pa | inter_flags;
            table_pa = new_pa;
        }
    }

    let pte_ptr = (PHYS_DIRECT_MAP_BASE + table_pa + (idxs[3] as u64) * 8) as *mut u64;
    *pte_ptr = (phys_addr & PTE_ADDR_MASK) | leaf_bits;
    flush_tlb_page(vaddr);
    Ok(())
}

unsafe fn raw_set_perms_4k_in_pml4(
    pml4_pa: u64,
    vaddr: u64,
    perms: PagePerms,
) -> Result<(), HalError> {
    if (vaddr & 0xFFF) != 0 {
        return Err(HalError::InvalidArgument);
    }
    let leaf_bits = perms.to_pte_bits()?;
    if pml4_pa == 0 {
        return Err(HalError::NotInitialized);
    }
    let idxs = [
        ((vaddr >> 39) & 0x1FF) as usize,
        ((vaddr >> 30) & 0x1FF) as usize,
        ((vaddr >> 21) & 0x1FF) as usize,
        ((vaddr >> 12) & 0x1FF) as usize,
    ];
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
    *pte_ptr = (old & PTE_ADDR_MASK) | leaf_bits;
    flush_tlb_page(vaddr);
    Ok(())
}

unsafe fn raw_unmap_4k_in_pml4(pml4_pa: u64, vaddr: u64) -> Result<u64, HalError> {
    if (vaddr & 0xFFF) != 0 {
        return Err(HalError::InvalidArgument);
    }
    if pml4_pa == 0 {
        return Err(HalError::NotInitialized);
    }
    let idxs = [
        ((vaddr >> 39) & 0x1FF) as usize,
        ((vaddr >> 30) & 0x1FF) as usize,
        ((vaddr >> 21) & 0x1FF) as usize,
        ((vaddr >> 12) & 0x1FF) as usize,
    ];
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
    flush_tlb_page(vaddr);
    Ok(old & PTE_ADDR_MASK)
}

unsafe fn raw_translate_in_pml4(pml4_pa: u64, vaddr: u64) -> Option<u64> {
    if pml4_pa == 0 {
        return None;
    }
    let idxs = [
        ((vaddr >> 39) & 0x1FF) as usize,
        ((vaddr >> 30) & 0x1FF) as usize,
        ((vaddr >> 21) & 0x1FF) as usize,
        ((vaddr >> 12) & 0x1FF) as usize,
    ];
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
        unsafe { raw_map_4k_in_pml4(pml4_pa, vaddr, phys_addr, perms, None)? };
        if vaddr == COMM_PAGE64_BASE_ADDR && perms.user {
            GLOBAL_COMMPAGE_PHYS.store(phys_addr, Ordering::Release);
        }
        Ok(())
    }

    pub fn set_perms_4k(&self, vaddr: u64, perms: PagePerms) -> Result<(), HalError> {
        let pml4_pa = *self.pml4_phys.lock();
        unsafe { raw_set_perms_4k_in_pml4(pml4_pa, vaddr, perms) }
    }

    pub fn unmap_4k(&self, vaddr: u64) -> Result<u64, HalError> {
        let pml4_pa = *self.pml4_phys.lock();
        let pa = unsafe { raw_unmap_4k_in_pml4(pml4_pa, vaddr)? };
        if vaddr == COMM_PAGE64_BASE_ADDR {
            GLOBAL_COMMPAGE_PHYS.store(0, Ordering::Release);
        }
        Ok(pa)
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

struct UserPmapInner {
    pml4_frame: PhysFrame,
    pt_frames: Vec<PhysFrame>,
}

/// Independent per-process 4-level `CR3` page table (`UserPmap`):
/// - Zeroes user lower half `PML4[0..256]` (enforcing unmapped `0..4GiB` `__PAGEZERO` & independent user VAs).
/// - Shares kernel high half `PML4[256..512]` (`PHYS_DIRECT_MAP_BASE`, `.rkext`, MMIO, kernel `.text`/`.data`).
/// - Automatically maps global 64-bit `Commpage` (`0x0000_7FFF_FFE0_0000`) if installed.
/// - Reclaims 100% of allocated user page-table frames (`PML4` + `PDPT`/`PD`/`PT`) on `Drop`!
pub struct UserPmap {
    inner: IrqSpinLock<UserPmapInner>,
}

impl UserPmap {
    pub fn new() -> Result<Self, HalError> {
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        {
            return Err(HalError::NotInitialized);
        }

        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            let kernel_pml4_pa = KERNEL_PMAP.pml4_phys();
            if kernel_pml4_pa == 0 {
                return Err(HalError::NotInitialized);
            }
            let pml4_frame = alloc_frame()?;
            let user_pml4_pa = pml4_frame.phys_addr();
            unsafe {
                let src_hi = (PHYS_DIRECT_MAP_BASE + kernel_pml4_pa + 256 * 8) as *const u64;
                let dst_hi = (PHYS_DIRECT_MAP_BASE + user_pml4_pa + 256 * 8) as *mut u64;
                core::ptr::copy_nonoverlapping(src_hi, dst_hi, 256);
            }

            let mut pt_frames = Vec::new();
            let cp_pa = GLOBAL_COMMPAGE_PHYS.load(Ordering::Acquire);
            if cp_pa != 0 {
                unsafe {
                    raw_map_4k_in_pml4(
                        user_pml4_pa,
                        COMM_PAGE64_BASE_ADDR,
                        cp_pa,
                        PagePerms::USER_RO_COMMPAGE,
                        Some(&mut pt_frames),
                    )?;
                }
            }

            Ok(Self {
                inner: IrqSpinLock::new(UserPmapInner {
                    pml4_frame,
                    pt_frames,
                }),
            })
        }
    }

    #[inline]
    pub fn cr3_phys(&self) -> u64 {
        self.inner.lock().pml4_frame.phys_addr()
    }

    pub fn map_4k(&self, vaddr: u64, phys_addr: u64, perms: PagePerms) -> Result<(), HalError> {
        if vaddr >= 0x0000_8000_0000_0000 {
            return Err(HalError::OutOfBounds);
        }
        let mut g = self.inner.lock();
        let pml4_pa = g.pml4_frame.phys_addr();
        unsafe { raw_map_4k_in_pml4(pml4_pa, vaddr, phys_addr, perms, Some(&mut g.pt_frames)) }
    }

    pub fn set_perms_4k(&self, vaddr: u64, perms: PagePerms) -> Result<(), HalError> {
        let g = self.inner.lock();
        unsafe { raw_set_perms_4k_in_pml4(g.pml4_frame.phys_addr(), vaddr, perms) }
    }

    pub fn unmap_4k(&self, vaddr: u64) -> Result<u64, HalError> {
        let g = self.inner.lock();
        unsafe { raw_unmap_4k_in_pml4(g.pml4_frame.phys_addr(), vaddr) }
    }

    pub fn translate(&self, vaddr: u64) -> Option<u64> {
        let g = self.inner.lock();
        unsafe { raw_translate_in_pml4(g.pml4_frame.phys_addr(), vaddr) }
    }

    pub fn copy_from_mapped_vaddr(&self, vaddr: u64, dst: &mut [u8]) -> Result<(), HalError> {
        let g = self.inner.lock();
        unsafe { raw_copy_from_pml4(g.pml4_frame.phys_addr(), vaddr, dst) }
    }

    pub fn copy_to_mapped_vaddr(&self, vaddr: u64, src: &[u8]) -> Result<(), HalError> {
        let g = self.inner.lock();
        unsafe { raw_copy_to_pml4(g.pml4_frame.phys_addr(), vaddr, src) }
    }
}

impl Drop for UserPmap {
    fn drop(&mut self) {
        let mut g = self.inner.lock();
        while let Some(pt) = g.pt_frames.pop() {
            dealloc_frame(pt);
        }
        let dummy = PhysFrame { phys_addr: 0 };
        let pml4 = core::mem::replace(&mut g.pml4_frame, dummy);
        if pml4.phys_addr() != 0 {
            dealloc_frame(pml4);
        }
    }
}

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
        if pml4_phys != 0 && active_cr3() != pml4_phys {
            unsafe {
                core::arch::asm!("mov cr3, {}", in(reg) pml4_phys, options(nostack, preserves_flags));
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

#[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
mod heap_impl {
    use super::PAGE_SIZE;
    use crate::sync::IrqSpinLock;
    use core::alloc::{GlobalAlloc, Layout};

    const NUM_SIZE_CLASSES: usize = 8;
    const SIZE_CLASSES: [usize; NUM_SIZE_CLASSES] = [16, 32, 64, 128, 256, 512, 1024, 2048];

    struct FreeBlock {
        next: *mut FreeBlock,
    }

    pub struct SlabBumpHeap {
        free_lists: [*mut FreeBlock; NUM_SIZE_CLASSES],
        bump_cur: usize,
        bump_end: usize,
        pub arenas_count: usize,
        pub total_heap_bytes: usize,
    }

    unsafe impl Send for SlabBumpHeap {}

    impl SlabBumpHeap {
        pub const fn new() -> Self {
            Self {
                free_lists: [core::ptr::null_mut(); NUM_SIZE_CLASSES],
                bump_cur: 0,
                bump_end: 0,
                arenas_count: 0,
                total_heap_bytes: 0,
            }
        }

        pub fn init(&mut self, start_vaddr: usize, size_bytes: usize) {
            self.bump_cur = start_vaddr;
            self.bump_end = start_vaddr + size_bytes;
            self.arenas_count = 1;
            self.total_heap_bytes = size_bytes;
        }

        pub fn install_new_arena(&mut self, start_vaddr: usize, size_bytes: usize) {
            self.bump_cur = start_vaddr;
            self.bump_end = start_vaddr + size_bytes;
            self.arenas_count += 1;
            self.total_heap_bytes += size_bytes;
        }

        fn size_class_index(layout: Layout) -> Option<usize> {
            let req = layout.size().max(layout.align());
            SIZE_CLASSES.iter().position(|&c| c >= req)
        }

        pub unsafe fn alloc(&mut self, layout: Layout) -> *mut u8 {
            if let Some(idx) = Self::size_class_index(layout) {
                let head = self.free_lists[idx];
                if !head.is_null() {
                    self.free_lists[idx] = (*head).next;
                    return head as *mut u8;
                }
                let block_size = SIZE_CLASSES[idx];
                let aligned = (self.bump_cur + block_size - 1) & !(block_size - 1);
                if aligned + block_size <= self.bump_end {
                    self.bump_cur = aligned + block_size;
                    return aligned as *mut u8;
                }
            } else {
                let align = layout.align().max(16);
                let aligned = (self.bump_cur + align - 1) & !(align - 1);
                if let Some(next_cur) = aligned.checked_add(layout.size()) {
                    if next_cur <= self.bump_end {
                        self.bump_cur = next_cur;
                        return aligned as *mut u8;
                    }
                }
            }
            core::ptr::null_mut()
        }

        pub unsafe fn dealloc(&mut self, ptr: *mut u8, layout: Layout) {
            if let Some(idx) = Self::size_class_index(layout) {
                let node = ptr as *mut FreeBlock;
                node.write(FreeBlock {
                    next: self.free_lists[idx],
                });
                self.free_lists[idx] = node;
            }
        }
    }

    pub struct LockedKernelHeap(pub IrqSpinLock<SlabBumpHeap>);

    unsafe impl GlobalAlloc for LockedKernelHeap {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            {
                let mut g = self.0.lock();
                let ptr = g.alloc(layout);
                if !ptr.is_null() {
                    return ptr;
                }
            }
            let min_pages = ((layout.size() + layout.align() + PAGE_SIZE - 1) / PAGE_SIZE).max(512);
            if let Ok(phys) = super::alloc_contiguous_phys(min_pages) {
                let va = (rxnu_boot_proto::PHYS_DIRECT_MAP_BASE + phys) as usize;
                let mut g = self.0.lock();
                g.install_new_arena(va, min_pages * PAGE_SIZE);
                return g.alloc(layout);
            }
            core::ptr::null_mut()
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            self.0.lock().dealloc(ptr, layout);
        }
    }

    #[global_allocator]
    pub static GLOBAL_KERNEL_HEAP: LockedKernelHeap =
        LockedKernelHeap(IrqSpinLock::new(SlabBumpHeap::new()));

    pub fn init_heap(heap_vaddr: usize, pages: usize) {
        GLOBAL_KERNEL_HEAP.0.lock().init(heap_vaddr, pages * PAGE_SIZE);
    }

    pub unsafe fn raw_heap_alloc(size: usize, align: usize) -> *mut u8 {
        let Ok(layout) = Layout::from_size_align(size, align) else {
            return core::ptr::null_mut();
        };
        GLOBAL_KERNEL_HEAP.alloc(layout)
    }

    pub unsafe fn raw_heap_dealloc(ptr: *mut u8, size: usize, align: usize) {
        if let Ok(layout) = Layout::from_size_align(size, align) {
            GLOBAL_KERNEL_HEAP.dealloc(ptr, layout);
        }
    }
}

pub extern "sysv64" fn kmod_shared_alloc(size: usize, align: usize) -> *mut u8 {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        return heap_impl::raw_heap_alloc(size, align);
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
        heap_impl::raw_heap_dealloc(ptr, size, align);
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
            *p510_ptr = pdpt.phys_addr() | 0x3;
        }
    }

    let heap_phys = alloc_contiguous_phys(INITIAL_KERNEL_HEAP_PAGES)?;
    let heap_vaddr = (PHYS_DIRECT_MAP_BASE + heap_phys) as usize;
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    heap_impl::init_heap(heap_vaddr, INITIAL_KERNEL_HEAP_PAGES);
    #[cfg(all(target_arch = "x86_64", target_os = "none", feature = "rkext-guest"))]
    let _ = heap_vaddr;
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    let _ = heap_vaddr;

    Ok(())
}

pub fn kernel_heap_stats() -> (usize, usize) {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    {
        let g = heap_impl::GLOBAL_KERNEL_HEAP.0.lock();
        (g.arenas_count, g.total_heap_bytes)
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    {
        (1, INITIAL_KERNEL_HEAP_PAGES * PAGE_SIZE)
    }
}
