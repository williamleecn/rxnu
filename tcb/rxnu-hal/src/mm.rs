//! Physical frame allocator, safe 4-level page table manager (`Pmap`), and global kernel heap.

use crate::sync::IrqSpinLock;
use crate::HalError;
use rxnu_boot_proto::{PhysMemKind, PhysMemRegion, RustBootInfo, PHYS_DIRECT_MAP_BASE};

pub const PAGE_SIZE: usize = 4096;
const MIN_ALLOC_PHYS_ADDR: u64 = 0x0010_0000;
const INITIAL_KERNEL_HEAP_PAGES: usize = 2048; // 8 MiB initial heap for M2+ subsystems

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
    regions: [PhysMemRegion; 64],
    region_count: usize,
    cur_region: usize,
    cur_offset: u64,
    recycled_head: Option<u64>,
    direct_map_limit: u64,
    allocated_frames: usize,
}

impl FrameAllocInner {
    const fn new() -> Self {
        Self {
            regions: [PhysMemRegion::EMPTY; 64],
            region_count: 0,
            cur_region: 0,
            cur_offset: 0,
            recycled_head: None,
            direct_map_limit: 0,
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
                self.regions[self.region_count] = PhysMemRegion {
                    phys_start: start,
                    size_bytes: end - start,
                    kind: PhysMemKind::Usable,
                    reserved: 0,
                };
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
        Ok(f) => { unsafe { *out_pa = f.phys_addr(); } 0 }
        Err(_) => -1,
    }
}

pub extern "sysv64" fn kmod_shared_dealloc_frame(pa: u64) {
    FRAME_ALLOCATOR.lock().dealloc_one(PhysFrame { phys_addr: pa });
}

pub fn alloc_frame() -> Result<PhysFrame, HalError> {
    #[cfg(not(feature = "rkext-guest"))]
    { FRAME_ALLOCATOR.lock().alloc_one() }
    #[cfg(feature = "rkext-guest")]
    {
        let mut pa = 0u64;
        let rc = unsafe { __rxnu_sym_alloc_frame(&mut pa) };
        if rc == 0 { Ok(PhysFrame { phys_addr: pa }) } else { Err(HalError::OutOfMemory) }
    }
}

pub fn dealloc_frame(frame: PhysFrame) {
    #[cfg(not(feature = "rkext-guest"))]
    { FRAME_ALLOCATOR.lock().dealloc_one(frame); }
    #[cfg(feature = "rkext-guest")]
    { unsafe { __rxnu_sym_dealloc_frame(frame.phys_addr); } }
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
            bits |= 1 << 8;
        }
        if !self.executable {
            bits |= 1 << 63;
        }
        Ok(bits)
    }
}

/// Safe 4-level kernel page table manager (`Pmap`).
pub struct Pmap {
    pml4_phys: IrqSpinLock<u64>,
}

const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

impl Pmap {
    pub(crate) const fn new() -> Self {
        Self {
            pml4_phys: IrqSpinLock::new(0),
        }
    }

    pub(crate) fn init(&self, pml4_phys: u64) {
        *self.pml4_phys.lock() = pml4_phys;
    }

    pub fn map_4k(&self, vaddr: u64, phys_addr: u64, perms: PagePerms) -> Result<(), HalError> {
        if (vaddr & 0xFFF) != 0 || (phys_addr & 0xFFF) != 0 {
            return Err(HalError::InvalidArgument);
        }
        let leaf_bits = perms.to_pte_bits()?;
        let pml4_pa = *self.pml4_phys.lock();
        if pml4_pa == 0 {
            return Err(HalError::NotInitialized);
        }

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
            let entry = unsafe { *entry_ptr };
            if (entry & 1) != 0 {
                if (entry & (1 << 7)) != 0 {
                    return Err(HalError::AlreadyMappedHugePage);
                }
                if perms.user && (entry & (1 << 2)) == 0 {
                    unsafe {
                        *entry_ptr = entry | (1 << 2);
                    }
                }
                table_pa = entry & PTE_ADDR_MASK;
            } else {
                let new_pt = alloc_frame()?;
                let new_pa = new_pt.phys_addr();
                unsafe {
                    *entry_ptr = new_pa | inter_flags;
                }
                table_pa = new_pa;
            }
        }

        let pte_ptr = (PHYS_DIRECT_MAP_BASE + table_pa + (idxs[3] as u64) * 8) as *mut u64;
        unsafe {
            *pte_ptr = (phys_addr & PTE_ADDR_MASK) | leaf_bits;
        }
        flush_tlb_page(vaddr);
        Ok(())
    }

    /// Updates protection bits on an already-mapped 4KiB page (`RW-` -> `R-X` / `R--` for `.rkext`)
    /// while strictly rejecting `W+X`.
    pub fn set_perms_4k(&self, vaddr: u64, perms: PagePerms) -> Result<(), HalError> {
        if (vaddr & 0xFFF) != 0 {
            return Err(HalError::InvalidArgument);
        }
        let leaf_bits = perms.to_pte_bits()?;
        let pml4_pa = *self.pml4_phys.lock();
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
            let entry =
                unsafe { *((PHYS_DIRECT_MAP_BASE + table_pa + (idx as u64) * 8) as *const u64) };
            if (entry & 1) == 0 || (entry & (1 << 7)) != 0 {
                return Err(HalError::NotMapped);
            }
            table_pa = entry & PTE_ADDR_MASK;
        }
        let pte_ptr = (PHYS_DIRECT_MAP_BASE + table_pa + (idxs[3] as u64) * 8) as *mut u64;
        let old = unsafe { *pte_ptr };
        if (old & 1) == 0 {
            return Err(HalError::NotMapped);
        }
        unsafe {
            *pte_ptr = (old & PTE_ADDR_MASK) | leaf_bits;
        }
        flush_tlb_page(vaddr);
        Ok(())
    }

    pub fn unmap_4k(&self, vaddr: u64) -> Result<u64, HalError> {
        if (vaddr & 0xFFF) != 0 {
            return Err(HalError::InvalidArgument);
        }
        let pml4_pa = *self.pml4_phys.lock();
        let idxs = [
            ((vaddr >> 39) & 0x1FF) as usize,
            ((vaddr >> 30) & 0x1FF) as usize,
            ((vaddr >> 21) & 0x1FF) as usize,
            ((vaddr >> 12) & 0x1FF) as usize,
        ];
        let mut table_pa = pml4_pa;
        for &idx in &idxs[..3] {
            let entry =
                unsafe { *((PHYS_DIRECT_MAP_BASE + table_pa + (idx as u64) * 8) as *const u64) };
            if (entry & 1) == 0 || (entry & (1 << 7)) != 0 {
                return Err(HalError::NotMapped);
            }
            table_pa = entry & PTE_ADDR_MASK;
        }
        let pte_ptr = (PHYS_DIRECT_MAP_BASE + table_pa + (idxs[3] as u64) * 8) as *mut u64;
        let old = unsafe { *pte_ptr };
        if (old & 1) == 0 {
            return Err(HalError::NotMapped);
        }
        unsafe {
            *pte_ptr = 0;
        }
        flush_tlb_page(vaddr);
        Ok(old & PTE_ADDR_MASK)
    }

    pub fn translate(&self, vaddr: u64) -> Option<u64> {
        let pml4_pa = *self.pml4_phys.lock();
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
            let entry =
                unsafe { *((PHYS_DIRECT_MAP_BASE + table_pa + (idx as u64) * 8) as *const u64) };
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

    pub fn write_u64_checked(&self, vaddr: u64, _val: u64) -> Result<(), HalError> {
        if (vaddr & 0x7) != 0 || self.translate(vaddr).is_none() {
            return Err(HalError::NotMapped);
        }
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        unsafe {
            core::ptr::write_volatile(vaddr as *mut u64, _val);
        }
        Ok(())
    }


    /// Safely reads `len` bytes from a mapped virtual range (e.g. Ring 3 MIG message or OOL buffer)
    /// by walking `Pmap` page-by-page and reading through the high-half direct map!
    pub fn copy_from_mapped_vaddr(&self, vaddr: u64, dst: &mut [u8]) -> Result<(), HalError> {
        let mut copied = 0usize;
        while copied < dst.len() {
            let cur_va = vaddr.checked_add(copied as u64).ok_or(HalError::OutOfBounds)?;
            let phys = self.translate(cur_va).ok_or(HalError::NotMapped)?;
            if phys >= direct_map_limit() {
                return Err(HalError::OutOfBounds);
            }
            let page_rem = PAGE_SIZE - ((cur_va as usize) & (PAGE_SIZE - 1));
            let chunk = (dst.len() - copied).min(page_rem);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (PHYS_DIRECT_MAP_BASE + phys) as *const u8,
                    dst.as_mut_ptr().add(copied),
                    chunk,
                );
            }
            copied += chunk;
        }
        Ok(())
    }

    /// Safely writes `src` bytes into a mapped virtual range (e.g. Ring 3 MIG reply or OOL output)
    /// by walking `Pmap` page-by-page and writing through the high-half direct map!
    pub fn copy_to_mapped_vaddr(&self, vaddr: u64, src: &[u8]) -> Result<(), HalError> {
        let mut written = 0usize;
        while written < src.len() {
            let cur_va = vaddr.checked_add(written as u64).ok_or(HalError::OutOfBounds)?;
            let phys = self.translate(cur_va).ok_or(HalError::NotMapped)?;
            if phys >= direct_map_limit() {
                return Err(HalError::OutOfBounds);
            }
            let page_rem = PAGE_SIZE - ((cur_va as usize) & (PAGE_SIZE - 1));
            let chunk = (src.len() - written).min(page_rem);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    src.as_ptr().add(written),
                    (PHYS_DIRECT_MAP_BASE + phys) as *mut u8,
                    chunk,
                );
            }
            written += chunk;
        }
        Ok(())
    }

    pub fn read_u64_checked(&self, vaddr: u64) -> Result<u64, HalError> {
        if (vaddr & 0x7) != 0 || self.translate(vaddr).is_none() {
            return Err(HalError::NotMapped);
        }
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        unsafe {
            return Ok(core::ptr::read_volatile(vaddr as *const u64));
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        Ok(0)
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
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 { __rxnu_sym_alloc(layout.size(), layout.align()) }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) { __rxnu_sym_dealloc(ptr, layout.size(), layout.align()); }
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
    }

    unsafe impl Send for SlabBumpHeap {}

    impl SlabBumpHeap {
        pub const fn new() -> Self {
            Self {
                free_lists: [core::ptr::null_mut(); NUM_SIZE_CLASSES],
                bump_cur: 0,
                bump_end: 0,
            }
        }

        pub fn init(&mut self, start_vaddr: usize, size_bytes: usize) {
            self.bump_cur = start_vaddr;
            self.bump_end = start_vaddr + size_bytes;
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
            self.0.lock().alloc(layout)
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

/// Shared allocator entry point exported to dynamically loaded `.rkext` modules via the symbol allowlist.
pub extern "sysv64" fn kmod_shared_alloc(size: usize, align: usize) -> *mut u8 {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        return heap_impl::raw_heap_alloc(size, align);
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none", feature = "rkext-guest"))]
    { let _ = (size, align); return core::ptr::null_mut(); }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        let Ok(layout) = core::alloc::Layout::from_size_align(size, align) else {
            return core::ptr::null_mut();
        };
        unsafe { alloc::alloc::alloc(layout) }
    }
}

/// Shared deallocator entry point exported to dynamically loaded `.rkext` modules via the symbol allowlist.
pub extern "sysv64" fn kmod_shared_dealloc(ptr: *mut u8, size: usize, align: usize) {
    if ptr.is_null() {
        return;
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        heap_impl::raw_heap_dealloc(ptr, size, align);
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none", feature = "rkext-guest"))]
    { let _ = (ptr, size, align); }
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
