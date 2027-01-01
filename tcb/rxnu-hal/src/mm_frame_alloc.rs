//! Physical 4-KiB page frame allocator (`PhysFrame`), protected RAM/kernel range guards,
//! `.rkext` shared frame FFI, and host simulation frame arena.

use super::*;
use rxnu_boot_proto::{PhysMemRegion, MAX_PHYS_MEM_REGIONS};

/// Capability token representing exclusive RAII ownership of a 4KiB physical page frame.
#[derive(Debug, PartialEq, Eq)]
pub struct PhysFrame {
    pub(in crate::mm) phys_addr: u64,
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

    #[inline]
    pub(crate) fn into_raw_phys(self) -> u64 {
        core::mem::ManuallyDrop::new(self).phys_addr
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

pub(super) struct FrameAllocInner {
    regions: [PhysMemRegion; MAX_PHYS_MEM_REGIONS],
    region_count: usize,
    protected_ranges: [(u64, u64); MAX_PROTECTED_RANGES],
    protected_count: usize,
    cur_region: usize,
    cur_offset: u64,
    recycled_head: Option<u64>,
    heap_reserve_cur: u64,
    heap_reserve_end: u64,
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
            heap_reserve_cur: 0,
            heap_reserve_end: 0,
            direct_map_limit: 0,
            total_managed_frames: 0,
            allocated_frames: 0,
        }
    }

    pub(super) fn push_protected_range(&mut self, start: u64, size: u64) {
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

    pub(super) fn init(&mut self, boot_info: &RustBootInfo) {
        self.direct_map_limit = boot_info.phys_direct_map_limit;
        DIRECT_MAP_LIMIT_CACHE.store(boot_info.phys_direct_map_limit, Ordering::Release);
        let (mut norm_regs, cnt, total_frames) =
            crate::sparse_mm::normalize_sparse_usable_regions(boot_info);
        // Carve up to 64 MiB from the tail of the largest usable region exclusively for
        // contiguous kernel-heap / stack allocations so single-page user allocations can
        // never starve kernel heap expansion.
        let mut reserve_cur = 0u64;
        let mut reserve_end = 0u64;
        if total_frames >= 131_072 {
            let reserve_bytes: u64 = 16_384 * (PAGE_SIZE as u64);
            let mut best_idx: Option<usize> = None;
            let mut best_size: u64 = 0;
            for i in 0..cnt {
                if norm_regs[i].size_bytes >= reserve_bytes.saturating_mul(2)
                    && norm_regs[i].size_bytes > best_size
                {
                    best_size = norm_regs[i].size_bytes;
                    best_idx = Some(i);
                }
            }
            if let Some(bi) = best_idx {
                let end = norm_regs[bi].phys_start + norm_regs[bi].size_bytes;
                let start = end - reserve_bytes;
                norm_regs[bi].size_bytes -= reserve_bytes;
                reserve_cur = start;
                reserve_end = end;
            }
        }
        self.regions = norm_regs;
        self.region_count = cnt;
        self.heap_reserve_cur = reserve_cur;
        self.heap_reserve_end = reserve_end;
        self.total_managed_frames = total_frames;
        self.protected_count = 0;
        self.push_protected_range(0, MIN_ALLOC_PHYS_ADDR);
        self.push_protected_range(boot_info.kernel_phys_base, boot_info.kernel_size_bytes);
        self.push_protected_range(boot_info.pml4_phys_addr, PAGE_SIZE as u64);
        self.push_protected_range(boot_info.boot_archive.phys_addr, boot_info.boot_archive.size_bytes);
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
            if phys_start < r.phys_end() && phys_end > r.phys_start {
                return true;
            }
        }
        false
    }

    fn alloc_one_unzeroed(&mut self) -> Result<u64, HalError> {
        if let Some(phys) = self.recycled_head {
            let vaddr = phys_to_virt_ptr(phys) as *const RecycledNode;
            self.recycled_head = unsafe { (*vaddr).next };
            self.allocated_frames += 1;
            return Ok(phys);
        }
        let phys = self.alloc_contiguous_raw_unzeroed(1)?;
        self.allocated_frames += 1;
        Ok(phys)
    }

    fn alloc_contiguous_raw_unzeroed(&mut self, count: usize) -> Result<u64, HalError> {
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
                return Ok(avail_start);
            }
            // Recycle leftover single frames before advancing past a depleted region so they
            // are not permanently lost to `alloc_one()`.
            let mut rem_pa = avail_start;
            let reg_end = reg.phys_start + reg.size_bytes;
            while rem_pa + (PAGE_SIZE as u64) <= reg_end {
                let node_ptr = phys_to_virt_ptr(rem_pa) as *mut RecycledNode;
                unsafe { node_ptr.write(RecycledNode { next: self.recycled_head }) };
                self.recycled_head = Some(rem_pa);
                rem_pa += PAGE_SIZE as u64;
            }
            self.cur_region += 1;
            self.cur_offset = 0;
        }
        if count > 1 && self.heap_reserve_end.saturating_sub(self.heap_reserve_cur) >= needed_bytes {
            let start = self.heap_reserve_cur;
            self.heap_reserve_cur += needed_bytes;
            return Ok(start);
        }
        Err(HalError::OutOfMemory)
    }

    fn dealloc_raw_pa(&mut self, phys: u64) {
        if phys == 0 || (phys & 0xFFF) != 0 {
            return;
        }
        let end = phys.saturating_add(PAGE_SIZE as u64);
        if self.direct_map_limit != 0 && (self.overlaps_protected(phys, end) || !self.overlaps_usable_ram(phys, end)) {
            return;
        }
        let node_ptr = phys_to_virt_ptr(phys) as *mut RecycledNode;
        unsafe { node_ptr.write(RecycledNode { next: self.recycled_head }) };
        self.recycled_head = Some(phys);
        self.allocated_frames = self.allocated_frames.saturating_sub(1);
    }
}

/// Lock-free cached copy of `FrameAllocInner::direct_map_limit` avoiding `IF=0` spinlocks on hot copies.
static DIRECT_MAP_LIMIT_CACHE: AtomicU64 = AtomicU64::new(0);
pub(super) static FRAME_ALLOCATOR: IrqSpinLock<FrameAllocInner> = IrqSpinLock::new(FrameAllocInner::new());

#[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
mod per_cpu_mag {
    use super::*;
    const CAP: usize = 32;
    const HALF: usize = CAP / 2;
    struct Mag { frames: [u64; CAP], len: usize }
    impl Mag {
        const fn new() -> Self { Self { frames: [0; CAP], len: 0 } }
        fn pop(&mut self) -> Option<u64> { (self.len > 0).then(|| { self.len -= 1; self.frames[self.len] }) }
        fn push(&mut self, pa: u64) -> bool { if self.len >= CAP { return false; } self.frames[self.len] = pa; self.len += 1; true }
    }
    static MAGS: [IrqSpinLock<Mag>; crate::smp_tlb::MAX_SMP_CPUS] = [const { IrqSpinLock::new(Mag::new()) }; crate::smp_tlb::MAX_SMP_CPUS];
    #[inline]
    pub(super) fn alloc_one_unzeroed() -> Result<u64, HalError> {
        let cpu = crate::smp_tlb::current_cpu_slot();
        if let Some(pa) = MAGS[cpu].lock().pop() { return Ok(pa); }
        let (first, mut batch, n) = {
            let mut g = FRAME_ALLOCATOR.lock();
            let first = g.alloc_one_unzeroed()?;
            let (mut batch, mut n) = ([0u64; HALF], 0usize);
            while n < HALF { match g.alloc_one_unzeroed() { Ok(p) => { batch[n] = p; n += 1; } Err(_) => break } }
            (first, batch, n)
        };
        let mut overflow = 0usize;
        { let mut m = MAGS[cpu].lock(); for i in 0..n { if !m.push(batch[i]) { batch[overflow] = batch[i]; overflow += 1; } } }
        if overflow > 0 { let mut g = FRAME_ALLOCATOR.lock(); for i in 0..overflow { g.dealloc_raw_pa(batch[i]); } }
        Ok(first)
    }
    #[inline]
    pub(super) fn dealloc_one(pa: u64) {
        if pa == 0 || (pa & 0xFFF) != 0 { return; }
        let cpu = crate::smp_tlb::current_cpu_slot();
        let (mut drain, mut n) = ([0u64; HALF], 0usize);
        {
            let mut m = MAGS[cpu].lock();
            if m.push(pa) { return; }
            while n < HALF { if let Some(p) = m.pop() { drain[n] = p; n += 1; } else { break; } }
            let _ = m.push(pa);
        }
        if n > 0 { let mut g = FRAME_ALLOCATOR.lock(); for i in 0..n { g.dealloc_raw_pa(drain[i]); } }
    }
}

#[cfg(feature = "rkext-guest")]
extern "sysv64" {
    fn __rxnu_sym_alloc_frame(out_pa: *mut u64) -> i32;
    fn __rxnu_sym_dealloc_frame(pa: u64);
}

pub extern "sysv64" fn kmod_shared_alloc_frame(out_pa: *mut u64) -> i32 {
    if out_pa.is_null() {
        return -1;
    }
    let pa = match FRAME_ALLOCATOR.lock().alloc_one_unzeroed() {
        Ok(p) => p,
        Err(_) => return -1,
    };
    unsafe {
        core::ptr::write_bytes(phys_to_virt_ptr(pa), 0, PAGE_SIZE);
        *out_pa = pa;
    }
    0
}

pub extern "sysv64" fn kmod_shared_dealloc_frame(pa: u64) {
    FRAME_ALLOCATOR.lock().dealloc_raw_pa(pa);
}

pub fn alloc_frame() -> Result<PhysFrame, HalError> {
    #[cfg(not(feature = "rkext-guest"))]
    {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        let pa = per_cpu_mag::alloc_one_unzeroed()?;
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        let pa = FRAME_ALLOCATOR.lock().alloc_one_unzeroed()?;
        unsafe { core::ptr::write_bytes(phys_to_virt_ptr(pa), 0, PAGE_SIZE) };
        Ok(PhysFrame { phys_addr: pa })
    }
    #[cfg(feature = "rkext-guest")]
    {
        let mut pa = 0u64;
        if unsafe { __rxnu_sym_alloc_frame(&mut pa) } == 0 {
            Ok(PhysFrame { phys_addr: pa })
        } else {
            Err(HalError::OutOfMemory)
        }
    }
}

/// Allocates `count` zeroed 4 KiB physical frames under a single `FRAME_ALLOCATOR` lock
/// acquisition, performing all 4 KiB page zeroing lock-free after dropping the spinlock.
pub fn alloc_frames_batch(count: usize, out: &mut Vec<PhysFrame>) -> Result<(), HalError> {
    if count == 0 {
        return Ok(());
    }
    out.reserve(count);
    #[cfg(not(feature = "rkext-guest"))]
    {
        let base_len = out.len();
        {
            let mut g = FRAME_ALLOCATOR.lock();
            for _ in 0..count {
                match g.alloc_one_unzeroed() {
                    Ok(pa) => out.push(PhysFrame { phys_addr: pa }),
                    Err(e) => {
                        for f in out.drain(base_len..) {
                            let pa = f.into_raw_phys();
                            if pa != 0 {
                                g.dealloc_raw_pa(pa);
                            }
                        }
                        return Err(e);
                    }
                }
            }
        }
        for f in &out[base_len..] {
            unsafe { core::ptr::write_bytes(phys_to_virt_ptr(f.phys_addr()), 0, PAGE_SIZE) };
        }
        Ok(())
    }
    #[cfg(feature = "rkext-guest")]
    {
        let base_len = out.len();
        for _ in 0..count {
            match alloc_frame() {
                Ok(f) => out.push(f),
                Err(e) => {
                    let mut rollback: Vec<PhysFrame> = out.drain(base_len..).collect();
                    dealloc_frames_batch(&mut rollback);
                    return Err(e);
                }
            }
        }
        Ok(())
    }
}

#[inline]
fn dealloc_phys_raw(pa: u64) {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    per_cpu_mag::dealloc_one(pa);
    #[cfg(not(any(feature = "rkext-guest", all(target_arch = "x86_64", target_os = "none"))))]
    FRAME_ALLOCATOR.lock().dealloc_raw_pa(pa);
    #[cfg(feature = "rkext-guest")]
    unsafe {
        __rxnu_sym_dealloc_frame(pa);
    }
}

pub fn dealloc_frame(frame: PhysFrame) {
    let pa = frame.into_raw_phys();
    if pa != 0 {
        dealloc_phys_raw(pa);
    }
}

/// Reclaims a batch of `PhysFrame`s under a single `FRAME_ALLOCATOR` lock acquisition,
/// suppressing per-frame `Drop` lock acquisitions during process teardown.
pub fn dealloc_frames_batch(frames: &mut Vec<PhysFrame>) {
    if frames.is_empty() {
        return;
    }
    #[cfg(not(feature = "rkext-guest"))]
    {
        let mut g = FRAME_ALLOCATOR.lock();
        for frame in frames.drain(..) {
            let pa = frame.into_raw_phys();
            if pa != 0 {
                g.dealloc_raw_pa(pa);
            }
        }
    }
    #[cfg(feature = "rkext-guest")]
    for frame in frames.drain(..) {
        let pa = frame.into_raw_phys();
        if pa != 0 {
            unsafe { __rxnu_sym_dealloc_frame(pa) };
        }
    }
}

pub(crate) fn alloc_contiguous_phys(pages: usize) -> Result<u64, HalError> {
    let phys = {
        let mut g = FRAME_ALLOCATOR.lock();
        let start = g.alloc_contiguous_raw_unzeroed(pages)?;
        g.allocated_frames += pages;
        start
    };
    // Zero outside `FRAME_ALLOCATOR` lock so multi-MiB heap expansions never hold `IF=0`.
    unsafe { core::ptr::write_bytes(phys_to_virt_ptr(phys), 0, pages * PAGE_SIZE) };
    Ok(phys)
}

pub fn allocated_frame_count() -> usize {
    FRAME_ALLOCATOR.lock().allocated_frames
}

pub fn total_managed_frame_count() -> usize {
    FRAME_ALLOCATOR.lock().total_managed_frames
}

#[inline(always)]
pub(crate) fn direct_map_limit() -> u64 {
    DIRECT_MAP_LIMIT_CACHE.load(Ordering::Acquire)
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
static HOST_ARENA_LOCK: IrqSpinLock<()> = IrqSpinLock::new(());

/// Scoped host-only physical frame & 4-level page-table backing arena for external integration tests.
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub fn with_host_frame_arena<R>(usable_frames: usize, f: impl FnOnce() -> R) -> R {
    let _serial = HOST_ARENA_LOCK.lock();
    let layout = core::alloc::Layout::from_size_align((usable_frames + 1) * PAGE_SIZE, PAGE_SIZE)
        .expect("valid page-aligned arena layout");
    let raw_ptr = unsafe { alloc::alloc::alloc_zeroed(layout) };
    assert!(!raw_ptr.is_null(), "host frame arena alloc failed");
    let base_va = (raw_ptr as usize as u64).wrapping_sub(MIN_ALLOC_PHYS_ADDR);
    let usable_start = MIN_ALLOC_PHYS_ADDR + (PAGE_SIZE as u64);
    let usable_bytes = (usable_frames * PAGE_SIZE) as u64;
    struct ResetGuard(*mut u8, core::alloc::Layout);
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            KERNEL_PMAP.init(0);
            GLOBAL_COMMPAGE_PHYS.store(0, Ordering::Release);
            DIRECT_MAP_LIMIT_CACHE.store(0, Ordering::Release);
            *FRAME_ALLOCATOR.lock() = FrameAllocInner::new();
            HOST_DIRECT_MAP_BASE.store(PHYS_DIRECT_MAP_BASE, Ordering::Release);
            unsafe { alloc::alloc::dealloc(self.0, self.1) };
        }
    }
    let _reset = ResetGuard(raw_ptr, layout);
    HOST_DIRECT_MAP_BASE.store(base_va, Ordering::Release);
    {
        let mut fa = FRAME_ALLOCATOR.lock();
        *fa = FrameAllocInner::new();
        fa.direct_map_limit = usable_start + usable_bytes;
        DIRECT_MAP_LIMIT_CACHE.store(fa.direct_map_limit, Ordering::Release);
        if usable_frames > 0 {
            fa.regions[0] = PhysMemRegion {
                phys_start: usable_start,
                size_bytes: usable_bytes,
                kind: rxnu_boot_proto::PhysMemKind::Usable,
                reserved: 0,
            };
            fa.region_count = 1;
            fa.total_managed_frames = usable_frames;
        }
    }
    KERNEL_PMAP.init(MIN_ALLOC_PHYS_ADDR);
    f()
}

pub fn is_protected_kernel_phys_range(phys_start: u64, size_bytes: usize) -> bool {
    if size_bytes == 0 {
        return false;
    }
    let Some(phys_end) = phys_start.checked_add(size_bytes as u64) else {
        return true;
    };
    FRAME_ALLOCATOR.lock().overlaps_protected(phys_start, phys_end)
}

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

