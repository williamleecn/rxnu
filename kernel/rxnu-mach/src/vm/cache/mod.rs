#![forbid(unsafe_code)]

//! Demand-Paged `FilePageSource`, `VmProt` (`MAP_JIT` `RWX`), `SharedCowFrame`,
//! Permanent `IMMUTABLE_RO_FRAME_POOL` (`PTE_BORROWED_RO` `Bit 9`),
//! Pinned Second-Chance Clock-LRU `SharedFilePageCache` & VMA Descriptors.

use super::*;
use core::sync::atomic::{AtomicBool, AtomicUsize};


mod page_cache;

mod shared_frame_p65;
pub use self::shared_frame_p65::SharedCowFrame;
pub(crate) use self::shared_frame_p65::{alloc_frame_with_reclaim, alloc_populated_phys_frame, clone_immutable_sim_frame_box, copy_from_immutable_sim_frame, try_promote_hw_frame_to_immutable_pool, try_promote_hw_frames_batch, try_promote_sim_bytes_to_immutable_pool};
pub(in crate::vm) use self::page_cache::{
    CachedClusterSlot, CachedPageEntry, PageCacheKey, PopulatedClusterInput,
    GLOBAL_FILE_PAGE_CACHE,
};
pub(crate) use self::page_cache::{
    align_up_page, reclaim_idle_page_cache_frames, record_global_cow_fault,
    record_global_demand_fault, record_global_file_fault, ResidentPage, VmaArea, VmaSource,
};
pub use self::page_cache::{
    global_page_cache_stats, global_vm_fault_stats, invalidate_global_page_cache_file,
    is_global_page_cached, read_cached_hw_page_slice, trim_global_page_cache_to,
};

/// Number of 64B-cache-line-aligned shards backing [`IMMUTABLE_RO_HW_POOL`].
pub const IMMUTABLE_RO_HW_POOL_SHARDS: usize = 16;

/// Single 64B-cache-aligned shard of retained immutable read-only physical frames
/// backing `dyld_shared_cache` and prewarmed Darwin dylibs across processes.
#[repr(align(64))]
struct ImmutableRoHwPoolShard {
    inner: IrqRwLock<Vec<PhysFrame>>,
    count: AtomicUsize,
}
impl ImmutableRoHwPoolShard {
    const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(Vec::new()),
            count: AtomicUsize::new(0),
        }
    }
}

pub(crate) struct ImmutableRoHwPoolGuard<'a> {
    guard: rxnu_hal::sync::IrqRwWriteGuard<'a, Vec<PhysFrame>>,
    shard_count: &'a AtomicUsize,
    retained_count: &'a AtomicUsize,
}
impl<'a> ImmutableRoHwPoolGuard<'a> {
    #[inline]
    pub(crate) fn push(&mut self, frame: PhysFrame) {
        self.guard.push(frame);
        self.shard_count.fetch_add(1, Ordering::Release);
        self.retained_count.fetch_add(1, Ordering::Release);
    }
}

pub(crate) struct ShardedImmutableRoHwPool {
    shards: [ImmutableRoHwPoolShard; IMMUTABLE_RO_HW_POOL_SHARDS],
    next_shard: AtomicUsize,
    retained_count: AtomicUsize,
}
impl ShardedImmutableRoHwPool {
    const fn new() -> Self {
        Self {
            shards: [const { ImmutableRoHwPoolShard::new() }; IMMUTABLE_RO_HW_POOL_SHARDS],
            next_shard: AtomicUsize::new(0),
            retained_count: AtomicUsize::new(0),
        }
    }
    #[inline] fn shard_index_round_robin(&self) -> usize { self.next_shard.fetch_add(1, Ordering::Relaxed) & (IMMUTABLE_RO_HW_POOL_SHARDS - 1) }
    #[inline] pub(crate) fn lock(&self) -> ImmutableRoHwPoolGuard<'_> { self.lock_shard(self.shard_index_round_robin()) }
    #[inline] fn lock_shard(&self, idx: usize) -> ImmutableRoHwPoolGuard<'_> {
        let shard = &self.shards[idx & (IMMUTABLE_RO_HW_POOL_SHARDS - 1)];
        ImmutableRoHwPoolGuard {
            guard: shard.inner.write(),
            shard_count: &shard.count,
            retained_count: &self.retained_count,
        }
    }
    #[inline] fn count(&self) -> usize { self.retained_count.load(Ordering::Acquire) }
    fn shard_lens(&self) -> [usize; IMMUTABLE_RO_HW_POOL_SHARDS] {
        let mut lens = [0usize; IMMUTABLE_RO_HW_POOL_SHARDS];
        for (slot, shard) in lens.iter_mut().zip(self.shards.iter()) { *slot = shard.count.load(Ordering::Acquire); }
        lens
    }
    fn shard_peek_phys(&self, idx: usize) -> Option<u64> {
        let shard = &self.shards[idx & (IMMUTABLE_RO_HW_POOL_SHARDS - 1)];
        if shard.count.load(Ordering::Acquire) == 0 { return None; }
        shard.inner.read().last().map(|f| f.phys_addr())
    }
    fn drain_all(&self) -> Vec<PhysFrame> {
        let mut drained = Vec::new();
        for shard in &self.shards {
            if shard.count.load(Ordering::Acquire) == 0 { continue; }
            let mut g = shard.inner.write();
            if !g.is_empty() {
                let n = g.len();
                drained.append(&mut *g);
                shard.count.fetch_sub(n, Ordering::AcqRel);
            }
        }
        if !drained.is_empty() { self.retained_count.fetch_sub(drained.len(), Ordering::AcqRel); }
        drained
    }
}

#[inline]
fn splitmix64_ro_pool(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Number of 64B-cache-line-aligned shards backing [`IMMUTABLE_RO_SIM_POOL`].
pub const RO_SIM_POOL_SHARDS: usize = 16;

#[repr(align(64))]
struct ImmutableRoSimPoolShard { inner: rxnu_hal::sync::IrqRwLock<BTreeMap<u64, Arc<[u8; PAGE_SIZE]>>> }
impl ImmutableRoSimPoolShard {
    const fn new() -> Self { Self { inner: rxnu_hal::sync::IrqRwLock::new(BTreeMap::new()) } }
}

pub(crate) struct ImmutableRoSimPoolHandle<'a>(&'a ShardedImmutableRoSimPool);
impl<'a> ImmutableRoSimPoolHandle<'a> {
    #[inline]
    pub(crate) fn insert(&mut self, key: u64, val: Arc<[u8; PAGE_SIZE]>) -> Option<Arc<[u8; PAGE_SIZE]>> {
        let prev = self.0.shards[immutable_ro_sim_pool_shard_index_for_key(key)].inner.write().insert(key, val);
        if prev.is_none() { ACTIVE_RO_SIM_PAGES.fetch_add(1, Ordering::Release); }
        prev
    }
    #[inline]
    pub(crate) fn get(&self, key: &u64) -> Option<Box<Arc<[u8; PAGE_SIZE]>>> {
        self.0.shards[immutable_ro_sim_pool_shard_index_for_key(*key)].inner.read().get(key).cloned().map(Box::new)
    }
}

pub(crate) struct ShardedImmutableRoSimPool { shards: [ImmutableRoSimPoolShard; RO_SIM_POOL_SHARDS] }
impl ShardedImmutableRoSimPool {
    const fn new() -> Self { Self { shards: [const { ImmutableRoSimPoolShard::new() }; RO_SIM_POOL_SHARDS] } }
    #[inline] pub(crate) fn read(&self) -> ImmutableRoSimPoolHandle<'_> { ImmutableRoSimPoolHandle(self) }
    #[inline] pub(crate) fn lock(&self) -> ImmutableRoSimPoolHandle<'_> { ImmutableRoSimPoolHandle(self) }
}

static NEXT_FILE_CACHE_ID: AtomicU64 = AtomicU64::new(1);
static GLOBAL_EAGER_MMAP_PREFAULT_ENABLED: AtomicBool = AtomicBool::new(false);
static GLOBAL_EAGER_MMAP_CALLS: AtomicU64 = AtomicU64::new(0);
static GLOBAL_EAGER_MMAP_PTES: AtomicU64 = AtomicU64::new(0);

static IMMUTABLE_RO_HW_POOL: ShardedImmutableRoHwPool = ShardedImmutableRoHwPool::new();
static IMMUTABLE_RO_SIM_POOL: ShardedImmutableRoSimPool = ShardedImmutableRoSimPool::new();
static ACTIVE_RO_SIM_PAGES: AtomicUsize = AtomicUsize::new(0);
static IMMUTABLE_RO_TOTAL_FRAMES: AtomicU64 = AtomicU64::new(0);
static NEXT_IMMUTABLE_SIM_PA: AtomicU64 = AtomicU64::new(0x0000_5000_0000_0000);

#[inline] pub const fn immutable_ro_sim_pool_shard_count() -> usize { RO_SIM_POOL_SHARDS }
#[inline] pub const fn immutable_ro_sim_pool_shard_align() -> usize { core::mem::align_of::<ImmutableRoSimPoolShard>() }
#[inline] pub const fn immutable_ro_sim_pool_shard_size() -> usize { core::mem::size_of::<ImmutableRoSimPoolShard>() }
#[inline] pub fn immutable_ro_sim_pool_shard_index_for_key(key: u64) -> usize { (splitmix64_ro_pool(key >> 12) as usize) & (RO_SIM_POOL_SHARDS - 1) }
#[inline] pub fn immutable_ro_sim_pool_active_count() -> usize { ACTIVE_RO_SIM_PAGES.load(Ordering::Acquire) }
pub fn immutable_ro_sim_pool_shard_addrs() -> [usize; RO_SIM_POOL_SHARDS] {
    let mut addrs = [0usize; RO_SIM_POOL_SHARDS];
    for (slot, shard) in addrs.iter_mut().zip(IMMUTABLE_RO_SIM_POOL.shards.iter()) { *slot = core::ptr::addr_of!(*shard) as usize; }
    addrs
}
pub fn immutable_ro_sim_pool_get(key: u64) -> Option<Arc<[u8; PAGE_SIZE]>> {
    IMMUTABLE_RO_SIM_POOL.shards[immutable_ro_sim_pool_shard_index_for_key(key)].inner.read().get(&key).cloned()
}
pub fn immutable_ro_sim_pool_insert(key: u64, bytes: Arc<[u8; PAGE_SIZE]>) -> Arc<[u8; PAGE_SIZE]> {
    let shard = &IMMUTABLE_RO_SIM_POOL.shards[immutable_ro_sim_pool_shard_index_for_key(key)].inner;
    if let Some(hit) = shard.read().get(&key) { return Arc::clone(hit); }
    let mut w = shard.write();
    if let Some(hit) = w.get(&key) { return Arc::clone(hit); }
    w.insert(key, Arc::clone(&bytes));
    ACTIVE_RO_SIM_PAGES.fetch_add(1, Ordering::Release);
    bytes
}
pub fn immutable_ro_sim_pool_clear() {
    if ACTIVE_RO_SIM_PAGES.load(Ordering::Acquire) == 0 { return; }
    let mut removed = 0usize;
    for shard in &IMMUTABLE_RO_SIM_POOL.shards {
        let mut w = shard.inner.write();
        if !w.is_empty() { removed += w.len(); w.clear(); }
    }
    if removed > 0 { ACTIVE_RO_SIM_PAGES.fetch_sub(removed, Ordering::AcqRel); }
}

pub fn alloc_file_page_cache_id() -> u64 {
    NEXT_FILE_CACHE_ID.fetch_add(1, Ordering::Relaxed)
}

/// Returns total permanent 4 KiB immutable read-only frames retained in `IMMUTABLE_RO_FRAME_POOL`
/// (`<= MAX_IMMUTABLE_RO_CACHE_FRAMES = 32,768` / `128 MiB`).
#[inline]
pub fn immutable_ro_frame_pool_count() -> usize {
    IMMUTABLE_RO_TOTAL_FRAMES.load(Ordering::Acquire) as usize
}

/// Returns the number of shards in [`IMMUTABLE_RO_HW_POOL`] (`16`).
#[inline]
pub const fn immutable_ro_hw_pool_shard_count() -> usize {
    IMMUTABLE_RO_HW_POOL_SHARDS
}

/// Returns the alignment (in bytes) of each [`IMMUTABLE_RO_HW_POOL`] shard (`64`).
#[inline]
pub const fn immutable_ro_hw_pool_shard_align() -> usize {
    core::mem::align_of::<ImmutableRoHwPoolShard>()
}

/// Returns the stride/size (in bytes) of each [`IMMUTABLE_RO_HW_POOL`] shard (multiple of `64`).
#[inline]
pub const fn immutable_ro_hw_pool_shard_size() -> usize {
    core::mem::size_of::<ImmutableRoHwPoolShard>()
}

/// Returns the memory addresses of all 16 [`IMMUTABLE_RO_HW_POOL`] shards for cache-line verification.
pub fn immutable_ro_hw_pool_shard_addrs() -> [usize; IMMUTABLE_RO_HW_POOL_SHARDS] {
    let mut addrs = [0usize; IMMUTABLE_RO_HW_POOL_SHARDS];
    for (slot, shard) in addrs.iter_mut().zip(IMMUTABLE_RO_HW_POOL.shards.iter()) {
        *slot = core::ptr::addr_of!(*shard) as usize;
    }
    addrs
}

/// Deterministically maps a physical frame address to one of the 16 shards via SplitMix64 on `phys_addr >> 12`.
#[inline]
pub fn immutable_ro_hw_pool_shard_index_for_phys(phys_addr: u64) -> usize {
    (splitmix64_ro_pool(phys_addr >> 12) as usize) & (IMMUTABLE_RO_HW_POOL_SHARDS - 1)
}

/// Returns the total number of physical frames retained across all 16 [`IMMUTABLE_RO_HW_POOL`] shards.
#[inline]
pub fn immutable_ro_hw_pool_count() -> usize {
    IMMUTABLE_RO_HW_POOL.count()
}

/// Returns per-shard frame counts using 0-lock atomic shard mirrors in ascending order.
pub fn immutable_ro_hw_pool_shard_lens() -> [usize; IMMUTABLE_RO_HW_POOL_SHARDS] {
    IMMUTABLE_RO_HW_POOL.shard_lens()
}

/// Peeks the top physical frame address in a shard via a 0-lock empty check and shared `IrqRwLock::read()`.
pub fn immutable_ro_hw_pool_shard_peek_phys(shard_idx: usize) -> Option<u64> {
    IMMUTABLE_RO_HW_POOL.shard_peek_phys(shard_idx)
}

/// Retains an immutable read-only physical frame in the next round-robin [`IMMUTABLE_RO_HW_POOL`] shard.
pub fn immutable_ro_hw_pool_push(frame: PhysFrame) -> u64 {
    let pa = frame.phys_addr();
    {
        let mut pool = IMMUTABLE_RO_HW_POOL.lock();
        pool.push(frame);
    }
    IMMUTABLE_RO_TOTAL_FRAMES.fetch_add(1, Ordering::Release);
    pa
}

/// Retains an immutable read-only physical frame in the SplitMix64-selected [`IMMUTABLE_RO_HW_POOL`] shard.
pub fn immutable_ro_hw_pool_push_hashed(frame: PhysFrame) -> u64 {
    let pa = frame.phys_addr();
    let shard = immutable_ro_hw_pool_shard_index_for_phys(pa);
    {
        let mut pool = IMMUTABLE_RO_HW_POOL.lock_shard(shard);
        pool.push(frame);
    }
    IMMUTABLE_RO_TOTAL_FRAMES.fetch_add(1, Ordering::Release);
    pa
}

/// Drains and returns all physical frames from all 16 [`IMMUTABLE_RO_HW_POOL`] shards.
pub fn immutable_ro_hw_pool_drain_all() -> Vec<PhysFrame> {
    let drained = IMMUTABLE_RO_HW_POOL.drain_all();
    let removed = drained.len() as u64;
    if removed > 0 {
        let mut cur = IMMUTABLE_RO_TOTAL_FRAMES.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(removed);
            match IMMUTABLE_RO_TOTAL_FRAMES.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }
    drained
}

pub fn set_global_eager_mmap_cached_prefault(enabled: bool) {
    GLOBAL_EAGER_MMAP_PREFAULT_ENABLED.store(enabled, Ordering::Release);
}

#[inline]
pub fn is_global_eager_mmap_cached_prefault_enabled() -> bool {
    GLOBAL_EAGER_MMAP_PREFAULT_ENABLED.load(Ordering::Acquire)
}

pub fn eager_mmap_prefault_stats() -> (u64, u64) {
    (
        GLOBAL_EAGER_MMAP_CALLS.load(Ordering::Acquire),
        GLOBAL_EAGER_MMAP_PTES.load(Ordering::Acquire),
    )
}

#[inline]
pub(crate) fn record_eager_mmap_prefault(installed_ptes: u64) {
    if installed_ptes > 0 {
        GLOBAL_EAGER_MMAP_CALLS.fetch_add(1, Ordering::Relaxed);
        GLOBAL_EAGER_MMAP_PTES.fetch_add(installed_ptes, Ordering::Relaxed);
    }
}

/// Demand-paged file backing trait implemented by `RamFs`, `HfsPlusVolume`, and `ApfsStreamingVolume` inodes.
pub trait FilePageSource: Send + Sync {
    fn cache_id(&self) -> u64;
    fn file_len(&self) -> u64;
    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn>;
    fn is_immutable_backing(&self) -> bool {
        true
    }
}

/// Mach / POSIX VM protection flags (`VM_PROT_NONE = 0`, `VM_PROT_READ = 1`, `VM_PROT_WRITE = 2`, `VM_PROT_EXECUTE = 4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmProt {
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

impl VmProt {
    pub const NONE: Self = Self { readable: false, writable: false, executable: false };
    pub const RO: Self = Self { readable: true, writable: false, executable: false };
    pub const RW: Self = Self { readable: true, writable: true, executable: false };
    pub const RX: Self = Self { readable: true, writable: false, executable: true };
    pub const RWX: Self = Self { readable: true, writable: true, executable: true };

    #[inline]
    pub const fn is_none(self) -> bool {
        !self.readable && !self.writable && !self.executable
    }

    #[inline]
    pub const fn to_mach_prot(self) -> i32 {
        (if self.readable { 1 } else { 0 })
            | (if self.writable { 2 } else { 0 })
            | (if self.executable { 4 } else { 0 })
    }

    pub const fn from_mach_prot(prot: i32) -> Result<Self, KernReturn> {
        Self::from_mach_prot_for_jit(prot, false)
    }

    pub const fn from_mach_prot_for_jit(prot: i32, is_jit: bool) -> Result<Self, KernReturn> {
        let readable = (prot & 0x01) != 0;
        let writable = (prot & 0x02) != 0;
        let executable = (prot & 0x04) != 0;
        if writable && executable && !is_jit {
            return Err(KernReturn::ProtectionFailure);
        }
        Ok(Self { readable, writable, executable })
    }

    pub const fn to_page_perms(self) -> Result<PagePerms, KernReturn> {
        self.to_page_perms_allow_jit(false)
    }

    pub const fn to_page_perms_allow_jit(self, is_jit: bool) -> Result<PagePerms, KernReturn> {
        if self.writable && self.executable && !is_jit {
            return Err(KernReturn::ProtectionFailure);
        }
        Ok(PagePerms {
            writable: self.writable,
            executable: self.executable,
            user: true,
            uncacheable: false,
        write_combining: false,
        })
    }

    #[inline]
    pub(crate) const fn to_readonly_cow_perms(self) -> PagePerms {
        PagePerms {
            writable: false,
            executable: self.executable,
            user: true,
            uncacheable: false,
        write_combining: false,
        }
    }
}

#[derive(Clone)]
pub enum VmPmapMode {
    HostSimulated(Arc<SimPmap>),
    SharedKernelPmap,
    IsolatedCr3(Arc<UserPmap>),
}

impl VmPmapMode {
    #[inline]
    pub const fn is_hardware_backed(&self) -> bool {
        !matches!(self, Self::HostSimulated(_))
    }

    #[inline]
    pub fn cr3_phys(&self) -> u64 {
        match self {
            Self::HostSimulated(_) => 0,
            Self::SharedKernelPmap => KERNEL_PMAP.pml4_phys(),
            Self::IsolatedCr3(up) => up.cr3_phys(),
        }
    }

    pub(crate) fn map_4k(&self, vaddr: u64, phys_addr: u64, perms: PagePerms) -> Result<(), HalError> {
        match self {
            Self::HostSimulated(sim) => {
                let _ = perms.to_pte_bits()?;
                let _ = sim.unmap_4k(vaddr);
                Ok(())
            }
            Self::SharedKernelPmap => KERNEL_PMAP.map_4k(vaddr, phys_addr, perms),
            Self::IsolatedCr3(up) => up.map_4k(vaddr, phys_addr, perms),
        }
    }

    pub(crate) fn map_4k_user_jit(&self, vaddr: u64, phys_addr: u64, perms: PagePerms) -> Result<(), HalError> {
        match self {
            Self::HostSimulated(sim) => {
                let _ = perms.to_pte_bits_allow_user_jit(true)?;
                let _ = sim.unmap_4k(vaddr);
                Ok(())
            }
            Self::SharedKernelPmap => KERNEL_PMAP.map_4k_user_jit(vaddr, phys_addr, perms),
            Self::IsolatedCr3(up) => up.map_4k_user_jit(vaddr, phys_addr, perms),
        }
    }

    #[inline]
    pub(crate) fn map_4k_for_vma(
        &self,
        vaddr: u64,
        phys_addr: u64,
        perms: PagePerms,
        is_jit: bool,
    ) -> Result<(), HalError> {
        if is_jit && perms.writable && perms.executable {
            self.map_4k_user_jit(vaddr, phys_addr, perms)
        } else {
            self.map_4k(vaddr, phys_addr, perms)
        }
    }

    pub(crate) fn map_4k_slice(&self, start_vaddr: u64, phys_addrs: &[u64], perms: PagePerms) -> Result<(), HalError> {
        match self {
            Self::HostSimulated(sim) => {
                let _ = perms.to_pte_bits()?;
                let _ = sim.unmap_range_4k_no_shootdown(start_vaddr, phys_addrs.len());
                Ok(())
            }
            Self::SharedKernelPmap => KERNEL_PMAP.map_4k_slice(start_vaddr, phys_addrs, perms),
            Self::IsolatedCr3(up) => up.map_4k_slice(start_vaddr, phys_addrs, perms),
        }
    }

    pub(crate) fn map_4k_borrowed_ro_slice(
        &self,
        start_vaddr: u64,
        phys_addrs: &[u64],
        perms: PagePerms,
    ) -> Result<usize, HalError> {
        match self {
            Self::HostSimulated(sim) => sim.map_4k_borrowed_ro_slice(start_vaddr, phys_addrs, perms),
            Self::SharedKernelPmap => KERNEL_PMAP.map_4k_borrowed_ro_slice(start_vaddr, phys_addrs, perms),
            Self::IsolatedCr3(up) => up.map_4k_borrowed_ro_slice(start_vaddr, phys_addrs, perms),
        }
    }

    #[inline]
    pub(crate) fn translate_borrowed_ro_4k(&self, vaddr: u64) -> Option<u64> {
        match self {
            Self::HostSimulated(sim) => sim.translate_borrowed_ro_4k(vaddr),
            Self::SharedKernelPmap => KERNEL_PMAP.translate_borrowed_ro_4k(vaddr),
            Self::IsolatedCr3(up) => up.translate_borrowed_ro_4k(vaddr),
        }
    }

    #[inline]
    pub(crate) fn unmapped_prefix_len(&self, start_vaddr: u64, max_pages: usize) -> usize {
        match self {
            Self::HostSimulated(sim) => sim.unmapped_prefix_len(start_vaddr, max_pages),
            Self::SharedKernelPmap => KERNEL_PMAP.unmapped_prefix_len(start_vaddr, max_pages),
            Self::IsolatedCr3(up) => up.unmapped_prefix_len(start_vaddr, max_pages),
        }
    }

    pub(crate) fn unmap_range_4k_no_shootdown(&self, start_vaddr: u64, page_count: usize) -> (usize, Option<(u64, u64)>) {
        match self {
            Self::HostSimulated(sim) => sim.unmap_range_4k_no_shootdown(start_vaddr, page_count),
            Self::SharedKernelPmap => KERNEL_PMAP.unmap_range_4k_no_flush(start_vaddr, page_count),
            Self::IsolatedCr3(up) => up.unmap_range_4k_no_shootdown(start_vaddr, page_count),
        }
    }

    pub(crate) fn update_borrowed_ro_range_no_shootdown(
        &self,
        start_vaddr: u64,
        page_count: usize,
        unmap: bool,
        ro_perms: PagePerms,
    ) -> Result<(usize, Option<(u64, u64)>), HalError> {
        match self {
            Self::HostSimulated(sim) => sim.update_borrowed_ro_range_no_shootdown(start_vaddr, page_count, unmap, ro_perms),
            Self::SharedKernelPmap => KERNEL_PMAP.update_borrowed_ro_range_no_flush(start_vaddr, page_count, unmap, ro_perms),
            Self::IsolatedCr3(up) => up.update_borrowed_ro_range_no_shootdown(start_vaddr, page_count, unmap, ro_perms),
        }
    }

    pub(super) fn set_perms_4k_no_shootdown(&self, vaddr: u64, perms: PagePerms) -> Result<(), HalError> {
        match self {
            Self::HostSimulated(sim) => {
                let _ = perms.to_pte_bits()?;
                match sim.set_perms_4k(vaddr, perms) {
                    Ok(()) | Err(HalError::NotMapped) => Ok(()),
                    Err(e) => Err(e),
                }
            }
            Self::SharedKernelPmap => KERNEL_PMAP.set_perms_4k_no_flush(vaddr, perms),
            Self::IsolatedCr3(up) => up.set_perms_4k_no_shootdown(vaddr, perms),
        }
    }

    pub(crate) fn set_perms_4k_user_jit_no_shootdown(&self, vaddr: u64, perms: PagePerms) -> Result<bool, HalError> {
        match self {
            Self::HostSimulated(sim) => sim.set_perms_4k_user_jit_no_shootdown(vaddr, perms),
            Self::SharedKernelPmap => KERNEL_PMAP.set_perms_4k_user_jit_no_shootdown(vaddr, perms),
            Self::IsolatedCr3(up) => up.set_perms_4k_user_jit_no_shootdown(vaddr, perms),
        }
    }

    pub(super) fn unmap_4k_no_shootdown(&self, vaddr: u64) -> Result<u64, HalError> {
        match self {
            Self::HostSimulated(sim) => sim.unmap_4k(vaddr),
            Self::SharedKernelPmap => KERNEL_PMAP.unmap_4k_no_flush(vaddr),
            Self::IsolatedCr3(up) => up.unmap_4k_no_shootdown(vaddr),
        }
    }

    pub(super) fn shootdown_tlb_range(&self, start_vaddr: u64, page_count: usize) {
        match self {
            Self::HostSimulated(_) => {}
            Self::SharedKernelPmap => KERNEL_PMAP.shootdown_tlb_range(start_vaddr, page_count),
            Self::IsolatedCr3(up) => up.shootdown_tlb_range(start_vaddr, page_count),
        }
    }

    pub(super) fn flush_local_tlb_range(&self, start_vaddr: u64, page_count: usize) {
        if page_count == 0 {
            return;
        }
        let cr3 = match self {
            Self::HostSimulated(_) => return,
            Self::SharedKernelPmap => KERNEL_PMAP.pml4_phys(),
            Self::IsolatedCr3(up) => up.cr3_phys(),
        };
        if cr3 != 0 {
            rxnu_hal::smp_tlb::flush_local_tlb_range(cr3, start_vaddr, page_count);
        }
    }

    pub fn translate(&self, vaddr: u64) -> Option<u64> {
        match self {
            Self::HostSimulated(sim) => sim.translate(vaddr),
            Self::SharedKernelPmap => KERNEL_PMAP.translate(vaddr),
            Self::IsolatedCr3(up) => up.translate(vaddr),
        }
    }

    pub(crate) fn copy_from_mapped_vaddr(&self, vaddr: u64, dst: &mut [u8]) -> Result<(), HalError> {
        match self {
            Self::HostSimulated(_) => Err(HalError::NotInitialized),
            Self::SharedKernelPmap => KERNEL_PMAP.copy_from_mapped_vaddr(vaddr, dst),
            Self::IsolatedCr3(up) => up.copy_from_mapped_vaddr(vaddr, dst),
        }
    }

    pub(crate) fn copy_to_mapped_vaddr(&self, vaddr: u64, src: &[u8]) -> Result<(), HalError> {
        match self {
            Self::HostSimulated(_) => Err(HalError::NotInitialized),
            Self::SharedKernelPmap => KERNEL_PMAP.copy_to_mapped_vaddr(vaddr, src),
            Self::IsolatedCr3(up) => up.copy_to_mapped_vaddr(vaddr, src),
        }
    }
}


/// Number of 64B-cache-line-aligned shards backing [`ZeroPagePool`].
pub const ZERO_PAGE_POOL_SHARDS: usize = 16;
/// Default total pre-zeroed physical frame capacity across all [`ZERO_PAGE_POOL_SHARDS`] shards.
pub const ZERO_PAGE_POOL_DEFAULT_CAPACITY: usize = 256;

#[repr(align(64))]
struct ZeroPagePoolShard {
    frames: IrqRwLock<Vec<PhysFrame>>,
    count: AtomicUsize,
}
impl ZeroPagePoolShard {
    const fn new() -> Self { Self { frames: IrqRwLock::new(Vec::new()), count: AtomicUsize::new(0) } }
}

/// 16-shard 64B-cache-line-aligned pool of pre-zeroed physical frames.
pub struct ZeroPagePool {
    shards: [ZeroPagePoolShard; ZERO_PAGE_POOL_SHARDS],
    per_shard_cap: usize,
    total_cached: AtomicUsize,
    next_hint: AtomicUsize,
}
impl Default for ZeroPagePool { fn default() -> Self { Self::new() } }
impl ZeroPagePool {
    pub const fn new() -> Self { Self::with_total_capacity(ZERO_PAGE_POOL_DEFAULT_CAPACITY) }
    pub const fn with_total_capacity(total_capacity: usize) -> Self {
        Self {
            shards: [const { ZeroPagePoolShard::new() }; ZERO_PAGE_POOL_SHARDS],
            per_shard_cap: total_capacity / ZERO_PAGE_POOL_SHARDS,
            total_cached: AtomicUsize::new(0),
            next_hint: AtomicUsize::new(0),
        }
    }
    #[inline]
    fn preferred_shard(&self) -> usize {
        let cpu = rxnu_hal::smp_tlb::current_cpu_slot();
        if cpu < ZERO_PAGE_POOL_SHARDS { cpu } else { self.next_hint.fetch_add(1, Ordering::Relaxed) & (ZERO_PAGE_POOL_SHARDS - 1) }
    }
    pub fn pop(&self) -> Option<PhysFrame> {
        if self.total_cached.load(Ordering::Acquire) == 0 { return None; }
        let start = self.preferred_shard();
        for offset in 0..ZERO_PAGE_POOL_SHARDS {
            let shard = &self.shards[(start + offset) & (ZERO_PAGE_POOL_SHARDS - 1)];
            if shard.count.load(Ordering::Acquire) == 0 { continue; }
            if let Some(mut g) = shard.frames.try_write() {
                if let Some(frame) = g.pop() {
                    shard.count.fetch_sub(1, Ordering::Release);
                    self.total_cached.fetch_sub(1, Ordering::Release);
                    return Some(frame);
                }
            }
        }
        for offset in 0..ZERO_PAGE_POOL_SHARDS {
            let shard = &self.shards[(start + offset) & (ZERO_PAGE_POOL_SHARDS - 1)];
            if shard.count.load(Ordering::Acquire) == 0 { continue; }
            let mut g = shard.frames.write();
            if let Some(frame) = g.pop() {
                shard.count.fetch_sub(1, Ordering::Release);
                self.total_cached.fetch_sub(1, Ordering::Release);
                return Some(frame);
            }
        }
        None
    }
    pub fn push(&self, frame: PhysFrame) -> bool {
        if self.per_shard_cap == 0 { return false; }
        let start = self.next_hint.fetch_add(1, Ordering::Relaxed) & (ZERO_PAGE_POOL_SHARDS - 1);
        for offset in 0..ZERO_PAGE_POOL_SHARDS {
            let shard = &self.shards[(start + offset) & (ZERO_PAGE_POOL_SHARDS - 1)];
            if shard.count.load(Ordering::Acquire) >= self.per_shard_cap { continue; }
            if let Some(mut g) = shard.frames.try_write() {
                if g.len() < self.per_shard_cap {
                    g.push(frame);
                    shard.count.fetch_add(1, Ordering::Release);
                    self.total_cached.fetch_add(1, Ordering::Release);
                    return true;
                }
            }
        }
        false
    }
    pub fn peek_shard_phys(&self, shard_idx: usize) -> Option<u64> {
        let shard = &self.shards[shard_idx & (ZERO_PAGE_POOL_SHARDS - 1)];
        if shard.count.load(Ordering::Acquire) == 0 { return None; }
        shard.frames.read().last().map(|f| f.phys_addr())
    }
    pub fn refill<F: FnMut() -> Option<PhysFrame>>(&self, target_total: usize, mut alloc_fn: F) -> usize {
        let goal = target_total.min(self.capacity());
        let mut added = 0usize;
        while self.len() < goal {
            let Some(frame) = alloc_fn() else { break; };
            if self.push(frame) { added += 1; } else { break; }
        }
        added
    }
    #[inline] pub fn len(&self) -> usize { self.total_cached.load(Ordering::Acquire) }
    #[inline] pub fn is_empty(&self) -> bool { self.len() == 0 }
    #[inline] pub const fn capacity(&self) -> usize { self.per_shard_cap * ZERO_PAGE_POOL_SHARDS }
    #[inline] pub const fn per_shard_capacity(&self) -> usize { self.per_shard_cap }
    #[inline] pub const fn shard_align() -> usize { core::mem::align_of::<ZeroPagePoolShard>() }
    #[inline] pub const fn shard_size() -> usize { core::mem::size_of::<ZeroPagePoolShard>() }
    pub fn shard_lens(&self) -> [usize; ZERO_PAGE_POOL_SHARDS] {
        let mut lens = [0usize; ZERO_PAGE_POOL_SHARDS];
        for (slot, shard) in lens.iter_mut().zip(self.shards.iter()) { *slot = shard.count.load(Ordering::Acquire); }
        lens
    }
    pub fn shard_addrs(&self) -> [usize; ZERO_PAGE_POOL_SHARDS] {
        let mut addrs = [0usize; ZERO_PAGE_POOL_SHARDS];
        for (slot, shard) in addrs.iter_mut().zip(self.shards.iter()) { *slot = core::ptr::addr_of!(*shard) as usize; }
        addrs
    }
}
pub static GLOBAL_ZERO_PAGE_POOL: ZeroPagePool = ZeroPagePool::new();
