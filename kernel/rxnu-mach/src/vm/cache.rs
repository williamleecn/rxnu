//! Demand-Paged `FilePageSource`, `VmProt` (`MAP_JIT` `RWX`), `SharedCowFrame`,
//! Pinned Second-Chance Clock-LRU `SharedFilePageCache` & VMA Descriptors.

use super::*;
use core::sync::atomic::AtomicBool;

static NEXT_FILE_CACHE_ID: AtomicU64 = AtomicU64::new(1);
static GLOBAL_EAGER_MMAP_PREFAULT_ENABLED: AtomicBool = AtomicBool::new(false);
static GLOBAL_EAGER_MMAP_CALLS: AtomicU64 = AtomicU64::new(0);
static GLOBAL_EAGER_MMAP_PTES: AtomicU64 = AtomicU64::new(0);

/// Allocates a unique monotonic cache ID for a `FilePageSource` inode.
pub fn alloc_file_page_cache_id() -> u64 {
    NEXT_FILE_CACHE_ID.fetch_add(1, Ordering::Relaxed)
}

/// Enables or disables default eager `mmap` installation of already-cached `GLOBAL_FILE_PAGE_CACHE` frames
/// on newly created `TaskVmSpace` instances (`Stage M51` `SharedDylibAccelerator`).
pub fn set_global_eager_mmap_cached_prefault(enabled: bool) {
    GLOBAL_EAGER_MMAP_PREFAULT_ENABLED.store(enabled, Ordering::Release);
}

#[inline]
pub fn is_global_eager_mmap_cached_prefault_enabled() -> bool {
    GLOBAL_EAGER_MMAP_PREFAULT_ENABLED.load(Ordering::Acquire)
}

/// Returns `(eager_mmap_calls_accelerated, eager_ptes_installed_without_pf)`.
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

/// Demand-paged file backing trait implemented by `RamFs` regular files and `ApfsStreamingVolume` inodes.
pub trait FilePageSource: Send + Sync {
    /// Unique stable identifier for `(file, version)` in `GLOBAL_FILE_PAGE_CACHE`.
    fn cache_id(&self) -> u64;
    /// Logical byte size of the backing file.
    fn file_len(&self) -> u64;
    /// Reads up to `dst.len()` bytes starting at `file_offset`, returning bytes read.
    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn>;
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
        })
    }

    #[inline]
    pub(crate) const fn to_readonly_cow_perms(self) -> PagePerms {
        PagePerms {
            writable: false,
            executable: self.executable,
            user: true,
            uncacheable: false,
        }
    }
}

#[derive(Clone)]
pub enum VmPmapMode {
    HostSimulated,
    SharedKernelPmap,
    IsolatedCr3(Arc<UserPmap>),
}

impl VmPmapMode {
    #[inline]
    pub const fn is_hardware_backed(&self) -> bool {
        !matches!(self, Self::HostSimulated)
    }

    #[inline]
    pub fn cr3_phys(&self) -> u64 {
        match self {
            Self::HostSimulated => 0,
            Self::SharedKernelPmap => KERNEL_PMAP.pml4_phys(),
            Self::IsolatedCr3(up) => up.cr3_phys(),
        }
    }

    pub(crate) fn map_4k(&self, vaddr: u64, phys_addr: u64, perms: PagePerms) -> Result<(), HalError> {
        match self {
            Self::HostSimulated => {
                let _ = perms.to_pte_bits()?;
                Ok(())
            }
            Self::SharedKernelPmap => KERNEL_PMAP.map_4k(vaddr, phys_addr, perms),
            Self::IsolatedCr3(up) => up.map_4k(vaddr, phys_addr, perms),
        }
    }

    pub(crate) fn map_4k_user_jit(
        &self,
        vaddr: u64,
        phys_addr: u64,
        perms: PagePerms,
    ) -> Result<(), HalError> {
        match self {
            Self::HostSimulated => {
                let _ = perms.to_pte_bits_allow_user_jit(true)?;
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

    pub(crate) fn map_4k_slice(
        &self,
        start_vaddr: u64,
        phys_addrs: &[u64],
        perms: PagePerms,
    ) -> Result<(), HalError> {
        match self {
            Self::HostSimulated => {
                let _ = perms.to_pte_bits()?;
                Ok(())
            }
            Self::SharedKernelPmap => KERNEL_PMAP.map_4k_slice(start_vaddr, phys_addrs, perms),
            Self::IsolatedCr3(up) => up.map_4k_slice(start_vaddr, phys_addrs, perms),
        }
    }

    pub(super) fn set_perms_4k_no_shootdown(
        &self,
        vaddr: u64,
        perms: PagePerms,
    ) -> Result<(), HalError> {
        match self {
            Self::HostSimulated => {
                let _ = perms.to_pte_bits()?;
                Ok(())
            }
            Self::SharedKernelPmap => KERNEL_PMAP.set_perms_4k_no_flush(vaddr, perms),
            Self::IsolatedCr3(up) => up.set_perms_4k_no_shootdown(vaddr, perms),
        }
    }

    pub(crate) fn set_perms_4k_user_jit_no_shootdown(
        &self,
        vaddr: u64,
        perms: PagePerms,
    ) -> Result<bool, HalError> {
        match self {
            Self::HostSimulated => {
                let _ = perms.to_pte_bits_allow_user_jit(true)?;
                Ok(false)
            }
            Self::SharedKernelPmap => KERNEL_PMAP.set_perms_4k_user_jit_no_shootdown(vaddr, perms),
            Self::IsolatedCr3(up) => up.set_perms_4k_user_jit_no_shootdown(vaddr, perms),
        }
    }

    pub(super) fn unmap_4k_no_shootdown(&self, vaddr: u64) -> Result<u64, HalError> {
        match self {
            Self::HostSimulated => Err(HalError::NotMapped),
            Self::SharedKernelPmap => KERNEL_PMAP.unmap_4k_no_flush(vaddr),
            Self::IsolatedCr3(up) => up.unmap_4k_no_shootdown(vaddr),
        }
    }

    pub(super) fn shootdown_tlb_range(&self, start_vaddr: u64, page_count: usize) {
        match self {
            Self::HostSimulated => {}
            Self::SharedKernelPmap => KERNEL_PMAP.shootdown_tlb_range(start_vaddr, page_count),
            Self::IsolatedCr3(up) => up.shootdown_tlb_range(start_vaddr, page_count),
        }
    }

    pub fn translate(&self, vaddr: u64) -> Option<u64> {
        match self {
            Self::HostSimulated => None,
            Self::SharedKernelPmap => KERNEL_PMAP.translate(vaddr),
            Self::IsolatedCr3(up) => up.translate(vaddr),
        }
    }

    pub(crate) fn copy_from_mapped_vaddr(&self, vaddr: u64, dst: &mut [u8]) -> Result<(), HalError> {
        match self {
            Self::HostSimulated => Err(HalError::NotInitialized),
            Self::SharedKernelPmap => KERNEL_PMAP.copy_from_mapped_vaddr(vaddr, dst),
            Self::IsolatedCr3(up) => up.copy_from_mapped_vaddr(vaddr, dst),
        }
    }

    pub(crate) fn copy_to_mapped_vaddr(&self, vaddr: u64, src: &[u8]) -> Result<(), HalError> {
        match self {
            Self::HostSimulated => Err(HalError::NotInitialized),
            Self::SharedKernelPmap => KERNEL_PMAP.copy_to_mapped_vaddr(vaddr, src),
            Self::IsolatedCr3(up) => up.copy_to_mapped_vaddr(vaddr, src),
        }
    }
}

/// Reference-counted physical frame shared read-only across Copy-on-Write (`CoW`) VMAs and `GLOBAL_FILE_PAGE_CACHE`.
pub struct SharedCowFrame {
    frame: Option<PhysFrame>,
}

impl SharedCowFrame {
    /// Allocates a physical frame (already zeroed by `alloc_frame()`) and copies `init_bytes`
    /// without redundant 4 KiB heap allocation or double zero-filling trailing bytes.
    pub fn alloc_with_data(init_bytes: &[u8]) -> Result<Arc<Self>, KernReturn> {
        if init_bytes.len() > PAGE_SIZE {
            return Err(KernReturn::InvalidArgument);
        }
        let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
        let pa = frame.phys_addr();
        if !init_bytes.is_empty() && rxnu_hal::mm::copy_to_phys(pa, init_bytes).is_err() {
            if KERNEL_PMAP
                .copy_to_mapped_vaddr(rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + pa, init_bytes)
                .is_err()
            {
                dealloc_frame(frame);
                return Err(KernReturn::Failure);
            }
        }
        Ok(Arc::new(Self { frame: Some(frame) }))
    }

    /// Wraps an already-populated `PhysFrame` directly as a `SharedCowFrame` (`O(1)` zero-copy `fork` CoW!).
    pub fn from_owned_frame(frame: PhysFrame) -> Arc<Self> {
        Arc::new(Self { frame: Some(frame) })
    }

    #[inline]
    pub fn phys_addr(&self) -> u64 {
        self.frame.as_ref().map(|f| f.phys_addr()).unwrap_or(0)
    }
}

impl Drop for SharedCowFrame {
    fn drop(&mut self) {
        if let Some(f) = self.frame.take() {
            dealloc_frame(f);
        }
    }
}

type PageCacheKey = (u64, u64, u16);

struct CachedPageEntry {
    hw_frame: Option<Arc<SharedCowFrame>>,
    sim_bytes: Option<Arc<[u8; PAGE_SIZE]>>,
    referenced: bool,
    pinned: bool,
    is_eof_page: bool,
}

struct SharedFilePageCache {
    entries: BTreeMap<PageCacheKey, CachedPageEntry>,
    clock_ring: Vec<PageCacheKey>,
    clock_hand: usize,
    hits: u64,
    misses: u64,
}

impl SharedFilePageCache {
    const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            clock_ring: Vec::new(),
            clock_hand: 0,
            hits: 0,
            misses: 0,
        }
    }

    /// Second-chance Clock-LRU eviction skipping `pinned: true` boot-prewarmed (`dyld`/`libSystem`) frames.
    fn evict_one_clock_lru(&mut self) -> bool {
        let max_scans = self.clock_ring.len().saturating_mul(2).saturating_add(1);
        for _ in 0..max_scans {
            if self.clock_ring.is_empty() {
                self.clock_hand = 0;
                return false;
            }
            if self.clock_hand >= self.clock_ring.len() {
                self.clock_hand = 0;
            }
            let cand_key = self.clock_ring[self.clock_hand];
            let Some(ent) = self.entries.get_mut(&cand_key) else {
                self.clock_ring.remove(self.clock_hand);
                continue;
            };
            if ent.pinned {
                self.clock_hand = (self.clock_hand + 1) % self.clock_ring.len();
                continue;
            }
            if ent.referenced {
                ent.referenced = false;
                self.clock_hand = (self.clock_hand + 1) % self.clock_ring.len();
                continue;
            }
            self.entries.remove(&cand_key);
            self.clock_ring.remove(self.clock_hand);
            if self.clock_hand >= self.clock_ring.len() {
                self.clock_hand = 0;
            }
            return true;
        }
        false
    }

    fn ensure_room_for_new_key(&mut self, key: &PageCacheKey) -> bool {
        if self.entries.contains_key(key) {
            return true;
        }
        while self.entries.len() >= MAX_GLOBAL_PAGE_CACHE_FRAMES {
            if !self.evict_one_clock_lru() {
                return false;
            }
        }
        true
    }

    fn lookup_hw(&mut self, key: &PageCacheKey, pin: bool) -> Option<Arc<SharedCowFrame>> {
        let ent = self.entries.get_mut(key)?;
        let f = Arc::clone(ent.hw_frame.as_ref()?);
        ent.referenced = true;
        ent.pinned |= pin;
        self.hits += 1;
        Some(f)
    }

    fn lookup_sim(&mut self, key: &PageCacheKey, pin: bool) -> Option<Arc<[u8; PAGE_SIZE]>> {
        let ent = self.entries.get_mut(key)?;
        let b = Arc::clone(ent.sim_bytes.as_ref()?);
        ent.referenced = true;
        ent.pinned |= pin;
        self.hits += 1;
        Some(b)
    }

    fn insert_or_get_hw(
        &mut self,
        key: PageCacheKey,
        new_frame: &Arc<SharedCowFrame>,
        pin: bool,
        is_eof: bool,
    ) -> Arc<SharedCowFrame> {
        if let Some(ex) = self.lookup_hw(&key, pin) {
            return ex;
        }
        self.misses += 1;
        if self.ensure_room_for_new_key(&key) {
            let is_new = !self.entries.contains_key(&key);
            let ent = self.entries.entry(key).or_insert(CachedPageEntry {
                hw_frame: None,
                sim_bytes: None,
                referenced: true,
                pinned: pin,
                is_eof_page: is_eof,
            });
            ent.hw_frame = Some(Arc::clone(new_frame));
            ent.referenced = true;
            ent.pinned |= pin;
            ent.is_eof_page |= is_eof;
            if is_new {
                self.clock_ring.push(key);
            }
        }
        Arc::clone(new_frame)
    }

    fn insert_or_get_sim(
        &mut self,
        key: PageCacheKey,
        new_bytes: &Arc<[u8; PAGE_SIZE]>,
        pin: bool,
        is_eof: bool,
    ) -> Arc<[u8; PAGE_SIZE]> {
        if let Some(ex) = self.lookup_sim(&key, pin) {
            return ex;
        }
        self.misses += 1;
        if self.ensure_room_for_new_key(&key) {
            let is_new = !self.entries.contains_key(&key);
            let ent = self.entries.entry(key).or_insert(CachedPageEntry {
                hw_frame: None,
                sim_bytes: None,
                referenced: true,
                pinned: pin,
                is_eof_page: is_eof,
            });
            ent.sim_bytes = Some(Arc::clone(new_bytes));
            ent.referenced = true;
            ent.pinned |= pin;
            ent.is_eof_page |= is_eof;
            if is_new {
                self.clock_ring.push(key);
            }
        }
        Arc::clone(new_bytes)
    }
}

static GLOBAL_FILE_PAGE_CACHE: IrqSpinLock<SharedFilePageCache> =
    IrqSpinLock::new(SharedFilePageCache::new());

static GLOBAL_VM_DEMAND_FAULTS: AtomicU64 = AtomicU64::new(0);
static GLOBAL_VM_COW_FAULTS: AtomicU64 = AtomicU64::new(0);
static GLOBAL_VM_FILE_FAULTS: AtomicU64 = AtomicU64::new(0);

#[inline]
pub(crate) fn record_global_demand_fault() {
    GLOBAL_VM_DEMAND_FAULTS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub(crate) fn record_global_cow_fault() {
    GLOBAL_VM_COW_FAULTS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub(crate) fn record_global_file_fault() {
    GLOBAL_VM_FILE_FAULTS.fetch_add(1, Ordering::Relaxed);
}

/// Returns `(demand_zero_faults, cow_faults, file_pageins)` resolved across all tasks since boot.
pub fn global_vm_fault_stats() -> (u64, u64, u64) {
    (
        GLOBAL_VM_DEMAND_FAULTS.load(Ordering::Acquire),
        GLOBAL_VM_COW_FAULTS.load(Ordering::Acquire),
        GLOBAL_VM_FILE_FAULTS.load(Ordering::Acquire),
    )
}

/// Returns `(cached_page_count, cache_hits, cache_misses)` of the global cross-`CR3` file page cache.
pub fn global_page_cache_stats() -> (usize, u64, u64) {
    let g = GLOBAL_FILE_PAGE_CACHE.lock();
    (g.entries.len(), g.hits, g.misses)
}

/// Invalidates all cached pages belonging to `cache_id` (called when a mutable file is modified/unlinked).
pub fn invalidate_global_page_cache_file(cache_id: u64) {
    if cache_id == 0 {
        return;
    }
    let mut g = GLOBAL_FILE_PAGE_CACHE.lock();
    let keys: Vec<PageCacheKey> = g
        .entries
        .range((cache_id, 0, 0)..=(cache_id, u64::MAX, u16::MAX))
        .map(|(&k, _)| k)
        .collect();
    if keys.is_empty() {
        return;
    }
    for k in &keys {
        g.entries.remove(k);
    }
    g.clock_ring.retain(|&(cid, _, _)| cid != cache_id);
    if g.clock_hand >= g.clock_ring.len() {
        g.clock_hand = 0;
    }
}

/// Evicts unpinned entries via second-chance Clock-LRU until `entries.len() <= target_max`
/// (or only `pinned: true` entries remain), returning the number of evicted unpinned entries.
pub fn trim_global_page_cache_to(target_max: usize) -> usize {
    let mut g = GLOBAL_FILE_PAGE_CACHE.lock();
    let mut evicted = 0usize;
    while g.entries.len() > target_max {
        if !g.evict_one_clock_lru() {
            break;
        }
        evicted += 1;
    }
    evicted
}

/// Queries `(is_cached, is_pinned)` for `(cache_id, file_page_offset)` in `GLOBAL_FILE_PAGE_CACHE`.
pub fn is_global_page_cached(cache_id: u64, file_page_offset: u64) -> (bool, bool) {
    if cache_id == 0 || (file_page_offset & 0xFFF) != 0 {
        return (false, false);
    }
    let g = GLOBAL_FILE_PAGE_CACHE.lock();
    if let Some((_, ent)) = g
        .entries
        .range((cache_id, file_page_offset, 0)..=(cache_id, file_page_offset, PAGE_SIZE as u16))
        .next_back()
    {
        (true, ent.pinned)
    } else {
        (false, false)
    }
}

/// Copies up to `dst.len()` bytes directly from an already-cached hardware `SharedCowFrame` in
/// `GLOBAL_FILE_PAGE_CACHE` via `rxnu_hal::mm::copy_from_phys`, returning `None` on cache miss.
pub fn read_cached_hw_page_slice(
    cache_id: u64,
    file_page_offset: u64,
    in_page_off: usize,
    dst: &mut [u8],
) -> Option<usize> {
    if cache_id == 0 || (file_page_offset & 0xFFF) != 0 || in_page_off >= PAGE_SIZE {
        return None;
    }
    let (pa_opt, sim_opt, valid_len, is_eof) = {
        let mut g = GLOBAL_FILE_PAGE_CACHE.lock();
        let (&(_, _, valid_u16), ent) = g
            .entries
            .range_mut((cache_id, file_page_offset, 0)..=(cache_id, file_page_offset, PAGE_SIZE as u16))
            .next_back()?;
        let pa = ent.hw_frame.as_ref().map(|f| f.phys_addr());
        let sim = if pa.is_none() { ent.sim_bytes.as_ref().map(Arc::clone) } else { None };
        if pa.is_none() && sim.is_none() {
            return None;
        }
        let eof = ent.is_eof_page;
        ent.referenced = true;
        (pa, sim, valid_u16 as usize, eof)
    };
    if valid_len < PAGE_SIZE && !is_eof && in_page_off.saturating_add(dst.len()) > valid_len {
        return None;
    }
    if in_page_off >= valid_len {
        if let Some(pa) = pa_opt {
            let mut probe = [0u8; 1];
            rxnu_hal::mm::copy_from_phys(pa, &mut probe).ok()?;
        }
        return Some(0);
    }
    let take = dst.len().min(valid_len - in_page_off);
    if take == 0 {
        if let Some(pa) = pa_opt {
            let mut probe = [0u8; 1];
            rxnu_hal::mm::copy_from_phys(pa, &mut probe).ok()?;
        }
        return Some(0);
    }
    if let Some(pa) = pa_opt {
        rxnu_hal::mm::copy_from_phys(pa + (in_page_off as u64), &mut dst[..take]).ok()?;
    } else if let Some(sim) = sim_opt {
        dst[..take].copy_from_slice(&sim[in_page_off..in_page_off + take]);
    }
    Some(take)
}

/// Pre-warms up to `max_pages` 4 KiB pages starting at `start_offset` of `source` into
/// `GLOBAL_FILE_PAGE_CACHE` with `pinned = true` (protecting boot-warmed `dyld`/`libSystem` from eviction).
pub fn warm_file_page_cache_range(
    source: &Arc<dyn FilePageSource>,
    start_offset: u64,
    max_pages: usize,
    use_hw: bool,
) -> usize {
    let flen = source.file_len();
    let aligned_start = start_offset & !0xFFFu64;
    if aligned_start >= flen || max_pages == 0 || source.cache_id() == 0 {
        return 0;
    }
    let mut warmed = 0usize;
    for idx in 0..max_pages {
        let off = aligned_start.saturating_add((idx as u64) * (PAGE_SIZE as u64));
        if off >= flen {
            break;
        }
        let valid = ((flen - off) as usize).min(PAGE_SIZE);
        let ok = if use_hw {
            fetch_or_populate_hw_page_cache_inner(source, off, valid, true).is_ok()
        } else {
            fetch_or_populate_sim_page_cache_inner(source, off, valid, true).is_ok()
        };
        if !ok {
            break;
        }
        warmed += 1;
    }
    warmed
}

pub(crate) fn collect_cached_hw_frames_for_mmap(
    cid: u64,
    file_offset: u64,
    clamped_valid: u64,
    max_pages: usize,
) -> Vec<(u64, Arc<SharedCowFrame>)> {
    if cid == 0 || clamped_valid == 0 || max_pages == 0 {
        return Vec::new();
    }
    let total_pages = (clamped_valid.div_ceil(PAGE_SIZE as u64) as usize).min(max_pages);
    let mut out = Vec::new();
    let mut g = GLOBAL_FILE_PAGE_CACHE.lock();
    for i in 0..total_pages {
        let rel_off = (i as u64) * (PAGE_SIZE as u64);
        let valid_in_page = ((clamped_valid - rel_off) as usize).min(PAGE_SIZE);
        let key = (cid, file_offset + rel_off, valid_in_page as u16);
        if let Some(f) = g.lookup_hw(&key, false) {
            out.push((rel_off, f));
        }
    }
    out
}

pub(crate) fn collect_cached_sim_pages_for_mmap(
    cid: u64,
    file_offset: u64,
    clamped_valid: u64,
    max_pages: usize,
) -> Vec<(u64, Arc<[u8; PAGE_SIZE]>)> {
    if cid == 0 || clamped_valid == 0 || max_pages == 0 {
        return Vec::new();
    }
    let total_pages = (clamped_valid.div_ceil(PAGE_SIZE as u64) as usize).min(max_pages);
    let mut out = Vec::new();
    let mut g = GLOBAL_FILE_PAGE_CACHE.lock();
    for i in 0..total_pages {
        let rel_off = (i as u64) * (PAGE_SIZE as u64);
        let valid_in_page = ((clamped_valid - rel_off) as usize).min(PAGE_SIZE);
        let key = (cid, file_offset + rel_off, valid_in_page as u16);
        if let Some(b) = g.lookup_sim(&key, false) {
            out.push((rel_off, b));
        }
    }
    out
}

pub(super) fn lookup_cached_hw_cluster(
    cid: u64,
    base_file_off: u64,
    rem_valid: u64,
    page_count: usize,
) -> [Option<Arc<SharedCowFrame>>; FAULT_READAHEAD_CLUSTER_PAGES] {
    let mut out: [Option<Arc<SharedCowFrame>>; FAULT_READAHEAD_CLUSTER_PAGES] =
        core::array::from_fn(|_| None);
    if cid == 0 || rem_valid == 0 || page_count == 0 {
        return out;
    }
    let mut g = GLOBAL_FILE_PAGE_CACHE.lock();
    for (i, slot) in out.iter_mut().take(page_count).enumerate() {
        let rel = (i as u64) * (PAGE_SIZE as u64);
        if rel >= rem_valid {
            break;
        }
        let valid_in_page = ((rem_valid - rel) as usize).min(PAGE_SIZE);
        let key = (cid, base_file_off + rel, valid_in_page as u16);
        *slot = g.lookup_hw(&key, false);
    }
    out
}

pub(super) fn insert_populated_hw_cluster(
    newly_populated: &[(PageCacheKey, Arc<SharedCowFrame>, bool, usize)],
    frames: &mut [Option<Arc<SharedCowFrame>>; FAULT_READAHEAD_CLUSTER_PAGES],
) {
    let mut g = GLOBAL_FILE_PAGE_CACHE.lock();
    for &(key, ref new_frame, is_eof, slot_idx) in newly_populated {
        let resolved = g.insert_or_get_hw(key, new_frame, false, is_eof);
        frames[slot_idx] = Some(resolved);
    }
}

pub(crate) fn fetch_or_populate_hw_page_cache(
    source: &Arc<dyn FilePageSource>,
    file_page_offset: u64,
    valid_bytes: usize,
) -> Result<Arc<SharedCowFrame>, KernReturn> {
    fetch_or_populate_hw_page_cache_inner(source, file_page_offset, valid_bytes, false)
}

fn fetch_or_populate_hw_page_cache_inner(
    source: &Arc<dyn FilePageSource>,
    file_page_offset: u64,
    valid_bytes: usize,
    pin: bool,
) -> Result<Arc<SharedCowFrame>, KernReturn> {
    let cid = source.cache_id();
    let key = (cid, file_page_offset, valid_bytes as u16);
    if cid != 0 {
        if let Some(f) = GLOBAL_FILE_PAGE_CACHE.lock().lookup_hw(&key, pin) {
            return Ok(f);
        }
    }
    let is_eof = file_page_offset.saturating_add(valid_bytes as u64) >= source.file_len();
    let new_frame = if valid_bytes == 0 {
        SharedCowFrame::alloc_with_data(&[])?
    } else {
        let clamped = valid_bytes.min(PAGE_SIZE);
        let mut page_buf = [0u8; PAGE_SIZE];
        let n = source.read_at(file_page_offset, &mut page_buf[..clamped])?;
        SharedCowFrame::alloc_with_data(&page_buf[..n.min(clamped)])?
    };
    if cid != 0 {
        return Ok(GLOBAL_FILE_PAGE_CACHE
            .lock()
            .insert_or_get_hw(key, &new_frame, pin, is_eof));
    }
    Ok(new_frame)
}

pub(crate) fn fetch_or_populate_sim_page_cache(
    source: &Arc<dyn FilePageSource>,
    file_page_offset: u64,
    valid_bytes: usize,
) -> Result<Arc<[u8; PAGE_SIZE]>, KernReturn> {
    fetch_or_populate_sim_page_cache_inner(source, file_page_offset, valid_bytes, false)
}

fn fetch_or_populate_sim_page_cache_inner(
    source: &Arc<dyn FilePageSource>,
    file_page_offset: u64,
    valid_bytes: usize,
    pin: bool,
) -> Result<Arc<[u8; PAGE_SIZE]>, KernReturn> {
    let cid = source.cache_id();
    let key = (cid, file_page_offset, valid_bytes as u16);
    if cid != 0 {
        if let Some(b) = GLOBAL_FILE_PAGE_CACHE.lock().lookup_sim(&key, pin) {
            return Ok(b);
        }
    }
    let is_eof = file_page_offset.saturating_add(valid_bytes as u64) >= source.file_len();
    let mut page_buf = [0u8; PAGE_SIZE];
    if valid_bytes > 0 {
        let _ = source.read_at(file_page_offset, &mut page_buf[..valid_bytes])?;
    }
    let arc_bytes = Arc::new(page_buf);
    if cid != 0 {
        return Ok(GLOBAL_FILE_PAGE_CACHE
            .lock()
            .insert_or_get_sim(key, &arc_bytes, pin, is_eof));
    }
    Ok(arc_bytes)
}

#[derive(Clone)]
pub(crate) enum VmaSource {
    AnonymousZero,
    StaticBuffer {
        data: Arc<Vec<u8>>,
        data_offset: usize,
    },
    LazyFile {
        source: Arc<dyn FilePageSource>,
        file_offset: u64,
        valid_bytes: u64,
    },
    DriverSharedPhys {
        phys_addrs: Arc<Vec<u64>>,
        base_index: usize,
        writable: bool,
        mapped_in_pmap: bool,
        keep_alive_frames: Option<Arc<Vec<Arc<SharedCowFrame>>>>,
        sim_rw_pages: Option<Arc<Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>>>,
    },
}

impl VmaSource {
    pub(crate) fn split_at_byte_delta(&self, delta: usize) -> (Self, Self) {
        let delta_u64 = delta as u64;
        match self {
            Self::AnonymousZero => (Self::AnonymousZero, Self::AnonymousZero),
            Self::StaticBuffer { data, data_offset } => (
                Self::StaticBuffer {
                    data: Arc::clone(data),
                    data_offset: *data_offset,
                },
                Self::StaticBuffer {
                    data: Arc::clone(data),
                    data_offset: data_offset.saturating_add(delta),
                },
            ),
            Self::LazyFile {
                source,
                file_offset,
                valid_bytes,
            } => (
                Self::LazyFile {
                    source: Arc::clone(source),
                    file_offset: *file_offset,
                    valid_bytes: (*valid_bytes).min(delta_u64),
                },
                Self::LazyFile {
                    source: Arc::clone(source),
                    file_offset: file_offset.saturating_add(delta_u64),
                    valid_bytes: valid_bytes.saturating_sub(delta_u64),
                },
            ),
            Self::DriverSharedPhys {
                phys_addrs,
                base_index,
                writable,
                mapped_in_pmap,
                keep_alive_frames,
                sim_rw_pages,
            } => (
                Self::DriverSharedPhys {
                    phys_addrs: Arc::clone(phys_addrs),
                    base_index: *base_index,
                    writable: *writable,
                    mapped_in_pmap: *mapped_in_pmap,
                    keep_alive_frames: keep_alive_frames.clone(),
                    sim_rw_pages: sim_rw_pages.clone(),
                },
                Self::DriverSharedPhys {
                    phys_addrs: Arc::clone(phys_addrs),
                    base_index: base_index + (delta / PAGE_SIZE),
                    writable: *writable,
                    mapped_in_pmap: *mapped_in_pmap,
                    keep_alive_frames: keep_alive_frames.clone(),
                    sim_rw_pages: sim_rw_pages.clone(),
                },
            ),
        }
    }
}

#[derive(Clone)]
pub(crate) struct VmaArea {
    pub(crate) start_vaddr: u64,
    pub(crate) size_bytes: usize,
    pub(crate) unaligned_len: usize,
    pub(crate) prot: VmProt,
    pub is_jit: bool,
    pub(crate) source: VmaSource,
}

impl VmaArea {
    #[inline]
    pub(crate) const fn end_vaddr(&self) -> u64 {
        self.start_vaddr + (self.size_bytes as u64)
    }
}

pub(crate) enum ResidentPage {
    ExclusiveHw(PhysFrame),
    SharedHw { frame: Arc<SharedCowFrame>, cow_writable: bool },
    ExternalPhys { phys_addr: u64, writable: bool },
    SimulatedPrivate(Box<[u8; PAGE_SIZE]>),
    SimulatedShared { bytes: Arc<[u8; PAGE_SIZE]>, cow_writable: bool },
    SimulatedSharedRw(Arc<IrqSpinLock<[u8; PAGE_SIZE]>>),
}

#[inline]
pub(crate) const fn align_up_page(size: usize) -> usize {
    (size + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}
