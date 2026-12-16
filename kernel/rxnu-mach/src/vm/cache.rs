//! Demand-Paged `FilePageSource`, `VmProt` (`MAP_JIT` `RWX`), `SharedCowFrame`,
//! Permanent `IMMUTABLE_RO_FRAME_POOL` (`PTE_BORROWED_RO` `Bit 9`),
//! Pinned Second-Chance Clock-LRU `SharedFilePageCache` & VMA Descriptors.

use super::*;
use core::sync::atomic::AtomicBool;

static NEXT_FILE_CACHE_ID: AtomicU64 = AtomicU64::new(1);
static GLOBAL_EAGER_MMAP_PREFAULT_ENABLED: AtomicBool = AtomicBool::new(false);
static GLOBAL_EAGER_MMAP_CALLS: AtomicU64 = AtomicU64::new(0);
static GLOBAL_EAGER_MMAP_PTES: AtomicU64 = AtomicU64::new(0);

static IMMUTABLE_RO_HW_POOL: IrqSpinLock<Vec<PhysFrame>> = IrqSpinLock::new(Vec::new());
static IMMUTABLE_RO_SIM_POOL: IrqSpinLock<BTreeMap<u64, Arc<[u8; PAGE_SIZE]>>> =
    IrqSpinLock::new(BTreeMap::new());
static IMMUTABLE_RO_TOTAL_FRAMES: AtomicU64 = AtomicU64::new(0);
static NEXT_IMMUTABLE_SIM_PA: AtomicU64 = AtomicU64::new(0x0000_5000_0000_0000);

pub fn alloc_file_page_cache_id() -> u64 {
    NEXT_FILE_CACHE_ID.fetch_add(1, Ordering::Relaxed)
}

/// Returns total permanent 4 KiB immutable read-only frames retained in `IMMUTABLE_RO_FRAME_POOL`
/// (`<= MAX_IMMUTABLE_RO_CACHE_FRAMES = 32,768` / `128 MiB`).
#[inline]
pub fn immutable_ro_frame_pool_count() -> usize {
    IMMUTABLE_RO_TOTAL_FRAMES.load(Ordering::Acquire) as usize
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

pub(super) fn alloc_populated_phys_frame(init_bytes: &[u8]) -> Result<PhysFrame, KernReturn> {
    if init_bytes.len() > PAGE_SIZE {
        return Err(KernReturn::InvalidArgument);
    }
    let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
    let pa = frame.phys_addr();
    if !init_bytes.is_empty()
        && rxnu_hal::mm::copy_to_phys(pa, init_bytes).is_err()
        && KERNEL_PMAP
            .copy_to_mapped_vaddr(rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + pa, init_bytes)
            .is_err()
    {
        dealloc_frame(frame);
        return Err(KernReturn::Failure);
    }
    Ok(frame)
}

fn try_promote_hw_frame_to_immutable_pool(frame: PhysFrame) -> Result<u64, PhysFrame> {
    let mut pool = IMMUTABLE_RO_HW_POOL.lock();
    if (IMMUTABLE_RO_TOTAL_FRAMES.load(Ordering::Relaxed) as usize) >= MAX_IMMUTABLE_RO_CACHE_FRAMES {
        return Err(frame);
    }
    let pa = frame.phys_addr();
    pool.push(frame);
    IMMUTABLE_RO_TOTAL_FRAMES.fetch_add(1, Ordering::Release);
    Ok(pa)
}

fn try_promote_sim_bytes_to_immutable_pool(bytes: &Arc<[u8; PAGE_SIZE]>) -> Option<u64> {
    let mut pool = IMMUTABLE_RO_SIM_POOL.lock();
    if (IMMUTABLE_RO_TOTAL_FRAMES.load(Ordering::Relaxed) as usize) >= MAX_IMMUTABLE_RO_CACHE_FRAMES {
        return None;
    }
    let sim_pa = NEXT_IMMUTABLE_SIM_PA.fetch_add(PAGE_SIZE as u64, Ordering::Relaxed);
    pool.insert(sim_pa, Arc::clone(bytes));
    IMMUTABLE_RO_TOTAL_FRAMES.fetch_add(1, Ordering::Release);
    Some(sim_pa)
}

#[inline]
pub(super) fn copy_from_immutable_sim_frame(sim_pa: u64, in_page_off: usize, dst: &mut [u8]) -> bool {
    let pool = IMMUTABLE_RO_SIM_POOL.lock();
    let Some(bytes) = pool.get(&(sim_pa & !0xFFFu64)) else {
        return false;
    };
    dst.copy_from_slice(&bytes[in_page_off..in_page_off + dst.len()]);
    true
}

pub(super) fn clone_immutable_sim_frame_box(sim_pa: u64) -> Option<Box<[u8; PAGE_SIZE]>> {
    let pool = IMMUTABLE_RO_SIM_POOL.lock();
    let bytes = pool.get(&(sim_pa & !0xFFFu64))?;
    Some(Box::new(**bytes))
}

/// Reference-counted physical frame shared read-only across Copy-on-Write (`CoW`) VMAs and fallback cache entries.
pub struct SharedCowFrame {
    frame: Option<PhysFrame>,
}

impl SharedCowFrame {
    pub fn alloc_with_data(init_bytes: &[u8]) -> Result<Arc<Self>, KernReturn> {
        Ok(Self::from_owned_frame(alloc_populated_phys_frame(init_bytes)?))
    }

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

pub(super) type PageCacheKey = (u64, u64, u16);

#[derive(Clone)]
pub(super) enum CachedClusterSlot {
    BorrowedRo(u64),
    SharedHw(Arc<SharedCowFrame>),
    SharedSim(Arc<[u8; PAGE_SIZE]>),
}

pub(super) enum PopulatedClusterInput {
    Hw(PhysFrame),
    Sim(Arc<[u8; PAGE_SIZE]>),
}

pub(super) struct CachedPageEntry {
    pub(super) cached_ro_phys: u64,
    pub(super) sim_ro_phys: u64,
    pub(super) hw_frame: Option<Arc<SharedCowFrame>>,
    pub(super) sim_bytes: Option<Arc<[u8; PAGE_SIZE]>>,
    pub(super) referenced: bool,
    pub(super) pinned: bool,
    pub(super) is_eof_page: bool,
}

pub(super) struct SharedFilePageCache {
    pub(super) entries: BTreeMap<PageCacheKey, CachedPageEntry>,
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
            if ent.pinned || ent.cached_ro_phys != 0 || ent.sim_ro_phys != 0 {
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

    pub(super) fn lookup_hw_slot(&mut self, key: &PageCacheKey, pin: bool) -> Option<CachedClusterSlot> {
        let ent = self.entries.get_mut(key)?;
        let slot = if ent.cached_ro_phys != 0 {
            CachedClusterSlot::BorrowedRo(ent.cached_ro_phys)
        } else {
            CachedClusterSlot::SharedHw(Arc::clone(ent.hw_frame.as_ref()?))
        };
        ent.referenced = true;
        ent.pinned |= pin;
        self.hits += 1;
        Some(slot)
    }

    pub(super) fn lookup_sim_slot(&mut self, key: &PageCacheKey, pin: bool) -> Option<CachedClusterSlot> {
        let ent = self.entries.get_mut(key)?;
        let slot = if ent.sim_ro_phys != 0 {
            CachedClusterSlot::BorrowedRo(ent.sim_ro_phys)
        } else {
            CachedClusterSlot::SharedSim(Arc::clone(ent.sim_bytes.as_ref()?))
        };
        ent.referenced = true;
        ent.pinned |= pin;
        self.hits += 1;
        Some(slot)
    }

    pub(super) fn insert_or_get_hw_slot(
        &mut self,
        key: PageCacheKey,
        frame: PhysFrame,
        pin: bool,
        is_eof: bool,
        is_immut: bool,
    ) -> CachedClusterSlot {
        if let Some(ex) = self.lookup_hw_slot(&key, pin) {
            dealloc_frame(frame);
            return ex;
        }
        self.misses += 1;
        if !self.ensure_room_for_new_key(&key) {
            return CachedClusterSlot::SharedHw(SharedCowFrame::from_owned_frame(frame));
        }
        let is_new = !self.entries.contains_key(&key);
        let ent = self.entries.entry(key).or_insert(CachedPageEntry {
            cached_ro_phys: 0,
            sim_ro_phys: 0,
            hw_frame: None,
            sim_bytes: None,
            referenced: true,
            pinned: pin,
            is_eof_page: is_eof,
        });
        ent.referenced = true;
        ent.pinned |= pin;
        ent.is_eof_page |= is_eof;
        if is_new {
            self.clock_ring.push(key);
        }
        if is_immut {
            match try_promote_hw_frame_to_immutable_pool(frame) {
                Ok(pa) => {
                    ent.cached_ro_phys = pa;
                    return CachedClusterSlot::BorrowedRo(pa);
                }
                Err(returned_frame) => {
                    let scf = SharedCowFrame::from_owned_frame(returned_frame);
                    ent.hw_frame = Some(Arc::clone(&scf));
                    return CachedClusterSlot::SharedHw(scf);
                }
            }
        }
        let scf = SharedCowFrame::from_owned_frame(frame);
        ent.hw_frame = Some(Arc::clone(&scf));
        CachedClusterSlot::SharedHw(scf)
    }

    pub(super) fn insert_or_get_sim_slot(
        &mut self,
        key: PageCacheKey,
        new_bytes: &Arc<[u8; PAGE_SIZE]>,
        pin: bool,
        is_eof: bool,
        is_immut: bool,
    ) -> CachedClusterSlot {
        if let Some(ex) = self.lookup_sim_slot(&key, pin) {
            return ex;
        }
        self.misses += 1;
        if !self.ensure_room_for_new_key(&key) {
            return CachedClusterSlot::SharedSim(Arc::clone(new_bytes));
        }
        let is_new = !self.entries.contains_key(&key);
        let ent = self.entries.entry(key).or_insert(CachedPageEntry {
            cached_ro_phys: 0,
            sim_ro_phys: 0,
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
        if is_immut {
            if let Some(sim_pa) = try_promote_sim_bytes_to_immutable_pool(new_bytes) {
                ent.sim_ro_phys = sim_pa;
                return CachedClusterSlot::BorrowedRo(sim_pa);
            }
        }
        CachedClusterSlot::SharedSim(Arc::clone(new_bytes))
    }
}

pub(super) static GLOBAL_FILE_PAGE_CACHE: IrqSpinLock<SharedFilePageCache> =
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

pub fn global_vm_fault_stats() -> (u64, u64, u64) {
    (
        GLOBAL_VM_DEMAND_FAULTS.load(Ordering::Acquire),
        GLOBAL_VM_COW_FAULTS.load(Ordering::Acquire),
        GLOBAL_VM_FILE_FAULTS.load(Ordering::Acquire),
    )
}

pub fn global_page_cache_stats() -> (usize, u64, u64) {
    let g = GLOBAL_FILE_PAGE_CACHE.lock();
    (g.entries.len(), g.hits, g.misses)
}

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
        let pa = if ent.cached_ro_phys != 0 {
            Some(ent.cached_ro_phys)
        } else {
            ent.hw_frame.as_ref().map(|f| f.phys_addr())
        };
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
                Self::StaticBuffer { data: Arc::clone(data), data_offset: *data_offset },
                Self::StaticBuffer { data: Arc::clone(data), data_offset: data_offset.saturating_add(delta) },
            ),
            Self::LazyFile { source, file_offset, valid_bytes } => (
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
