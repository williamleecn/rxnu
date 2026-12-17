#![forbid(unsafe_code)]

//! Pinned Second-Chance Clock-LRU `SharedFilePageCache` (`GLOBAL_FILE_PAGE_CACHE`),
//! Global VM Fault Telemetry, and Interval-Splitting VMA/Resident Descriptors.

use super::*;

pub(in crate::vm) type PageCacheKey = (u64, u64, u16);

#[derive(Clone)]
pub(in crate::vm) enum CachedClusterSlot {
    BorrowedRo(u64),
    SharedHw(Arc<SharedCowFrame>),
    SharedSim(Arc<[u8; PAGE_SIZE]>),
}

pub(in crate::vm) enum PopulatedClusterInput {
    Hw(PhysFrame),
    Sim(Arc<[u8; PAGE_SIZE]>),
}

pub(in crate::vm) struct CachedPageEntry {
    pub(in crate::vm) cached_ro_phys: u64,
    pub(in crate::vm) sim_ro_phys: u64,
    pub(in crate::vm) hw_frame: Option<Arc<SharedCowFrame>>,
    pub(in crate::vm) sim_bytes: Option<Arc<[u8; PAGE_SIZE]>>,
    pub(in crate::vm) referenced: bool,
    pub(in crate::vm) pinned: bool,
    pub(in crate::vm) is_eof_page: bool,
}

pub(in crate::vm) struct SharedFilePageCache {
    pub(in crate::vm) entries: BTreeMap<PageCacheKey, CachedPageEntry>,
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

    pub(in crate::vm) fn lookup_hw_slot(&mut self, key: &PageCacheKey, pin: bool) -> Option<CachedClusterSlot> {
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

    pub(in crate::vm) fn lookup_sim_slot(&mut self, key: &PageCacheKey, pin: bool) -> Option<CachedClusterSlot> {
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

    pub(in crate::vm) fn insert_or_get_hw_slot(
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

    pub(in crate::vm) fn insert_or_get_sim_slot(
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

pub(in crate::vm) static GLOBAL_FILE_PAGE_CACHE: IrqSpinLock<SharedFilePageCache> =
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
    pub user_tag: u8,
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
