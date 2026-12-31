#![forbid(unsafe_code)]

//! Pinned Second-Chance Clock-LRU `SharedFilePageCache` (`GLOBAL_FILE_PAGE_CACHE`),
//! Global VM Fault Telemetry, and Interval-Splitting VMA/Resident Descriptors.

use super::*;

#[path = "vma_types_p64.rs"]
mod vma_types_p64;
pub(crate) use self::vma_types_p64::*;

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
    pub(in crate::vm) referenced: AtomicBool,
    pub(in crate::vm) pinned: bool,
    pub(in crate::vm) is_eof_page: bool,
}

impl CachedPageEntry {
    #[inline]
    pub(in crate::vm) fn mark_referenced(&self) {
        if !self.referenced.load(Ordering::Relaxed) {
            self.referenced.store(true, Ordering::Relaxed);
        }
    }
}

pub(in crate::vm) struct SharedFilePageCache {
    pub(in crate::vm) entries: BTreeMap<PageCacheKey, CachedPageEntry>,
    clock_ring: Vec<PageCacheKey>,
    clock_hand: usize,
}

static GLOBAL_PAGE_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static GLOBAL_PAGE_CACHE_MISSES: AtomicU64 = AtomicU64::new(0);

impl SharedFilePageCache {
    const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            clock_ring: Vec::new(),
            clock_hand: 0,
        }
    }

    fn evict_one_clock_lru(&mut self, idle_only: bool) -> bool {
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
                self.clock_ring.swap_remove(self.clock_hand);
                if self.clock_hand >= self.clock_ring.len() {
                    self.clock_hand = 0;
                }
                continue;
            };
            if ent.pinned || ent.cached_ro_phys != 0 || ent.sim_ro_phys != 0 {
                self.clock_hand = (self.clock_hand + 1) % self.clock_ring.len();
                continue;
            }
            if idle_only {
                let is_idle = match (&ent.hw_frame, &ent.sim_bytes) {
                    (Some(f), _) => Arc::strong_count(f) <= 1,
                    (None, Some(b)) => Arc::strong_count(b) <= 1,
                    (None, None) => true,
                };
                if !is_idle {
                    self.clock_hand = (self.clock_hand + 1) % self.clock_ring.len();
                    continue;
                }
            }
            if ent.referenced.swap(false, Ordering::Relaxed) {
                self.clock_hand = (self.clock_hand + 1) % self.clock_ring.len();
                continue;
            }
            self.entries.remove(&cand_key);
            self.clock_ring.swap_remove(self.clock_hand);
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
        let max_entries = effective_global_page_cache_limit();
        while self.entries.len() >= max_entries {
            if !self.evict_one_clock_lru(true) && !self.evict_one_clock_lru(false) {
                return false;
            }
        }
        true
    }

    pub(in crate::vm) fn lookup_hw_slot_ro(&self, key: &PageCacheKey) -> Option<CachedClusterSlot> {
        let ent = self.entries.get(key)?;
        let slot = if ent.cached_ro_phys != 0 {
            CachedClusterSlot::BorrowedRo(ent.cached_ro_phys)
        } else {
            CachedClusterSlot::SharedHw(Arc::clone(ent.hw_frame.as_ref()?))
        };
        ent.mark_referenced();
        GLOBAL_PAGE_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
        Some(slot)
    }

    pub(in crate::vm) fn lookup_sim_slot_ro(&self, key: &PageCacheKey) -> Option<CachedClusterSlot> {
        let ent = self.entries.get(key)?;
        let slot = if ent.sim_ro_phys != 0 {
            CachedClusterSlot::BorrowedRo(ent.sim_ro_phys)
        } else {
            CachedClusterSlot::SharedSim(Arc::clone(ent.sim_bytes.as_ref()?))
        };
        ent.mark_referenced();
        GLOBAL_PAGE_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
        Some(slot)
    }

    pub(in crate::vm) fn lookup_hw_slot(&mut self, key: &PageCacheKey, pin: bool) -> Option<CachedClusterSlot> {
        let ent = self.entries.get_mut(key)?;
        let slot = if ent.cached_ro_phys != 0 {
            CachedClusterSlot::BorrowedRo(ent.cached_ro_phys)
        } else {
            CachedClusterSlot::SharedHw(Arc::clone(ent.hw_frame.as_ref()?))
        };
        ent.mark_referenced();
        ent.pinned |= pin;
        GLOBAL_PAGE_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
        Some(slot)
    }

    pub(in crate::vm) fn lookup_sim_slot(&mut self, key: &PageCacheKey, pin: bool) -> Option<CachedClusterSlot> {
        let ent = self.entries.get_mut(key)?;
        let slot = if ent.sim_ro_phys != 0 {
            CachedClusterSlot::BorrowedRo(ent.sim_ro_phys)
        } else {
            CachedClusterSlot::SharedSim(Arc::clone(ent.sim_bytes.as_ref()?))
        };
        ent.mark_referenced();
        ent.pinned |= pin;
        GLOBAL_PAGE_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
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
        GLOBAL_PAGE_CACHE_MISSES.fetch_add(1, Ordering::Relaxed);
        if !self.ensure_room_for_new_key(&key) {
            return CachedClusterSlot::SharedHw(SharedCowFrame::from_owned_frame(frame));
        }
        let is_new = !self.entries.contains_key(&key);
        let ent = self.entries.entry(key).or_insert(CachedPageEntry {
            cached_ro_phys: 0,
            sim_ro_phys: 0,
            hw_frame: None,
            sim_bytes: None,
            referenced: AtomicBool::new(true),
            pinned: pin,
            is_eof_page: is_eof,
        });
        ent.mark_referenced();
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

    pub(in crate::vm) fn insert_hw_cluster_batch(
        &mut self,
        is_immut: bool,
        items: Vec<(PageCacheKey, PhysFrame, bool, usize)>,
        slots: &mut [Option<CachedClusterSlot>; FAULT_READAHEAD_CLUSTER_PAGES],
    ) {
        let mut to_insert: Vec<(PageCacheKey, bool, usize)> = Vec::with_capacity(items.len());
        let mut frames: Vec<Option<PhysFrame>> = Vec::with_capacity(items.len());
        for (key, frame, is_eof, slot_idx) in items {
            if let Some(ex) = self.lookup_hw_slot(&key, false) {
                dealloc_frame(frame);
                slots[slot_idx] = Some(ex);
                continue;
            }
            GLOBAL_PAGE_CACHE_MISSES.fetch_add(1, Ordering::Relaxed);
            if !self.ensure_room_for_new_key(&key) {
                slots[slot_idx] =
                    Some(CachedClusterSlot::SharedHw(SharedCowFrame::from_owned_frame(frame)));
                continue;
            }
            to_insert.push((key, is_eof, slot_idx));
            frames.push(Some(frame));
        }
        if to_insert.is_empty() {
            return;
        }
        let mut promoted_pas = vec![0u64; frames.len()];
        if is_immut {
            try_promote_hw_frames_batch(&mut frames, &mut promoted_pas);
        }
        for ((key, is_eof, slot_idx), (frame_opt, pa)) in to_insert
            .into_iter()
            .zip(frames.into_iter().zip(promoted_pas.into_iter()))
        {
            let is_new = !self.entries.contains_key(&key);
            let ent = self.entries.entry(key).or_insert(CachedPageEntry {
                cached_ro_phys: 0,
                sim_ro_phys: 0,
                hw_frame: None,
                sim_bytes: None,
                referenced: AtomicBool::new(true),
                pinned: false,
                is_eof_page: is_eof,
            });
            ent.mark_referenced();
            ent.is_eof_page |= is_eof;
            if is_new {
                self.clock_ring.push(key);
            }
            if pa != 0 {
                ent.cached_ro_phys = pa;
                slots[slot_idx] = Some(CachedClusterSlot::BorrowedRo(pa));
            } else if let Some(frame) = frame_opt {
                let scf = SharedCowFrame::from_owned_frame(frame);
                ent.hw_frame = Some(Arc::clone(&scf));
                slots[slot_idx] = Some(CachedClusterSlot::SharedHw(scf));
            }
        }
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
        GLOBAL_PAGE_CACHE_MISSES.fetch_add(1, Ordering::Relaxed);
        if !self.ensure_room_for_new_key(&key) {
            return CachedClusterSlot::SharedSim(Arc::clone(new_bytes));
        }
        let is_new = !self.entries.contains_key(&key);
        let ent = self.entries.entry(key).or_insert(CachedPageEntry {
            cached_ro_phys: 0,
            sim_ro_phys: 0,
            hw_frame: None,
            sim_bytes: None,
            referenced: AtomicBool::new(true),
            pinned: pin,
            is_eof_page: is_eof,
        });
        ent.sim_bytes = Some(Arc::clone(new_bytes));
        ent.mark_referenced();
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

pub(in crate::vm) static GLOBAL_FILE_PAGE_CACHE: IrqRwLock<SharedFilePageCache> =
    IrqRwLock::new(SharedFilePageCache::new());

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
    let len = GLOBAL_FILE_PAGE_CACHE.read().entries.len();
    (
        len,
        GLOBAL_PAGE_CACHE_HITS.load(Ordering::Relaxed),
        GLOBAL_PAGE_CACHE_MISSES.load(Ordering::Relaxed),
    )
}

pub fn invalidate_global_page_cache_file(cache_id: u64) {
    if cache_id == 0 {
        return;
    }
    let mut g = GLOBAL_FILE_PAGE_CACHE.write();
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

#[inline]
fn effective_global_page_cache_limit() -> usize {
    let managed = rxnu_hal::mm::total_managed_frame_count();
    if managed >= 524_288 {
        // On desktop systems (>= 2 GiB RAM), scale global file page cache capacity up to 1/3 of
        // physical RAM (capped at 2 GiB / 524,288 pages) so the full macOS split `dyld_shared_cache`
        // + framework working set remains shared across all processes without eviction thrashing.
        (managed / 3).max(MAX_GLOBAL_PAGE_CACHE_FRAMES).min(524_288)
    } else {
        MAX_GLOBAL_PAGE_CACHE_FRAMES
    }
}

/// Evicts up to `max_reclaim` unpinned, non-immutable file-cache entries whose backing frame is no
/// longer mapped by any live task (`Arc::strong_count <= 1`), immediately returning physical 4 KiB
/// frames to `FRAME_ALLOCATOR` without breaking active cross-process `dyld_shared_cache` sharing.
pub(crate) fn reclaim_idle_page_cache_frames(max_reclaim: usize) -> usize {
    if max_reclaim == 0 {
        return 0;
    }
    let mut g = GLOBAL_FILE_PAGE_CACHE.write();
    let mut reclaimed = 0usize;
    while reclaimed < max_reclaim {
        if !g.evict_one_clock_lru(true) {
            break;
        }
        reclaimed += 1;
    }
    reclaimed
}

pub fn trim_global_page_cache_to(target_max: usize) -> usize {
    let mut g = GLOBAL_FILE_PAGE_CACHE.write();
    let mut evicted = 0usize;
    while g.entries.len() > target_max {
        if !g.evict_one_clock_lru(true) && !g.evict_one_clock_lru(false) {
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
    let g = GLOBAL_FILE_PAGE_CACHE.read();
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
        let g = GLOBAL_FILE_PAGE_CACHE.read();
        let (&(_, _, valid_u16), ent) = g
            .entries
            .range((cache_id, file_page_offset, 0)..=(cache_id, file_page_offset, PAGE_SIZE as u16))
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
        ent.mark_referenced();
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
