#![forbid(unsafe_code)]

//! Zero-`BTreeMap` `PTE_BORROWED_RO` (`Bit 9`) Clustered `32`-Page (`128 KiB`) `#PF` Read-Ahead,
//! Global Page-Cache Range-Cursor Cluster/Prefault Loaders, & Zero-Copy `MachNamedMemoryEntry` Sub-Range Pinning.

use super::cache::{
    alloc_populated_phys_frame, CachedClusterSlot, CachedPageEntry, PageCacheKey,
    PopulatedClusterInput, GLOBAL_FILE_PAGE_CACHE,
};
use super::*;

mod shared_entry;
pub use shared_entry::*;
mod fault_runs;
pub(in crate::vm) use fault_runs::populate_lazy_file_cluster_unlocked;

/// Return tuple for `TaskVmSpace::export_or_pin_shared_range`.
pub type PinnedSharedRange = (
    VmProt,
    Arc<Vec<u64>>,
    Option<Arc<Vec<Arc<SharedCowFrame>>>>,
    Option<Arc<Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>>>,
);

#[inline]
fn extract_entry_slot(ent: &CachedPageEntry, use_hw: bool) -> Option<CachedClusterSlot> {
    let slot = if use_hw {
        if ent.cached_ro_phys != 0 {
            Some(CachedClusterSlot::BorrowedRo(ent.cached_ro_phys))
        } else {
            ent.hw_frame.as_ref().map(|f| CachedClusterSlot::SharedHw(Arc::clone(f)))
        }
    } else if ent.sim_ro_phys != 0 {
        Some(CachedClusterSlot::BorrowedRo(ent.sim_ro_phys))
    } else {
        ent.sim_bytes.as_ref().map(|b| CachedClusterSlot::SharedSim(Arc::clone(b)))
    }?;
    ent.mark_referenced();
    Some(slot)
}

fn visit_cached_page_range<F>(
    cid: u64,
    start_off: u64,
    rem_valid: u64,
    max_pages: usize,
    use_hw: bool,
    mut on_hit: F,
) where
    F: FnMut(usize, u64, CachedClusterSlot),
{
    if cid == 0 || rem_valid == 0 || max_pages == 0 {
        return;
    }
    let span_pages = (rem_valid.div_ceil(PAGE_SIZE as u64) as usize).min(max_pages);
    if span_pages == 0 {
        return;
    }
    if span_pages <= 64 {
        // Hot path (#PF clusters and small mmap prefaults): lock only 1 shard per page.
        for idx in 0..span_pages {
            let rel = (idx as u64) * (PAGE_SIZE as u64);
            let Some(off) = start_off.checked_add(rel) else {
                break;
            };
            let expected_valid = ((rem_valid - rel) as usize).min(PAGE_SIZE) as u16;
            let key = (cid, off, expected_valid);
            let slot = if use_hw {
                GLOBAL_FILE_PAGE_CACHE.lookup_hw_slot_ro(&key)
            } else {
                GLOBAL_FILE_PAGE_CACHE.lookup_sim_slot_ro(&key)
            };
            if let Some(s) = slot {
                on_hit(idx, rel, s);
            }
        }
        return;
    }
    let Some(end_off) = start_off.checked_add(((span_pages - 1) as u64) * (PAGE_SIZE as u64)) else {
        return;
    };
    // Large eager mmap spans: visit one shard at a time without locking all 64 shards together.
    GLOBAL_FILE_PAGE_CACHE.visit_range_per_shard(cid, start_off, end_off, |&(_, k_off, k_valid), ent| {
        let rel = k_off - start_off;
        if (rel & 0xFFF) != 0 || rel >= rem_valid {
            return;
        }
        let expected_valid = ((rem_valid - rel) as usize).min(PAGE_SIZE) as u16;
        if k_valid != expected_valid {
            return;
        }
        let idx = (rel / (PAGE_SIZE as u64)) as usize;
        if idx < span_pages {
            if let Some(s) = extract_entry_slot(ent, use_hw) {
                on_hit(idx, rel, s);
            }
        }
    });
}

/// Pre-warms up to `max_pages` 4 KiB pages starting at `start_offset` of `source` into
/// `GLOBAL_FILE_PAGE_CACHE` with `pinned = true` (and `IMMUTABLE_RO_FRAME_POOL` when immutable).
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
            fetch_or_populate_hw_slot_inner(source, off, valid, true).is_ok()
        } else {
            fetch_or_populate_sim_slot_inner(source, off, valid, true).is_ok()
        };
        if !ok {
            break;
        }
        warmed += 1;
    }
    warmed
}

pub(in crate::vm) fn collect_cached_slots_for_mmap(
    cid: u64,
    file_offset: u64,
    clamped_valid: u64,
    max_pages: usize,
    use_hw: bool,
) -> Vec<(u64, CachedClusterSlot)> {
    let mut out = Vec::new();
    visit_cached_page_range(cid, file_offset, clamped_valid, max_pages, use_hw, |_, rel, s| {
        out.push((rel, s));
    });
    out
}

pub(in crate::vm) fn lookup_cached_cluster(
    cid: u64,
    base_file_off: u64,
    rem_valid: u64,
    page_count: usize,
    use_hw: bool,
) -> [Option<CachedClusterSlot>; FAULT_READAHEAD_CLUSTER_PAGES] {
    let mut out: [Option<CachedClusterSlot>; FAULT_READAHEAD_CLUSTER_PAGES] =
        core::array::from_fn(|_| None);
    let capped = page_count.min(FAULT_READAHEAD_CLUSTER_PAGES);
    visit_cached_page_range(cid, base_file_off, rem_valid, capped, use_hw, |idx, _, s| {
        out[idx] = Some(s);
    });
    out
}

pub(in crate::vm) fn insert_populated_cluster(
    is_immut: bool,
    newly_populated: Vec<(PageCacheKey, PopulatedClusterInput, bool, usize)>,
    slots: &mut [Option<CachedClusterSlot>; FAULT_READAHEAD_CLUSTER_PAGES],
) {
    let mut hw_batch: Vec<(PageCacheKey, PhysFrame, bool, usize)> = Vec::new();
    let mut sim_batch: Vec<(PageCacheKey, Arc<[u8; PAGE_SIZE]>, bool, usize)> = Vec::new();
    for (key, input, is_eof, slot_idx) in newly_populated {
        match input {
            PopulatedClusterInput::Hw(frame) => hw_batch.push((key, frame, is_eof, slot_idx)),
            PopulatedClusterInput::Sim(bytes) => sim_batch.push((key, bytes, is_eof, slot_idx)),
        }
    }
    let mut g = GLOBAL_FILE_PAGE_CACHE.write();
    if !hw_batch.is_empty() {
        g.insert_hw_cluster_batch(is_immut, hw_batch, slots);
    }
    for (key, bytes, is_eof, slot_idx) in sim_batch {
        slots[slot_idx] = Some(g.insert_or_get_sim_slot(key, &bytes, false, is_eof, is_immut));
    }
}

pub(crate) fn fetch_or_populate_hw_page_source_pa(
    source: &Arc<dyn FilePageSource>,
    file_page_offset: u64,
    valid_bytes: usize,
) -> Result<u64, KernReturn> {
    match fetch_or_populate_hw_slot_inner(source, file_page_offset, valid_bytes, false)? {
        CachedClusterSlot::BorrowedRo(pa) => Ok(pa),
        CachedClusterSlot::SharedHw(scf) => Ok(scf.phys_addr()),
        CachedClusterSlot::SharedSim(_) => Err(KernReturn::Failure),
    }
}

fn fetch_or_populate_hw_slot_inner(
    source: &Arc<dyn FilePageSource>,
    file_page_offset: u64,
    valid_bytes: usize,
    pin: bool,
) -> Result<CachedClusterSlot, KernReturn> {
    let cid = source.cache_id();
    let key = (cid, file_page_offset, valid_bytes as u16);
    if cid != 0 {
        if !pin {
            if let Some(s) = GLOBAL_FILE_PAGE_CACHE.lookup_hw_slot_ro(&key) {
                return Ok(s);
            }
        } else if let Some(s) = GLOBAL_FILE_PAGE_CACHE.write().lookup_hw_slot(&key, true) {
            return Ok(s);
        }
    }
    let is_eof = file_page_offset.saturating_add(valid_bytes as u64) >= source.file_len();
    let frame = if valid_bytes == 0 {
        alloc_populated_phys_frame(&[])?
    } else {
        let clamped = valid_bytes.min(PAGE_SIZE);
        let mut page_buf = [0u8; PAGE_SIZE];
        let n = source.read_at(file_page_offset, &mut page_buf[..clamped])?;
        alloc_populated_phys_frame(&page_buf[..n.min(clamped)])?
    };
    if cid != 0 {
        let is_immut = source.is_immutable_backing();
        return Ok(GLOBAL_FILE_PAGE_CACHE
            .write()
            .insert_or_get_hw_slot(key, frame, pin, is_eof, is_immut));
    }
    Ok(CachedClusterSlot::SharedHw(SharedCowFrame::from_owned_frame(frame)))
}

pub(crate) fn fetch_or_populate_sim_page_cache(
    source: &Arc<dyn FilePageSource>,
    file_page_offset: u64,
    valid_bytes: usize,
) -> Result<Arc<[u8; PAGE_SIZE]>, KernReturn> {
    let _ = fetch_or_populate_sim_slot_inner(source, file_page_offset, valid_bytes, false)?;
    let cid = source.cache_id();
    let key = (cid, file_page_offset, valid_bytes as u16);
    if cid != 0 {
        if let Some(b) = GLOBAL_FILE_PAGE_CACHE.lookup_sim_bytes(&key) {
            return Ok(b);
        }
    }
    let mut page_buf = [0u8; PAGE_SIZE];
    if valid_bytes > 0 {
        let _ = source.read_at(file_page_offset, &mut page_buf[..valid_bytes])?;
    }
    Ok(Arc::new(page_buf))
}

fn fetch_or_populate_sim_slot_inner(
    source: &Arc<dyn FilePageSource>,
    file_page_offset: u64,
    valid_bytes: usize,
    pin: bool,
) -> Result<CachedClusterSlot, KernReturn> {
    let cid = source.cache_id();
    let key = (cid, file_page_offset, valid_bytes as u16);
    if cid != 0 {
        if !pin {
            if let Some(s) = GLOBAL_FILE_PAGE_CACHE.lookup_sim_slot_ro(&key) {
                return Ok(s);
            }
        } else if let Some(s) = GLOBAL_FILE_PAGE_CACHE.write().lookup_sim_slot(&key, true) {
            return Ok(s);
        }
    }
    let is_eof = file_page_offset.saturating_add(valid_bytes as u64) >= source.file_len();
    let mut page_buf = [0u8; PAGE_SIZE];
    if valid_bytes > 0 {
        let _ = source.read_at(file_page_offset, &mut page_buf[..valid_bytes])?;
    }
    let arc_bytes = Arc::new(page_buf);
    if cid != 0 {
        let is_immut = source.is_immutable_backing();
        return Ok(GLOBAL_FILE_PAGE_CACHE
            .write()
            .insert_or_get_sim_slot(key, &arc_bytes, pin, is_eof, is_immut));
    }
    Ok(CachedClusterSlot::SharedSim(arc_bytes))
}
