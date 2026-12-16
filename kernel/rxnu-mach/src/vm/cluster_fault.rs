//! Zero-`BTreeMap` `PTE_BORROWED_RO` (`Bit 9`) Clustered `32`-Page (`128 KiB`) `#PF` Read-Ahead,
//! Global Page-Cache Range-Cursor Cluster/Prefault Loaders, & Zero-Copy `MachNamedMemoryEntry` Sub-Range Pinning.

use super::cache::{
    alloc_populated_phys_frame, CachedClusterSlot, CachedPageEntry, PageCacheKey,
    PopulatedClusterInput, GLOBAL_FILE_PAGE_CACHE,
};
use super::*;

static NEXT_PINNED_SIM_PA: AtomicU64 = AtomicU64::new(0x0000_7000_0000_0000);

/// Return tuple for `TaskVmSpace::export_or_pin_shared_range`.
pub type PinnedSharedRange = (
    VmProt,
    Arc<Vec<u64>>,
    Option<Arc<Vec<Arc<SharedCowFrame>>>>,
    Option<Arc<Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>>>,
);

#[inline]
fn extract_entry_slot(ent: &mut CachedPageEntry, use_hw: bool) -> Option<CachedClusterSlot> {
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
    ent.referenced = true;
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
    let mut g = GLOBAL_FILE_PAGE_CACHE.lock();
    if span_pages == 1 {
        let key = (cid, start_off, (rem_valid as usize).min(PAGE_SIZE) as u16);
        let slot = if use_hw {
            g.lookup_hw_slot(&key, false)
        } else {
            g.lookup_sim_slot(&key, false)
        };
        if let Some(s) = slot {
            on_hit(0, 0, s);
        }
        return;
    }
    let Some(end_off) = start_off.checked_add(((span_pages - 1) as u64) * (PAGE_SIZE as u64)) else {
        return;
    };
    for (&(_, k_off, k_valid), ent) in g
        .entries
        .range_mut((cid, start_off, 0)..=(cid, end_off, PAGE_SIZE as u16))
    {
        let rel = k_off - start_off;
        if (rel & 0xFFF) != 0 || rel >= rem_valid {
            continue;
        }
        let expected_valid = ((rem_valid - rel) as usize).min(PAGE_SIZE) as u16;
        if k_valid != expected_valid {
            continue;
        }
        let idx = (rel / (PAGE_SIZE as u64)) as usize;
        if idx < span_pages {
            if let Some(s) = extract_entry_slot(ent, use_hw) {
                on_hit(idx, rel, s);
            }
        }
    }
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

pub(super) fn collect_cached_slots_for_mmap(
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

pub(super) fn lookup_cached_cluster(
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

pub(super) fn insert_populated_cluster(
    is_immut: bool,
    newly_populated: Vec<(PageCacheKey, PopulatedClusterInput, bool, usize)>,
    slots: &mut [Option<CachedClusterSlot>; FAULT_READAHEAD_CLUSTER_PAGES],
) {
    let mut g = GLOBAL_FILE_PAGE_CACHE.lock();
    for (key, input, is_eof, slot_idx) in newly_populated {
        let resolved = match input {
            PopulatedClusterInput::Hw(frame) => {
                g.insert_or_get_hw_slot(key, frame, false, is_eof, is_immut)
            }
            PopulatedClusterInput::Sim(ref bytes) => {
                g.insert_or_get_sim_slot(key, bytes, false, is_eof, is_immut)
            }
        };
        slots[slot_idx] = Some(resolved);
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
        if let Some(s) = GLOBAL_FILE_PAGE_CACHE.lock().lookup_hw_slot(&key, pin) {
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
            .lock()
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
        if let Some(ent) = GLOBAL_FILE_PAGE_CACHE.lock().entries.get(&key) {
            if let Some(ref b) = ent.sim_bytes {
                return Ok(Arc::clone(b));
            }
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
        if let Some(s) = GLOBAL_FILE_PAGE_CACHE.lock().lookup_sim_slot(&key, pin) {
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
            .lock()
            .insert_or_get_sim_slot(key, &arc_bytes, pin, is_eof, is_immut));
    }
    Ok(CachedClusterSlot::SharedSim(arc_bytes))
}

impl TaskVmSpace {
    fn flush_borrowed_run(
        &mut self,
        run_start: u64,
        bor_pas: &[u64; FAULT_READAHEAD_CLUSTER_PAGES],
        bor_len: &mut usize,
        hw_perms: PagePerms,
    ) -> Result<u64, KernReturn> {
        let len = *bor_len;
        if len == 0 {
            return Ok(0);
        }
        *bor_len = 0;
        let newly = self
            .pmap_mode
            .map_4k_borrowed_ro_slice(run_start, &bor_pas[..len], hw_perms)
            .map_err(|_| KernReturn::ResourceShortage)?;
        self.borrowed_ro_pages += newly;
        Ok(newly as u64)
    }

    fn flush_shared_hw_run(
        &mut self,
        run_start: u64,
        sh_pas: &[u64; FAULT_READAHEAD_CLUSTER_PAGES],
        sh_frames: &mut [Option<(u64, Arc<SharedCowFrame>)>; FAULT_READAHEAD_CLUSTER_PAGES],
        sh_len: &mut usize,
        hw_perms: PagePerms,
        cow_writable: bool,
    ) -> Result<u64, KernReturn> {
        let len = *sh_len;
        if len == 0 {
            return Ok(0);
        }
        *sh_len = 0;
        if self.pmap_mode.map_4k_slice(run_start, &sh_pas[..len], hw_perms).is_err() {
            for slot in &mut sh_frames[..len] {
                *slot = None;
            }
            return Err(KernReturn::ResourceShortage);
        }
        let mut count = 0u64;
        for slot in &mut sh_frames[..len] {
            if let Some((va, frame)) = slot.take() {
                self.resident.insert(va, ResidentPage::SharedHw { frame, cow_writable });
                count += 1;
            }
        }
        Ok(count)
    }

    fn install_cached_slot_runs<I>(
        &mut self,
        items: I,
        hw_perms: PagePerms,
        cow_writable: bool,
    ) -> Result<u64, KernReturn>
    where
        I: IntoIterator<Item = (u64, CachedClusterSlot)>,
    {
        let mut installed = 0u64;
        let mut bor_start = 0u64;
        let mut bor_pas = [0u64; FAULT_READAHEAD_CLUSTER_PAGES];
        let mut bor_len = 0usize;
        let mut sh_start = 0u64;
        let mut sh_pas = [0u64; FAULT_READAHEAD_CLUSTER_PAGES];
        let mut sh_frames: [Option<(u64, Arc<SharedCowFrame>)>; FAULT_READAHEAD_CLUSTER_PAGES] =
            core::array::from_fn(|_| None);
        let mut sh_len = 0usize;

        for (page_va, slot) in items {
            match slot {
                CachedClusterSlot::BorrowedRo(pa) => {
                    installed += self.flush_shared_hw_run(
                        sh_start, &sh_pas, &mut sh_frames, &mut sh_len, hw_perms, cow_writable,
                    )?;
                    if bor_len > 0
                        && bor_len < FAULT_READAHEAD_CLUSTER_PAGES
                        && page_va == bor_start + (bor_len as u64) * (PAGE_SIZE as u64)
                    {
                        bor_pas[bor_len] = pa;
                        bor_len += 1;
                    } else {
                        installed +=
                            self.flush_borrowed_run(bor_start, &bor_pas, &mut bor_len, hw_perms)?;
                        bor_start = page_va;
                        bor_pas[0] = pa;
                        bor_len = 1;
                    }
                }
                CachedClusterSlot::SharedHw(frame) => {
                    installed +=
                        self.flush_borrowed_run(bor_start, &bor_pas, &mut bor_len, hw_perms)?;
                    let pa = frame.phys_addr();
                    if sh_len > 0
                        && sh_len < FAULT_READAHEAD_CLUSTER_PAGES
                        && page_va == sh_start + (sh_len as u64) * (PAGE_SIZE as u64)
                    {
                        sh_pas[sh_len] = pa;
                        sh_frames[sh_len] = Some((page_va, frame));
                        sh_len += 1;
                    } else {
                        installed += self.flush_shared_hw_run(
                            sh_start, &sh_pas, &mut sh_frames, &mut sh_len, hw_perms, cow_writable,
                        )?;
                        sh_start = page_va;
                        sh_pas[0] = pa;
                        sh_frames[0] = Some((page_va, frame));
                        sh_len = 1;
                    }
                }
                CachedClusterSlot::SharedSim(bytes) => {
                    installed +=
                        self.flush_borrowed_run(bor_start, &bor_pas, &mut bor_len, hw_perms)?;
                    self.resident
                        .insert(page_va, ResidentPage::SimulatedShared { bytes, cow_writable });
                    installed += 1;
                }
            }
        }
        installed += self.flush_borrowed_run(bor_start, &bor_pas, &mut bor_len, hw_perms)?;
        installed += self.flush_shared_hw_run(
            sh_start, &sh_pas, &mut sh_frames, &mut sh_len, hw_perms, cow_writable,
        )?;
        Ok(installed)
    }

    pub(super) fn install_eager_mmap_cached_pages(
        &mut self,
        target_va: u64,
        prot: VmProt,
        cid: u64,
        file_offset: u64,
        clamped_valid: u64,
    ) {
        let cached = collect_cached_slots_for_mmap(
            cid,
            file_offset,
            clamped_valid,
            MAX_EAGER_PREFAULT_CACHED_PAGES,
            self.uses_hardware_pmap(),
        );
        if cached.is_empty() {
            return;
        }
        let hw_perms = prot.to_readonly_cow_perms();
        if let Ok(installed) = self.install_cached_slot_runs(
            cached.into_iter().map(|(rel_off, slot)| (target_va + rel_off, slot)),
            hw_perms,
            prot.writable,
        ) {
            cache::record_eager_mmap_prefault(installed);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn fault_lazy_file_read_cluster(
        &mut self,
        fault_page_va: u64,
        vma_start: u64,
        vma_size: usize,
        vma_prot: VmProt,
        vma_is_jit: bool,
        source: Arc<dyn FilePageSource>,
        file_offset: u64,
        valid_bytes: u64,
    ) -> Result<(), KernReturn> {
        let base_rel = fault_page_va - vma_start;
        if base_rel >= valid_bytes {
            let _ =
                self.ensure_page_resident_with_prot(fault_page_va, vma_prot, vma_is_jit, false)?;
            return Ok(());
        }

        let max_window = if self.eager_cached_prefault {
            FAULT_READAHEAD_CLUSTER_PAGES
        } else {
            1
        };
        let vma_end = vma_start + (vma_size as u64);
        let vma_rem_pages = ((vma_end - fault_page_va) / (PAGE_SIZE as u64)) as usize;
        let valid_rem_pages = (valid_bytes - base_rel).div_ceil(PAGE_SIZE as u64) as usize;
        let max_cand = max_window.min(vma_rem_pages).min(valid_rem_pages);
        let mut prefix_pages = self.pmap_mode.unmapped_prefix_len(fault_page_va, max_cand);
        if prefix_pages == 0 {
            return Ok(());
        }
        if prefix_pages > 1 {
            let next_va = fault_page_va + (PAGE_SIZE as u64);
            let window_end_va = fault_page_va + (prefix_pages as u64) * (PAGE_SIZE as u64);
            if let Some((&first_res_va, _)) = self.resident.range(next_va..window_end_va).next() {
                prefix_pages = ((first_res_va - fault_page_va) / (PAGE_SIZE as u64)) as usize;
            }
        }
        let mut cluster_count = prefix_pages;

        let is_hw = self.uses_hardware_pmap();
        let is_immut = source.is_immutable_backing();
        let cid = source.cache_id();
        let file_len = source.file_len();
        let base_file_off = file_offset + base_rel;
        let rem_valid = valid_bytes - base_rel;

        let mut slots = lookup_cached_cluster(cid, base_file_off, rem_valid, cluster_count, is_hw);

        let mut first_miss: Option<usize> = None;
        let mut last_miss: usize = 0;
        for (i, slot) in slots[..cluster_count].iter().enumerate() {
            if slot.is_none() {
                if first_miss.is_none() {
                    first_miss = Some(i);
                }
                last_miss = i;
            }
        }

        if let Some(f_miss) = first_miss {
            let read_start_off = base_file_off + (f_miss as u64) * (PAGE_SIZE as u64);
            let last_rel = base_rel + (last_miss as u64) * (PAGE_SIZE as u64);
            let last_valid = ((valid_bytes - last_rel) as usize).min(PAGE_SIZE);
            let total_read_len = (last_miss - f_miss) * PAGE_SIZE + last_valid;

            let mut cluster_buf = vec![0u8; total_read_len];
            let bytes_read = match source.read_at(read_start_off, &mut cluster_buf) {
                Ok(n) => n,
                Err(_) if f_miss == 0 && last_miss > 0 => {
                    let p0_valid = (rem_valid as usize).min(PAGE_SIZE);
                    let n0 = source.read_at(base_file_off, &mut cluster_buf[..p0_valid])?;
                    cluster_count = 1;
                    last_miss = 0;
                    n0
                }
                Err(_) if f_miss > 0 => {
                    cluster_count = f_miss;
                    0
                }
                Err(e) => return Err(e),
            };

            if f_miss < cluster_count {
                let mut newly_populated: Vec<(PageCacheKey, PopulatedClusterInput, bool, usize)> =
                    Vec::new();
                for i in f_miss..=last_miss.min(cluster_count - 1) {
                    if slots[i].is_some() {
                        continue;
                    }
                    let page_rel = base_rel + (i as u64) * (PAGE_SIZE as u64);
                    let valid_in_page = ((valid_bytes - page_rel) as usize).min(PAGE_SIZE);
                    let page_file_off = base_file_off + (i as u64) * (PAGE_SIZE as u64);
                    let buf_off = (i - f_miss) * PAGE_SIZE;
                    let avail = bytes_read.saturating_sub(buf_off).min(valid_in_page);
                    if avail < valid_in_page && page_file_off.saturating_add(avail as u64) < file_len
                    {
                        if i == 0 {
                            return Err(KernReturn::Failure);
                        }
                        cluster_count = i;
                        break;
                    }
                    let slice = &cluster_buf[buf_off..buf_off + avail];
                    let is_eof = page_file_off.saturating_add(valid_in_page as u64) >= file_len;

                    if is_hw {
                        let frame = match alloc_populated_phys_frame(slice) {
                            Ok(f) => f,
                            Err(e) => {
                                if i == 0 {
                                    return Err(e);
                                }
                                cluster_count = i;
                                break;
                            }
                        };
                        if cid != 0 {
                            newly_populated.push((
                                (cid, page_file_off, valid_in_page as u16),
                                PopulatedClusterInput::Hw(frame),
                                is_eof,
                                i,
                            ));
                        } else {
                            slots[i] = Some(CachedClusterSlot::SharedHw(
                                SharedCowFrame::from_owned_frame(frame),
                            ));
                        }
                    } else {
                        let mut page_buf = [0u8; PAGE_SIZE];
                        page_buf[..avail].copy_from_slice(slice);
                        let arc_bytes = Arc::new(page_buf);
                        if cid != 0 {
                            newly_populated.push((
                                (cid, page_file_off, valid_in_page as u16),
                                PopulatedClusterInput::Sim(arc_bytes),
                                is_eof,
                                i,
                            ));
                        } else {
                            slots[i] = Some(CachedClusterSlot::SharedSim(arc_bytes));
                        }
                    }
                }
                if !newly_populated.is_empty() {
                    insert_populated_cluster(is_immut, newly_populated, &mut slots);
                }
            }
        }

        let mut ready_vas = [0u64; FAULT_READAHEAD_CLUSTER_PAGES];
        let mut ready_len = 0usize;
        for i in 0..cluster_count {
            if slots[i].is_none() {
                break;
            }
            ready_vas[i] = fault_page_va + (i as u64) * (PAGE_SIZE as u64);
            ready_len += 1;
        }
        if ready_len == 0 {
            return Err(KernReturn::Failure);
        }

        let hw_perms = vma_prot.to_readonly_cow_perms();
        let _ = self.install_cached_slot_runs(
            (0..ready_len).filter_map(|i| slots[i].take().map(|s| (ready_vas[i], s))),
            hw_perms,
            vma_prot.writable,
        )?;
        self.inc_file_fault();
        self.inc_demand_fault();
        Ok(())
    }

    fn export_copy_out_hw_page(
        &mut self,
        page_va: u64,
        src_pa: u64,
        vma_prot: VmProt,
        vma_jit: bool,
        was_borrowed: bool,
    ) -> Result<(u64, Arc<SharedCowFrame>), KernReturn> {
        let priv_frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
        let pa = priv_frame.phys_addr();
        if let Err(e) = fault_io::copy_phys_page(src_pa, pa) {
            dealloc_frame(priv_frame);
            return Err(e);
        }
        if !vma_prot.is_none() {
            let perms = vma_prot.to_page_perms_allow_jit(vma_jit)?;
            if self.pmap_mode.map_4k_for_vma(page_va, pa, perms, vma_jit).is_err() {
                dealloc_frame(priv_frame);
                return Err(KernReturn::ResourceShortage);
            }
        } else if was_borrowed {
            let _ = self.pmap_mode.unmap_4k_no_shootdown(page_va);
        }
        if was_borrowed {
            self.borrowed_ro_pages = self.borrowed_ro_pages.saturating_sub(1);
        }
        let priv_scf = SharedCowFrame::from_owned_frame(priv_frame);
        self.resident.insert(
            page_va,
            ResidentPage::ExternalPhys { phys_addr: pa, writable: vma_prot.writable },
        );
        Ok((pa, priv_scf))
    }

    /// Splits Process A's VMA tree at `[page_start, page_start + span)` and pins/promotes ONLY the
    /// exact sub-range pages into live zero-copy shared frames (`mach_make_memory_entry_64` & `mach_vm_remap`).
    pub fn export_or_pin_shared_range(
        &mut self,
        start_va: u64,
        size_bytes: usize,
        require_writable: bool,
    ) -> Result<PinnedSharedRange, KernReturn> {
        if size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let page_start = start_va & !0xFFFu64;
        let in_off = (start_va & 0xFFFu64) as usize;
        let span = align_up_page(size_bytes.checked_add(in_off).ok_or(KernReturn::InvalidArgument)?);
        let end_va = page_start.checked_add(span as u64).ok_or(KernReturn::InvalidAddress)?;
        if page_start == 0 || end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }

        let mut min_prot = VmProt { readable: true, writable: true, executable: true };
        let mut cur = page_start;
        while cur < end_va {
            let Some(vma) = self.find_vma_containing(cur) else {
                return Err(KernReturn::InvalidAddress);
            };
            if require_writable && !vma.prot.writable {
                return Err(KernReturn::ProtectionFailure);
            }
            if !vma.prot.is_none() && !vma.prot.readable && !vma.prot.executable {
                return Err(KernReturn::ProtectionFailure);
            }
            min_prot.readable &= vma.prot.readable;
            min_prot.writable &= vma.prot.writable;
            min_prot.executable &= vma.prot.executable;
            cur = vma.end_vaddr();
        }
        if min_prot.writable && min_prot.executable {
            min_prot.executable = false;
        }

        self.split_vma_at(page_start);
        self.split_vma_at(end_va);

        let is_hw = self.uses_hardware_pmap();
        let page_count = span / PAGE_SIZE;
        let mut phys_addrs = Vec::with_capacity(page_count);
        let mut pinned_frames: Vec<Arc<SharedCowFrame>> = Vec::new();
        let mut sim_pages: Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>> =
            if is_hw { Vec::new() } else { Vec::with_capacity(page_count) };

        for i in 0..page_count {
            let page_va = page_start + (i as u64) * (PAGE_SIZE as u64);
            let (vma_prot, vma_jit, existing_ka, existing_pa) = {
                let vma = self.find_vma_containing(page_va).ok_or(KernReturn::InvalidAddress)?;
                let rel_idx = ((page_va - vma.start_vaddr) as usize) / PAGE_SIZE;
                let (ka, pa_opt) = if let VmaSource::DriverSharedPhys {
                    ref phys_addrs,
                    base_index,
                    ref keep_alive_frames,
                    ..
                } = vma.source
                {
                    (keep_alive_frames.clone(), phys_addrs.get(base_index + rel_idx).copied())
                } else {
                    (None, None)
                };
                (vma.prot, vma.is_jit, ka, pa_opt)
            };

            if vma_prot.is_none() && !self.resident.contains_key(&page_va) {
                if is_hw {
                    let scf = SharedCowFrame::alloc_with_data(&[])?;
                    let pa = scf.phys_addr();
                    phys_addrs.push(pa);
                    pinned_frames.push(scf);
                    self.resident.insert(
                        page_va,
                        ResidentPage::ExternalPhys { phys_addr: pa, writable: false },
                    );
                } else {
                    let sim_pa = existing_pa.unwrap_or_else(|| {
                        NEXT_PINNED_SIM_PA.fetch_add(PAGE_SIZE as u64, Ordering::Relaxed)
                    });
                    let cell = Arc::new(IrqSpinLock::new([0u8; PAGE_SIZE]));
                    phys_addrs.push(sim_pa);
                    sim_pages.push(Arc::clone(&cell));
                    self.resident.insert(page_va, ResidentPage::SimulatedSharedRw(cell));
                }
                continue;
            }

            let _ =
                self.ensure_page_resident_with_prot(page_va, vma_prot, vma_jit, vma_prot.writable)?;
            if let Some(entry) = self.resident.remove(&page_va) {
                if is_hw {
                    match entry {
                        ResidentPage::ExclusiveHw(frame) => {
                            let scf = SharedCowFrame::from_owned_frame(frame);
                            let pa = scf.phys_addr();
                            phys_addrs.push(pa);
                            pinned_frames.push(scf);
                            self.resident.insert(
                                page_va,
                                ResidentPage::ExternalPhys { phys_addr: pa, writable: vma_prot.writable },
                            );
                        }
                        ResidentPage::SharedHw { frame, .. } => {
                            let (pa, priv_scf) = self.export_copy_out_hw_page(
                                page_va, frame.phys_addr(), vma_prot, vma_jit, false,
                            )?;
                            phys_addrs.push(pa);
                            pinned_frames.push(priv_scf);
                        }
                        ResidentPage::ExternalPhys { phys_addr, writable } => {
                            phys_addrs.push(phys_addr);
                            if let Some(found) = existing_ka
                                .as_ref()
                                .and_then(|v| v.iter().find(|f| f.phys_addr() == phys_addr))
                            {
                                pinned_frames.push(Arc::clone(found));
                            }
                            self.resident
                                .insert(page_va, ResidentPage::ExternalPhys { phys_addr, writable });
                        }
                        other => {
                            self.resident.insert(page_va, other);
                            return Err(KernReturn::Failure);
                        }
                    }
                } else {
                    let sim_pa = existing_pa.unwrap_or_else(|| {
                        NEXT_PINNED_SIM_PA.fetch_add(PAGE_SIZE as u64, Ordering::Relaxed)
                    });
                    let cell = match entry {
                        ResidentPage::SimulatedPrivate(boxed) => Arc::new(IrqSpinLock::new(*boxed)),
                        ResidentPage::SimulatedShared { bytes, .. } => {
                            Arc::new(IrqSpinLock::new(*bytes))
                        }
                        ResidentPage::SimulatedSharedRw(existing_cell) => existing_cell,
                        ResidentPage::ExternalPhys { phys_addr, .. } => {
                            fault_io::lookup_or_create_sim_driver_page(phys_addr)
                        }
                        other => {
                            self.resident.insert(page_va, other);
                            return Err(KernReturn::Failure);
                        }
                    };
                    phys_addrs.push(sim_pa);
                    sim_pages.push(Arc::clone(&cell));
                    self.resident.insert(page_va, ResidentPage::SimulatedSharedRw(cell));
                }
            } else {
                let borrowed_pa = self
                    .pmap_mode
                    .translate_borrowed_ro_4k(page_va)
                    .ok_or(KernReturn::InvalidAddress)?;
                if is_hw {
                    let (pa, priv_scf) =
                        self.export_copy_out_hw_page(page_va, borrowed_pa, vma_prot, vma_jit, true)?;
                    phys_addrs.push(pa);
                    pinned_frames.push(priv_scf);
                } else {
                    let sim_pa = existing_pa.unwrap_or_else(|| {
                        NEXT_PINNED_SIM_PA.fetch_add(PAGE_SIZE as u64, Ordering::Relaxed)
                    });
                    let copied = cache::clone_immutable_sim_frame_box(borrowed_pa)
                        .ok_or(KernReturn::Failure)?;
                    let _ = self.pmap_mode.unmap_4k_no_shootdown(page_va);
                    self.borrowed_ro_pages = self.borrowed_ro_pages.saturating_sub(1);
                    let cell = Arc::new(IrqSpinLock::new(*copied));
                    phys_addrs.push(sim_pa);
                    sim_pages.push(Arc::clone(&cell));
                    self.resident.insert(page_va, ResidentPage::SimulatedSharedRw(cell));
                }
            }
        }

        let phys_arc = Arc::new(phys_addrs);
        let ka_arc = if pinned_frames.is_empty() { None } else { Some(Arc::new(pinned_frames)) };
        let sim_arc = if is_hw { None } else { Some(Arc::new(sim_pages)) };

        let split_keys: Vec<u64> = self.vmas.range(page_start..end_va).map(|(&k, _)| k).collect();
        for k in split_keys {
            if let Some(vma) = self.vmas.get_mut(&k) {
                let base_idx = ((vma.start_vaddr - page_start) as usize) / PAGE_SIZE;
                vma.source = VmaSource::DriverSharedPhys {
                    phys_addrs: Arc::clone(&phys_arc),
                    base_index: base_idx,
                    writable: vma.prot.writable,
                    mapped_in_pmap: is_hw && !vma.prot.is_none(),
                    keep_alive_frames: ka_arc.clone(),
                    sim_rw_pages: sim_arc.clone(),
                };
            }
        }

        Ok((min_prot, phys_arc, ka_arc, sim_arc))
    }

    /// Creates a `MachNamedMemoryEntry` (`mach_make_memory_entry_64`, `MIG 4817` / `203` / `215`).
    pub fn create_mach_named_memory_entry(
        &mut self,
        req_size: usize,
        offset_va: u64,
        permission: i32,
    ) -> Result<(Arc<crate::MachNamedMemoryEntry>, u64), KernReturn> {
        const MAP_MEM_NAMED_CREATE_MASK: i32 = 0x0002_0000 | 0x0200_0000;
        const MAP_MEM_VM_COPY: i32 = 0x0020_0000;
        const VM_PROT_IS_MASK_FLAG: i32 = 0x40;

        if req_size == 0 || req_size > 256 * 1024 * 1024 {
            return Err(KernReturn::InvalidArgument);
        }
        let prot_bits = if (permission & 0x07) == 0 { 0x03 } else { permission & 0x07 };
        let _ = VmProt::from_mach_prot(prot_bits)?;

        if (permission & MAP_MEM_NAMED_CREATE_MASK) != 0 || offset_va == 0 {
            let aligned = align_up_page(req_size);
            let pages = aligned / PAGE_SIZE;
            let is_hw = self.uses_hardware_pmap();
            let mut phys_addrs = Vec::with_capacity(pages);
            let (keep_alive_frames, sim_rw_pages) = if is_hw {
                let mut frames = Vec::with_capacity(pages);
                for _ in 0..pages {
                    let scf = SharedCowFrame::alloc_with_data(&[])?;
                    phys_addrs.push(scf.phys_addr());
                    frames.push(scf);
                }
                (Some(Arc::new(frames)), None)
            } else {
                let mut sim_pages = Vec::with_capacity(pages);
                for _ in 0..pages {
                    phys_addrs
                        .push(NEXT_PINNED_SIM_PA.fetch_add(PAGE_SIZE as u64, Ordering::Relaxed));
                    sim_pages.push(Arc::new(IrqSpinLock::new([0u8; PAGE_SIZE])));
                }
                (None, Some(Arc::new(sim_pages)))
            };
            let entry = Arc::new(crate::MachNamedMemoryEntry {
                byte_len: aligned,
                protection: prot_bits,
                data_offset: 0,
                backing: crate::NamedEntryBacking::SharedPages {
                    phys_addrs: Arc::new(phys_addrs),
                    keep_alive_frames,
                    sim_rw_pages,
                },
            });
            return Ok((entry, aligned as u64));
        }

        if (permission & MAP_MEM_VM_COPY) != 0 {
            let bytes = self.read_user_bytes(offset_va, req_size)?;
            let out_len = bytes.len();
            let entry = Arc::new(crate::MachNamedMemoryEntry {
                byte_len: out_len,
                protection: prot_bits,
                data_offset: 0,
                backing: crate::NamedEntryBacking::CopyBytes(Arc::new(bytes)),
            });
            return Ok((entry, out_len as u64));
        }

        let is_mask = (permission & VM_PROT_IS_MASK_FLAG) != 0;
        let (min_prot, phys_addrs, keep_alive_frames, sim_rw_pages) =
            self.export_or_pin_shared_range(offset_va, req_size, !is_mask && (prot_bits & 0x02) != 0)?;
        let eff_prot = if is_mask { prot_bits & min_prot.to_mach_prot() } else { prot_bits };
        let aligned_bytes = phys_addrs.len() * PAGE_SIZE;
        let entry = Arc::new(crate::MachNamedMemoryEntry {
            byte_len: aligned_bytes,
            protection: eff_prot,
            data_offset: (offset_va & 0xFFF) as u16,
            backing: crate::NamedEntryBacking::SharedPages {
                phys_addrs,
                keep_alive_frames,
                sim_rw_pages,
            },
        });
        Ok((entry, aligned_bytes as u64))
    }
}
