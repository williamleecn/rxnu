#![forbid(unsafe_code)]

//! Clustered `32`-Page `#PF` Read-Ahead & Contiguous `PTE_BORROWED_RO` / Shared-CoW Run Installers.

use super::*;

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

    pub(in crate::vm) fn install_eager_mmap_cached_pages(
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
    pub(in crate::vm) fn fault_lazy_file_read_cluster(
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
            if vma_prot.writable && vma_size >= 4 * 1024 * 1024 {
                // Keep speculative read-ahead tight (`16 KiB`) on large writable CoW file segments
                // (`dyld_shared_cache` `__DATA`/`__DATA_CONST`) so sparse library accesses do not
                // fault in 128 KiB swaths of untouched adjacent library data pages.
                4
            } else {
                FAULT_READAHEAD_CLUSTER_PAGES
            }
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
}
