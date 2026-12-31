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
        // On desktop RAM (>= 2 GiB), cap non-executable data/asset eager prefaults at 64 pages
        // (256 KiB) so large `.car` / RO data mappings avoid installing millions of untouched PTEs,
        // while keeping full 256-page (1 MiB) eager prefaulting for executable code segments.
        let max_eager = if rxnu_hal::mm::total_managed_frame_count() >= 524_288 && !prot.executable
        {
            64
        } else {
            MAX_EAGER_PREFAULT_CACHED_PAGES
        };
        let cached = collect_cached_slots_for_mmap(
            cid,
            file_offset,
            clamped_valid,
            max_eager,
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
}

/// Cold `LazyFile` cluster-read work item prepared under `TaskVmSpace` lock so NVMe/APFS disk I/O,
/// `decmpfs` decompression, batch physical frame allocation, and page-cache commits can all execute
/// completely OUTSIDE `task.vm.lock()` (matching XNU `osfmk/vm/vm_fault.c` unlock-for-I/O).
pub(in crate::vm) struct PreparedLazyFileCluster {
    pub(in crate::vm) fault_page_va: u64,
    pub(in crate::vm) vma_start: u64,
    pub(in crate::vm) vma_prot: VmProt,
    pub(in crate::vm) source: Arc<dyn FilePageSource>,
    pub(in crate::vm) file_offset: u64,
    pub(in crate::vm) base_rel: u64,
    pub(in crate::vm) valid_bytes: u64,
    pub(in crate::vm) cluster_count: usize,
    pub(in crate::vm) is_hw: bool,
    pub(in crate::vm) slots: [Option<CachedClusterSlot>; FAULT_READAHEAD_CLUSTER_PAGES],
    pub(in crate::vm) first_miss: usize,
    pub(in crate::vm) last_miss: usize,
}

fn copy_slice_to_hw_frame(frame: &PhysFrame, slice: &[u8]) -> Result<(), KernReturn> {
    if slice.is_empty() {
        return Ok(());
    }
    let pa = frame.phys_addr();
    if rxnu_hal::mm::copy_to_phys(pa, slice).is_err()
        && KERNEL_PMAP
            .copy_to_mapped_vaddr(rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + pa, slice)
            .is_err()
    {
        return Err(KernReturn::Failure);
    }
    Ok(())
}

/// Populates all cache-miss slots of a prepared `LazyFile` cluster completely outside `task.vm.lock()`,
/// using one `alloc_frames_batch` acquisition and one batched `GLOBAL_FILE_PAGE_CACHE` + `IMMUTABLE_RO_HW_POOL` commit.
pub(in crate::vm) fn populate_lazy_file_cluster_unlocked(
    prep: &mut PreparedLazyFileCluster,
) -> Result<(), KernReturn> {
    let f_miss = prep.first_miss;
    let mut last_miss = prep.last_miss;
    let base_file_off = prep.file_offset + prep.base_rel;
    let rem_valid = prep.valid_bytes - prep.base_rel;
    let file_len = prep.source.file_len();
    let cid = prep.source.cache_id();
    let is_immut = prep.source.is_immutable_backing();

    let read_start_off = base_file_off + (f_miss as u64) * (PAGE_SIZE as u64);
    let last_rel = prep.base_rel + (last_miss as u64) * (PAGE_SIZE as u64);
    let last_valid = ((prep.valid_bytes - last_rel) as usize).min(PAGE_SIZE);
    let total_read_len = (last_miss - f_miss) * PAGE_SIZE + last_valid;

    let mut cluster_buf = vec![0u8; total_read_len];
    let bytes_read = match prep.source.read_at(read_start_off, &mut cluster_buf) {
        Ok(n) => n,
        Err(_) if f_miss == 0 && last_miss > 0 => {
            let p0_valid = (rem_valid as usize).min(PAGE_SIZE);
            let n0 = prep.source.read_at(base_file_off, &mut cluster_buf[..p0_valid])?;
            prep.cluster_count = 1;
            last_miss = 0;
            n0
        }
        Err(_) if f_miss > 0 => {
            prep.cluster_count = f_miss;
            0
        }
        Err(e) => return Err(e),
    };

    if f_miss >= prep.cluster_count {
        return Ok(());
    }
    let end_i = last_miss.min(prep.cluster_count - 1);
    let miss_count = (f_miss..=end_i)
        .filter(|&i| prep.slots[i].is_none())
        .count();

    let mut prealloc_frames: Vec<PhysFrame> = Vec::new();
    if prep.is_hw && miss_count > 0 {
        prealloc_frames.reserve(miss_count);
        if alloc_frames_batch(miss_count, &mut prealloc_frames).is_err() {
            prealloc_frames.clear();
        }
    }
    let mut newly_populated: Vec<(PageCacheKey, PopulatedClusterInput, bool, usize)> =
        Vec::with_capacity(miss_count);

    for i in f_miss..=end_i {
        if prep.slots[i].is_some() {
            continue;
        }
        let page_rel = prep.base_rel + (i as u64) * (PAGE_SIZE as u64);
        let valid_in_page = ((prep.valid_bytes - page_rel) as usize).min(PAGE_SIZE);
        let page_file_off = base_file_off + (i as u64) * (PAGE_SIZE as u64);
        let buf_off = (i - f_miss) * PAGE_SIZE;
        let avail = bytes_read.saturating_sub(buf_off).min(valid_in_page);
        if avail < valid_in_page && page_file_off.saturating_add(avail as u64) < file_len {
            if i == 0 {
                dealloc_frames_batch(&mut prealloc_frames);
                return Err(KernReturn::Failure);
            }
            prep.cluster_count = i;
            break;
        }
        let slice = &cluster_buf[buf_off..buf_off + avail];
        let is_eof = page_file_off.saturating_add(valid_in_page as u64) >= file_len;

        if prep.is_hw {
            let frame = match prealloc_frames.pop() {
                Some(f) => {
                    if let Err(e) = copy_slice_to_hw_frame(&f, slice) {
                        dealloc_frame(f);
                        if i == 0 {
                            dealloc_frames_batch(&mut prealloc_frames);
                            return Err(e);
                        }
                        prep.cluster_count = i;
                        break;
                    }
                    f
                }
                None => match alloc_populated_phys_frame(slice) {
                    Ok(f) => f,
                    Err(e) => {
                        if i == 0 {
                            dealloc_frames_batch(&mut prealloc_frames);
                            return Err(e);
                        }
                        prep.cluster_count = i;
                        break;
                    }
                },
            };
            if cid != 0 {
                newly_populated.push((
                    (cid, page_file_off, valid_in_page as u16),
                    PopulatedClusterInput::Hw(frame),
                    is_eof,
                    i,
                ));
            } else {
                prep.slots[i] = Some(CachedClusterSlot::SharedHw(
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
                prep.slots[i] = Some(CachedClusterSlot::SharedSim(arc_bytes));
            }
        }
    }
    if !prealloc_frames.is_empty() {
        dealloc_frames_batch(&mut prealloc_frames);
    }
    if !newly_populated.is_empty() {
        insert_populated_cluster(is_immut, newly_populated, &mut prep.slots);
    }
    Ok(())
}

impl TaskVmSpace {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::vm) fn prepare_or_finish_lazy_file_read_cluster(
        &mut self,
        fault_page_va: u64,
        vma_start: u64,
        vma_size: usize,
        vma_prot: VmProt,
        vma_is_jit: bool,
        source: Arc<dyn FilePageSource>,
        file_offset: u64,
        valid_bytes: u64,
    ) -> Result<Option<PreparedLazyFileCluster>, KernReturn> {
        let base_rel = fault_page_va - vma_start;
        if base_rel >= valid_bytes {
            let _ =
                self.ensure_page_resident_with_prot(fault_page_va, vma_prot, vma_is_jit, false)?;
            return Ok(None);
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
            return Ok(None);
        }
        if prefix_pages > 1 {
            let next_va = fault_page_va + (PAGE_SIZE as u64);
            let window_end_va = fault_page_va + (prefix_pages as u64) * (PAGE_SIZE as u64);
            if let Some((&first_res_va, _)) = self.resident.range(next_va..window_end_va).next() {
                prefix_pages = ((first_res_va - fault_page_va) / (PAGE_SIZE as u64)) as usize;
            }
        }
        let cluster_count = prefix_pages;

        let is_hw = self.uses_hardware_pmap();
        let cid = source.cache_id();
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
            return Ok(Some(PreparedLazyFileCluster {
                fault_page_va,
                vma_start,
                vma_prot,
                source,
                file_offset,
                base_rel,
                valid_bytes,
                cluster_count,
                is_hw,
                slots,
                first_miss: f_miss,
                last_miss,
            }));
        }

        self.commit_prepared_lazy_file_cluster(fault_page_va, vma_prot, cluster_count, &mut slots)?;
        Ok(None)
    }

    pub(in crate::vm) fn commit_prepared_lazy_file_cluster(
        &mut self,
        fault_page_va: u64,
        vma_prot: VmProt,
        cluster_count: usize,
        slots: &mut [Option<CachedClusterSlot>; FAULT_READAHEAD_CLUSTER_PAGES],
    ) -> Result<(), KernReturn> {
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
        if let Some(mut prep) = self.prepare_or_finish_lazy_file_read_cluster(
            fault_page_va,
            vma_start,
            vma_size,
            vma_prot,
            vma_is_jit,
            source,
            file_offset,
            valid_bytes,
        )? {
            populate_lazy_file_cluster_unlocked(&mut prep)?;
            self.commit_prepared_lazy_file_cluster(
                prep.fault_page_va,
                prep.vma_prot,
                prep.cluster_count,
                &mut prep.slots,
            )?;
        }
        Ok(())
    }
}
