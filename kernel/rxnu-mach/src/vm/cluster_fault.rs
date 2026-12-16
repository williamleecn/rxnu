//! Clustered `16`-Page (`64 KiB`) Hardware `#PF` Read-Ahead for `VmaSource::LazyFile`.

use super::*;

impl TaskVmSpace {
    /// Resolves a read/ifetch hardware `#PF` (`!is_write`, `uses_hardware_pmap()`) inside a
    /// `VmaSource::LazyFile` region by faulting up to `FAULT_READAHEAD_CLUSTER_PAGES` (`16` pages = `64 KiB`)
    /// contiguous non-resident pages within `[vma_start .. vma_end)` (`<= valid_bytes`):
    /// - Hits already-cached `SharedCowFrame`s in `GLOBAL_FILE_PAGE_CACHE` under 1 cache spinlock.
    /// - Reads all missing uncached pages in 1 batched `source.read_at` buffer outside the cache lock.
    /// - Installs the contiguous PTE run via `self.pmap_mode.map_4k_slice` (`1` `UserPmap` lock, `0` `invlpg`s).
    /// - Increments `demand_faults_resolved` by `1` per `#PF` trap while keeping BSS (`rel_off >= valid_bytes`)
    ///   and `VmaSource::AnonymousZero` strictly 1-page lazy!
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
            // BSS zero-fill tail beyond `valid_bytes`: keep strictly 1-page lazy!
            let _ = self.ensure_page_resident_with_prot(fault_page_va, vma_prot, vma_is_jit, false)?;
            return Ok(());
        }

        let vma_end = vma_start + (vma_size as u64);
        let mut cluster_count = 1usize;
        while cluster_count < FAULT_READAHEAD_CLUSTER_PAGES {
            let cand_va = fault_page_va + (cluster_count as u64) * (PAGE_SIZE as u64);
            if cand_va >= vma_end || (cand_va - vma_start) >= valid_bytes {
                break;
            }
            if self.resident.contains_key(&cand_va) {
                break;
            }
            cluster_count += 1;
        }

        let cid = source.cache_id();
        let file_len = source.file_len();
        let base_file_off = file_offset + base_rel;
        let rem_valid = valid_bytes - base_rel;

        let mut frames = cache::lookup_cached_hw_cluster(cid, base_file_off, rem_valid, cluster_count);

        let mut first_miss: Option<usize> = None;
        let mut last_miss: usize = 0;
        for (i, slot) in frames[..cluster_count].iter().enumerate() {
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
                    // Degrade gracefully to single-page read on page 0 if read-ahead tail errored.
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
                let mut newly_populated: Vec<((u64, u64, u16), Arc<SharedCowFrame>, bool, usize)> =
                    Vec::new();
                for i in f_miss..=last_miss.min(cluster_count - 1) {
                    if frames[i].is_some() {
                        continue;
                    }
                    let page_rel = base_rel + (i as u64) * (PAGE_SIZE as u64);
                    let valid_in_page = ((valid_bytes - page_rel) as usize).min(PAGE_SIZE);
                    let page_file_off = base_file_off + (i as u64) * (PAGE_SIZE as u64);
                    let buf_off = (i - f_miss) * PAGE_SIZE;
                    let avail = bytes_read.saturating_sub(buf_off).min(valid_in_page);
                    if avail < valid_in_page && page_file_off.saturating_add(avail as u64) < file_len {
                        if i == 0 {
                            return Err(KernReturn::Failure);
                        }
                        cluster_count = i;
                        break;
                    }
                    let slice = &cluster_buf[buf_off..buf_off + avail];

                    let scf = match SharedCowFrame::alloc_with_data(slice) {
                        Ok(f) => f,
                        Err(e) => {
                            if i == 0 {
                                return Err(e);
                            }
                            cluster_count = i;
                            break;
                        }
                    };
                    let is_eof = page_file_off.saturating_add(valid_in_page as u64) >= file_len;
                    frames[i] = Some(Arc::clone(&scf));
                    if cid != 0 {
                        newly_populated.push((
                            (cid, page_file_off, valid_in_page as u16),
                            scf,
                            is_eof,
                            i,
                        ));
                    }
                }
                if !newly_populated.is_empty() {
                    cache::insert_populated_hw_cluster(&newly_populated, &mut frames);
                }
            }
        }

        let mut pas = [0u64; FAULT_READAHEAD_CLUSTER_PAGES];
        for i in 0..cluster_count {
            let Some(ref sh) = frames[i] else {
                cluster_count = i;
                break;
            };
            pas[i] = sh.phys_addr();
        }
        if cluster_count == 0 {
            return Err(KernReturn::Failure);
        }

        let hw_perms = vma_prot.to_readonly_cow_perms();
        self.pmap_mode
            .map_4k_slice(fault_page_va, &pas[..cluster_count], hw_perms)
            .map_err(|_| KernReturn::ResourceShortage)?;

        let cow_writable = vma_prot.writable;
        for (i, slot) in frames.iter_mut().take(cluster_count).enumerate() {
            if let Some(sh_frame) = slot.take() {
                let va = fault_page_va + (i as u64) * (PAGE_SIZE as u64);
                self.resident.insert(
                    va,
                    ResidentPage::SharedHw {
                        frame: sh_frame,
                        cow_writable,
                    },
                );
            }
        }

        self.inc_file_fault();
        self.inc_demand_fault();
        Ok(())
    }
}
