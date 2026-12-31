#![forbid(unsafe_code)]

//! `TaskVmSpace` Sub-Range `munmap` (`unmap_range`, `unmap_region`), Fixed/Overwrite
//! Mapping, Lazy Anonymous/JIT/File `mmap` Installers, and Shared SHM/Pages Mappers.


#[path = "mmap_ops_p65.rs"]
mod mmap_ops_p65;
use super::*;

impl TaskVmSpace {
    /// Unmaps `[vaddr .. vaddr + align_up(size_bytes, 4096))`, hierarchically clearing all present PTEs
    /// (including `PTE_BORROWED_RO` without freeing borrowed cache frames), reclaiming `ExclusiveHw` frames,
    /// and issuing at most 1 batched TLB shootdown.
    pub fn unmap_range(&mut self, vaddr: u64, size_bytes: usize) -> Result<(), KernReturn> {
        if (vaddr & 0xFFF) != 0 || size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let aligned_size = align_up_page(size_bytes);
        let end_va = vaddr
            .checked_add(aligned_size as u64)
            .ok_or(KernReturn::InvalidAddress)?;
        if end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }

        self.split_vma_at(vaddr);
        self.split_vma_at(end_va);

        // Fast path: avoid `KERNEL_HEAP` `Vec` allocation for the 99% single-VMA unmap case
        // (e.g. `CA::Render::aligned_free` unmapping scratch CoreAnimation buffers).
        let single_vma_key = {
            let mut it = self.vmas.range(vaddr..end_va).map(|(&k, _)| k);
            match (it.next(), it.next()) {
                (None, _) => Some(None),
                (Some(k), None) => Some(Some(k)),
                (Some(_), Some(_)) => None,
            }
        };
        match single_vma_key {
            Some(Some(k)) => {
                self.vmas.remove(&k);
            }
            Some(None) => {}
            None => {
                let vma_keys: Vec<u64> = self.vmas.range(vaddr..end_va).map(|(&k, _)| k).collect();
                for k in vma_keys {
                    self.vmas.remove(&k);
                }
            }
        }

        let (borrowed_cleared, pmap_span) = self
            .pmap_mode
            .unmap_range_4k_no_shootdown(vaddr, aligned_size / PAGE_SIZE);
        self.borrowed_ro_pages = self.borrowed_ro_pages.saturating_sub(borrowed_cleared);

        // Fast path for small unmaps (`<= 64` resident pages): collect page VAs onto the stack
        // instead of allocating `res_keys: Vec<u64>` under `KERNEL_HEAP.lock()` while holding
        // `task.vm.lock()`.
        let mut stack_res_keys = [0u64; 64];
        let mut stack_res_len = 0usize;
        let mut overflow_res_keys: Option<Vec<u64>> = None;
        for (&k, _) in self.resident.range(vaddr..end_va) {
            if let Some(ref mut v) = overflow_res_keys {
                v.push(k);
            } else if stack_res_len < stack_res_keys.len() {
                stack_res_keys[stack_res_len] = k;
                stack_res_len += 1;
            } else {
                let mut v = Vec::with_capacity(128);
                v.extend_from_slice(&stack_res_keys);
                v.push(k);
                overflow_res_keys = Some(v);
            }
        }
        let res_slice: &[u64] = match overflow_res_keys {
            Some(ref v) => v.as_slice(),
            None => &stack_res_keys[..stack_res_len],
        };

        let defer_eligible = pmap_span.is_some()
            && borrowed_cleared == 0
            && self.uses_hardware_pmap();
        let mut freed_frames = Vec::new();
        let mut has_non_exclusive_hw = false;
        if defer_eligible {
            for &page_va in res_slice {
                match self.resident.remove(&page_va) {
                    Some(ResidentPage::ExclusiveHw(frame)) => {
                        self.deferred_tlb_frames.push(frame);
                    }
                    Some(ResidentPage::SharedHw { .. } | ResidentPage::ExternalPhys { .. }) => {
                        has_non_exclusive_hw = true;
                    }
                    _ => {}
                }
            }
        } else {
            if !res_slice.is_empty() {
                freed_frames.reserve(res_slice.len());
            }
            for &page_va in res_slice {
                match self.resident.remove(&page_va) {
                    Some(ResidentPage::ExclusiveHw(frame)) => freed_frames.push(frame),
                    Some(ResidentPage::SharedHw { .. } | ResidentPage::ExternalPhys { .. }) => {
                        has_non_exclusive_hw = true;
                    }
                    _ => {}
                }
            }
        }
        if let Some((min_va, max_va)) = pmap_span {
            let page_count = (((max_va - min_va) / (PAGE_SIZE as u64)) + 1) as usize;
            if borrowed_cleared > 0
                || has_non_exclusive_hw
                || !self.uses_hardware_pmap()
            {
                if self.deferred_tlb_unmaps > 0 || !self.deferred_tlb_frames.is_empty() {
                    self.deferred_tlb_min_va = self.deferred_tlb_min_va.min(min_va);
                    self.deferred_tlb_max_va = self.deferred_tlb_max_va.max(max_va);
                    self.deferred_tlb_frames.extend(freed_frames);
                    self.flush_deferred_tlb_shootdown();
                } else {
                    self.pmap_mode.shootdown_tlb_range(min_va, page_count);
                    dealloc_frames_batch(&mut freed_frames);
                }
            } else {
                // Quarantine private anonymous frames and defer remote TLB shootdowns so rapid
                // scratch `munmap` bursts pay local `invlpg` (~20ns) instead of cross-core IPIs,
                // while keeping the physical frames quarantined until shootdown completes.
                self.pmap_mode.flush_local_tlb_range(min_va, page_count);
                self.deferred_tlb_min_va = self.deferred_tlb_min_va.min(min_va);
                self.deferred_tlb_max_va = self.deferred_tlb_max_va.max(max_va);
                self.deferred_tlb_frames.extend(freed_frames);
                self.deferred_tlb_unmaps = self.deferred_tlb_unmaps.saturating_add(1);
                if self.deferred_tlb_unmaps >= 64 || self.deferred_tlb_frames.len() >= 512 {
                    self.flush_deferred_tlb_shootdown();
                }
            }
        } else {
            dealloc_frames_batch(&mut freed_frames);
        }
        Ok(())
    }

    pub fn unmap_region(&mut self, vaddr: u64) -> Result<(), KernReturn> {
        let page_va = vaddr & !0xFFFu64;
        let Some(vma) = self.find_vma_containing(page_va) else {
            return Err(KernReturn::InvalidAddress);
        };
        let (start, sz) = (vma.start_vaddr, vma.size_bytes);
        self.unmap_range(start, sz)
    }

    /// Reclaims resident private physical frames (or simulated private pages) inside
    /// `VmaSource::AnonymousZero` VMAs within `[vaddr .. vaddr + align_up(size_bytes, 4096))`,
    /// preserving the VMA descriptors so future accesses transparently demand-zero fault.
    ///
    /// **SMP safety**: All physical frames are deferred until AFTER the batched cross-CPU TLB
    /// shootdown completes, preventing sibling threads on other vCPUs from touching a recycled
    /// frame through a stale TLB entry.
    pub fn reclaim_anonymous_range(&mut self, vaddr: u64, size_bytes: usize) -> usize {
        if (vaddr & 0xFFF) != 0 || size_bytes == 0 {
            return 0;
        }
        let aligned_size = align_up_page(size_bytes);
        let Some(end_va) = vaddr.checked_add(aligned_size as u64) else {
            return 0;
        };
        if end_va > USER_CANONICAL_LIMIT {
            return 0;
        }

        let mut cand_pages = Vec::new();
        for (&page_va, page) in self.resident.range(vaddr..end_va) {
            if !matches!(
                page,
                ResidentPage::ExclusiveHw(_) | ResidentPage::SimulatedPrivate(_)
            ) {
                continue;
            }
            if let Some(vma) = self.find_vma_containing(page_va) {
                if matches!(vma.source, VmaSource::AnonymousZero) {
                    cand_pages.push(page_va);
                }
            }
        }
        if cand_pages.is_empty() {
            return 0;
        }

        let mut reclaimed = 0usize;
        let mut freed_frames = Vec::new();
        let mut min_hw_va = u64::MAX;
        let mut max_hw_va = 0u64;
        for page_va in cand_pages {
            match self.resident.remove(&page_va) {
                Some(ResidentPage::ExclusiveHw(frame)) => {
                    let _ = self.pmap_mode.unmap_4k_no_shootdown(page_va);
                    freed_frames.push(frame);
                    if page_va < min_hw_va {
                        min_hw_va = page_va;
                    }
                    if page_va > max_hw_va {
                        max_hw_va = page_va;
                    }
                    reclaimed += 1;
                }
                Some(ResidentPage::SimulatedPrivate(_)) => {
                    reclaimed += 1;
                }
                Some(other) => {
                    self.resident.insert(page_va, other);
                }
                None => {}
            }
        }
        if min_hw_va <= max_hw_va {
            if self.deferred_tlb_unmaps > 0 {
                self.deferred_tlb_min_va = self.deferred_tlb_min_va.min(min_hw_va);
                self.deferred_tlb_max_va = self.deferred_tlb_max_va.max(max_hw_va);
                self.deferred_tlb_frames.extend(freed_frames);
                self.flush_deferred_tlb_shootdown();
            } else {
                let page_count = (((max_hw_va - min_hw_va) / (PAGE_SIZE as u64)) + 1) as usize;
                self.pmap_mode.shootdown_tlb_range(min_hw_va, page_count);
                dealloc_frames_batch(&mut freed_frames);
            }
        } else {
            dealloc_frames_batch(&mut freed_frames);
        }
        reclaimed
    }

    /// Returns `true` if `[vaddr .. vaddr + align_up(size_bytes, 4096))` overlaps any non-`AnonymousZero` VMA.
    pub fn has_non_anonymous_vma_in_range(&self, vaddr: u64, size_bytes: usize) -> bool {
        if (vaddr & 0xFFF) != 0 || size_bytes == 0 {
            return false;
        }
        let aligned_size = align_up_page(size_bytes);
        let Some(end_va) = vaddr.checked_add(aligned_size as u64) else {
            return false;
        };
        if let Some((_, vma)) = self.vmas.range(..=vaddr).next_back() {
            let vma_end = vma.start_vaddr.saturating_add(vma.size_bytes as u64);
            if vma_end > vaddr && !matches!(vma.source, VmaSource::AnonymousZero) {
                return true;
            }
        }
        for (_, vma) in self.vmas.range(vaddr..end_va) {
            if !matches!(vma.source, VmaSource::AnonymousZero) {
                return true;
            }
        }
        false
    }

    /// If `page_va` is the exact start of an `AnonymousZero` VMA, returns its aligned byte size.
    pub fn query_anonymous_vma_exact(&self, page_va: u64) -> Option<u64> {
        let vma = self.vmas.get(&page_va)?;
        if matches!(vma.source, VmaSource::AnonymousZero) && vma.size_bytes > 0 {
            Some(vma.size_bytes as u64)
        } else {
            None
        }
    }

    pub fn map_fixed_range(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
        init_data: &[u8],
        prot: VmProt,
    ) -> Result<usize, KernReturn> {
        self.map_range_with_data_inner(vaddr, size_bytes, init_data, prot, false)
    }

    pub fn map_fixed_overwrite_range(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
        init_data: &[u8],
        prot: VmProt,
    ) -> Result<usize, KernReturn> {
        self.map_range_with_data_inner(vaddr, size_bytes, init_data, prot, true)
    }

    fn map_range_with_data_inner(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
        init_data: &[u8],
        prot: VmProt,
        allow_overwrite: bool,
    ) -> Result<usize, KernReturn> {
        if (vaddr & 0xFFF) != 0 || size_bytes == 0 || init_data.len() > size_bytes {
            return Err(KernReturn::InvalidArgument);
        }
        let perms = prot.to_page_perms()?;
        let aligned_size = align_up_page(size_bytes);
        let pages = aligned_size / PAGE_SIZE;

        if allow_overwrite {
            if vaddr == 0
                || vaddr
                    .checked_add(aligned_size as u64)
                    .map_or(true, |e| e > USER_CANONICAL_LIMIT)
            {
                return Err(KernReturn::InvalidAddress);
            }
        } else {
            self.check_no_overlap(vaddr, aligned_size)?;
        }
        self.flush_deferred_tlb_if_overlaps(vaddr, aligned_size);

        let is_hw = self.uses_hardware_pmap();
        let mut pre_frames = Vec::new();
        if is_hw {
            pre_frames.reserve(pages);
            for i in 0..pages {
                let src_start = i * PAGE_SIZE;
                let slice = if src_start < init_data.len() {
                    let take = (init_data.len() - src_start).min(PAGE_SIZE);
                    &init_data[src_start..src_start + take]
                } else {
                    &[]
                };
                match cache::alloc_populated_phys_frame(slice) {
                    Ok(f) => pre_frames.push(f),
                    Err(e) => {
                        for prev in pre_frames {
                            dealloc_frame(prev);
                        }
                        return Err(e);
                    }
                }
            }
        }
        if allow_overwrite {
            if let Err(e) = self.unmap_range(vaddr, aligned_size) {
                for prev in pre_frames {
                    dealloc_frame(prev);
                }
                return Err(e);
            }
        }
        let mut frame_iter = pre_frames.into_iter();
        for i in 0..pages {
            let page_va = vaddr + (i as u64) * (PAGE_SIZE as u64);
            let src_start = i * PAGE_SIZE;
            if is_hw {
                let frame = frame_iter.next().unwrap();
                let pa = frame.phys_addr();
                if !prot.is_none() && self.pmap_mode.map_4k(page_va, pa, perms).is_err() {
                    dealloc_frame(frame);
                    for rem in frame_iter {
                        dealloc_frame(rem);
                    }
                    self.rollback_partial_hw_pages(vaddr, i);
                    return Err(KernReturn::ResourceShortage);
                }
                self.resident.insert(page_va, ResidentPage::ExclusiveHw(frame));
            } else {
                let mut page_buf = [0u8; PAGE_SIZE];
                if src_start < init_data.len() {
                    let take = (init_data.len() - src_start).min(PAGE_SIZE);
                    page_buf[..take].copy_from_slice(&init_data[src_start..src_start + take]);
                }
                self.resident
                    .insert(page_va, ResidentPage::SimulatedPrivate(Box::new(page_buf)));
            }
        }

        let source = if !is_hw && !prot.writable {
            let mut full = vec![0u8; aligned_size];
            full[..init_data.len()].copy_from_slice(init_data);
            VmaSource::StaticBuffer {
                data: Arc::new(full),
                data_offset: 0,
            }
        } else {
            VmaSource::AnonymousZero
        };

        self.vmas.insert(
            vaddr,
            VmaArea {
                start_vaddr: vaddr,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot,
                is_jit: false,
                user_tag: 0,
                source,
            },
        );
        Ok(aligned_size)
    }

    pub fn map_anonymous_or_file(
        &mut self,
        hint_vaddr: u64,
        size_bytes: usize,
        init_data: &[u8],
        prot: VmProt,
    ) -> Result<u64, KernReturn> {
        if size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        if hint_vaddr == 0 {
            let target_va = self.reserve_va_range(size_bytes)?;
            self.map_range_with_data_inner(target_va, size_bytes, init_data, prot, false)?;
            Ok(target_va)
        } else {
            if (hint_vaddr & 0xFFF) != 0 {
                return Err(KernReturn::InvalidArgument);
            }
            self.map_range_with_data_inner(hint_vaddr, size_bytes, init_data, prot, true)?;
            Ok(hint_vaddr)
        }
    }

    pub fn map_mach_vm_anonymous_lazy(
        &mut self,
        addr_hint: u64,
        anywhere: bool,
        fixed_overwrite: bool,
        size_bytes: usize,
        align_mask: u64,
        prot: VmProt,
    ) -> Result<u64, KernReturn> {
        self.map_mach_vm_anonymous_lazy_tagged(
            addr_hint,
            anywhere,
            fixed_overwrite,
            size_bytes,
            align_mask,
            prot,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn map_mach_vm_anonymous_lazy_tagged(
        &mut self,
        addr_hint: u64,
        anywhere: bool,
        fixed_overwrite: bool,
        size_bytes: usize,
        align_mask: u64,
        prot: VmProt,
        user_tag: u8,
    ) -> Result<u64, KernReturn> {
        if size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let _ = prot.to_page_perms()?;
        let aligned_size = align_up_page(size_bytes);
        let eff_mask = Self::normalize_align_mask(align_mask);
        let target_va = if !anywhere {
            let page_va = addr_hint & !0xFFFu64;
            if page_va == 0 {
                return Err(KernReturn::InvalidAddress);
            }
            let end = page_va
                .checked_add(aligned_size as u64)
                .ok_or(KernReturn::InvalidAddress)?;
            if end > USER_CANONICAL_LIMIT {
                return Err(KernReturn::InvalidAddress);
            }
            if fixed_overwrite {
                self.unmap_range(page_va, aligned_size)?;
            } else {
                self.check_no_overlap(page_va, aligned_size)?;
            }
            page_va
        } else if addr_hint != 0
            && (addr_hint & eff_mask) == 0
            && self.check_no_overlap(addr_hint, aligned_size).is_ok()
        {
            addr_hint
        } else {
            self.reserve_va_range_aligned(aligned_size, eff_mask)?
        };
        self.flush_deferred_tlb_if_overlaps(target_va, aligned_size);

        self.vmas.insert(
            target_va,
            VmaArea {
                start_vaddr: target_va,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot,
                is_jit: false,
                user_tag,
                source: VmaSource::AnonymousZero,
            },
        );
        Ok(target_va)
    }

    fn map_mmap_anonymous_lazy_inner(
        &mut self,
        addr_hint: u64,
        fixed_overwrite: bool,
        size_bytes: usize,
        prot: VmProt,
        is_jit: bool,
    ) -> Result<u64, KernReturn> {
        if size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let _ = prot.to_page_perms_allow_jit(is_jit)?;
        let aligned_size = align_up_page(size_bytes);
        let target_va = self.resolve_mmap_target_va(addr_hint, fixed_overwrite, aligned_size)?;
        self.vmas.insert(
            target_va,
            VmaArea {
                start_vaddr: target_va,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot,
                is_jit,
                user_tag: 0,
                source: VmaSource::AnonymousZero,
            },
        );
        Ok(target_va)
    }

    pub fn map_mmap_anonymous_lazy(
        &mut self,
        addr_hint: u64,
        fixed_overwrite: bool,
        size_bytes: usize,
        prot: VmProt,
    ) -> Result<u64, KernReturn> {
        self.map_mmap_anonymous_lazy_inner(addr_hint, fixed_overwrite, size_bytes, prot, false)
    }

    pub fn map_mmap_anonymous_jit_lazy(
        &mut self,
        addr_hint: u64,
        fixed_overwrite: bool,
        size_bytes: usize,
        prot: VmProt,
    ) -> Result<u64, KernReturn> {
        self.map_mmap_anonymous_lazy_inner(addr_hint, fixed_overwrite, size_bytes, prot, true)
    }

    /// Maps an anonymous lazy region strictly below 4 GiB (`MAP_32BIT = 0x8000`).
    pub fn map_mmap_anonymous_lazy_32bit(
        &mut self,
        addr_hint: u64,
        fixed_overwrite: bool,
        size_bytes: usize,
        prot: VmProt,
    ) -> Result<u64, KernReturn> {
        if size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let _ = prot.to_page_perms()?;
        let aligned_size = align_up_page(size_bytes);
        let target_va = if fixed_overwrite {
            let end = addr_hint
                .checked_add(aligned_size as u64)
                .ok_or(KernReturn::InvalidAddress)?;
            if addr_hint == 0 || (addr_hint & 0xFFF) != 0 || end > USER_TASK_VM_32BIT_LIMIT {
                return Err(KernReturn::InvalidArgument);
            }
            self.unmap_range(addr_hint, aligned_size)?;
            addr_hint
        } else {
            self.reserve_va_range_32bit(aligned_size)?
        };
        self.flush_deferred_tlb_if_overlaps(target_va, aligned_size);
        self.vmas.insert(
            target_va,
            VmaArea {
                start_vaddr: target_va,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot,
                is_jit: false,
                user_tag: 0,
                source: VmaSource::AnonymousZero,
            },
        );
        Ok(target_va)
    }

}
