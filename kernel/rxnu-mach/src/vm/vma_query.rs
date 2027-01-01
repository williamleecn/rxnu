#![forbid(unsafe_code)]

//! `TaskVmSpace` VMA Interval Queries, Mirrored Physical Runs, Alignment Reservations, & VMA Splitting.

use super::*;

impl TaskVmSpace {
    fn install_mirrored_run(
        &mut self,
        run_start_va: u64,
        run_pas: Vec<u64>,
        run_perms: PagePerms,
    ) -> Result<(), KernReturn> {
        let is_hw = self.uses_hardware_pmap();
        self.pmap_mode
            .map_4k_slice(run_start_va, &run_pas, run_perms)
            .map_err(|_| KernReturn::ResourceShortage)?;
        let mut sim_pages = if is_hw {
            Vec::new()
        } else {
            Vec::with_capacity(run_pas.len())
        };
        for (i, &pa) in run_pas.iter().enumerate() {
            let page_va = run_start_va + (i as u64) * (PAGE_SIZE as u64);
            if is_hw {
                self.resident.insert(
                    page_va,
                    ResidentPage::ExternalPhys {
                        phys_addr: pa,
                        writable: run_perms.writable,
                    },
                );
            } else {
                let sp = fault_io::lookup_or_create_sim_driver_page(pa);
                self.resident
                    .insert(page_va, ResidentPage::SimulatedSharedRw(Arc::clone(&sp)));
                sim_pages.push(sp);
            }
        }
        let run_bytes = run_pas.len() * PAGE_SIZE;
        let prot = VmProt {
            readable: true,
            writable: run_perms.writable,
            executable: run_perms.executable,
        };
        self.vmas.insert(
            run_start_va,
            VmaArea {
                start_vaddr: run_start_va,
                size_bytes: run_bytes,
                unaligned_len: run_bytes,
                prot,
                is_jit: false,
                user_tag: 0,
                source: VmaSource::DriverSharedPhys {
                    phys_addrs: Arc::new(run_pas),
                    base_index: 0,
                    writable: run_perms.writable,
                    mapped_in_pmap: is_hw,
                    keep_alive_frames: None,
                    sim_rw_pages: if is_hw { None } else { Some(Arc::new(sim_pages)) },
                },
            },
        );
        Ok(())
    }

    pub fn mirror_shared_phys_mappings(
        &mut self,
        pages: &[(u64, u64, PagePerms)],
    ) -> Result<(), KernReturn> {
        if matches!(self.pmap_mode, VmPmapMode::SharedKernelPmap) {
            return Ok(());
        }
        let mut cur_run: Option<(u64, PagePerms, Vec<u64>)> = None;
        for &(raw_va, raw_pa, perms) in pages {
            let va = raw_va & !0xFFFu64;
            let pa = raw_pa & !0xFFFu64;
            if self.find_vma_containing(va).is_some() {
                continue;
            }
            if let Some((start_va, run_perms, ref mut pas)) = cur_run {
                let run_end_va = start_va + (pas.len() as u64) * (PAGE_SIZE as u64);
                if va >= start_va && va < run_end_va {
                    continue;
                }
                if va == run_end_va && perms == run_perms {
                    pas.push(pa);
                    continue;
                }
                let (flush_va, flush_perms, flush_pas) = cur_run.take().unwrap();
                self.install_mirrored_run(flush_va, flush_pas, flush_perms)?;
                if self.find_vma_containing(va).is_some() {
                    continue;
                }
            }
            cur_run = Some((va, perms, vec![pa]));
        }
        if let Some((flush_va, flush_perms, flush_pas)) = cur_run {
            self.install_mirrored_run(flush_va, flush_pas, flush_perms)?;
        }
        Ok(())
    }

    pub fn mapped_step_at(&self, page_va: u64) -> Option<u64> {
        let aligned = page_va & !0xFFFu64;
        if let Some(vma) = self.find_vma_containing(aligned) {
            Some(vma.end_vaddr())
        } else if self.resident.contains_key(&aligned) {
            Some(aligned.saturating_add(0x1000))
        } else {
            None
        }
    }

    #[inline]
    pub(in crate::vm) fn find_vma_containing(&self, vaddr: u64) -> Option<&VmaArea> {
        let hint = self.last_vma_start.load(Ordering::Relaxed);
        if hint != 0 {
            if let Some(vma) = self.vmas.get(&hint) {
                if vaddr >= vma.start_vaddr && vaddr < vma.end_vaddr() {
                    return Some(vma);
                }
            }
        }
        let (&start, vma) = self.vmas.range(..=vaddr).next_back()?;
        if vaddr < vma.end_vaddr() {
            self.last_vma_start.store(start, Ordering::Relaxed);
            Some(vma)
        } else {
            None
        }
    }

    pub fn query_vm_region(&self, query_addr: u64) -> Option<(u64, u64, VmProt)> {
        if let Some(vma) = self.find_vma_containing(query_addr) {
            return Some((vma.start_vaddr, vma.size_bytes as u64, vma.prot));
        }
        let (_, next_vma) = self.vmas.range(query_addr..).next()?;
        Some((
            next_vma.start_vaddr,
            next_vma.size_bytes as u64,
            next_vma.prot,
        ))
    }

    /// Queries full VMA metadata (`user_tag`, `is_shared`, `file_offset`, and real `resident_pages`)
    /// for the region containing or immediately following `query_addr` (`MIG 4815` / `MIG 4816`).
    pub fn query_vm_region_info(&self, query_addr: u64) -> Option<VmRegionQueryInfo> {
        let vma = if let Some(v) = self.find_vma_containing(query_addr) {
            v
        } else {
            self.vmas.range(query_addr..).next()?.1
        };
        let (is_shared, file_offset) = match vma.source {
            VmaSource::DriverSharedPhys { base_index, .. } => {
                (true, (base_index as u64) * (PAGE_SIZE as u64))
            }
            VmaSource::LazyFile { file_offset, .. } => (false, file_offset),
            VmaSource::StaticBuffer { data_offset, .. } => (false, data_offset as u64),
            VmaSource::AnonymousZero => (false, 0),
        };
        let resident_pages = if vma.prot.is_none() {
            0
        } else {
            self.count_resident_pages_in_range(vma.start_vaddr, vma.size_bytes)
        };
        Some(VmRegionQueryInfo {
            start_vaddr: vma.start_vaddr,
            size_bytes: vma.size_bytes as u64,
            prot: vma.prot,
            user_tag: vma.user_tag,
            is_shared,
            file_offset,
            resident_pages,
        })
    }

    /// Sets `user_tag` (`VM_MAKE_TAG(tag)` -> `(flags >> 24) & 0xff`) on the VMA containing `vaddr`.
    pub fn set_vma_user_tag(&mut self, vaddr: u64, user_tag: u8) -> bool {
        let page_va = vaddr & !0xFFFu64;
        if let Some((_, vma)) = self.vmas.range_mut(..=page_va).next_back() {
            if page_va < vma.end_vaddr() {
                vma.user_tag = user_tag;
                return true;
            }
        }
        false
    }

    /// Returns `user_tag` of the VMA containing `vaddr`, if mapped.
    pub fn vma_user_tag(&self, vaddr: u64) -> Option<u8> {
        self.find_vma_containing(vaddr & !0xFFFu64).map(|v| v.user_tag)
    }

    /// Implements Darwin `mach_vm_behavior_set` (`VM_BEHAVIOR_*` validation & per-VMA tracking).
    pub fn mach_vm_behavior_set(
        &mut self,
        addr: u64,
        size: u64,
        new_behavior: i32,
    ) -> Result<(), KernReturn> {
        if !(VM_BEHAVIOR_DEFAULT..=VM_BEHAVIOR_LAST_VALID).contains(&new_behavior) {
            return Err(KernReturn::InvalidArgument);
        }
        if size == 0 {
            return Ok(());
        }
        let start = addr & !0xFFFu64;
        let end_raw = addr.checked_add(size).ok_or(KernReturn::InvalidAddress)?;
        if end_raw > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }
        let end = (end_raw.saturating_add(PAGE_SIZE as u64 - 1)) & !0xFFFu64;
        let mut cursor = start;
        let mut vma_starts: Vec<u64> = Vec::new();
        while cursor < end {
            let Some(vma) = self.find_vma_containing(cursor) else {
                return Err(KernReturn::InvalidAddress);
            };
            vma_starts.push(vma.start_vaddr);
            cursor = vma.end_vaddr();
        }
        for vma_start in vma_starts {
            if new_behavior == VM_BEHAVIOR_DEFAULT {
                self.vma_behaviors.remove(&vma_start);
            } else {
                self.vma_behaviors.insert(vma_start, new_behavior);
            }
        }
        Ok(())
    }

    /// Returns the tracked `VM_BEHAVIOR_*` advisory for the VMA containing `vaddr`.
    #[inline]
    pub fn vma_behavior_at(&self, vaddr: u64) -> i32 {
        let Some(vma) = self.find_vma_containing(vaddr & !0xFFFu64) else {
            return VM_BEHAVIOR_DEFAULT;
        };
        self.vma_behaviors
            .get(&vma.start_vaddr)
            .copied()
            .unwrap_or(VM_BEHAVIOR_DEFAULT)
    }

    #[inline]
    pub fn is_jit_vaddr(&self, vaddr: u64) -> bool {
        self.find_vma_containing(vaddr)
            .map(|v| v.is_jit)
            .unwrap_or(false)
    }

    #[inline]
    pub(in crate::vm) fn normalize_align_mask(align_mask: u64) -> u64 {
        if align_mask <= 0xFFF {
            0xFFFu64
        } else {
            (align_mask.saturating_add(1))
                .next_power_of_two()
                .saturating_sub(1)
                .max(0xFFF)
        }
    }

    pub fn reserve_va_range_aligned(
        &mut self,
        size_bytes: usize,
        align_mask: u64,
    ) -> Result<u64, KernReturn> {
        let aligned = align_up_page(size_bytes.max(PAGE_SIZE));
        let eff_mask = Self::normalize_align_mask(align_mask);
        let base_start = self.next_vaddr.max(USER_TASK_VM_ALLOC_BASE);
        let mut cand = base_start.checked_add(eff_mask).ok_or(KernReturn::NoSpace)? & !eff_mask;
        loop {
            let end = cand
                .checked_add(aligned as u64)
                .ok_or(KernReturn::NoSpace)?;
            if end > USER_CANONICAL_LIMIT {
                return Err(KernReturn::NoSpace);
            }
            if let Some((_, vma)) = self.vmas.range(..end).next_back() {
                if vma.end_vaddr() > cand {
                    cand = vma
                        .end_vaddr()
                        .saturating_add(PAGE_SIZE as u64)
                        .checked_add(eff_mask)
                        .ok_or(KernReturn::NoSpace)?
                        & !eff_mask;
                    continue;
                }
            }
            if eff_mask <= 0x1F_FFFF {
                self.next_vaddr = end.saturating_add(PAGE_SIZE as u64);
            }
            return Ok(cand);
        }
    }

    #[inline]
    pub(in crate::vm) fn reserve_va_range(&mut self, size_bytes: usize) -> Result<u64, KernReturn> {
        self.reserve_va_range_aligned(size_bytes, 0xFFF)
    }

    pub(in crate::vm) fn resolve_mmap_target_va(
        &mut self,
        addr_hint: u64,
        fixed_overwrite: bool,
        aligned_size: usize,
    ) -> Result<u64, KernReturn> {
        let va = if fixed_overwrite {
            if addr_hint == 0 || (addr_hint & 0xFFF) != 0 {
                return Err(KernReturn::InvalidArgument);
            }
            let end = addr_hint
                .checked_add(aligned_size as u64)
                .ok_or(KernReturn::InvalidAddress)?;
            if end > USER_CANONICAL_LIMIT {
                return Err(KernReturn::InvalidAddress);
            }
            self.unmap_range(addr_hint, aligned_size)?;
            addr_hint
        } else if addr_hint != 0
            && (addr_hint & 0xFFF) == 0
            && self.check_no_overlap(addr_hint, aligned_size).is_ok()
        {
            addr_hint
        } else {
            self.reserve_va_range(aligned_size)?
        };
        self.flush_deferred_tlb_if_overlaps(va, aligned_size);
        Ok(va)
    }

    pub(in crate::vm) fn check_no_overlap(&self, vaddr: u64, aligned_size: usize) -> Result<(), KernReturn> {
        if vaddr == 0 {
            return Err(KernReturn::InvalidAddress);
        }
        let end = vaddr
            .checked_add(aligned_size as u64)
            .ok_or(KernReturn::InvalidAddress)?;
        if end > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }
        if let Some((_, prev)) = self.vmas.range(..end).next_back() {
            if prev.end_vaddr() > vaddr {
                return Err(KernReturn::NoSpace);
            }
        }
        Ok(())
    }

    pub(in crate::vm) fn split_vma_at(&mut self, split_va: u64) {
        if (split_va & 0xFFF) != 0 {
            return;
        }
        let Some((&start_va, vma_ref)) = self.vmas.range(..split_va).next_back() else {
            return;
        };
        let end_va = vma_ref.end_vaddr();
        if split_va <= start_va || split_va >= end_va {
            return;
        }
        let orig = self.vmas.remove(&start_va).unwrap();
        let left_size = (split_va - start_va) as usize;
        let right_size = orig.size_bytes - left_size;
        let (left_src, right_src) = orig.source.split_at_byte_delta(left_size);

        self.vmas.insert(
            start_va,
            VmaArea {
                start_vaddr: start_va,
                size_bytes: left_size,
                unaligned_len: orig.unaligned_len.min(left_size),
                prot: orig.prot,
                is_jit: orig.is_jit,
                user_tag: orig.user_tag,
                source: left_src,
            },
        );
        self.vmas.insert(
            split_va,
            VmaArea {
                start_vaddr: split_va,
                size_bytes: right_size,
                unaligned_len: orig.unaligned_len.saturating_sub(left_size).max(right_size),
                prot: orig.prot,
                is_jit: orig.is_jit,
                user_tag: orig.user_tag,
                source: right_src,
            },
        );
        if let Some(&beh) = self.vma_behaviors.get(&start_va) {
            self.vma_behaviors.insert(split_va, beh);
        }
    }

    /// Non-faulting residency probe for `#78 mincore(2)`.
    /// Returns `Some(flags)` when the page belongs to a mapped VMA (`0` if lazy/unfaulted),
    /// or `None` if `page_va` is unmapped. Never demand-faults lazy pages.
    pub fn probe_page_residency(&self, page_va: u64) -> Option<u8> {
        let aligned = page_va & !0xFFFu64;
        let vma = self.find_vma_containing(aligned)?;
        let is_anon = matches!(vma.source, VmaSource::AnonymousZero);
        if let Some(page) = self.resident.get(&aligned) {
            let mut flags = VM_MINCORE_INCORE | VM_MINCORE_REFERENCED;
            if is_anon { flags |= VM_MINCORE_ANONYMOUS; }
            if vma.prot.writable && matches!(page, ResidentPage::ExclusiveHw(_) | ResidentPage::SimulatedPrivate(_) | ResidentPage::SimulatedSharedRw(_)) {
                flags |= VM_MINCORE_MODIFIED;
            }
            return Some(flags);
        }
        if self.pmap_mode.translate_borrowed_ro_4k(aligned).is_some() {
            return Some(VM_MINCORE_INCORE | VM_MINCORE_REFERENCED);
        }
        Some(0)
    }

    /// Non-faulting zero-fill for `#75 madvise(MADV_ZERO)`.
    pub fn zero_resident_page_if_present(&mut self, page_va: u64) -> bool {
        let aligned = page_va & !0xFFFu64;
        if !self.find_vma_containing(aligned).is_some_and(|v| v.prot.writable) { return false; }
        match self.resident.get_mut(&aligned) {
            Some(ResidentPage::SimulatedPrivate(buf)) => { buf.fill(0); true }
            Some(ResidentPage::SimulatedSharedRw(arc)) => { arc.write().fill(0); true }
            Some(ResidentPage::ExclusiveHw(_)) => self.write_user_bytes(aligned, &[0u8; PAGE_SIZE]).is_ok(),
            _ => false,
        }
    }

    /// Reserves a page-aligned VA range strictly below 4 GiB for `MAP_32BIT` (`0x8000`).
    pub fn reserve_va_range_32bit(&mut self, size_bytes: usize) -> Result<u64, KernReturn> {
        let aligned = align_up_page(size_bytes.max(PAGE_SIZE));
        let mut cand = USER_TASK_VM_32BIT_BASE;
        loop {
            let end = cand.checked_add(aligned as u64).ok_or(KernReturn::NoSpace)?;
            if end > USER_TASK_VM_32BIT_LIMIT { return Err(KernReturn::NoSpace); }
            if let Some((_, vma)) = self.vmas.range(..end).next_back() {
                if vma.end_vaddr() > cand {
                    cand = vma.end_vaddr().saturating_add(PAGE_SIZE as u64).checked_add(0xFFF).ok_or(KernReturn::NoSpace)? & !0xFFFu64;
                    continue;
                }
            }
            return Ok(cand);
        }
    }
}
