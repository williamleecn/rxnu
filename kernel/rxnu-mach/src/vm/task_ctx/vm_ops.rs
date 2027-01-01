#![forbid(unsafe_code)]

//! `TaskVmSpace` Exclusive-`CR3` Teardown, `execve` Reset, `mprotect`, `fork` CoW & OOL Mapping.

use super::*;

#[path = "vm_cow_ool_p63.rs"]
mod vm_cow_ool_p63;

impl TaskVmSpace {
    /// Wraps an explicitly supplied isolated `UserPmap` handle (`IsolatedCr3`) into a `TaskVmSpace`.
    pub fn from_isolated_user_pmap(up: Arc<UserPmap>) -> Self {
        Self {
            next_vaddr: USER_TASK_VM_ALLOC_BASE,
            pmap_mode: VmPmapMode::IsolatedCr3(up),
            eager_cached_prefault: is_global_eager_mmap_cached_prefault_enabled(),
            vmas: BTreeMap::new(),
            resident: BTreeMap::new(),
            borrowed_ro_pages: 0,
            deferred_tlb_frames: Vec::new(),
            deferred_tlb_unmaps: 0,
            deferred_tlb_min_va: u64::MAX,
            deferred_tlb_max_va: 0,
            demand_faults_resolved: 0,
            cow_faults_resolved: 0,
            file_faults_resolved: 0,
            vma_behaviors: BTreeMap::new(),
            last_vma_start: core::sync::atomic::AtomicU64::new(0),
        }
    }

    fn reset_vm_space_inner(&mut self, is_final_drop: bool) {
        if is_final_drop
            && matches!(&self.pmap_mode, VmPmapMode::IsolatedCr3(up) if Arc::strong_count(up) == 1)
        {
            dealloc_frames_batch(&mut self.deferred_tlb_frames);
            self.deferred_tlb_unmaps = 0;
            self.deferred_tlb_min_va = u64::MAX;
            self.deferred_tlb_max_va = 0;
            let _ = core::mem::take(&mut self.resident);
            self.vmas.clear();
        self.vma_behaviors.clear();
        self.last_vma_start.store(0, core::sync::atomic::Ordering::Relaxed);
            self.borrowed_ro_pages = 0;
            FAST_EXCLUSIVE_CR3_DROPS.fetch_add(1, Ordering::Relaxed);
            return;
        }

        let mut min_va: Option<u64> = (self.deferred_tlb_unmaps > 0
            && self.deferred_tlb_min_va <= self.deferred_tlb_max_va)
            .then_some(self.deferred_tlb_min_va);
        let mut max_va: u64 = if min_va.is_some() { self.deferred_tlb_max_va } else { 0 };
        for vma in self.vmas.values() {
            let (_, span) = self
                .pmap_mode
                .unmap_range_4k_no_shootdown(vma.start_vaddr, vma.size_bytes / PAGE_SIZE);
            if let Some((lo, hi)) = span {
                min_va = Some(min_va.map_or(lo, |m| m.min(lo)));
                max_va = max_va.max(hi);
            }
        }
        self.vmas.clear();
        self.vma_behaviors.clear();
        self.last_vma_start.store(0, core::sync::atomic::Ordering::Relaxed);
        let _ = core::mem::take(&mut self.resident);
        self.borrowed_ro_pages = 0;
        if let Some(lo) = min_va {
            let page_count = (((max_va - lo) / (PAGE_SIZE as u64)) + 1) as usize;
            self.pmap_mode.shootdown_tlb_range(lo, page_count);
        }
        dealloc_frames_batch(&mut self.deferred_tlb_frames);
        self.deferred_tlb_unmaps = 0;
        self.deferred_tlb_min_va = u64::MAX;
        self.deferred_tlb_max_va = 0;
    }

    /// Clears all user-space VMAs and PTE mappings (including `PTE_BORROWED_RO`) in place for `execve` (`#59`).
    pub fn reset_for_execve(&mut self) {
        self.reset_vm_space_inner(false);
        self.next_vaddr = USER_TASK_VM_ALLOC_BASE;
        (self.demand_faults_resolved, self.cow_faults_resolved, self.file_faults_resolved) =
            (0, 0, 0);
    }

    fn update_hw_pte_perms_no_shootdown(
        &self,
        page_va: u64,
        phys_addr: u64,
        prot_is_none: bool,
        perms: PagePerms,
        allow_jit_rwx: bool,
    ) -> Result<bool, KernReturn> {
        if prot_is_none {
            Ok(self.pmap_mode.unmap_4k_no_shootdown(page_va).is_ok())
        } else if allow_jit_rwx && perms.writable && perms.executable {
            match self.pmap_mode.set_perms_4k_user_jit_no_shootdown(page_va, perms) {
                Ok(true) => Ok(true),
                Ok(false) => {
                    if self.pmap_mode.translate(page_va).is_none() {
                        self.pmap_mode
                            .map_4k_user_jit(page_va, phys_addr, perms)
                            .map_err(|_| KernReturn::ProtectionFailure)?;
                    }
                    Ok(false)
                }
                Err(_) => Err(KernReturn::ProtectionFailure),
            }
        } else {
            match self.pmap_mode.set_perms_4k_no_shootdown(page_va, perms) {
                Ok(()) => Ok(true),
                Err(HalError::NotMapped) => {
                    self.pmap_mode
                        .map_4k(page_va, phys_addr, perms)
                        .map_err(|_| KernReturn::ProtectionFailure)?;
                    Ok(false)
                }
                Err(_) => Err(KernReturn::ProtectionFailure),
            }
        }
    }

    fn mprotect_region_inner(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
        prot: VmProt,
        allow_jit_rwx: bool,
        promote_non_jit_rwx: bool,
    ) -> Result<(), KernReturn> {
        if (vaddr & 0xFFF) != 0 || size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let new_perms = prot.to_page_perms_allow_jit(allow_jit_rwx)?;
        let aligned_size = align_up_page(size_bytes);
        let end_va = vaddr.checked_add(aligned_size as u64).ok_or(KernReturn::InvalidAddress)?;
        if end_va > USER_CANONICAL_LIMIT || self.find_vma_containing(vaddr).is_none() {
            return Err(KernReturn::InvalidAddress);
        }
        self.flush_deferred_tlb_if_overlaps(vaddr, aligned_size);

        if allow_jit_rwx && prot.writable && prot.executable && !promote_non_jit_rwx {
            let mut cur = vaddr;
            while cur < end_va {
                let vma = self.find_vma_containing(cur).ok_or(KernReturn::InvalidAddress)?;
                if !vma.is_jit {
                    return Err(KernReturn::ProtectionFailure);
                }
                cur = vma.end_vaddr();
            }
        }

        self.split_vma_at(vaddr);
        self.split_vma_at(end_va);

        let vma_keys: Vec<u64> = self.vmas.range(vaddr..end_va).map(|(&k, _)| k).collect();
        if vma_keys.is_empty() {
            return Err(KernReturn::InvalidAddress);
        }
        for k in vma_keys {
            if let Some(vma) = self.vmas.get_mut(&k) {
                vma.prot = prot;
                if promote_non_jit_rwx && prot.writable && prot.executable {
                    vma.is_jit = true;
                }
            }
        }

        let (is_hw, is_none, ro_cow_perms) =
            (self.uses_hardware_pmap(), prot.is_none(), prot.to_readonly_cow_perms());
        let (borrowed_unmapped, borrowed_span) = self
            .pmap_mode
            .update_borrowed_ro_range_no_shootdown(
                vaddr,
                aligned_size / PAGE_SIZE,
                is_none,
                ro_cow_perms,
            )
            .map_err(|_| KernReturn::ProtectionFailure)?;
        self.borrowed_ro_pages = self.borrowed_ro_pages.saturating_sub(borrowed_unmapped);
        let mut min_mod_va: Option<u64> = borrowed_span.map(|(lo, _)| lo);
        let mut max_mod_va: u64 = borrowed_span.map_or(0, |(_, hi)| hi);

        let res_keys: Vec<u64> = self.resident.range(vaddr..end_va).map(|(&k, _)| k).collect();
        for page_va in res_keys {
            let modified = match self.resident.get_mut(&page_va) {
                Some(ResidentPage::SharedHw { frame, cow_writable }) => {
                    *cow_writable = prot.writable;
                    let pa = frame.phys_addr();
                    is_hw
                        && self.update_hw_pte_perms_no_shootdown(
                            page_va,
                            pa,
                            is_none,
                            ro_cow_perms,
                            false,
                        )?
                }
                Some(ResidentPage::SimulatedShared { cow_writable, .. }) => {
                    *cow_writable = prot.writable;
                    false
                }
                Some(ResidentPage::ExclusiveHw(frame)) => {
                    let pa = frame.phys_addr();
                    is_hw
                        && self.update_hw_pte_perms_no_shootdown(
                            page_va,
                            pa,
                            is_none,
                            new_perms,
                            allow_jit_rwx,
                        )?
                }
                Some(ResidentPage::ExternalPhys { phys_addr, writable }) => {
                    *writable = prot.writable;
                    let pa = *phys_addr;
                    is_hw
                        && self.update_hw_pte_perms_no_shootdown(
                            page_va,
                            pa,
                            is_none,
                            new_perms,
                            allow_jit_rwx,
                        )?
                }
                _ => false,
            };
            if modified {
                min_mod_va = Some(min_mod_va.map_or(page_va, |m| m.min(page_va)));
                max_mod_va = max_mod_va.max(page_va);
            }
        }
        if let Some(min_va) = min_mod_va {
            let page_count = (((max_mod_va - min_va) / (PAGE_SIZE as u64)) + 1) as usize;
            self.pmap_mode.shootdown_tlb_range(min_va, page_count);
        }
        Ok(())
    }

    pub fn mprotect_region(&mut self, vaddr: u64, size_bytes: usize, prot: VmProt) -> Result<(), KernReturn> {
        self.mprotect_region_inner(vaddr, size_bytes, prot, false, false)
    }

    pub fn mprotect_region_raw(&mut self, vaddr: u64, size_bytes: usize, raw_prot: i32) -> Result<(), KernReturn> {
        self.mprotect_region_raw_allow_rwx(vaddr, size_bytes, raw_prot, false)
    }

    pub fn mprotect_region_raw_allow_rwx(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
        raw_prot: i32,
        promote_non_jit_rwx: bool,
    ) -> Result<(), KernReturn> {
        let masked = raw_prot & 0x07;
        if (masked & 0x06) != 0x06 {
            self.mprotect_region(vaddr, size_bytes, VmProt::from_mach_prot(masked)?)
        } else {
            self.mprotect_region_inner(
                vaddr,
                size_bytes,
                VmProt::from_mach_prot_for_jit(masked, true)?,
                true,
                promote_non_jit_rwx,
            )
        }
    }

    #[inline]
    pub fn protect_range(&mut self, vaddr: u64, size_bytes: usize, prot: VmProt) -> Result<(), KernReturn> {
        self.mprotect_region(vaddr, size_bytes, prot)
    }
}

impl Drop for TaskVmSpace {
    fn drop(&mut self) {
        self.reset_vm_space_inner(true);
    }
}
