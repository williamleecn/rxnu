#![forbid(unsafe_code)]

//! `TaskVmSpace` Isolated-`CR3` `fork` CoW Cloner & Out-of-Line (`OOL`) Read-Only / Writable Mapping.

use super::*;

impl TaskVmSpace {
    /// Clones this `TaskVmSpace` into a brand-new isolated `CR3` (`UserPmap`) in `O(resident.len())`
    /// (`PTE_BORROWED_RO` immutable file pages re-fault in `32`-page clusters on demand in the child!).
    pub fn fork_cow_isolated_cr3(&mut self) -> Result<Self, KernReturn> {
        if !self.uses_hardware_pmap() {
            return Err(KernReturn::NotSupported);
        }
        self.flush_deferred_tlb_shootdown();
        let mut child = Self::new_isolated_cr3()?;
        child.next_vaddr = self.next_vaddr;
        child.vmas = self.vmas.clone();

        let mut min_shootdown_va: Option<u64> = None;
        let mut max_shootdown_va: u64 = 0;
        let mut child_run: Option<(u64, PagePerms, Vec<u64>)> = None;
        let page_vas: Vec<u64> = self.resident.keys().copied().collect();

        let flush_child_run =
            |c: &Self, run: &mut Option<(u64, PagePerms, Vec<u64>)>| -> Result<(), KernReturn> {
                if let Some((r_va, r_perms, r_pas)) = run.take() {
                    c.pmap_mode
                        .map_4k_slice(r_va, &r_pas, r_perms)
                        .map_err(|_| KernReturn::ResourceShortage)?;
                }
                Ok(())
            };

        for page_va in page_vas {
            let Some((vma_prot, vma_jit)) =
                self.find_vma_containing(page_va).map(|v| (v.prot, v.is_jit))
            else {
                continue;
            };
            let entry = self.resident.remove(&page_va).unwrap();
            let mut child_map_req: Option<(u64, PagePerms, bool)> = None;
            match entry {
                ResidentPage::ExclusiveHw(frame) => {
                    let sh = SharedCowFrame::from_owned_frame(frame);
                    let cow_w = vma_prot.writable;
                    let ro_perms = vma_prot.to_readonly_cow_perms();
                    if !vma_prot.is_none() {
                        match self.pmap_mode.set_perms_4k_no_shootdown(page_va, ro_perms) {
                            Ok(()) => {
                                min_shootdown_va =
                                    Some(min_shootdown_va.map_or(page_va, |m| m.min(page_va)));
                                max_shootdown_va = max_shootdown_va.max(page_va);
                            }
                            Err(HalError::NotMapped) => {
                                self.pmap_mode
                                    .map_4k(page_va, sh.phys_addr(), ro_perms)
                                    .map_err(|_| KernReturn::ResourceShortage)?;
                            }
                            Err(_) => return Err(KernReturn::ResourceShortage),
                        }
                        child_map_req = Some((sh.phys_addr(), ro_perms, false));
                    }
                    self.resident.insert(
                        page_va,
                        ResidentPage::SharedHw { frame: Arc::clone(&sh), cow_writable: cow_w },
                    );
                    child.resident.insert(
                        page_va,
                        ResidentPage::SharedHw { frame: sh, cow_writable: cow_w },
                    );
                }
                ResidentPage::SharedHw { frame, cow_writable } => {
                    if !vma_prot.is_none() {
                        child_map_req =
                            Some((frame.phys_addr(), vma_prot.to_readonly_cow_perms(), false));
                    }
                    child.resident.insert(
                        page_va,
                        ResidentPage::SharedHw { frame: Arc::clone(&frame), cow_writable },
                    );
                    self.resident
                        .insert(page_va, ResidentPage::SharedHw { frame, cow_writable });
                }
                ResidentPage::ExternalPhys { phys_addr, writable } => {
                    if !vma_prot.is_none() {
                        let perms = vma_prot.to_page_perms_allow_jit(vma_jit)?;
                        child_map_req =
                            Some((phys_addr, perms, vma_jit && perms.writable && perms.executable));
                    }
                    child
                        .resident
                        .insert(page_va, ResidentPage::ExternalPhys { phys_addr, writable });
                    self.resident
                        .insert(page_va, ResidentPage::ExternalPhys { phys_addr, writable });
                }
                other => {
                    self.resident.insert(page_va, other);
                }
            }

            if let Some((pa, perms, jit_wx)) = child_map_req {
                if jit_wx {
                    flush_child_run(&child, &mut child_run)?;
                    child
                        .pmap_mode
                        .map_4k_user_jit(page_va, pa, perms)
                        .map_err(|_| KernReturn::ResourceShortage)?;
                } else if let Some((r_va, r_perms, ref mut r_pas)) = child_run {
                    if page_va == r_va + (r_pas.len() as u64) * (PAGE_SIZE as u64)
                        && perms == r_perms
                    {
                        r_pas.push(pa);
                    } else {
                        flush_child_run(&child, &mut child_run)?;
                        child_run = Some((page_va, perms, vec![pa]));
                    }
                } else {
                    child_run = Some((page_va, perms, vec![pa]));
                }
            }
        }
        flush_child_run(&child, &mut child_run)?;
        if let Some(min_va) = min_shootdown_va {
            let page_count = (((max_shootdown_va - min_va) / (PAGE_SIZE as u64)) + 1) as usize;
            self.pmap_mode.shootdown_tlb_range(min_va, page_count);
        }
        Ok(child)
    }

    pub fn map_ool_readonly(&mut self, data: Arc<Vec<u8>>) -> Result<u64, KernReturn> {
        if data.is_empty() {
            return Err(KernReturn::InvalidArgument);
        }
        let size = data.len();
        let aligned_size = align_up_page(size);
        let vaddr = self.reserve_va_range(aligned_size)?;
        let pages = aligned_size / PAGE_SIZE;

        if self.uses_hardware_pmap() {
            for i in 0..pages {
                let Ok(frame) = cache::alloc_frame_with_reclaim() else {
                    self.rollback_partial_hw_pages(vaddr, i);
                    return Err(KernReturn::ResourceShortage);
                };
                let pa = frame.phys_addr();
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                if self.pmap_mode.map_4k(va, pa, PagePerms::USER_RO).is_err() {
                    dealloc_frame(frame);
                    self.rollback_partial_hw_pages(vaddr, i);
                    return Err(KernReturn::ResourceShortage);
                }
                let chunk_start = i * PAGE_SIZE;
                let slice = &data[chunk_start..(chunk_start + PAGE_SIZE).min(size)];
                if rxnu_hal::mm::copy_to_phys(pa, slice).is_err()
                    && self.pmap_mode.copy_to_mapped_vaddr(va, slice).is_err()
                {
                    let _ = self.pmap_mode.unmap_range_4k_no_shootdown(va, 1);
                    dealloc_frame(frame);
                    self.rollback_partial_hw_pages(vaddr, i);
                    return Err(KernReturn::Failure);
                }
                self.resident.insert(va, ResidentPage::ExclusiveHw(frame));
            }
        } else {
            for i in 0..pages {
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                let mut page_buf = [0u8; PAGE_SIZE];
                let chunk_start = i * PAGE_SIZE;
                if chunk_start < size {
                    let take = (size - chunk_start).min(PAGE_SIZE);
                    page_buf[..take].copy_from_slice(&data[chunk_start..chunk_start + take]);
                }
                self.resident
                    .insert(va, ResidentPage::SimulatedPrivate(Box::new(page_buf)));
            }
        }

        self.vmas.insert(
            vaddr,
            VmaArea {
                start_vaddr: vaddr,
                size_bytes: aligned_size,
                unaligned_len: size,
                prot: VmProt::RO,
                is_jit: false,
                user_tag: 0,
                source: VmaSource::StaticBuffer { data, data_offset: 0 },
            },
        );
        Ok(vaddr)
    }

    /// Maps a private writable (`VM_PROT_READ | VM_PROT_WRITE`) copy of `data` into the task's
    /// user address space for MIG out-of-line reply arrays (matching XNU `vm_map_copyout`),
    /// allowing callers such as `lsmp` and `Activity Monitor` to sort/mutate returned arrays
    /// in-place before `vm_deallocate`.
    pub fn map_ool_copy_rw(&mut self, data: Arc<Vec<u8>>) -> Result<u64, KernReturn> {
        if data.is_empty() {
            return Err(KernReturn::InvalidArgument);
        }
        let size = data.len();
        let aligned_size = align_up_page(size);
        let vaddr = self.reserve_va_range(aligned_size)?;
        let pages = aligned_size / PAGE_SIZE;

        if self.uses_hardware_pmap() {
            for i in 0..pages {
                let Ok(frame) = cache::alloc_frame_with_reclaim() else {
                    self.rollback_partial_hw_pages(vaddr, i);
                    return Err(KernReturn::ResourceShortage);
                };
                let pa = frame.phys_addr();
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                if self.pmap_mode.map_4k(va, pa, PagePerms::USER_RW).is_err() {
                    dealloc_frame(frame);
                    self.rollback_partial_hw_pages(vaddr, i);
                    return Err(KernReturn::ResourceShortage);
                }
                let mut page_buf = [0u8; PAGE_SIZE];
                let chunk_start = i * PAGE_SIZE;
                if chunk_start < size {
                    let take = (size - chunk_start).min(PAGE_SIZE);
                    page_buf[..take].copy_from_slice(&data[chunk_start..chunk_start + take]);
                }
                if rxnu_hal::mm::copy_to_phys(pa, &page_buf).is_err()
                    && self.pmap_mode.copy_to_mapped_vaddr(va, &page_buf).is_err()
                {
                    let _ = self.pmap_mode.unmap_range_4k_no_shootdown(va, 1);
                    dealloc_frame(frame);
                    self.rollback_partial_hw_pages(vaddr, i);
                    return Err(KernReturn::Failure);
                }
                self.resident.insert(va, ResidentPage::ExclusiveHw(frame));
            }
        } else {
            for i in 0..pages {
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                let mut page_buf = [0u8; PAGE_SIZE];
                let chunk_start = i * PAGE_SIZE;
                if chunk_start < size {
                    let take = (size - chunk_start).min(PAGE_SIZE);
                    page_buf[..take].copy_from_slice(&data[chunk_start..chunk_start + take]);
                }
                self.resident
                    .insert(va, ResidentPage::SimulatedPrivate(Box::new(page_buf)));
            }
        }

        self.vmas.insert(
            vaddr,
            VmaArea {
                start_vaddr: vaddr,
                size_bytes: aligned_size,
                unaligned_len: size,
                prot: VmProt::RW,
                is_jit: false,
                user_tag: 0,
                source: VmaSource::AnonymousZero,
            },
        );
        Ok(vaddr)
    }

    pub fn alloc_user_rw_buffer(&mut self, size_bytes: usize) -> Result<u64, KernReturn> {
        if size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let aligned_size = align_up_page(size_bytes);
        let vaddr = self.reserve_va_range(aligned_size)?;
        let pages = aligned_size / PAGE_SIZE;

        if self.uses_hardware_pmap() {
            for i in 0..pages {
                let Ok(frame) = cache::alloc_frame_with_reclaim() else {
                    self.rollback_partial_hw_pages(vaddr, i);
                    return Err(KernReturn::ResourceShortage);
                };
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                if self.pmap_mode.map_4k(va, frame.phys_addr(), PagePerms::USER_RW).is_err() {
                    dealloc_frame(frame);
                    self.rollback_partial_hw_pages(vaddr, i);
                    return Err(KernReturn::ResourceShortage);
                }
                self.resident.insert(va, ResidentPage::ExclusiveHw(frame));
            }
        } else {
            for i in 0..pages {
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                self.resident
                    .insert(va, ResidentPage::SimulatedPrivate(Box::new([0u8; PAGE_SIZE])));
            }
        }

        self.vmas.insert(
            vaddr,
            VmaArea {
                start_vaddr: vaddr,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot: VmProt::RW,
                is_jit: false,
                user_tag: 0,
                source: VmaSource::AnonymousZero,
            },
        );
        Ok(vaddr)
    }

    pub(crate) fn rollback_partial_hw_pages(&mut self, base: u64, count: usize) {
        for j in 0..count {
            let rva = base + (j as u64) * (PAGE_SIZE as u64);
            let _ = self.pmap_mode.unmap_range_4k_no_shootdown(rva, 1);
            if let Some(ResidentPage::ExclusiveHw(f)) = self.resident.remove(&rva) {
                dealloc_frame(f);
            }
        }
    }

    pub const MAX_OOL_INPUT_BYTES: usize = 16 * 1024 * 1024;

    pub fn acquire_ool_input(&mut self, vaddr: u64, size_bytes: usize) -> Result<Arc<Vec<u8>>, KernReturn> {
        if size_bytes > Self::MAX_OOL_INPUT_BYTES {
            return Err(KernReturn::ResourceShortage);
        }
        if let Some(vma) = self.find_vma_containing(vaddr) {
            let offset = (vaddr - vma.start_vaddr) as usize;
            if offset.saturating_add(size_bytes) <= vma.unaligned_len {
                if let VmaSource::StaticBuffer { ref data, data_offset } = vma.source {
                    if data_offset == 0 && offset == 0 && size_bytes == data.len() {
                        return Ok(Arc::clone(data));
                    }
                    let s = data_offset + offset;
                    if s + size_bytes <= data.len() {
                        return Ok(Arc::new(data[s..s + size_bytes].to_vec()));
                    }
                }
            }
        }
        Ok(Arc::new(self.read_user_bytes(vaddr, size_bytes)?))
    }
}
