#![forbid(unsafe_code)]

//! `TaskVmSpace` Sub-Range `munmap` (`unmap_range`, `unmap_region`), Fixed/Overwrite
//! Mapping, Lazy Anonymous/JIT/File `mmap` Installers, and Shared SHM/Pages Mappers.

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

        let vma_keys: Vec<u64> = self.vmas.range(vaddr..end_va).map(|(&k, _)| k).collect();
        for k in vma_keys {
            self.vmas.remove(&k);
        }

        let (borrowed_cleared, pmap_span) = self
            .pmap_mode
            .unmap_range_4k_no_shootdown(vaddr, aligned_size / PAGE_SIZE);
        self.borrowed_ro_pages = self.borrowed_ro_pages.saturating_sub(borrowed_cleared);

        let res_keys: Vec<u64> = self.resident.range(vaddr..end_va).map(|(&k, _)| k).collect();
        for page_va in res_keys {
            if let Some(ResidentPage::ExclusiveHw(frame)) = self.resident.remove(&page_va) {
                dealloc_frame(frame);
            }
        }
        if let Some((min_va, max_va)) = pmap_span {
            let page_count = (((max_va - min_va) / (PAGE_SIZE as u64)) + 1) as usize;
            self.pmap_mode.shootdown_tlb_range(min_va, page_count);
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
            self.unmap_range(vaddr, aligned_size)?;
        } else {
            self.check_no_overlap(vaddr, aligned_size)?;
        }

        let is_hw = self.uses_hardware_pmap();
        for i in 0..pages {
            let page_va = vaddr + (i as u64) * (PAGE_SIZE as u64);
            let src_start = i * PAGE_SIZE;
            if is_hw {
                let slice = if src_start < init_data.len() {
                    let take = (init_data.len() - src_start).min(PAGE_SIZE);
                    &init_data[src_start..src_start + take]
                } else {
                    &[]
                };
                let frame = cache::alloc_populated_phys_frame(slice)?;
                let pa = frame.phys_addr();
                if !prot.is_none() && self.pmap_mode.map_4k(page_va, pa, perms).is_err() {
                    dealloc_frame(frame);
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

    /// Maps a file-backed VMA lazily (`0` newly allocated physical frames up front!), eagerly
    /// installing up to `MAX_EAGER_PREFAULT_CACHED_PAGES` (`64` pages = `256 KiB`) already-cached
    /// immutable frames via `map_4k_borrowed_ro_slice` (`0` `self.resident` `BTreeMap` entries!).
    #[allow(clippy::too_many_arguments)]
    pub fn map_mmap_file_lazy(
        &mut self,
        addr_hint: u64,
        fixed_overwrite: bool,
        size_bytes: usize,
        prot: VmProt,
        source: Arc<dyn FilePageSource>,
        file_offset: u64,
        valid_bytes: u64,
    ) -> Result<u64, KernReturn> {
        if size_bytes == 0 || (file_offset & 0xFFF) != 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let _ = prot.to_page_perms()?;
        let aligned_size = align_up_page(size_bytes);
        let target_va = self.resolve_mmap_target_va(addr_hint, fixed_overwrite, aligned_size)?;

        let cid = source.cache_id();
        let avail_in_file = source.file_len().saturating_sub(file_offset);
        let clamped_valid = valid_bytes.min(avail_in_file).min(aligned_size as u64);

        self.vmas.insert(
            target_va,
            VmaArea {
                start_vaddr: target_va,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot,
                is_jit: false,
                user_tag: 0,
                source: VmaSource::LazyFile {
                    source,
                    file_offset,
                    valid_bytes: clamped_valid,
                },
            },
        );

        if self.eager_cached_prefault && !prot.is_none() && cid != 0 && clamped_valid > 0 {
            self.install_eager_mmap_cached_pages(target_va, prot, cid, file_offset, clamped_valid);
        }

        Ok(target_va)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn map_mmap_shared_shm(
        &mut self,
        addr_hint: u64,
        fixed_overwrite: bool,
        size_bytes: usize,
        prot: VmProt,
        file_offset: u64,
        phys_addrs: Arc<Vec<u64>>,
        keep_alive_frames: Option<Arc<Vec<Arc<SharedCowFrame>>>>,
        sim_rw_pages: Option<Arc<Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>>>,
    ) -> Result<u64, KernReturn> {
        let (perms, aligned_size, base_index, needed_pages) = self.validate_shared_slice_bounds(
            size_bytes,
            prot,
            file_offset,
            &phys_addrs,
            &sim_rw_pages,
        )?;
        let target_va = self.resolve_mmap_target_va(addr_hint, fixed_overwrite, aligned_size)?;
        self.install_shared_pages_vma(
            target_va,
            size_bytes,
            aligned_size,
            prot,
            perms,
            base_index,
            needed_pages,
            phys_addrs,
            keep_alive_frames,
            sim_rw_pages,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn map_shared_pages_aligned(
        &mut self,
        addr_hint: u64,
        anywhere: bool,
        align_mask: u64,
        size_bytes: usize,
        prot: VmProt,
        file_offset: u64,
        phys_addrs: Arc<Vec<u64>>,
        keep_alive_frames: Option<Arc<Vec<Arc<SharedCowFrame>>>>,
        sim_rw_pages: Option<Arc<Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>>>,
    ) -> Result<u64, KernReturn> {
        let (perms, aligned_size, base_index, needed_pages) = self.validate_shared_slice_bounds(
            size_bytes,
            prot,
            file_offset,
            &phys_addrs,
            &sim_rw_pages,
        )?;
        let eff_mask = Self::normalize_align_mask(align_mask);
        let target_va = if !anywhere {
            let page_va = addr_hint & !0xFFFu64;
            if page_va == 0 {
                return Err(KernReturn::InvalidAddress);
            }
            self.check_no_overlap(page_va, aligned_size)?;
            page_va
        } else if addr_hint != 0
            && (addr_hint & eff_mask) == 0
            && self.check_no_overlap(addr_hint, aligned_size).is_ok()
        {
            addr_hint
        } else {
            self.reserve_va_range_aligned(aligned_size, eff_mask)?
        };

        self.install_shared_pages_vma(
            target_va,
            size_bytes,
            aligned_size,
            prot,
            perms,
            base_index,
            needed_pages,
            phys_addrs,
            keep_alive_frames,
            sim_rw_pages,
        )
    }
}
