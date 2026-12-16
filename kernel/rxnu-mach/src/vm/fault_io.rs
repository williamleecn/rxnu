//! `TaskVmSpace` Demand-Paging `#PF` Resolver, Borrowed-RO CoW Split, Shared Slice Installer & Direct-Phys User Copy I/O.

use super::*;

static SIM_DRIVER_PHYS_PAGES: IrqSpinLock<BTreeMap<u64, Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>> =
    IrqSpinLock::new(BTreeMap::new());

pub(super) fn lookup_or_create_sim_driver_page(pa: u64) -> Arc<IrqSpinLock<[u8; PAGE_SIZE]>> {
    let mut g = SIM_DRIVER_PHYS_PAGES.lock();
    if let Some(existing) = g.get(&pa) {
        return Arc::clone(existing);
    }
    if g.len() >= 8192 {
        if let Some(&first_k) = g.keys().next() {
            g.remove(&first_k);
        }
    }
    let page = Arc::new(IrqSpinLock::new([0u8; PAGE_SIZE]));
    g.insert(pa, Arc::clone(&page));
    page
}

pub(super) fn copy_phys_page(src_pa: u64, dst_pa: u64) -> Result<(), KernReturn> {
    let mut orig = [0u8; PAGE_SIZE];
    if rxnu_hal::mm::copy_from_phys(src_pa, &mut orig).is_err() {
        KERNEL_PMAP
            .copy_from_mapped_vaddr(rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + src_pa, &mut orig)
            .map_err(|_| KernReturn::Failure)?;
    }
    if rxnu_hal::mm::copy_to_phys(dst_pa, &orig).is_err() {
        KERNEL_PMAP
            .copy_to_mapped_vaddr(rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + dst_pa, &orig)
            .map_err(|_| KernReturn::Failure)?;
    }
    Ok(())
}

impl TaskVmSpace {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn install_shared_pages_vma(
        &mut self,
        target_va: u64,
        size_bytes: usize,
        aligned_size: usize,
        prot: VmProt,
        perms: PagePerms,
        base_index: usize,
        needed_pages: usize,
        phys_addrs: Arc<Vec<u64>>,
        keep_alive_frames: Option<Arc<Vec<Arc<SharedCowFrame>>>>,
        sim_rw_pages: Option<Arc<Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>>>,
    ) -> Result<u64, KernReturn> {
        let is_hw = self.uses_hardware_pmap();
        let mapped_in_pmap = is_hw && !prot.is_none();
        if mapped_in_pmap {
            let slice = &phys_addrs[base_index..base_index + needed_pages];
            self.pmap_mode
                .map_4k_slice(target_va, slice, perms)
                .map_err(|_| KernReturn::ResourceShortage)?;
            for (i, &pa) in slice.iter().enumerate() {
                let page_va = target_va + (i as u64) * (PAGE_SIZE as u64);
                self.resident.insert(
                    page_va,
                    ResidentPage::ExternalPhys { phys_addr: pa, writable: prot.writable },
                );
            }
        } else if !is_hw && !prot.is_none() {
            if let Some(ref sim_vec) = sim_rw_pages {
                for i in 0..needed_pages {
                    let page_va = target_va + (i as u64) * (PAGE_SIZE as u64);
                    if let Some(sp) = sim_vec.get(base_index + i) {
                        self.resident
                            .insert(page_va, ResidentPage::SimulatedSharedRw(Arc::clone(sp)));
                    }
                }
            }
        }

        self.vmas.insert(
            target_va,
            VmaArea {
                start_vaddr: target_va,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot,
                is_jit: false,
                source: VmaSource::DriverSharedPhys {
                    phys_addrs,
                    base_index,
                    writable: prot.writable,
                    mapped_in_pmap,
                    keep_alive_frames,
                    sim_rw_pages,
                },
            },
        );
        Ok(target_va)
    }

    pub(super) fn validate_shared_slice_bounds(
        &self,
        size_bytes: usize,
        prot: VmProt,
        file_offset: u64,
        phys_addrs: &Arc<Vec<u64>>,
        sim_rw_pages: &Option<Arc<Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>>>,
    ) -> Result<(PagePerms, usize, usize, usize), KernReturn> {
        if size_bytes == 0 || (file_offset & 0xFFF) != 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let perms = prot.to_page_perms()?;
        let aligned_size = align_up_page(size_bytes);
        let base_index = (file_offset as usize) / PAGE_SIZE;
        let needed_pages = aligned_size / PAGE_SIZE;
        let avail_pages = if self.uses_hardware_pmap() {
            phys_addrs.len()
        } else {
            sim_rw_pages.as_ref().map(|v| v.len()).unwrap_or(phys_addrs.len())
        };
        if base_index.saturating_add(needed_pages) > avail_pages {
            return Err(KernReturn::InvalidArgument);
        }
        Ok((perms, aligned_size, base_index, needed_pages))
    }

    /// Materializes `page_va` under caller-validated `(vma_prot, vma_is_jit)` (splitting CoW if `for_write`,
    /// including zero-`BTreeMap` `PTE_BORROWED_RO` pages!), returning `Ok(Some(phys_addr))` when backed
    /// by a direct physical or borrowed-RO address without cloning `VmaArea`.
    pub(super) fn ensure_page_resident_with_prot(
        &mut self,
        page_va: u64,
        vma_prot: VmProt,
        vma_is_jit: bool,
        for_write: bool,
    ) -> Result<Option<u64>, KernReturn> {
        if let Some(existing) = self.resident.get(&page_va) {
            match existing {
                ResidentPage::ExclusiveHw(frame) => return Ok(Some(frame.phys_addr())),
                ResidentPage::ExternalPhys { phys_addr, .. } => return Ok(Some(*phys_addr)),
                ResidentPage::SharedHw { frame, cow_writable } => {
                    if !for_write {
                        return Ok(Some(frame.phys_addr()));
                    }
                    if !*cow_writable {
                        return Err(KernReturn::ProtectionFailure);
                    }
                    let src_pa = frame.phys_addr();
                    let perms = vma_prot.to_page_perms_allow_jit(vma_is_jit)?;
                    let priv_frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                    let dst_pa = priv_frame.phys_addr();
                    if let Err(e) = copy_phys_page(src_pa, dst_pa) {
                        dealloc_frame(priv_frame);
                        return Err(e);
                    }
                    if self.pmap_mode.map_4k_for_vma(page_va, dst_pa, perms, vma_is_jit).is_err() {
                        dealloc_frame(priv_frame);
                        return Err(KernReturn::ResourceShortage);
                    }
                    self.resident.insert(page_va, ResidentPage::ExclusiveHw(priv_frame));
                    self.inc_cow_fault();
                    return Ok(Some(dst_pa));
                }
                ResidentPage::SimulatedShared { bytes, cow_writable } => {
                    if for_write {
                        if !*cow_writable {
                            return Err(KernReturn::ProtectionFailure);
                        }
                        let copied = Box::new(**bytes);
                        self.resident.insert(page_va, ResidentPage::SimulatedPrivate(copied));
                        self.inc_cow_fault();
                    }
                    return Ok(None);
                }
                ResidentPage::SimulatedPrivate(_) | ResidentPage::SimulatedSharedRw(_) => {
                    return Ok(None);
                }
            }
        }

        if let Some(borrowed_pa) = self.pmap_mode.translate_borrowed_ro_4k(page_va) {
            if !for_write {
                return Ok(Some(borrowed_pa));
            }
            if !vma_prot.writable {
                return Err(KernReturn::ProtectionFailure);
            }
            let perms = vma_prot.to_page_perms_allow_jit(vma_is_jit)?;
            if self.uses_hardware_pmap() {
                let priv_frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                let dst_pa = priv_frame.phys_addr();
                if let Err(e) = copy_phys_page(borrowed_pa, dst_pa) {
                    dealloc_frame(priv_frame);
                    return Err(e);
                }
                if self.pmap_mode.map_4k_for_vma(page_va, dst_pa, perms, vma_is_jit).is_err() {
                    dealloc_frame(priv_frame);
                    return Err(KernReturn::ResourceShortage);
                }
                self.resident.insert(page_va, ResidentPage::ExclusiveHw(priv_frame));
                self.borrowed_ro_pages = self.borrowed_ro_pages.saturating_sub(1);
                self.inc_cow_fault();
                return Ok(Some(dst_pa));
            }
            let copied =
                cache::clone_immutable_sim_frame_box(borrowed_pa).ok_or(KernReturn::Failure)?;
            let _ = self.pmap_mode.unmap_4k_no_shootdown(page_va);
            self.resident.insert(page_va, ResidentPage::SimulatedPrivate(copied));
            self.borrowed_ro_pages = self.borrowed_ro_pages.saturating_sub(1);
            self.inc_cow_fault();
            return Ok(None);
        }

        let Some(vma) = self.find_vma_containing(page_va).cloned() else {
            return Err(KernReturn::InvalidAddress);
        };
        let is_hw = self.uses_hardware_pmap();
        let perms = vma.prot.to_page_perms_allow_jit(vma.is_jit)?;
        let rel_off = page_va - vma.start_vaddr;

        match vma.source {
            VmaSource::AnonymousZero => {
                if is_hw {
                    let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                    let pa = frame.phys_addr();
                    if self.pmap_mode.map_4k_for_vma(page_va, pa, perms, vma.is_jit).is_err() {
                        dealloc_frame(frame);
                        return Err(KernReturn::ResourceShortage);
                    }
                    self.resident.insert(page_va, ResidentPage::ExclusiveHw(frame));
                    self.inc_demand_fault();
                    Ok(Some(pa))
                } else {
                    self.resident
                        .insert(page_va, ResidentPage::SimulatedPrivate(Box::new([0u8; PAGE_SIZE])));
                    self.inc_demand_fault();
                    Ok(None)
                }
            }
            VmaSource::StaticBuffer { data, data_offset } => {
                let start = data_offset.saturating_add(rel_off as usize);
                if is_hw {
                    let slice = if start < data.len() {
                        let take = (data.len() - start).min(PAGE_SIZE);
                        &data[start..start + take]
                    } else {
                        &[]
                    };
                    let frame = cache::alloc_populated_phys_frame(slice)?;
                    let pa = frame.phys_addr();
                    if self.pmap_mode.map_4k_for_vma(page_va, pa, perms, vma.is_jit).is_err() {
                        dealloc_frame(frame);
                        return Err(KernReturn::ResourceShortage);
                    }
                    self.resident.insert(page_va, ResidentPage::ExclusiveHw(frame));
                    self.inc_demand_fault();
                    Ok(Some(pa))
                } else {
                    let mut page_buf = [0u8; PAGE_SIZE];
                    if start < data.len() {
                        let take = (data.len() - start).min(PAGE_SIZE);
                        page_buf[..take].copy_from_slice(&data[start..start + take]);
                    }
                    self.resident
                        .insert(page_va, ResidentPage::SimulatedPrivate(Box::new(page_buf)));
                    self.inc_demand_fault();
                    Ok(None)
                }
            }
            VmaSource::LazyFile { source, file_offset, valid_bytes } => {
                if rel_off >= valid_bytes {
                    if is_hw {
                        let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                        let pa = frame.phys_addr();
                        if self.pmap_mode.map_4k_for_vma(page_va, pa, perms, vma.is_jit).is_err() {
                            dealloc_frame(frame);
                            return Err(KernReturn::ResourceShortage);
                        }
                        self.resident.insert(page_va, ResidentPage::ExclusiveHw(frame));
                        self.inc_demand_fault();
                        return Ok(Some(pa));
                    }
                    self.resident
                        .insert(page_va, ResidentPage::SimulatedPrivate(Box::new([0u8; PAGE_SIZE])));
                    self.inc_demand_fault();
                    return Ok(None);
                }

                if !for_write {
                    self.fault_lazy_file_read_cluster(
                        page_va,
                        vma.start_vaddr,
                        vma.size_bytes,
                        vma.prot,
                        vma.is_jit,
                        source,
                        file_offset,
                        valid_bytes,
                    )?;
                    if let Some(bpa) = self.pmap_mode.translate_borrowed_ro_4k(page_va) {
                        return Ok(Some(bpa));
                    }
                    if is_hw {
                        if let Some(ResidentPage::SharedHw { frame, .. }) =
                            self.resident.get(&page_va)
                        {
                            return Ok(Some(frame.phys_addr()));
                        }
                    }
                    return Ok(None);
                }

                let valid_in_page = ((valid_bytes - rel_off) as usize).min(PAGE_SIZE);
                let file_page_off = file_offset + rel_off;
                if is_hw {
                    let src_pa =
                        super::fetch_or_populate_hw_page_source_pa(&source, file_page_off, valid_in_page)?;
                    let priv_frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                    let dst_pa = priv_frame.phys_addr();
                    if let Err(e) = copy_phys_page(src_pa, dst_pa) {
                        dealloc_frame(priv_frame);
                        return Err(e);
                    }
                    if self.pmap_mode.map_4k_for_vma(page_va, dst_pa, perms, vma.is_jit).is_err() {
                        dealloc_frame(priv_frame);
                        return Err(KernReturn::ResourceShortage);
                    }
                    self.resident.insert(page_va, ResidentPage::ExclusiveHw(priv_frame));
                    self.inc_cow_fault();
                    self.inc_file_fault();
                    self.inc_demand_fault();
                    Ok(Some(dst_pa))
                } else {
                    let sh_bytes =
                        super::fetch_or_populate_sim_page_cache(&source, file_page_off, valid_in_page)?;
                    self.resident
                        .insert(page_va, ResidentPage::SimulatedPrivate(Box::new(*sh_bytes)));
                    self.inc_cow_fault();
                    self.inc_file_fault();
                    self.inc_demand_fault();
                    Ok(None)
                }
            }
            VmaSource::DriverSharedPhys { phys_addrs, base_index, writable, sim_rw_pages, .. } => {
                let idx = base_index + ((rel_off as usize) / PAGE_SIZE);
                if is_hw {
                    let &pa = phys_addrs.get(idx).ok_or(KernReturn::InvalidAddress)?;
                    self.pmap_mode
                        .map_4k_for_vma(page_va, pa, perms, vma.is_jit)
                        .map_err(|_| KernReturn::ResourceShortage)?;
                    self.resident
                        .insert(page_va, ResidentPage::ExternalPhys { phys_addr: pa, writable });
                    Ok(Some(pa))
                } else if let Some(sim_vec) = sim_rw_pages {
                    let sp = sim_vec.get(idx).ok_or(KernReturn::InvalidAddress)?;
                    self.resident
                        .insert(page_va, ResidentPage::SimulatedSharedRw(Arc::clone(sp)));
                    Ok(None)
                } else {
                    let &pa = phys_addrs.get(idx).ok_or(KernReturn::InvalidAddress)?;
                    self.resident
                        .insert(page_va, ResidentPage::ExternalPhys { phys_addr: pa, writable });
                    Ok(None)
                }
            }
        }
    }

    pub fn write_user_bytes(&mut self, vaddr: u64, data: &[u8]) -> Result<(), KernReturn> {
        if data.is_empty() {
            let Some(vma) = self.find_vma_containing(vaddr & !0xFFFu64) else {
                return Err(KernReturn::InvalidAddress);
            };
            return if vma.prot.writable { Ok(()) } else { Err(KernReturn::ProtectionFailure) };
        }

        let end_va = vaddr.checked_add(data.len() as u64).ok_or(KernReturn::InvalidAddress)?;
        if end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }

        let mut p = vaddr & !0xFFFu64;
        let last_page = (end_va - 1) & !0xFFFu64;
        while p <= last_page {
            let Some(vma) = self.find_vma_containing(p) else {
                return Err(KernReturn::InvalidAddress);
            };
            if !vma.prot.writable {
                return Err(KernReturn::ProtectionFailure);
            }
            p = vma.end_vaddr();
        }

        let is_hw = self.uses_hardware_pmap();
        let mut written = 0usize;
        let mut cur_vma_end = 0u64;
        let mut cur_vma_prot = VmProt::NONE;
        let mut cur_vma_jit = false;
        while written < data.len() {
            let cur_va = vaddr + (written as u64);
            let page_va = cur_va & !0xFFFu64;
            if page_va >= cur_vma_end {
                let vma = self.find_vma_containing(page_va).ok_or(KernReturn::InvalidAddress)?;
                cur_vma_end = vma.end_vaddr();
                cur_vma_prot = vma.prot;
                cur_vma_jit = vma.is_jit;
            }
            let page_off = (cur_va & 0xFFFu64) as usize;
            let chunk = (data.len() - written).min(PAGE_SIZE - page_off);
            let src_slice = &data[written..written + chunk];

            let pa_opt =
                self.ensure_page_resident_with_prot(page_va, cur_vma_prot, cur_vma_jit, true)?;
            if is_hw {
                let fast_ok = pa_opt
                    .map(|pa| rxnu_hal::mm::copy_to_phys(pa + (page_off as u64), src_slice).is_ok())
                    .unwrap_or(false);
                if !fast_ok {
                    self.pmap_mode
                        .copy_to_mapped_vaddr(cur_va, src_slice)
                        .map_err(|_| KernReturn::ProtectionFailure)?;
                }
            } else if let Some(ResidentPage::SimulatedPrivate(ref mut buf)) =
                self.resident.get_mut(&page_va)
            {
                buf[page_off..page_off + chunk].copy_from_slice(src_slice);
            } else if let Some(ResidentPage::SimulatedSharedRw(ref sp)) =
                self.resident.get(&page_va)
            {
                sp.lock()[page_off..page_off + chunk].copy_from_slice(src_slice);
            } else {
                return Err(KernReturn::ProtectionFailure);
            }
            written += chunk;
        }
        Ok(())
    }

    #[inline]
    fn read_resident_chunk(
        &self,
        cur_va: u64,
        page_va: u64,
        page_off: usize,
        is_hw: bool,
        pa_opt: Option<u64>,
        dst: &mut [u8],
    ) -> Result<(), KernReturn> {
        if is_hw {
            if let Some(pa) = pa_opt {
                if rxnu_hal::mm::copy_from_phys(pa + (page_off as u64), dst).is_ok() {
                    return Ok(());
                }
            }
            self.pmap_mode
                .copy_from_mapped_vaddr(cur_va, dst)
                .map_err(|_| KernReturn::InvalidAddress)
        } else {
            if let Some(sim_pa) = pa_opt {
                if cache::copy_from_immutable_sim_frame(sim_pa, page_off, dst) {
                    return Ok(());
                }
            }
            match self.resident.get(&page_va) {
                Some(ResidentPage::SimulatedPrivate(b)) => {
                    dst.copy_from_slice(&b[page_off..page_off + dst.len()]);
                    Ok(())
                }
                Some(ResidentPage::SimulatedShared { bytes, .. }) => {
                    dst.copy_from_slice(&bytes[page_off..page_off + dst.len()]);
                    Ok(())
                }
                Some(ResidentPage::SimulatedSharedRw(sp)) => {
                    dst.copy_from_slice(&sp.lock()[page_off..page_off + dst.len()]);
                    Ok(())
                }
                _ => Err(KernReturn::InvalidAddress),
            }
        }
    }

    pub fn read_user_u64(&mut self, vaddr: u64) -> Result<u64, KernReturn> {
        let end_va = vaddr.checked_add(8).ok_or(KernReturn::InvalidAddress)?;
        if end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }
        let page_va = vaddr & !0xFFFu64;
        let page_off = (vaddr & 0xFFFu64) as usize;
        let (vma0_prot, vma0_jit) = {
            let vma0 = self.find_vma_containing(page_va).ok_or(KernReturn::InvalidAddress)?;
            if vma0.prot.is_none() || (!vma0.prot.readable && !vma0.prot.executable) {
                return Err(KernReturn::ProtectionFailure);
            }
            (vma0.prot, vma0.is_jit)
        };
        let is_hw = self.uses_hardware_pmap();
        let mut buf = [0u8; 8];
        if page_off <= PAGE_SIZE - 8 {
            let pa = self.ensure_page_resident_with_prot(page_va, vma0_prot, vma0_jit, false)?;
            self.read_resident_chunk(vaddr, page_va, page_off, is_hw, pa, &mut buf)?;
        } else {
            let next_page_va = page_va + (PAGE_SIZE as u64);
            let (vma1_prot, vma1_jit) = {
                let vma1 = self
                    .find_vma_containing(next_page_va)
                    .ok_or(KernReturn::InvalidAddress)?;
                if vma1.prot.is_none() || (!vma1.prot.readable && !vma1.prot.executable) {
                    return Err(KernReturn::ProtectionFailure);
                }
                (vma1.prot, vma1.is_jit)
            };
            let first_len = PAGE_SIZE - page_off;
            let pa0 = self.ensure_page_resident_with_prot(page_va, vma0_prot, vma0_jit, false)?;
            self.read_resident_chunk(vaddr, page_va, page_off, is_hw, pa0, &mut buf[..first_len])?;
            let pa1 =
                self.ensure_page_resident_with_prot(next_page_va, vma1_prot, vma1_jit, false)?;
            self.read_resident_chunk(next_page_va, next_page_va, 0, is_hw, pa1, &mut buf[first_len..])?;
        }
        Ok(u64::from_le_bytes(buf))
    }

    fn validate_user_read_range(&self, vaddr: u64, len: usize) -> Result<(), KernReturn> {
        if len == 0 {
            return self.find_vma_containing(vaddr & !0xFFFu64).map(|_| ()).ok_or(KernReturn::InvalidAddress);
        }
        let end_va = vaddr.checked_add(len as u64).ok_or(KernReturn::InvalidAddress)?;
        if end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }
        let (mut p, last_page) = (vaddr & !0xFFFu64, (end_va - 1) & !0xFFFu64);
        while p <= last_page {
            let vma = self.find_vma_containing(p).ok_or(KernReturn::InvalidAddress)?;
            if vma.prot.is_none() || (!vma.prot.readable && !vma.prot.executable) {
                return Err(KernReturn::ProtectionFailure);
            }
            p = vma.end_vaddr();
        }
        Ok(())
    }

    fn copy_validated_user_into(&mut self, vaddr: u64, dst: &mut [u8]) -> Result<(), KernReturn> {
        let (len, is_hw) = (dst.len(), self.uses_hardware_pmap());
        let (mut copied, mut cur_vma_end, mut cur_vma_prot, mut cur_vma_jit) =
            (0usize, 0u64, VmProt::NONE, false);
        while copied < len {
            let cur_va = vaddr + (copied as u64);
            let page_va = cur_va & !0xFFFu64;
            if page_va >= cur_vma_end {
                let vma = self.find_vma_containing(page_va).ok_or(KernReturn::InvalidAddress)?;
                (cur_vma_end, cur_vma_prot, cur_vma_jit) = (vma.end_vaddr(), vma.prot, vma.is_jit);
            }
            let page_off = (cur_va & 0xFFFu64) as usize;
            let chunk = (len - copied).min(PAGE_SIZE - page_off);
            let pa_opt =
                self.ensure_page_resident_with_prot(page_va, cur_vma_prot, cur_vma_jit, false)?;
            self.read_resident_chunk(cur_va, page_va, page_off, is_hw, pa_opt, &mut dst[copied..copied + chunk])?;
            copied += chunk;
        }
        Ok(())
    }

    pub fn read_user_into(&mut self, vaddr: u64, dst: &mut [u8]) -> Result<(), KernReturn> {
        self.validate_user_read_range(vaddr, dst.len())?;
        self.copy_validated_user_into(vaddr, dst)
    }

    pub fn read_user_bytes(&mut self, vaddr: u64, len: usize) -> Result<Vec<u8>, KernReturn> {
        self.validate_user_read_range(vaddr, len)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut out = vec![0u8; len];
        self.copy_validated_user_into(vaddr, &mut out)?;
        Ok(out)
    }

    pub fn read_user_cstring(&mut self, vaddr: u64, max_len: usize) -> Result<String, KernReturn> {
        if vaddr >= USER_CANONICAL_LIMIT || max_len == 0 {
            return Err(KernReturn::InvalidAddress);
        }
        let is_hw = self.uses_hardware_pmap();
        let mut raw: Vec<u8> = Vec::new();
        let mut cur_va = vaddr;
        let mut buf = [0u8; 128];
        while raw.len() < max_len {
            if cur_va >= USER_CANONICAL_LIMIT {
                return Err(KernReturn::InvalidAddress);
            }
            let page_va = cur_va & !0xFFFu64;
            let (vma_prot, vma_jit) = {
                let Some(vma) = self.find_vma_containing(page_va) else {
                    return Err(KernReturn::InvalidAddress);
                };
                if vma.prot.is_none() || (!vma.prot.readable && !vma.prot.executable) {
                    return Err(KernReturn::ProtectionFailure);
                }
                (vma.prot, vma.is_jit)
            };
            let pa_opt = self.ensure_page_resident_with_prot(page_va, vma_prot, vma_jit, false)?;
            let mut page_off = (cur_va & 0xFFFu64) as usize;
            let mut page_rem = (max_len - raw.len()).min(PAGE_SIZE - page_off);

            while page_rem > 0 {
                let take = page_rem.min(buf.len());
                self.read_resident_chunk(cur_va, page_va, page_off, is_hw, pa_opt, &mut buf[..take])?;
                if let Some(nul_pos) = buf[..take].iter().position(|&b| b == 0) {
                    if raw.is_empty() {
                        let s = core::str::from_utf8(&buf[..nul_pos])
                            .map_err(|_| KernReturn::InvalidArgument)?;
                        return Ok(String::from(s));
                    }
                    raw.extend_from_slice(&buf[..nul_pos]);
                    return String::from_utf8(raw).map_err(|_| KernReturn::InvalidArgument);
                }
                raw.extend_from_slice(&buf[..take]);
                cur_va = cur_va.checked_add(take as u64).ok_or(KernReturn::InvalidAddress)?;
                page_off += take;
                page_rem -= take;
            }
        }
        Err(KernReturn::InvalidArgument)
    }

    pub fn map_driver_shared_pages(
        &mut self,
        phys_addrs: Vec<u64>,
        writable: bool,
    ) -> Result<(u64, usize), KernReturn> {
        self.map_driver_shared_pages_at(phys_addrs, writable, None)
    }

    pub fn map_driver_shared_pages_at(
        &mut self,
        phys_addrs: Vec<u64>,
        writable: bool,
        fixed_vaddr: Option<u64>,
    ) -> Result<(u64, usize), KernReturn> {
        if phys_addrs.is_empty() {
            return Err(KernReturn::InvalidArgument);
        }
        let size_bytes = phys_addrs.len() * PAGE_SIZE;
        let vaddr = if let Some(req_va) = fixed_vaddr {
            let page_va = req_va & !0xFFFu64;
            if page_va == 0 {
                return Err(KernReturn::InvalidAddress);
            }
            let end_va = page_va.checked_add(size_bytes as u64).ok_or(KernReturn::InvalidAddress)?;
            if end_va > USER_CANONICAL_LIMIT {
                return Err(KernReturn::InvalidAddress);
            }
            self.check_no_overlap(page_va, size_bytes)?;
            page_va
        } else {
            self.reserve_va_range(size_bytes)?
        };

        let perms = if writable { PagePerms::USER_RW } else { PagePerms::USER_RO };
        let is_hw = self.uses_hardware_pmap();
        let mut sim_pages = if is_hw { Vec::new() } else { Vec::with_capacity(phys_addrs.len()) };

        if is_hw {
            self.pmap_mode
                .map_4k_slice(vaddr, &phys_addrs, perms)
                .map_err(|_| KernReturn::ProtectionFailure)?;
            for (i, &pa) in phys_addrs.iter().enumerate() {
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                self.resident.insert(va, ResidentPage::ExternalPhys { phys_addr: pa, writable });
            }
        } else {
            for (i, &pa) in phys_addrs.iter().enumerate() {
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                let sp = lookup_or_create_sim_driver_page(pa);
                self.resident.insert(va, ResidentPage::SimulatedSharedRw(Arc::clone(&sp)));
                sim_pages.push(sp);
            }
        }

        let prot = if writable { VmProt::RW } else { VmProt::RO };
        self.vmas.insert(
            vaddr,
            VmaArea {
                start_vaddr: vaddr,
                size_bytes,
                unaligned_len: size_bytes,
                prot,
                is_jit: false,
                source: VmaSource::DriverSharedPhys {
                    phys_addrs: Arc::new(phys_addrs),
                    base_index: 0,
                    writable,
                    mapped_in_pmap: is_hw,
                    keep_alive_frames: None,
                    sim_rw_pages: if is_hw { None } else { Some(Arc::new(sim_pages)) },
                },
            },
        );
        Ok((vaddr, size_bytes))
    }

    pub fn shared_region_info(&self, vaddr: u64) -> Option<(&[u64], bool, bool)> {
        let vma = self.vmas.get(&vaddr)?;
        match &vma.source {
            VmaSource::DriverSharedPhys { phys_addrs, base_index, writable, mapped_in_pmap, .. } => {
                let count = vma.size_bytes / PAGE_SIZE;
                let slice = phys_addrs.get(*base_index..*base_index + count)?;
                Some((slice, *writable, *mapped_in_pmap))
            }
            _ => None,
        }
    }

    pub fn map_lazy_demand_zero(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
        prot: VmProt,
    ) -> Result<usize, KernReturn> {
        if (vaddr & 0xFFF) != 0 || size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let _ = prot.to_page_perms()?;
        let aligned_size = align_up_page(size_bytes);
        self.check_no_overlap(vaddr, aligned_size)?;
        self.vmas.insert(
            vaddr,
            VmaArea {
                start_vaddr: vaddr,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot,
                is_jit: false,
                source: VmaSource::AnonymousZero,
            },
        );
        Ok(aligned_size)
    }

    pub fn map_hardware_cow(
        &mut self,
        vaddr: u64,
        template_pages: Vec<Arc<SharedCowFrame>>,
    ) -> Result<usize, KernReturn> {
        if (vaddr & 0xFFF) != 0 || template_pages.is_empty() {
            return Err(KernReturn::InvalidArgument);
        }
        let aligned_size = template_pages.len() * PAGE_SIZE;
        self.check_no_overlap(vaddr, aligned_size)?;
        if self.uses_hardware_pmap() {
            let pas: Vec<u64> = template_pages.iter().map(|sh| sh.phys_addr()).collect();
            self.pmap_mode
                .map_4k_slice(vaddr, &pas, PagePerms::USER_RO)
                .map_err(|_| KernReturn::ResourceShortage)?;
        }
        for (i, sh) in template_pages.into_iter().enumerate() {
            let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
            self.resident
                .insert(va, ResidentPage::SharedHw { frame: sh, cow_writable: true });
        }
        self.vmas.insert(
            vaddr,
            VmaArea {
                start_vaddr: vaddr,
                size_bytes: aligned_size,
                unaligned_len: aligned_size,
                prot: VmProt::RW,
                is_jit: false,
                source: VmaSource::AnonymousZero,
            },
        );
        Ok(aligned_size)
    }

    /// Resolves live `#PF` (`Vector 14`) hardware page faults for `AnonymousZero` (`MAP_JIT` aware),
    /// `LazyFile` (`32`-page `128 KiB` `PTE_BORROWED_RO` clustered read-ahead), and `CoW` VMAs!
    pub fn handle_page_fault(&mut self, fault_va: u64, error_code: u64) -> bool {
        if !self.uses_hardware_pmap() {
            return false;
        }
        let page_va = fault_va & !0xFFFu64;
        let is_write = (error_code & 0x2) != 0;
        let is_ifetch = (error_code & 0x10) != 0;
        let was_borrowed = self.pmap_mode.translate_borrowed_ro_4k(page_va).is_some();
        let was_resident = self.resident.contains_key(&page_va);
        let was_shared_cow =
            was_borrowed || matches!(self.resident.get(&page_va), Some(ResidentPage::SharedHw { .. }));

        let (vma_prot, vma_jit, lazy_cluster_opt) = {
            let Some(vma) = self.find_vma_containing(page_va) else {
                return false;
            };
            if vma.prot.is_none()
                || (is_write && !vma.prot.writable)
                || (is_ifetch && !vma.prot.executable)
            {
                return false;
            }
            let cluster = if !is_write && !was_resident && !was_borrowed {
                if let VmaSource::LazyFile { ref source, file_offset, valid_bytes } = vma.source {
                    Some((vma.start_vaddr, vma.size_bytes, Arc::clone(source), file_offset, valid_bytes))
                } else {
                    None
                }
            } else {
                None
            };
            (vma.prot, vma.is_jit, cluster)
        };

        if let Some((vma_start, vma_size, source, file_offset, valid_bytes)) = lazy_cluster_opt {
            return self
                .fault_lazy_file_read_cluster(
                    page_va,
                    vma_start,
                    vma_size,
                    vma_prot,
                    vma_jit,
                    source,
                    file_offset,
                    valid_bytes,
                )
                .is_ok();
        }

        match self.ensure_page_resident_with_prot(page_va, vma_prot, vma_jit, is_write) {
            Ok(Some(pa)) => {
                if was_resident && !(was_shared_cow && is_write) {
                    let perms =
                        if matches!(self.resident.get(&page_va), Some(ResidentPage::SharedHw { .. }))
                        {
                            if is_write {
                                return false;
                            }
                            vma_prot.to_readonly_cow_perms()
                        } else {
                            let Ok(p) = vma_prot.to_page_perms_allow_jit(vma_jit) else {
                                return false;
                            };
                            p
                        };
                    if self.pmap_mode.map_4k_for_vma(page_va, pa, perms, vma_jit).is_err() {
                        return false;
                    }
                }
                true
            }
            Ok(None) => true,
            Err(_) => false,
        }
    }
}
