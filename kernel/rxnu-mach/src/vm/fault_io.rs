//! `TaskVmSpace` Demand-Paging `#PF` Resolver, CoW Fork & Direct-Phys User Copy I/O.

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

fn copy_phys_page(src_pa: u64, dst_pa: u64) -> Result<(), KernReturn> {
    let mut orig = [0u8; PAGE_SIZE];
    if rxnu_hal::mm::copy_from_phys(src_pa, &mut orig).is_err() {
        KERNEL_PMAP
            .copy_from_mapped_vaddr(
                rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + src_pa,
                &mut orig,
            )
            .map_err(|_| KernReturn::Failure)?;
    }
    if rxnu_hal::mm::copy_to_phys(dst_pa, &orig).is_err() {
        KERNEL_PMAP
            .copy_to_mapped_vaddr(
                rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + dst_pa,
                &orig,
            )
            .map_err(|_| KernReturn::Failure)?;
    }
    Ok(())
}

impl TaskVmSpace {
    /// Materializes `page_va` under caller-validated `vma_prot` (splitting CoW if `for_write == true`),
    /// returning `Ok(Some(phys_addr))` for hardware-backed resident pages without cloning `VmaArea`
    /// or walking 4-level page tables on resident hits, and `Ok(None)` for simulated pages.
    fn ensure_page_resident_with_prot(
        &mut self,
        page_va: u64,
        vma_prot: VmProt,
        for_write: bool,
    ) -> Result<Option<u64>, KernReturn> {
        if let Some(existing) = self.resident.get(&page_va) {
            match existing {
                ResidentPage::ExclusiveHw(frame) => return Ok(Some(frame.phys_addr())),
                ResidentPage::ExternalPhys { phys_addr, .. } => return Ok(Some(*phys_addr)),
                ResidentPage::SharedHw {
                    frame,
                    cow_writable,
                } => {
                    if !for_write {
                        return Ok(Some(frame.phys_addr()));
                    }
                    if !*cow_writable {
                        return Err(KernReturn::ProtectionFailure);
                    }
                    let src_pa = frame.phys_addr();
                    let perms = vma_prot.to_page_perms()?;
                    let priv_frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                    let dst_pa = priv_frame.phys_addr();
                    if let Err(e) = copy_phys_page(src_pa, dst_pa) {
                        dealloc_frame(priv_frame);
                        return Err(e);
                    }
                    if self.pmap_mode.map_4k(page_va, dst_pa, perms).is_err() {
                        dealloc_frame(priv_frame);
                        return Err(KernReturn::ResourceShortage);
                    }
                    self.resident
                        .insert(page_va, ResidentPage::ExclusiveHw(priv_frame));
                    self.inc_cow_fault();
                    return Ok(Some(dst_pa));
                }
                ResidentPage::SimulatedShared {
                    bytes,
                    cow_writable,
                } => {
                    if for_write {
                        if !*cow_writable {
                            return Err(KernReturn::ProtectionFailure);
                        }
                        let copied = Box::new(**bytes);
                        self.resident
                            .insert(page_va, ResidentPage::SimulatedPrivate(copied));
                        self.inc_cow_fault();
                    }
                    return Ok(None);
                }
                ResidentPage::SimulatedPrivate(_) | ResidentPage::SimulatedSharedRw(_) => {
                    return Ok(None);
                }
            }
        }

        let Some(vma) = self.find_vma_containing(page_va).cloned() else {
            return Err(KernReturn::InvalidAddress);
        };
        let is_hw = self.uses_hardware_pmap();
        let perms = vma.prot.to_page_perms()?;
        let rel_off = page_va - vma.start_vaddr;

        match vma.source {
            VmaSource::AnonymousZero => {
                if is_hw {
                    let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                    let pa = frame.phys_addr();
                    if self.pmap_mode.map_4k(page_va, pa, perms).is_err() {
                        dealloc_frame(frame);
                        return Err(KernReturn::ResourceShortage);
                    }
                    self.resident
                        .insert(page_va, ResidentPage::ExclusiveHw(frame));
                    self.inc_demand_fault();
                    Ok(Some(pa))
                } else {
                    self.resident.insert(
                        page_va,
                        ResidentPage::SimulatedPrivate(Box::new([0u8; PAGE_SIZE])),
                    );
                    self.inc_demand_fault();
                    Ok(None)
                }
            }
            VmaSource::StaticBuffer { data, data_offset } => {
                let start = data_offset.saturating_add(rel_off as usize);
                if is_hw {
                    let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                    let pa = frame.phys_addr();
                    if start < data.len() {
                        let take = (data.len() - start).min(PAGE_SIZE);
                        let slice = &data[start..start + take];
                        if rxnu_hal::mm::copy_to_phys(pa, slice).is_err()
                            && KERNEL_PMAP
                                .copy_to_mapped_vaddr(
                                    rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + pa,
                                    slice,
                                )
                                .is_err()
                        {
                            dealloc_frame(frame);
                            return Err(KernReturn::Failure);
                        }
                    }
                    if self.pmap_mode.map_4k(page_va, pa, perms).is_err() {
                        dealloc_frame(frame);
                        return Err(KernReturn::ResourceShortage);
                    }
                    self.resident
                        .insert(page_va, ResidentPage::ExclusiveHw(frame));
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
            VmaSource::LazyFile {
                source,
                file_offset,
                valid_bytes,
            } => {
                if rel_off >= valid_bytes {
                    if is_hw {
                        let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                        let pa = frame.phys_addr();
                        if self.pmap_mode.map_4k(page_va, pa, perms).is_err() {
                            dealloc_frame(frame);
                            return Err(KernReturn::ResourceShortage);
                        }
                        self.resident
                            .insert(page_va, ResidentPage::ExclusiveHw(frame));
                        self.inc_demand_fault();
                        return Ok(Some(pa));
                    } else {
                        self.resident.insert(
                            page_va,
                            ResidentPage::SimulatedPrivate(Box::new([0u8; PAGE_SIZE])),
                        );
                        self.inc_demand_fault();
                        return Ok(None);
                    }
                }

                let valid_in_page = ((valid_bytes - rel_off) as usize).min(PAGE_SIZE);
                let file_page_off = file_offset + rel_off;

                if is_hw {
                    let sh_frame =
                        fetch_or_populate_hw_page_cache(&source, file_page_off, valid_in_page)?;
                    let out_pa = if for_write {
                        let priv_frame =
                            alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                        let dst_pa = priv_frame.phys_addr();
                        if let Err(e) = copy_phys_page(sh_frame.phys_addr(), dst_pa) {
                            dealloc_frame(priv_frame);
                            return Err(e);
                        }
                        if self.pmap_mode.map_4k(page_va, dst_pa, perms).is_err() {
                            dealloc_frame(priv_frame);
                            return Err(KernReturn::ResourceShortage);
                        }
                        self.resident
                            .insert(page_va, ResidentPage::ExclusiveHw(priv_frame));
                        self.inc_cow_fault();
                        dst_pa
                    } else {
                        let hw_perms = vma.prot.to_readonly_cow_perms();
                        let pa = sh_frame.phys_addr();
                        self.pmap_mode
                            .map_4k(page_va, pa, hw_perms)
                            .map_err(|_| KernReturn::ResourceShortage)?;
                        self.resident.insert(
                            page_va,
                            ResidentPage::SharedHw {
                                frame: sh_frame,
                                cow_writable: vma.prot.writable,
                            },
                        );
                        pa
                    };
                    self.inc_file_fault();
                    self.inc_demand_fault();
                    Ok(Some(out_pa))
                } else {
                    let sh_bytes =
                        fetch_or_populate_sim_page_cache(&source, file_page_off, valid_in_page)?;
                    if for_write {
                        self.resident
                            .insert(page_va, ResidentPage::SimulatedPrivate(Box::new(*sh_bytes)));
                        self.inc_cow_fault();
                    } else {
                        self.resident.insert(
                            page_va,
                            ResidentPage::SimulatedShared {
                                bytes: sh_bytes,
                                cow_writable: vma.prot.writable,
                            },
                        );
                    }
                    self.inc_file_fault();
                    self.inc_demand_fault();
                    Ok(None)
                }
            }
            VmaSource::DriverSharedPhys {
                phys_addrs,
                base_index,
                writable,
                sim_rw_pages,
                ..
            } => {
                let idx = base_index + ((rel_off as usize) / PAGE_SIZE);
                if is_hw {
                    let &pa = phys_addrs.get(idx).ok_or(KernReturn::InvalidAddress)?;
                    self.pmap_mode
                        .map_4k(page_va, pa, perms)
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
            return if vma.prot.writable {
                Ok(())
            } else {
                Err(KernReturn::ProtectionFailure)
            };
        }

        let end_va = vaddr
            .checked_add(data.len() as u64)
            .ok_or(KernReturn::InvalidAddress)?;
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
        while written < data.len() {
            let cur_va = vaddr + (written as u64);
            let page_va = cur_va & !0xFFFu64;
            if page_va >= cur_vma_end {
                let vma = self
                    .find_vma_containing(page_va)
                    .ok_or(KernReturn::InvalidAddress)?;
                cur_vma_end = vma.end_vaddr();
                cur_vma_prot = vma.prot;
            }
            let page_off = (cur_va & 0xFFFu64) as usize;
            let chunk = (data.len() - written).min(PAGE_SIZE - page_off);
            let src_slice = &data[written..written + chunk];

            let pa_opt = self.ensure_page_resident_with_prot(page_va, cur_vma_prot, true)?;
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

    /// Zero-heap-allocation 8-byte little-endian user read (`[0u8; 8]` stack buffer),
    /// handling both single-page (`page_off <= PAGE_SIZE - 8`) and cross-page (`page_off > PAGE_SIZE - 8`) spans.
    pub fn read_user_u64(&mut self, vaddr: u64) -> Result<u64, KernReturn> {
        let end_va = vaddr.checked_add(8).ok_or(KernReturn::InvalidAddress)?;
        if end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }
        let page_va = vaddr & !0xFFFu64;
        let page_off = (vaddr & 0xFFFu64) as usize;
        let vma0_prot = {
            let vma0 = self
                .find_vma_containing(page_va)
                .ok_or(KernReturn::InvalidAddress)?;
            if vma0.prot.is_none() || (!vma0.prot.readable && !vma0.prot.executable) {
                return Err(KernReturn::ProtectionFailure);
            }
            vma0.prot
        };
        let is_hw = self.uses_hardware_pmap();
        let mut buf = [0u8; 8];
        if page_off <= PAGE_SIZE - 8 {
            let pa = self.ensure_page_resident_with_prot(page_va, vma0_prot, false)?;
            self.read_resident_chunk(vaddr, page_va, page_off, is_hw, pa, &mut buf)?;
        } else {
            let next_page_va = page_va + (PAGE_SIZE as u64);
            let vma1_prot = {
                let vma1 = self
                    .find_vma_containing(next_page_va)
                    .ok_or(KernReturn::InvalidAddress)?;
                if vma1.prot.is_none() || (!vma1.prot.readable && !vma1.prot.executable) {
                    return Err(KernReturn::ProtectionFailure);
                }
                vma1.prot
            };
            let first_len = PAGE_SIZE - page_off;
            let pa0 = self.ensure_page_resident_with_prot(page_va, vma0_prot, false)?;
            self.read_resident_chunk(vaddr, page_va, page_off, is_hw, pa0, &mut buf[..first_len])?;
            let pa1 = self.ensure_page_resident_with_prot(next_page_va, vma1_prot, false)?;
            self.read_resident_chunk(next_page_va, next_page_va, 0, is_hw, pa1, &mut buf[first_len..])?;
        }
        Ok(u64::from_le_bytes(buf))
    }

    /// Reads `len` bytes from user virtual space `[vaddr .. vaddr + len)`, transparently faulting
    /// any lazy `AnonymousZero` or `LazyFile` pages and spanning adjacent VMAs cleanly!
    pub fn read_user_bytes(&mut self, vaddr: u64, len: usize) -> Result<Vec<u8>, KernReturn> {
        if len == 0 {
            if self.find_vma_containing(vaddr & !0xFFFu64).is_none() {
                return Err(KernReturn::InvalidAddress);
            }
            return Ok(Vec::new());
        }
        let end_va = vaddr
            .checked_add(len as u64)
            .ok_or(KernReturn::InvalidAddress)?;
        if end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }

        let mut p = vaddr & !0xFFFu64;
        let last_page = (end_va - 1) & !0xFFFu64;
        while p <= last_page {
            let Some(vma) = self.find_vma_containing(p) else {
                return Err(KernReturn::InvalidAddress);
            };
            if vma.prot.is_none() || (!vma.prot.readable && !vma.prot.executable) {
                return Err(KernReturn::ProtectionFailure);
            }
            p = vma.end_vaddr();
        }

        let is_hw = self.uses_hardware_pmap();
        let mut out = vec![0u8; len];
        let mut copied = 0usize;
        let mut cur_vma_end = 0u64;
        let mut cur_vma_prot = VmProt::NONE;
        while copied < len {
            let cur_va = vaddr + (copied as u64);
            let page_va = cur_va & !0xFFFu64;
            if page_va >= cur_vma_end {
                let vma = self
                    .find_vma_containing(page_va)
                    .ok_or(KernReturn::InvalidAddress)?;
                cur_vma_end = vma.end_vaddr();
                cur_vma_prot = vma.prot;
            }
            let page_off = (cur_va & 0xFFFu64) as usize;
            let chunk = (len - copied).min(PAGE_SIZE - page_off);

            let pa_opt = self.ensure_page_resident_with_prot(page_va, cur_vma_prot, false)?;
            self.read_resident_chunk(
                cur_va,
                page_va,
                page_off,
                is_hw,
                pa_opt,
                &mut out[copied..copied + chunk],
            )?;
            copied += chunk;
        }
        Ok(out)
    }

    /// Reads a NUL-terminated UTF-8 string up to `max_len` bytes using a `[0u8; 128]` stack chunk
    /// clamped to 4 KiB page boundaries so unmapped pages after the terminator are never touched.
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
            let vma_prot = {
                let Some(vma) = self.find_vma_containing(page_va) else {
                    return Err(KernReturn::InvalidAddress);
                };
                if vma.prot.is_none() || (!vma.prot.readable && !vma.prot.executable) {
                    return Err(KernReturn::ProtectionFailure);
                }
                vma.prot
            };
            let pa_opt = self.ensure_page_resident_with_prot(page_va, vma_prot, false)?;
            let mut page_off = (cur_va & 0xFFFu64) as usize;
            let mut page_rem = (max_len - raw.len()).min(PAGE_SIZE - page_off);

            while page_rem > 0 {
                let take = page_rem.min(buf.len());
                self.read_resident_chunk(
                    cur_va,
                    page_va,
                    page_off,
                    is_hw,
                    pa_opt,
                    &mut buf[..take],
                )?;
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
                cur_va = cur_va
                    .checked_add(take as u64)
                    .ok_or(KernReturn::InvalidAddress)?;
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
            let end_va = page_va
                .checked_add(size_bytes as u64)
                .ok_or(KernReturn::InvalidAddress)?;
            if end_va > USER_CANONICAL_LIMIT {
                return Err(KernReturn::InvalidAddress);
            }
            self.check_no_overlap(page_va, size_bytes)?;
            page_va
        } else {
            self.reserve_va_range(size_bytes)?
        };

        let perms = if writable {
            PagePerms::USER_RW
        } else {
            PagePerms::USER_RO
        };
        let is_hw = self.uses_hardware_pmap();
        let mut sim_pages = if is_hw {
            Vec::new()
        } else {
            Vec::with_capacity(phys_addrs.len())
        };

        if is_hw {
            self.pmap_mode
                .map_4k_slice(vaddr, &phys_addrs, perms)
                .map_err(|_| KernReturn::ProtectionFailure)?;
            for (i, &pa) in phys_addrs.iter().enumerate() {
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                self.resident
                    .insert(va, ResidentPage::ExternalPhys { phys_addr: pa, writable });
            }
        } else {
            for (i, &pa) in phys_addrs.iter().enumerate() {
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                let sp = lookup_or_create_sim_driver_page(pa);
                self.resident
                    .insert(va, ResidentPage::SimulatedSharedRw(Arc::clone(&sp)));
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
            VmaSource::DriverSharedPhys {
                phys_addrs,
                base_index,
                writable,
                mapped_in_pmap,
                ..
            } => {
                let count = vma.size_bytes / PAGE_SIZE;
                let slice = phys_addrs.get(*base_index..*base_index + count)?;
                Some((slice, *writable, *mapped_in_pmap))
            }
            _ => None,
        }
    }

    /// Reserves `[vaddr .. vaddr + size_bytes]` as a lazy Demand-Paged Zero region (`0` physical frames up front!).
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
                source: VmaSource::AnonymousZero,
            },
        );
        Ok(aligned_size)
    }

    /// Maps `template_pages` at `vaddr` initially with hardware `PagePerms::USER_RO`,
    /// while marking logical `vma.prot = VmProt::RW` so a CPL=3 write triggers a `#PF` CoW split!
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
            self.resident.insert(
                va,
                ResidentPage::SharedHw {
                    frame: sh,
                    cow_writable: true,
                },
            );
        }
        self.vmas.insert(
            vaddr,
            VmaArea {
                start_vaddr: vaddr,
                size_bytes: aligned_size,
                unaligned_len: aligned_size,
                prot: VmProt::RW,
                source: VmaSource::AnonymousZero,
            },
        );
        Ok(aligned_size)
    }

    /// Resolves live `#PF` (`Vector 14`) hardware page faults for `AnonymousZero`, `LazyFile`, and `CoW` VMAs!
    pub fn handle_page_fault(&mut self, fault_va: u64, error_code: u64) -> bool {
        if !self.uses_hardware_pmap() {
            return false;
        }
        let page_va = fault_va & !0xFFFu64;
        let is_write = (error_code & 0x2) != 0;
        let is_ifetch = (error_code & 0x10) != 0;
        let vma_prot = {
            let Some(vma) = self.find_vma_containing(page_va) else {
                return false;
            };
            if vma.prot.is_none()
                || (is_write && !vma.prot.writable)
                || (is_ifetch && !vma.prot.executable)
            {
                return false;
            }
            vma.prot
        };
        match self.ensure_page_resident_with_prot(page_va, vma_prot, is_write) {
            Ok(Some(pa)) => {
                if self.pmap_mode.translate(page_va).is_none() {
                    let perms = if matches!(
                        self.resident.get(&page_va),
                        Some(ResidentPage::SharedHw { .. })
                    ) {
                        vma_prot.to_readonly_cow_perms()
                    } else {
                        let Ok(p) = vma_prot.to_page_perms() else {
                            return false;
                        };
                        p
                    };
                    if self.pmap_mode.map_4k(page_va, pa, perms).is_err() {
                        return false;
                    }
                }
                true
            }
            Ok(None) => true,
            Err(_) => false,
        }
    }

    /// Clones this `TaskVmSpace` into a brand-new isolated `CR3` (`UserPmap`) in `O(resident pages)`:
    /// - Preserves all lazy `LazyFile` and `AnonymousZero` VMAs without faulting untouched pages.
    /// - Converts writable `ExclusiveHw` frames into zero-copy `SharedCowFrame`s mapped read-only
    ///   in BOTH parent & child, issuing at most 1 batched TLB shootdown on the parent `CR3`!
    pub fn fork_cow_isolated_cr3(&mut self) -> Result<Self, KernReturn> {
        if !self.uses_hardware_pmap() {
            return Err(KernReturn::NotSupported);
        }
        let mut child = Self::new_isolated_cr3()?;
        child.next_vaddr = self.next_vaddr;
        child.vmas = self.vmas.clone();

        let mut min_shootdown_va: Option<u64> = None;
        let mut max_shootdown_va: u64 = 0;
        let page_vas: Vec<u64> = self.resident.keys().copied().collect();
        for page_va in page_vas {
            let Some(vma_prot) = self.find_vma_containing(page_va).map(|v| v.prot) else {
                continue;
            };
            let entry = self.resident.remove(&page_va).unwrap();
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
                        child
                            .pmap_mode
                            .map_4k(page_va, sh.phys_addr(), ro_perms)
                            .map_err(|_| KernReturn::ResourceShortage)?;
                    }
                    self.resident.insert(
                        page_va,
                        ResidentPage::SharedHw {
                            frame: Arc::clone(&sh),
                            cow_writable: cow_w,
                        },
                    );
                    child.resident.insert(
                        page_va,
                        ResidentPage::SharedHw {
                            frame: sh,
                            cow_writable: cow_w,
                        },
                    );
                }
                ResidentPage::SharedHw {
                    frame,
                    cow_writable,
                } => {
                    let ro_perms = vma_prot.to_readonly_cow_perms();
                    if !vma_prot.is_none() {
                        child
                            .pmap_mode
                            .map_4k(page_va, frame.phys_addr(), ro_perms)
                            .map_err(|_| KernReturn::ResourceShortage)?;
                    }
                    child.resident.insert(
                        page_va,
                        ResidentPage::SharedHw {
                            frame: Arc::clone(&frame),
                            cow_writable,
                        },
                    );
                    self.resident
                        .insert(page_va, ResidentPage::SharedHw { frame, cow_writable });
                }
                ResidentPage::ExternalPhys {
                    phys_addr,
                    writable,
                } => {
                    if !vma_prot.is_none() {
                        let perms = vma_prot.to_page_perms()?;
                        child
                            .pmap_mode
                            .map_4k(page_va, phys_addr, perms)
                            .map_err(|_| KernReturn::ResourceShortage)?;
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
        }
        if let Some(min_va) = min_shootdown_va {
            let page_count = (((max_shootdown_va - min_va) / (PAGE_SIZE as u64)) + 1) as usize;
            self.pmap_mode.shootdown_tlb_range(min_va, page_count);
        }
        Ok(child)
    }
}
