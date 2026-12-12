//! `TaskVmSpace` Demand-Paging `#PF` Resolver, CoW Fork, User Copy I/O & `MachTaskContext`.

use super::*;

impl TaskVmSpace {
    /// Materializes `page_va` (and splits CoW if `for_write == true`), returning `Ok(())` when the
    /// page is resident and mapped with the required access permissions.
    fn ensure_page_resident(&mut self, page_va: u64, for_write: bool) -> Result<(), KernReturn> {
        let Some(vma) = self.find_vma_containing(page_va).cloned() else {
            return Err(KernReturn::InvalidAddress);
        };
        if vma.prot.is_none() {
            return Err(KernReturn::ProtectionFailure);
        }
        if for_write && !vma.prot.writable {
            return Err(KernReturn::ProtectionFailure);
        }
        if !for_write && !vma.prot.readable && !vma.prot.executable {
            return Err(KernReturn::ProtectionFailure);
        }

        let is_hw = self.uses_hardware_pmap();
        let perms = vma.prot.to_page_perms()?;

        // Case 1: Already resident — check if a CoW write split is needed!
        if let Some(existing) = self.resident.get(&page_va) {
            match existing {
                ResidentPage::SharedHw {
                    frame,
                    cow_writable,
                } => {
                    if for_write {
                        if !*cow_writable {
                            return Err(KernReturn::ProtectionFailure);
                        }
                        let mut orig = [0u8; PAGE_SIZE];
                        KERNEL_PMAP
                            .copy_from_mapped_vaddr(
                                rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + frame.phys_addr(),
                                &mut orig,
                            )
                            .map_err(|_| KernReturn::Failure)?;
                        let priv_frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                        KERNEL_PMAP
                            .copy_to_mapped_vaddr(
                                rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + priv_frame.phys_addr(),
                                &orig,
                            )
                            .map_err(|_| KernReturn::Failure)?;
                        if self
                            .pmap_mode
                            .map_4k(page_va, priv_frame.phys_addr(), perms)
                            .is_err()
                        {
                            dealloc_frame(priv_frame);
                            return Err(KernReturn::ResourceShortage);
                        }
                        self.resident
                            .insert(page_va, ResidentPage::ExclusiveHw(priv_frame));
                        self.inc_cow_fault();
                    } else if is_hw && self.pmap_mode.translate(page_va).is_none() {
                        // Re-install hardware PTE after `PROT_NONE -> PROT_READ` `mprotect`!
                        self.pmap_mode
                            .map_4k(page_va, frame.phys_addr(), vma.prot.to_readonly_cow_perms())
                            .map_err(|_| KernReturn::ResourceShortage)?;
                    }
                    return Ok(());
                }
                ResidentPage::SimulatedShared {
                    bytes,
                    cow_writable,
                } => {
                    if for_write {
                        if !*cow_writable {
                            return Err(KernReturn::ProtectionFailure);
                        }
                        let priv_copy = Box::new(**bytes);
                        self.resident
                            .insert(page_va, ResidentPage::SimulatedPrivate(priv_copy));
                        self.inc_cow_fault();
                    }
                    return Ok(());
                }
                ResidentPage::ExclusiveHw(frame) => {
                    if is_hw && self.pmap_mode.translate(page_va).is_none() {
                        self.pmap_mode
                            .map_4k(page_va, frame.phys_addr(), perms)
                            .map_err(|_| KernReturn::ResourceShortage)?;
                    }
                    return Ok(());
                }
                ResidentPage::ExternalPhys { phys_addr, .. } => {
                    if is_hw && self.pmap_mode.translate(page_va).is_none() {
                        self.pmap_mode
                            .map_4k(page_va, *phys_addr, perms)
                            .map_err(|_| KernReturn::ResourceShortage)?;
                    }
                    return Ok(());
                }
                ResidentPage::SimulatedPrivate(_) | ResidentPage::SimulatedSharedRw(_) => return Ok(()),
            }
        }

        // Case 2: Not yet resident — fault in from `vma.source`!
        let rel_off = page_va - vma.start_vaddr;
        match vma.source {
            VmaSource::AnonymousZero => {
                if is_hw {
                    let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                    if self.pmap_mode.map_4k(page_va, frame.phys_addr(), perms).is_err() {
                        dealloc_frame(frame);
                        return Err(KernReturn::ResourceShortage);
                    }
                    self.resident.insert(page_va, ResidentPage::ExclusiveHw(frame));
                } else {
                    self.resident.insert(
                        page_va,
                        ResidentPage::SimulatedPrivate(Box::new([0u8; PAGE_SIZE])),
                    );
                }
                self.inc_demand_fault();
                Ok(())
            }
            VmaSource::StaticBuffer { data, data_offset } => {
                let mut page_buf = [0u8; PAGE_SIZE];
                let start = data_offset.saturating_add(rel_off as usize);
                if start < data.len() {
                    let take = (data.len() - start).min(PAGE_SIZE);
                    page_buf[..take].copy_from_slice(&data[start..start + take]);
                }
                if is_hw {
                    let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                    KERNEL_PMAP
                        .copy_to_mapped_vaddr(
                            rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + frame.phys_addr(),
                            &page_buf,
                        )
                        .map_err(|_| KernReturn::Failure)?;
                    if self.pmap_mode.map_4k(page_va, frame.phys_addr(), perms).is_err() {
                        dealloc_frame(frame);
                        return Err(KernReturn::ResourceShortage);
                    }
                    self.resident.insert(page_va, ResidentPage::ExclusiveHw(frame));
                } else {
                    self.resident
                        .insert(page_va, ResidentPage::SimulatedPrivate(Box::new(page_buf)));
                }
                self.inc_demand_fault();
                Ok(())
            }
            VmaSource::LazyFile {
                source,
                file_offset,
                valid_bytes,
            } => {
                // Pure BSS tail page beyond `valid_bytes`: fault as anonymous zero page!
                if rel_off >= valid_bytes {
                    if is_hw {
                        let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                        if self.pmap_mode.map_4k(page_va, frame.phys_addr(), perms).is_err() {
                            dealloc_frame(frame);
                            return Err(KernReturn::ResourceShortage);
                        }
                        self.resident.insert(page_va, ResidentPage::ExclusiveHw(frame));
                    } else {
                        self.resident.insert(
                            page_va,
                            ResidentPage::SimulatedPrivate(Box::new([0u8; PAGE_SIZE])),
                        );
                    }
                    self.inc_demand_fault();
                    return Ok(());
                }

                let valid_in_page = ((valid_bytes - rel_off) as usize).min(PAGE_SIZE);
                let file_page_off = file_offset + rel_off;

                if is_hw {
                    let sh_frame =
                        fetch_or_populate_hw_page_cache(&source, file_page_off, valid_in_page)?;
                    if for_write {
                        // Immediate private writable CoW copy of the cached file page
                        let mut orig = [0u8; PAGE_SIZE];
                        KERNEL_PMAP
                            .copy_from_mapped_vaddr(
                                rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + sh_frame.phys_addr(),
                                &mut orig,
                            )
                            .map_err(|_| KernReturn::Failure)?;
                        let priv_frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                        KERNEL_PMAP
                            .copy_to_mapped_vaddr(
                                rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + priv_frame.phys_addr(),
                                &orig,
                            )
                            .map_err(|_| KernReturn::Failure)?;
                        if self
                            .pmap_mode
                            .map_4k(page_va, priv_frame.phys_addr(), perms)
                            .is_err()
                        {
                            dealloc_frame(priv_frame);
                            return Err(KernReturn::ResourceShortage);
                        }
                        self.resident
                            .insert(page_va, ResidentPage::ExclusiveHw(priv_frame));
                        self.inc_cow_fault();
                    } else {
                        // Share the cached `SharedCowFrame` read-only across all `CR3`s!
                        let hw_perms = vma.prot.to_readonly_cow_perms();
                        self.pmap_mode
                            .map_4k(page_va, sh_frame.phys_addr(), hw_perms)
                            .map_err(|_| KernReturn::ResourceShortage)?;
                        self.resident.insert(
                            page_va,
                            ResidentPage::SharedHw {
                                frame: sh_frame,
                                cow_writable: vma.prot.writable,
                            },
                        );
                    }
                } else {
                    let sh_bytes =
                        fetch_or_populate_sim_page_cache(&source, file_page_off, valid_in_page)?;
                    if for_write {
                        self.resident.insert(
                            page_va,
                            ResidentPage::SimulatedPrivate(Box::new(*sh_bytes)),
                        );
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
                }
                self.inc_file_fault();
                self.inc_demand_fault();
                Ok(())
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
                    self.resident.insert(page_va, ResidentPage::ExternalPhys { phys_addr: pa, writable });
                } else if let Some(sim_vec) = sim_rw_pages {
                    let sp = sim_vec.get(idx).ok_or(KernReturn::InvalidAddress)?;
                    self.resident.insert(page_va, ResidentPage::SimulatedSharedRw(Arc::clone(sp)));
                } else {
                    let &pa = phys_addrs.get(idx).ok_or(KernReturn::InvalidAddress)?;
                    self.resident.insert(page_va, ResidentPage::ExternalPhys { phys_addr: pa, writable });
                }
                Ok(())
            }
        }
    }

    pub fn write_user_bytes(&mut self, vaddr: u64, data: &[u8]) -> Result<(), KernReturn> {
        if data.is_empty() {
            let page_va = vaddr & !0xFFFu64;
            let Some(vma) = self.find_vma_containing(page_va) else {
                return Err(KernReturn::InvalidAddress);
            };
            if !vma.prot.writable {
                return Err(KernReturn::ProtectionFailure);
            }
            return Ok(());
        }

        let end_va = vaddr
            .checked_add(data.len() as u64)
            .ok_or(KernReturn::InvalidAddress)?;
        if end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }

        // Pre-validate that every page in `[vaddr, end_va)` belongs to a writable VMA (and within unaligned_len if single-VMA)
        let first_page = vaddr & !0xFFFu64;
        let last_page = (end_va - 1) & !0xFFFu64;
        let mut p = first_page;
        while p <= last_page {
            let Some(vma) = self.find_vma_containing(p) else {
                return Err(KernReturn::InvalidAddress);
            };
            if !vma.prot.writable {
                return Err(KernReturn::ProtectionFailure);
            }
            p += PAGE_SIZE as u64;
        }

        let is_hw = self.uses_hardware_pmap();
        let mut written = 0usize;
        while written < data.len() {
            let cur_va = vaddr + (written as u64);
            let page_va = cur_va & !0xFFFu64;
            let page_off = (cur_va & 0xFFFu64) as usize;
            let chunk = (data.len() - written).min(PAGE_SIZE - page_off);

            self.ensure_page_resident(page_va, true)?;
            if is_hw {
                self.pmap_mode
                    .copy_to_mapped_vaddr(cur_va, &data[written..written + chunk])
                    .map_err(|_| KernReturn::ProtectionFailure)?;
            } else if let Some(ResidentPage::SimulatedPrivate(ref mut buf)) =
                self.resident.get_mut(&page_va)
            {
                buf[page_off..page_off + chunk].copy_from_slice(&data[written..written + chunk]);
            } else if let Some(ResidentPage::SimulatedSharedRw(ref sp)) = self.resident.get(&page_va) {
                sp.lock()[page_off..page_off + chunk].copy_from_slice(&data[written..written + chunk]);
            } else {
                return Err(KernReturn::ProtectionFailure);
            }
            written += chunk;
        }
        Ok(())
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

        let first_page = vaddr & !0xFFFu64;
        let last_page = (end_va - 1) & !0xFFFu64;
        let mut p = first_page;
        while p <= last_page {
            let Some(vma) = self.find_vma_containing(p) else {
                return Err(KernReturn::InvalidAddress);
            };
            if vma.prot.is_none() {
                return Err(KernReturn::ProtectionFailure);
            }
            p += PAGE_SIZE as u64;
        }

        let is_hw = self.uses_hardware_pmap();
        let mut out = vec![0u8; len];
        let mut copied = 0usize;
        while copied < len {
            let cur_va = vaddr + (copied as u64);
            let page_va = cur_va & !0xFFFu64;
            let page_off = (cur_va & 0xFFFu64) as usize;
            let chunk = (len - copied).min(PAGE_SIZE - page_off);

            self.ensure_page_resident(page_va, false)?;
            if is_hw {
                self.pmap_mode
                    .copy_from_mapped_vaddr(cur_va, &mut out[copied..copied + chunk])
                    .map_err(|_| KernReturn::InvalidAddress)?;
            } else {
                match self.resident.get(&page_va) {
                    Some(ResidentPage::SimulatedPrivate(buf)) => {
                        out[copied..copied + chunk]
                            .copy_from_slice(&buf[page_off..page_off + chunk]);
                    }
                    Some(ResidentPage::SimulatedShared { bytes, .. }) => {
                        out[copied..copied + chunk]
                            .copy_from_slice(&bytes[page_off..page_off + chunk]);
                    }
                    Some(ResidentPage::SimulatedSharedRw(sp)) => {
                        out[copied..copied + chunk]
                            .copy_from_slice(&sp.lock()[page_off..page_off + chunk]);
                    }
                    _ => return Err(KernReturn::InvalidAddress),
                }
            }
            copied += chunk;
        }
        Ok(out)
    }

    pub fn read_user_cstring(&mut self, vaddr: u64, max_len: usize) -> Result<String, KernReturn> {
        if vaddr >= USER_CANONICAL_LIMIT || max_len == 0 {
            return Err(KernReturn::InvalidAddress);
        }
        let mut raw = Vec::new();
        let mut cur_va = vaddr;
        while raw.len() < max_len {
            let page_off = (cur_va & 0xFFFu64) as usize;
            let rem_in_page = PAGE_SIZE - page_off;
            let take = (max_len - raw.len()).min(rem_in_page);
            let chunk = self.read_user_bytes(cur_va, take)?;
            if let Some(nul_pos) = chunk.iter().position(|&b| b == 0) {
                raw.extend_from_slice(&chunk[..nul_pos]);
                let s = core::str::from_utf8(&raw).map_err(|_| KernReturn::InvalidArgument)?;
                return Ok(String::from(s));
            }
            raw.extend_from_slice(&chunk);
            cur_va = cur_va
                .checked_add(take as u64)
                .ok_or(KernReturn::InvalidAddress)?;
        }
        Err(KernReturn::InvalidArgument)
    }

    pub fn map_driver_shared_pages(
        &mut self,
        phys_addrs: Vec<u64>,
        writable: bool,
    ) -> Result<(u64, usize), KernReturn> {
        if phys_addrs.is_empty() {
            return Err(KernReturn::InvalidArgument);
        }
        let size_bytes = phys_addrs.len() * PAGE_SIZE;
        let vaddr = self.reserve_va_range(size_bytes)?;
        let perms = if writable {
            PagePerms::USER_RW
        } else {
            PagePerms::USER_RO
        };
        let is_hw = self.uses_hardware_pmap();

        for (i, &pa) in phys_addrs.iter().enumerate() {
            let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
            if is_hw {
                self.pmap_mode
                    .map_4k(va, pa, perms)
                    .map_err(|_| KernReturn::ProtectionFailure)?;
            }
            self.resident.insert(
                va,
                ResidentPage::ExternalPhys {
                    phys_addr: pa,
                    writable,
                },
            );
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
                    sim_rw_pages: None,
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
        let is_hw = self.uses_hardware_pmap();
        for (i, sh) in template_pages.into_iter().enumerate() {
            let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
            if is_hw {
                self.pmap_mode
                    .map_4k(va, sh.phys_addr(), PagePerms::USER_RO)
                    .map_err(|_| KernReturn::ResourceShortage)?;
            }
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
        let Some(vma) = self.find_vma_containing(page_va) else {
            return false;
        };
        if vma.prot.is_none() {
            return false;
        }
        let is_write = (error_code & 0x2) != 0;
        let is_ifetch = (error_code & 0x10) != 0;
        if is_write && !vma.prot.writable {
            return false;
        }
        if is_ifetch && !vma.prot.executable {
            return false;
        }
        self.ensure_page_resident(page_va, is_write).is_ok()
    }

    /// Clones this `TaskVmSpace` into a brand-new isolated `CR3` (`UserPmap`) in `O(resident pages)`:
    /// - Preserves all lazy `LazyFile` and `AnonymousZero` VMAs without faulting untouched pages.
    /// - Converts writable `ExclusiveHw` frames into zero-copy `SharedCowFrame`s mapped read-only in BOTH parent & child!
    pub fn fork_cow_isolated_cr3(&mut self) -> Result<Self, KernReturn> {
        if !self.uses_hardware_pmap() {
            return Err(KernReturn::NotSupported);
        }
        let mut child = Self::new_isolated_cr3()?;
        child.next_vaddr = self.next_vaddr;
        child.vmas = self.vmas.clone();

        let page_vas: Vec<u64> = self.resident.keys().copied().collect();
        for page_va in page_vas {
            let Some(vma) = self.find_vma_containing(page_va).cloned() else {
                continue;
            };
            let entry = self.resident.remove(&page_va).unwrap();
            match entry {
                ResidentPage::ExclusiveHw(frame) => {
                    let sh = SharedCowFrame::from_owned_frame(frame);
                    let cow_w = vma.prot.writable;
                    let ro_perms = vma.prot.to_readonly_cow_perms();
                    if !vma.prot.is_none() {
                        self.pmap_mode
                            .map_4k(page_va, sh.phys_addr(), ro_perms)
                            .map_err(|_| KernReturn::ResourceShortage)?;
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
                    let ro_perms = vma.prot.to_readonly_cow_perms();
                    if !vma.prot.is_none() {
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
                    self.resident.insert(
                        page_va,
                        ResidentPage::SharedHw {
                            frame,
                            cow_writable,
                        },
                    );
                }
                ResidentPage::ExternalPhys {
                    phys_addr,
                    writable,
                } => {
                    if !vma.prot.is_none() {
                        let perms = vma.prot.to_page_perms()?;
                        child
                            .pmap_mode
                            .map_4k(page_va, phys_addr, perms)
                            .map_err(|_| KernReturn::ResourceShortage)?;
                    }
                    child.resident.insert(
                        page_va,
                        ResidentPage::ExternalPhys {
                            phys_addr,
                            writable,
                        },
                    );
                    self.resident.insert(
                        page_va,
                        ResidentPage::ExternalPhys {
                            phys_addr,
                            writable,
                        },
                    );
                }
                other => {
                    self.resident.insert(page_va, other);
                }
            }
        }
        Ok(child)
    }

    /// Clears all user-space VMAs and PTE mappings in place for `execve` (`#59`),
    /// preserving the `TaskVmSpace` and its hardware `CR3` `UserPmap` root!
    pub fn reset_for_execve(&mut self) {
        self.vmas.clear();
        let page_vas: Vec<u64> = self.resident.keys().copied().collect();
        for page_va in page_vas {
            if let Some(entry) = self.resident.remove(&page_va) {
                self.release_resident_page_entry(page_va, entry);
            }
        }
        self.next_vaddr = USER_TASK_VM_ALLOC_BASE;
        self.demand_faults_resolved = 0;
        self.cow_faults_resolved = 0;
        self.file_faults_resolved = 0;
    }

    /// Updates hardware PTE & logical permissions of `[vaddr .. vaddr + align_up(size_bytes, 4096))` (`mprotect` `#74`),
    /// splitting straddling VMAs at both boundaries and strictly enforcing `W^X`!
    pub fn mprotect_region(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
        prot: VmProt,
    ) -> Result<(), KernReturn> {
        if (vaddr & 0xFFF) != 0 || size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let new_perms = prot.to_page_perms()?;
        let aligned_size = align_up_page(size_bytes);
        let end_va = vaddr
            .checked_add(aligned_size as u64)
            .ok_or(KernReturn::InvalidAddress)?;
        if end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }

        if self.find_vma_containing(vaddr).is_none() {
            return Err(KernReturn::InvalidAddress);
        }

        self.split_vma_at(vaddr);
        self.split_vma_at(end_va);

        let vma_keys: Vec<u64> = self
            .vmas
            .range(vaddr..end_va)
            .map(|(&k, _)| k)
            .collect();
        if vma_keys.is_empty() {
            return Err(KernReturn::InvalidAddress);
        }
        for k in vma_keys {
            if let Some(vma) = self.vmas.get_mut(&k) {
                vma.prot = prot;
            }
        }

        let is_hw = self.uses_hardware_pmap();
        let res_keys: Vec<u64> = self
            .resident
            .range(vaddr..end_va)
            .map(|(&k, _)| k)
            .collect();
        for page_va in res_keys {
            if let Some(entry) = self.resident.get_mut(&page_va) {
                match entry {
                    ResidentPage::SharedHw {
                        frame,
                        cow_writable,
                    } => {
                        *cow_writable = prot.writable;
                        if is_hw {
                            if prot.is_none() {
                                let _ = self.pmap_mode.unmap_4k(page_va);
                            } else {
                                self.pmap_mode
                                    .map_4k(page_va, frame.phys_addr(), prot.to_readonly_cow_perms())
                                    .map_err(|_| KernReturn::ProtectionFailure)?;
                            }
                        }
                    }
                    ResidentPage::SimulatedShared { cow_writable, .. } => {
                        *cow_writable = prot.writable;
                    }
                    ResidentPage::ExclusiveHw(frame) => {
                        if is_hw {
                            if prot.is_none() {
                                let _ = self.pmap_mode.unmap_4k(page_va);
                            } else {
                                self.pmap_mode
                                    .map_4k(page_va, frame.phys_addr(), new_perms)
                                    .map_err(|_| KernReturn::ProtectionFailure)?;
                            }
                        }
                    }
                    ResidentPage::ExternalPhys { phys_addr, .. } => {
                        if is_hw {
                            if prot.is_none() {
                                let _ = self.pmap_mode.unmap_4k(page_va);
                            } else {
                                self.pmap_mode
                                    .map_4k(page_va, *phys_addr, new_perms)
                                    .map_err(|_| KernReturn::ProtectionFailure)?;
                            }
                        }
                    }
                    ResidentPage::SimulatedPrivate(_) | ResidentPage::SimulatedSharedRw(_) => {}
                }
            }
        }
        Ok(())
    }
}

impl Drop for TaskVmSpace {
    fn drop(&mut self) {
        self.vmas.clear();
        let page_vas: Vec<u64> = self.resident.keys().copied().collect();
        for page_va in page_vas {
            if let Some(entry) = self.resident.remove(&page_va) {
                self.release_resident_page_entry(page_va, entry);
            }
        }
    }
}

/// Bundled user/kernel `MachTask` context combining `IpcSpace` + `TaskVmSpace` + credentials.
pub struct MachTaskContext {
    pub pid: u32,
    pub uid: u32,
    euid: core::sync::atomic::AtomicU32,
    pub audit_token: crate::AuditToken,
    pub ipc: IrqSpinLock<crate::IpcSpace>,
    pub vm: IrqSpinLock<TaskVmSpace>,
    single_user_null_bootstrap: core::sync::atomic::AtomicBool,
    suspended: core::sync::atomic::AtomicBool,
    dyld_all_image_info: IrqSpinLock<(u64, u64)>,
    special_ports: IrqSpinLock<BTreeMap<i32, Arc<crate::IpcPort>>>,
    exception_ports: IrqSpinLock<Vec<(u32, Arc<crate::IpcPort>, i32, i32)>>,
    registered_ports: IrqSpinLock<Vec<Option<Arc<crate::IpcPort>>>>,
}

impl MachTaskContext {
    pub fn new(pid: u32, uid: u32, use_hardware_pmap: bool) -> Arc<Self> {
        Self::new_with_slot(pid, uid, use_hardware_pmap, 0)
    }

    pub fn new_with_slot(pid: u32, uid: u32, use_hardware_pmap: bool, slot: u64) -> Arc<Self> {
        let gid = if uid == 0 { 0 } else { 20 };
        Arc::new(Self {
            pid,
            uid,
            euid: core::sync::atomic::AtomicU32::new(uid),
            audit_token: crate::AuditToken::for_task(pid, uid, gid),
            ipc: IrqSpinLock::new(crate::IpcSpace::new(pid)),
            vm: IrqSpinLock::new(TaskVmSpace::with_slot(use_hardware_pmap, slot)),
            single_user_null_bootstrap: core::sync::atomic::AtomicBool::new(false),
            suspended: core::sync::atomic::AtomicBool::new(false),
            dyld_all_image_info: IrqSpinLock::new((0, 0)),
            special_ports: IrqSpinLock::new(BTreeMap::new()),
            exception_ports: IrqSpinLock::new(Vec::new()),
            registered_ports: IrqSpinLock::new(Vec::new()),
        })
    }

    pub fn new_isolated_cr3(pid: u32, uid: u32) -> Result<Arc<Self>, KernReturn> {
        let vm = TaskVmSpace::new_isolated_cr3()?;
        let gid = if uid == 0 { 0 } else { 20 };
        Ok(Arc::new(Self {
            pid,
            uid,
            euid: core::sync::atomic::AtomicU32::new(uid),
            audit_token: crate::AuditToken::for_task(pid, uid, gid),
            ipc: IrqSpinLock::new(crate::IpcSpace::new(pid)),
            vm: IrqSpinLock::new(vm),
            single_user_null_bootstrap: core::sync::atomic::AtomicBool::new(false),
            suspended: core::sync::atomic::AtomicBool::new(false),
            dyld_all_image_info: IrqSpinLock::new((0, 0)),
            special_ports: IrqSpinLock::new(BTreeMap::new()),
            exception_ports: IrqSpinLock::new(Vec::new()),
            registered_ports: IrqSpinLock::new(Vec::new()),
        }))
    }

    pub fn fork_cow_from(&self, child_pid: u32) -> Result<Arc<Self>, KernReturn> {
        let child_vm = self.vm.lock().fork_cow_isolated_cr3()?;
        let su = self.is_single_user_null_bootstrap();
        let di = *self.dyld_all_image_info.lock();
        let gid = if self.uid == 0 { 0 } else { 20 };
        let cur_euid = self.effective_uid();
        Ok(Arc::new(Self {
            pid: child_pid,
            uid: cur_euid,
            euid: core::sync::atomic::AtomicU32::new(cur_euid),
            audit_token: crate::AuditToken::for_task(child_pid, cur_euid, gid),
            ipc: IrqSpinLock::new(crate::IpcSpace::new(child_pid)),
            vm: IrqSpinLock::new(child_vm),
            single_user_null_bootstrap: core::sync::atomic::AtomicBool::new(su),
            suspended: core::sync::atomic::AtomicBool::new(false),
            dyld_all_image_info: IrqSpinLock::new(di),
            special_ports: IrqSpinLock::new(self.special_ports.lock().clone()),
            exception_ports: IrqSpinLock::new(self.exception_ports.lock().clone()),
            registered_ports: IrqSpinLock::new(self.registered_ports.lock().clone()),
        }))
    }

    #[inline]
    pub fn effective_uid(&self) -> u32 {
        self.euid.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_effective_uid(&self, uid: u32) {
        self.euid.store(uid, Ordering::Release);
    }

    #[inline]
    pub fn set_single_user_null_bootstrap(&self, enabled: bool) {
        self.single_user_null_bootstrap
            .store(enabled, Ordering::Release);
    }

    #[inline]
    pub fn is_single_user_null_bootstrap(&self) -> bool {
        self.single_user_null_bootstrap.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_dyld_all_image_info(&self, addr: u64, size: u64) {
        *self.dyld_all_image_info.lock() = (addr, size);
    }

    #[inline]
    pub fn dyld_all_image_info(&self) -> (u64, u64) {
        *self.dyld_all_image_info.lock()
    }

    pub fn set_special_port(&self, which: i32, port: Option<Arc<crate::IpcPort>>) {
        let mut g = self.special_ports.lock();
        if let Some(p) = port {
            g.insert(which, p);
        } else {
            g.remove(&which);
        }
    }

    pub fn get_special_port(&self, which: i32) -> Option<Arc<crate::IpcPort>> {
        self.special_ports
            .lock()
            .get(&which)
            .filter(|p| p.is_active())
            .cloned()
    }

    #[inline]
    pub fn set_suspended(&self, val: bool) {
        self.suspended.store(val, Ordering::Release);
    }

    #[inline]
    pub fn is_suspended(&self) -> bool {
        self.suspended.load(Ordering::Acquire)
    }

    pub fn inherit_ports_from(&self, parent: &Self) {
        if core::ptr::eq(self, parent) {
            return;
        }
        *self.special_ports.lock() = parent.special_ports.lock().clone();
        *self.exception_ports.lock() = parent.exception_ports.lock().clone();
        *self.registered_ports.lock() = parent.registered_ports.lock().clone();
    }

    pub fn set_exception_port(
        &self,
        mask: u32,
        port: Option<Arc<crate::IpcPort>>,
        behavior: i32,
        flavor: i32,
    ) {
        let mut g = self.exception_ports.lock();
        g.retain(|(m, _, _, _)| (*m & mask) == 0);
        if let Some(p) = port {
            g.push((mask, p, behavior, flavor));
        }
    }

    pub fn get_exception_ports(&self, mask: u32) -> Vec<(u32, Arc<crate::IpcPort>, i32, i32)> {
        self.exception_ports
            .lock()
            .iter()
            .filter(|(m, p, _, _)| (*m & mask) != 0 && p.is_active())
            .cloned()
            .collect()
    }

    pub fn set_registered_ports(&self, ports: Vec<Option<Arc<crate::IpcPort>>>) {
        *self.registered_ports.lock() = ports;
    }

    pub fn get_registered_ports(&self) -> Vec<Option<Arc<crate::IpcPort>>> {
        self.registered_ports.lock().clone()
    }
}
