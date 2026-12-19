#![forbid(unsafe_code)]

//! `TaskVmSpace` Driver/Shared Physical Page Mapping, Lazy Demand-Zero, Hardware CoW, & `#PF` Handler.

use super::*;

impl TaskVmSpace {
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
                user_tag: 0,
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
                user_tag: 0,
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
                user_tag: 0,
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
