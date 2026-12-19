#![forbid(unsafe_code)]

//! Sub-Range Shared Page Pinning (`export_or_pin_shared_range`) and
//! `MachNamedMemoryEntry` Creation (`create_mach_named_memory_entry`).

use super::*;

#[path = "sparse_snapshot_p63.rs"]
mod sparse_snapshot_p63;
pub use self::sparse_snapshot_p63::*;

static NEXT_PINNED_SIM_PA: AtomicU64 = AtomicU64::new(0x0000_7000_0000_0000);

impl TaskVmSpace {
    fn export_copy_out_hw_page(
        &mut self,
        page_va: u64,
        src_pa: u64,
        vma_prot: VmProt,
        vma_jit: bool,
        was_borrowed: bool,
    ) -> Result<(u64, Arc<SharedCowFrame>), KernReturn> {
        let priv_frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
        let pa = priv_frame.phys_addr();
        if let Err(e) = fault_io::copy_phys_page(src_pa, pa) {
            dealloc_frame(priv_frame);
            return Err(e);
        }
        if !vma_prot.is_none() {
            let perms = vma_prot.to_page_perms_allow_jit(vma_jit)?;
            if self.pmap_mode.map_4k_for_vma(page_va, pa, perms, vma_jit).is_err() {
                dealloc_frame(priv_frame);
                return Err(KernReturn::ResourceShortage);
            }
        } else if was_borrowed {
            let _ = self.pmap_mode.unmap_4k_no_shootdown(page_va);
        }
        if was_borrowed {
            self.borrowed_ro_pages = self.borrowed_ro_pages.saturating_sub(1);
        }
        let priv_scf = SharedCowFrame::from_owned_frame(priv_frame);
        self.resident.insert(
            page_va,
            ResidentPage::ExternalPhys { phys_addr: pa, writable: vma_prot.writable },
        );
        Ok((pa, priv_scf))
    }

    /// Splits Process A's VMA tree at `[page_start, page_start + span)` and pins/promotes ONLY the
    /// exact sub-range pages into live zero-copy shared frames (`mach_make_memory_entry_64` & `mach_vm_remap`).
    pub fn export_or_pin_shared_range(
        &mut self,
        start_va: u64,
        size_bytes: usize,
        require_writable: bool,
    ) -> Result<PinnedSharedRange, KernReturn> {
        if size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let page_start = start_va & !0xFFFu64;
        let in_off = (start_va & 0xFFFu64) as usize;
        let span = align_up_page(size_bytes.checked_add(in_off).ok_or(KernReturn::InvalidArgument)?);
        let end_va = page_start.checked_add(span as u64).ok_or(KernReturn::InvalidAddress)?;
        if page_start == 0 || end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }

        let mut min_prot = VmProt { readable: true, writable: true, executable: true };
        let mut cur = page_start;
        while cur < end_va {
            let Some(vma) = self.find_vma_containing(cur) else {
                return Err(KernReturn::InvalidAddress);
            };
            if require_writable && !vma.prot.writable {
                return Err(KernReturn::ProtectionFailure);
            }
            if !vma.prot.is_none() && !vma.prot.readable && !vma.prot.executable {
                return Err(KernReturn::ProtectionFailure);
            }
            min_prot.readable &= vma.prot.readable;
            min_prot.writable &= vma.prot.writable;
            min_prot.executable &= vma.prot.executable;
            cur = vma.end_vaddr();
        }
        if min_prot.writable && min_prot.executable {
            min_prot.executable = false;
        }

        self.split_vma_at(page_start);
        self.split_vma_at(end_va);

        let is_hw = self.uses_hardware_pmap();
        let page_count = span / PAGE_SIZE;
        let mut phys_addrs = Vec::with_capacity(page_count);
        let mut pinned_frames: Vec<Arc<SharedCowFrame>> = Vec::new();
        let mut sim_pages: Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>> =
            if is_hw { Vec::new() } else { Vec::with_capacity(page_count) };

        for i in 0..page_count {
            let page_va = page_start + (i as u64) * (PAGE_SIZE as u64);
            let (vma_prot, vma_jit, existing_ka, existing_pa) = {
                let vma = self.find_vma_containing(page_va).ok_or(KernReturn::InvalidAddress)?;
                let rel_idx = ((page_va - vma.start_vaddr) as usize) / PAGE_SIZE;
                let (ka, pa_opt) = if let VmaSource::DriverSharedPhys {
                    ref phys_addrs,
                    base_index,
                    ref keep_alive_frames,
                    ..
                } = vma.source
                {
                    (keep_alive_frames.clone(), phys_addrs.get(base_index + rel_idx).copied())
                } else {
                    (None, None)
                };
                (vma.prot, vma.is_jit, ka, pa_opt)
            };

            if vma_prot.is_none() && !self.resident.contains_key(&page_va) {
                if is_hw {
                    let scf = SharedCowFrame::alloc_with_data(&[])?;
                    let pa = scf.phys_addr();
                    phys_addrs.push(pa);
                    pinned_frames.push(scf);
                    self.resident.insert(
                        page_va,
                        ResidentPage::ExternalPhys { phys_addr: pa, writable: false },
                    );
                } else {
                    let sim_pa = existing_pa.unwrap_or_else(|| {
                        NEXT_PINNED_SIM_PA.fetch_add(PAGE_SIZE as u64, Ordering::Relaxed)
                    });
                    let cell = Arc::new(IrqSpinLock::new([0u8; PAGE_SIZE]));
                    phys_addrs.push(sim_pa);
                    sim_pages.push(Arc::clone(&cell));
                    self.resident.insert(page_va, ResidentPage::SimulatedSharedRw(cell));
                }
                continue;
            }

            let _ =
                self.ensure_page_resident_with_prot(page_va, vma_prot, vma_jit, vma_prot.writable)?;
            if let Some(entry) = self.resident.remove(&page_va) {
                if is_hw {
                    match entry {
                        ResidentPage::ExclusiveHw(frame) => {
                            let scf = SharedCowFrame::from_owned_frame(frame);
                            let pa = scf.phys_addr();
                            phys_addrs.push(pa);
                            pinned_frames.push(scf);
                            self.resident.insert(
                                page_va,
                                ResidentPage::ExternalPhys { phys_addr: pa, writable: vma_prot.writable },
                            );
                        }
                        ResidentPage::SharedHw { frame, .. } => {
                            let (pa, priv_scf) = self.export_copy_out_hw_page(
                                page_va, frame.phys_addr(), vma_prot, vma_jit, false,
                            )?;
                            phys_addrs.push(pa);
                            pinned_frames.push(priv_scf);
                        }
                        ResidentPage::ExternalPhys { phys_addr, writable } => {
                            phys_addrs.push(phys_addr);
                            if let Some(found) = existing_ka
                                .as_ref()
                                .and_then(|v| v.iter().find(|f| f.phys_addr() == phys_addr))
                            {
                                pinned_frames.push(Arc::clone(found));
                            }
                            self.resident
                                .insert(page_va, ResidentPage::ExternalPhys { phys_addr, writable });
                        }
                        other => {
                            self.resident.insert(page_va, other);
                            return Err(KernReturn::Failure);
                        }
                    }
                } else {
                    let sim_pa = existing_pa.unwrap_or_else(|| {
                        NEXT_PINNED_SIM_PA.fetch_add(PAGE_SIZE as u64, Ordering::Relaxed)
                    });
                    let cell = match entry {
                        ResidentPage::SimulatedPrivate(boxed) => Arc::new(IrqSpinLock::new(*boxed)),
                        ResidentPage::SimulatedShared { bytes, .. } => {
                            Arc::new(IrqSpinLock::new(*bytes))
                        }
                        ResidentPage::SimulatedSharedRw(existing_cell) => existing_cell,
                        ResidentPage::ExternalPhys { phys_addr, .. } => {
                            fault_io::lookup_or_create_sim_driver_page(phys_addr)
                        }
                        other => {
                            self.resident.insert(page_va, other);
                            return Err(KernReturn::Failure);
                        }
                    };
                    phys_addrs.push(sim_pa);
                    sim_pages.push(Arc::clone(&cell));
                    self.resident.insert(page_va, ResidentPage::SimulatedSharedRw(cell));
                }
            } else {
                let borrowed_pa = self
                    .pmap_mode
                    .translate_borrowed_ro_4k(page_va)
                    .ok_or(KernReturn::InvalidAddress)?;
                if is_hw {
                    let (pa, priv_scf) =
                        self.export_copy_out_hw_page(page_va, borrowed_pa, vma_prot, vma_jit, true)?;
                    phys_addrs.push(pa);
                    pinned_frames.push(priv_scf);
                } else {
                    let sim_pa = existing_pa.unwrap_or_else(|| {
                        NEXT_PINNED_SIM_PA.fetch_add(PAGE_SIZE as u64, Ordering::Relaxed)
                    });
                    let copied = cache::clone_immutable_sim_frame_box(borrowed_pa)
                        .ok_or(KernReturn::Failure)?;
                    let _ = self.pmap_mode.unmap_4k_no_shootdown(page_va);
                    self.borrowed_ro_pages = self.borrowed_ro_pages.saturating_sub(1);
                    let cell = Arc::new(IrqSpinLock::new(*copied));
                    phys_addrs.push(sim_pa);
                    sim_pages.push(Arc::clone(&cell));
                    self.resident.insert(page_va, ResidentPage::SimulatedSharedRw(cell));
                }
            }
        }

        let phys_arc = Arc::new(phys_addrs);
        let ka_arc = if pinned_frames.is_empty() { None } else { Some(Arc::new(pinned_frames)) };
        let sim_arc = if is_hw { None } else { Some(Arc::new(sim_pages)) };

        let split_keys: Vec<u64> = self.vmas.range(page_start..end_va).map(|(&k, _)| k).collect();
        for k in split_keys {
            if let Some(vma) = self.vmas.get_mut(&k) {
                let base_idx = ((vma.start_vaddr - page_start) as usize) / PAGE_SIZE;
                vma.source = VmaSource::DriverSharedPhys {
                    phys_addrs: Arc::clone(&phys_arc),
                    base_index: base_idx,
                    writable: vma.prot.writable,
                    mapped_in_pmap: is_hw && !vma.prot.is_none(),
                    keep_alive_frames: ka_arc.clone(),
                    sim_rw_pages: sim_arc.clone(),
                };
            }
        }

        Ok((min_prot, phys_arc, ka_arc, sim_arc))
    }

    /// Creates a `MachNamedMemoryEntry` (`mach_make_memory_entry_64`, `MIG 4817` / `203` / `215`).
    pub fn create_mach_named_memory_entry(
        &mut self,
        req_size: usize,
        offset_va: u64,
        permission: i32,
    ) -> Result<(Arc<crate::MachNamedMemoryEntry>, u64), KernReturn> {
        const MAP_MEM_NAMED_CREATE_MASK: i32 = 0x0002_0000 | 0x0200_0000;
        const MAP_MEM_VM_COPY: i32 = 0x0020_0000;
        const VM_PROT_IS_MASK_FLAG: i32 = 0x40;

        if req_size == 0 || req_size > 256 * 1024 * 1024 {
            return Err(KernReturn::InvalidArgument);
        }
        let prot_bits = if (permission & 0x07) == 0 { 0x03 } else { permission & 0x07 };
        let _ = VmProt::from_mach_prot(prot_bits)?;

        if (permission & MAP_MEM_NAMED_CREATE_MASK) != 0 || offset_va == 0 {
            let aligned = align_up_page(req_size);
            let pages = aligned / PAGE_SIZE;
            let is_hw = self.uses_hardware_pmap();
            let mut phys_addrs = Vec::with_capacity(pages);
            let (keep_alive_frames, sim_rw_pages) = if is_hw {
                let mut frames = Vec::with_capacity(pages);
                for _ in 0..pages {
                    let scf = SharedCowFrame::alloc_with_data(&[])?;
                    phys_addrs.push(scf.phys_addr());
                    frames.push(scf);
                }
                (Some(Arc::new(frames)), None)
            } else {
                let mut sim_pages = Vec::with_capacity(pages);
                for _ in 0..pages {
                    phys_addrs
                        .push(NEXT_PINNED_SIM_PA.fetch_add(PAGE_SIZE as u64, Ordering::Relaxed));
                    sim_pages.push(Arc::new(IrqSpinLock::new([0u8; PAGE_SIZE])));
                }
                (None, Some(Arc::new(sim_pages)))
            };
            let entry = Arc::new(crate::MachNamedMemoryEntry {
                byte_len: aligned,
                protection: prot_bits,
                data_offset: 0,
                backing: crate::NamedEntryBacking::SharedPages {
                    phys_addrs: Arc::new(phys_addrs),
                    keep_alive_frames,
                    sim_rw_pages,
                },
            });
            return Ok((entry, aligned as u64));
        }

        if (permission & MAP_MEM_VM_COPY) != 0 {
            let bytes = self.read_user_bytes(offset_va, req_size)?;
            let out_len = bytes.len();
            let entry = Arc::new(crate::MachNamedMemoryEntry {
                byte_len: out_len,
                protection: prot_bits,
                data_offset: 0,
                backing: crate::NamedEntryBacking::CopyBytes(Arc::new(bytes)),
            });
            return Ok((entry, out_len as u64));
        }

        let is_mask = (permission & VM_PROT_IS_MASK_FLAG) != 0;
        let (min_prot, phys_addrs, keep_alive_frames, sim_rw_pages) =
            self.export_or_pin_shared_range(offset_va, req_size, !is_mask && (prot_bits & 0x02) != 0)?;
        let eff_prot = if is_mask { prot_bits & min_prot.to_mach_prot() } else { prot_bits };
        let aligned_bytes = phys_addrs.len() * PAGE_SIZE;
        let entry = Arc::new(crate::MachNamedMemoryEntry {
            byte_len: aligned_bytes,
            protection: eff_prot,
            data_offset: (offset_va & 0xFFF) as u16,
            backing: crate::NamedEntryBacking::SharedPages {
                phys_addrs,
                keep_alive_frames,
                sim_rw_pages,
            },
        });
        Ok((entry, aligned_bytes as u64))
    }
}
