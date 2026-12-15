//! `MachTaskContext` and `TaskVmSpace` lifecycle, protection (`mprotect`), and OOL buffer helpers.

use super::*;

/// Bundled user/kernel `MachTask` context combining `IpcSpace` + `TaskVmSpace` + credentials.
pub struct MachTaskContext {
    pub pid: u32,
    pub uid: u32,
    euid: core::sync::atomic::AtomicU32,
    pub audit_token: crate::AuditToken,
    audit_live: IrqSpinLock<crate::AuditToken>,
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
        let tok = crate::AuditToken::for_task(pid, uid, gid);
        Arc::new(Self {
            pid,
            uid,
            euid: core::sync::atomic::AtomicU32::new(uid),
            audit_token: tok,
            audit_live: IrqSpinLock::new(tok),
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
        let tok = crate::AuditToken::for_task(pid, uid, gid);
        Ok(Arc::new(Self {
            pid,
            uid,
            euid: core::sync::atomic::AtomicU32::new(uid),
            audit_token: tok,
            audit_live: IrqSpinLock::new(tok),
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
        let cur_euid = self.effective_uid();
        let gid = if cur_euid == 0 { 0 } else { 20 };
        let parent_tok = self.current_audit_token();
        let fresh_pv = crate::AuditToken::for_task(child_pid, cur_euid, gid).vals[7];
        let child_tok = crate::AuditToken {
            vals: [
                parent_tok.vals[0],
                parent_tok.vals[1],
                parent_tok.vals[2],
                parent_tok.vals[3],
                parent_tok.vals[4],
                child_pid,
                parent_tok.vals[6],
                fresh_pv,
            ],
        };
        Ok(Arc::new(Self {
            pid: child_pid,
            uid: cur_euid,
            euid: core::sync::atomic::AtomicU32::new(cur_euid),
            audit_token: child_tok,
            audit_live: IrqSpinLock::new(child_tok),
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
    pub fn current_audit_token(&self) -> crate::AuditToken {
        *self.audit_live.lock()
    }

    pub fn update_audit_credentials(&self, ruid: u32, euid: u32, rgid: u32, egid: u32) {
        let mut g = self.audit_live.lock();
        g.vals[1] = euid;
        g.vals[2] = egid;
        g.vals[3] = ruid;
        g.vals[4] = rgid;
    }

    pub fn update_audit_session(&self, auid: u32, asid: u32) {
        let mut g = self.audit_live.lock();
        g.vals[0] = auid;
        g.vals[6] = asid;
    }

    #[inline]
    pub fn effective_uid(&self) -> u32 {
        self.euid.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_effective_uid(&self, uid: u32) {
        self.euid.store(uid, Ordering::Release)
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

impl TaskVmSpace {
    fn clear_all_resident_pages_batched(&mut self) {
        let mut min_va: Option<u64> = None;
        let mut max_va: u64 = 0;
        let page_vas: Vec<u64> = self.resident.keys().copied().collect();
        for page_va in page_vas {
            if let Some(entry) = self.resident.remove(&page_va) {
                if self.release_resident_page_no_shootdown(page_va, entry) {
                    min_va = Some(min_va.map_or(page_va, |m| m.min(page_va)));
                    max_va = max_va.max(page_va);
                }
            }
        }
        if let Some(lo) = min_va {
            let page_count = (((max_va - lo) / (PAGE_SIZE as u64)) + 1) as usize;
            self.pmap_mode.shootdown_tlb_range(lo, page_count);
        }
    }

    /// Clears all user-space VMAs and PTE mappings in place for `execve` (`#59`),
    /// preserving the `TaskVmSpace` and its hardware `CR3` `UserPmap` root!
    pub fn reset_for_execve(&mut self) {
        self.vmas.clear();
        self.clear_all_resident_pages_batched();
        self.next_vaddr = USER_TASK_VM_ALLOC_BASE;
        self.demand_faults_resolved = 0;
        self.cow_faults_resolved = 0;
        self.file_faults_resolved = 0;
    }

    fn update_hw_pte_perms_no_shootdown(
        &self,
        page_va: u64,
        phys_addr: u64,
        prot_is_none: bool,
        perms: PagePerms,
    ) -> Result<bool, KernReturn> {
        if prot_is_none {
            Ok(self.pmap_mode.unmap_4k_no_shootdown(page_va).is_ok())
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

    /// Updates hardware PTE & logical permissions of `[vaddr .. vaddr + align_up(size_bytes, 4096))` (`mprotect` `#74`),
    /// splitting straddling VMAs at both boundaries, enforcing `W^X`, and issuing at most 1 batched TLB shootdown!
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
        if end_va > USER_CANONICAL_LIMIT || self.find_vma_containing(vaddr).is_none() {
            return Err(KernReturn::InvalidAddress);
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
            }
        }

        let is_hw = self.uses_hardware_pmap();
        let is_none = prot.is_none();
        let ro_cow_perms = prot.to_readonly_cow_perms();
        let res_keys: Vec<u64> = self.resident.range(vaddr..end_va).map(|(&k, _)| k).collect();
        let mut min_mod_va: Option<u64> = None;
        let mut max_mod_va: u64 = 0;
        for page_va in res_keys {
            let modified = match self.resident.get_mut(&page_va) {
                Some(ResidentPage::SharedHw {
                    frame,
                    cow_writable,
                }) => {
                    *cow_writable = prot.writable;
                    let pa = frame.phys_addr();
                    is_hw
                        && self.update_hw_pte_perms_no_shootdown(
                            page_va,
                            pa,
                            is_none,
                            ro_cow_perms,
                        )?
                }
                Some(ResidentPage::SimulatedShared { cow_writable, .. }) => {
                    *cow_writable = prot.writable;
                    false
                }
                Some(ResidentPage::ExclusiveHw(frame)) => {
                    let pa = frame.phys_addr();
                    is_hw
                        && self.update_hw_pte_perms_no_shootdown(page_va, pa, is_none, new_perms)?
                }
                Some(ResidentPage::ExternalPhys { phys_addr, .. }) => {
                    let pa = *phys_addr;
                    is_hw
                        && self.update_hw_pte_perms_no_shootdown(page_va, pa, is_none, new_perms)?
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

    #[inline]
    pub fn protect_range(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
        prot: VmProt,
    ) -> Result<(), KernReturn> {
        self.mprotect_region(vaddr, size_bytes, prot)
    }

    pub fn map_ool_readonly(&mut self, data: Arc<Vec<u8>>) -> Result<u64, KernReturn> {
        if data.is_empty() {
            return Err(KernReturn::InvalidArgument);
        }
        let size = data.len();
        let aligned_size = align_up_page(size);
        let vaddr = self.reserve_va_range(aligned_size)?;

        if self.uses_hardware_pmap() {
            let pages = aligned_size / PAGE_SIZE;
            for i in 0..pages {
                let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                let pa = frame.phys_addr();
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                self.pmap_mode
                    .map_4k(va, pa, PagePerms::USER_RO)
                    .map_err(|_| KernReturn::ResourceShortage)?;
                let chunk_start = i * PAGE_SIZE;
                let chunk_end = (chunk_start + PAGE_SIZE).min(size);
                let slice = &data[chunk_start..chunk_end];
                if rxnu_hal::mm::copy_to_phys(pa, slice).is_err() {
                    self.pmap_mode
                        .copy_to_mapped_vaddr(va, slice)
                        .map_err(|_| KernReturn::Failure)?;
                }
                self.resident.insert(va, ResidentPage::ExclusiveHw(frame));
            }
        } else {
            let pages = aligned_size / PAGE_SIZE;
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
                source: VmaSource::StaticBuffer {
                    data,
                    data_offset: 0,
                },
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
                let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                self.pmap_mode
                    .map_4k(va, frame.phys_addr(), PagePerms::USER_RW)
                    .map_err(|_| KernReturn::ResourceShortage)?;
                self.resident.insert(va, ResidentPage::ExclusiveHw(frame));
            }
        } else {
            for i in 0..pages {
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                self.resident.insert(
                    va,
                    ResidentPage::SimulatedPrivate(Box::new([0u8; PAGE_SIZE])),
                );
            }
        }

        self.vmas.insert(
            vaddr,
            VmaArea {
                start_vaddr: vaddr,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot: VmProt::RW,
                source: VmaSource::AnonymousZero,
            },
        );
        Ok(vaddr)
    }

    /// Maximum Out-of-Line (`MACH_MSG_OOL_DESCRIPTOR`) transfer size (`16 MiB`) preventing kernel heap DoS.
    pub const MAX_OOL_INPUT_BYTES: usize = 16 * 1024 * 1024;

    pub fn acquire_ool_input(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
    ) -> Result<Arc<Vec<u8>>, KernReturn> {
        if size_bytes > Self::MAX_OOL_INPUT_BYTES {
            return Err(KernReturn::ResourceShortage);
        }
        if let Some(vma) = self.find_vma_containing(vaddr) {
            let offset = (vaddr - vma.start_vaddr) as usize;
            if offset.saturating_add(size_bytes) <= vma.unaligned_len {
                if let VmaSource::StaticBuffer {
                    ref data,
                    data_offset,
                } = vma.source
                {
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
        let bytes = self.read_user_bytes(vaddr, size_bytes)?;
        Ok(Arc::new(bytes))
    }
}

impl Drop for TaskVmSpace {
    fn drop(&mut self) {
        self.vmas.clear();
        self.clear_all_resident_pages_batched();
    }
}
