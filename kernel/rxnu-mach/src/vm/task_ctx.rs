//! `MachTaskContext` and `TaskVmSpace` lifecycle, `fork` CoW, `MAP_JIT`-aware `mprotect`,
//! zero-copy `MachNamedMemoryEntry` sub-range pinning, and OOL buffer helpers.

use super::*;

static NEXT_PINNED_SIM_PA: AtomicU64 = AtomicU64::new(0x7000_0000_0000);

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
    suspended_thread_count: core::sync::atomic::AtomicU32,
    suspended_threads: IrqSpinLock<BTreeMap<u64, u32>>,
    dyld_all_image_info: IrqSpinLock<(u64, u64)>,
    special_ports: IrqSpinLock<BTreeMap<i32, Arc<crate::IpcPort>>>,
    exception_ports: IrqSpinLock<Vec<(u32, Arc<crate::IpcPort>, i32, i32)>>,
    registered_ports: IrqSpinLock<Vec<Option<Arc<crate::IpcPort>>>>,
}

impl MachTaskContext {
    fn from_vm(pid: u32, uid: u32, vm: TaskVmSpace) -> Arc<Self> {
        let gid = if uid == 0 { 0 } else { 20 };
        let tok = crate::AuditToken::for_task(pid, uid, gid);
        Arc::new(Self {
            pid,
            uid,
            euid: core::sync::atomic::AtomicU32::new(uid),
            audit_token: tok,
            audit_live: IrqSpinLock::new(tok),
            ipc: IrqSpinLock::new(crate::IpcSpace::new(pid)),
            vm: IrqSpinLock::new(vm),
            single_user_null_bootstrap: core::sync::atomic::AtomicBool::new(false),
            suspended: core::sync::atomic::AtomicBool::new(false),
            suspended_thread_count: core::sync::atomic::AtomicU32::new(0),
            suspended_threads: IrqSpinLock::new(BTreeMap::new()),
            dyld_all_image_info: IrqSpinLock::new((0, 0)),
            special_ports: IrqSpinLock::new(BTreeMap::new()),
            exception_ports: IrqSpinLock::new(Vec::new()),
            registered_ports: IrqSpinLock::new(Vec::new()),
        })
    }

    pub fn new(pid: u32, uid: u32, use_hardware_pmap: bool) -> Arc<Self> {
        Self::new_with_slot(pid, uid, use_hardware_pmap, 0)
    }

    pub fn new_with_slot(pid: u32, uid: u32, use_hardware_pmap: bool, slot: u64) -> Arc<Self> {
        Self::from_vm(pid, uid, TaskVmSpace::with_slot(use_hardware_pmap, slot))
    }

    pub fn new_isolated_cr3(pid: u32, uid: u32) -> Result<Arc<Self>, KernReturn> {
        Ok(Self::from_vm(pid, uid, TaskVmSpace::new_isolated_cr3()?))
    }

    pub fn fork_cow_from(&self, child_pid: u32) -> Result<Arc<Self>, KernReturn> {
        let child_vm = self.vm.lock().fork_cow_isolated_cr3()?;
        let su = self.is_single_user_null_bootstrap();
        let di = *self.dyld_all_image_info.lock();
        let cur_euid = self.effective_uid();
        let gid = if cur_euid == 0 { 0 } else { 20 };
        let p = self.current_audit_token().vals;
        let fresh_pv = crate::AuditToken::for_task(child_pid, cur_euid, gid).vals[7];
        let child_tok = crate::AuditToken {
            vals: [p[0], p[1], p[2], p[3], p[4], child_pid, p[6], fresh_pv],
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
            suspended_thread_count: core::sync::atomic::AtomicU32::new(0),
            suspended_threads: IrqSpinLock::new(BTreeMap::new()),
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
        self.euid.store(uid, Ordering::Release);
    }

    #[inline]
    pub fn set_single_user_null_bootstrap(&self, enabled: bool) {
        self.single_user_null_bootstrap.store(enabled, Ordering::Release);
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
        self.special_ports.lock().get(&which).filter(|p| p.is_active()).cloned()
    }

    #[inline]
    pub fn set_suspended(&self, val: bool) {
        self.suspended.store(val, Ordering::Release);
    }

    #[inline]
    pub fn is_suspended(&self) -> bool {
        self.suspended.load(Ordering::Acquire)
    }

    pub fn suspend_thread(&self, tid: u64) {
        let mut g = self.suspended_threads.lock();
        let entry = g.entry(tid).or_insert(0);
        if *entry == 0 {
            self.suspended_thread_count.fetch_add(1, Ordering::Release);
        }
        *entry = entry.saturating_add(1);
    }

    pub fn resume_thread(&self, tid: u64) {
        let mut g = self.suspended_threads.lock();
        if let Some(cnt) = g.get_mut(&tid) {
            if *cnt <= 1 {
                g.remove(&tid);
                self.suspended_thread_count
                    .store(g.len() as u32, Ordering::Release);
            } else {
                *cnt -= 1;
            }
        }
    }

    pub fn clear_thread_suspended(&self, tid: u64) {
        if self.suspended_thread_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut g = self.suspended_threads.lock();
        if g.remove(&tid).is_some() {
            self.suspended_thread_count
                .store(g.len() as u32, Ordering::Release);
        }
    }

    pub fn clear_suspended_threads(&self) {
        if self.suspended_thread_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut g = self.suspended_threads.lock();
        g.clear();
        self.suspended_thread_count.store(0, Ordering::Release);
    }

    #[inline]
    pub fn thread_suspend_count(&self, tid: u64) -> u32 {
        if self.suspended_thread_count.load(Ordering::Acquire) == 0 {
            return 0;
        }
        self.suspended_threads.lock().get(&tid).copied().unwrap_or(0)
    }

    #[inline]
    pub fn is_thread_suspended(&self, tid: u64) -> bool {
        self.thread_suspend_count(tid) > 0
    }

    #[inline]
    pub fn is_task_or_thread_suspended(&self, tid: u64) -> bool {
        self.is_suspended() || self.is_thread_suspended(tid)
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

    #[inline]
    pub fn set_registered_ports(&self, ports: Vec<Option<Arc<crate::IpcPort>>>) {
        *self.registered_ports.lock() = ports;
    }

    #[inline]
    pub fn get_registered_ports(&self) -> Vec<Option<Arc<crate::IpcPort>>> {
        self.registered_ports.lock().clone()
    }
}

/// Return tuple for `TaskVmSpace::export_or_pin_shared_range`.
pub type PinnedSharedRange = (
    VmProt,
    Arc<Vec<u64>>,
    Option<Arc<Vec<Arc<SharedCowFrame>>>>,
    Option<Arc<Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>>>,
);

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

    /// Clears all user-space VMAs and PTE mappings in place for `execve` (`#59`).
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

        if allow_jit_rwx && prot.writable && prot.executable {
            let mut cur = vaddr;
            while cur < end_va {
                let Some(vma) = self.find_vma_containing(cur) else {
                    return Err(KernReturn::InvalidAddress);
                };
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
                Some(ResidentPage::SharedHw { frame, cow_writable }) => {
                    *cow_writable = prot.writable;
                    let pa = frame.phys_addr();
                    is_hw && self.update_hw_pte_perms_no_shootdown(page_va, pa, is_none, ro_cow_perms, false)?
                }
                Some(ResidentPage::SimulatedShared { cow_writable, .. }) => {
                    *cow_writable = prot.writable;
                    false
                }
                Some(ResidentPage::ExclusiveHw(frame)) => {
                    let pa = frame.phys_addr();
                    is_hw && self.update_hw_pte_perms_no_shootdown(page_va, pa, is_none, new_perms, allow_jit_rwx)?
                }
                Some(ResidentPage::ExternalPhys { phys_addr, writable }) => {
                    *writable = prot.writable;
                    let pa = *phys_addr;
                    is_hw && self.update_hw_pte_perms_no_shootdown(page_va, pa, is_none, new_perms, allow_jit_rwx)?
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

    /// Updates hardware PTE & logical permissions of `[vaddr .. vaddr + align_up(size_bytes, 4096))` (`mprotect` `#74`).
    pub fn mprotect_region(&mut self, vaddr: u64, size_bytes: usize, prot: VmProt) -> Result<(), KernReturn> {
        self.mprotect_region_inner(vaddr, size_bytes, prot, false)
    }

    /// Raw Mach/POSIX `mprotect` / `mach_vm_protect` entry point supporting `PROT_READ | PROT_WRITE | PROT_EXEC`
    /// (`RWX`) strictly on VMAs created via `MAP_JIT` (`vma.is_jit == true`), while rejecting `W+X` on non-JIT VMAs!
    pub fn mprotect_region_raw(&mut self, vaddr: u64, size_bytes: usize, raw_prot: i32) -> Result<(), KernReturn> {
        let masked = raw_prot & 0x07;
        if (masked & 0x06) != 0x06 {
            self.mprotect_region(vaddr, size_bytes, VmProt::from_mach_prot(masked)?)
        } else {
            self.mprotect_region_inner(vaddr, size_bytes, VmProt::from_mach_prot_for_jit(masked, true)?, true)
        }
    }

    #[inline]
    pub fn protect_range(&mut self, vaddr: u64, size_bytes: usize, prot: VmProt) -> Result<(), KernReturn> {
        self.mprotect_region(vaddr, size_bytes, prot)
    }

    /// Clones this `TaskVmSpace` into a brand-new isolated `CR3` (`UserPmap`) in `O(resident pages)`,
    /// batching child PTE runs via `map_4k_slice` and issuing at most 1 parent `shootdown_tlb_range`.
    pub fn fork_cow_isolated_cr3(&mut self) -> Result<Self, KernReturn> {
        if !self.uses_hardware_pmap() {
            return Err(KernReturn::NotSupported);
        }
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
                    c.pmap_mode.map_4k_slice(r_va, &r_pas, r_perms).map_err(|_| KernReturn::ResourceShortage)?;
                }
                Ok(())
            };

        for page_va in page_vas {
            let Some((vma_prot, vma_jit)) = self.find_vma_containing(page_va).map(|v| (v.prot, v.is_jit)) else {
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
                                min_shootdown_va = Some(min_shootdown_va.map_or(page_va, |m| m.min(page_va)));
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
                    self.resident
                        .insert(page_va, ResidentPage::SharedHw { frame: Arc::clone(&sh), cow_writable: cow_w });
                    child.resident
                        .insert(page_va, ResidentPage::SharedHw { frame: sh, cow_writable: cow_w });
                }
                ResidentPage::SharedHw { frame, cow_writable } => {
                    if !vma_prot.is_none() {
                        child_map_req = Some((frame.phys_addr(), vma_prot.to_readonly_cow_perms(), false));
                    }
                    child.resident
                        .insert(page_va, ResidentPage::SharedHw { frame: Arc::clone(&frame), cow_writable });
                    self.resident.insert(page_va, ResidentPage::SharedHw { frame, cow_writable });
                }
                ResidentPage::ExternalPhys { phys_addr, writable } => {
                    if !vma_prot.is_none() {
                        let perms = vma_prot.to_page_perms_allow_jit(vma_jit)?;
                        child_map_req = Some((phys_addr, perms, vma_jit && perms.writable && perms.executable));
                    }
                    child.resident.insert(page_va, ResidentPage::ExternalPhys { phys_addr, writable });
                    self.resident.insert(page_va, ResidentPage::ExternalPhys { phys_addr, writable });
                }
                other => {
                    self.resident.insert(page_va, other);
                }
            }

            if let Some((pa, perms, jit_wx)) = child_map_req {
                if jit_wx {
                    flush_child_run(&child, &mut child_run)?;
                    child.pmap_mode.map_4k_user_jit(page_va, pa, perms).map_err(|_| KernReturn::ResourceShortage)?;
                } else if let Some((r_va, r_perms, ref mut r_pas)) = child_run {
                    if page_va == r_va + (r_pas.len() as u64) * (PAGE_SIZE as u64) && perms == r_perms {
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

    /// Splits Process A's VMA tree at `[page_start, page_start + span)` and pins/promotes ONLY the
    /// exact sub-range pages into live zero-copy shared frames retained by BOTH Process A's split VMA
    /// and the returned `PinnedSharedRange` (`mach_make_memory_entry_64` & `mach_vm_remap`).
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
                    self.resident
                        .insert(page_va, ResidentPage::ExternalPhys { phys_addr: pa, writable: false });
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

            let _ = self.ensure_page_resident_with_prot(page_va, vma_prot, vma_jit, vma_prot.writable)?;
            let entry = self.resident.remove(&page_va).ok_or(KernReturn::InvalidAddress)?;
            if is_hw {
                match entry {
                    ResidentPage::ExclusiveHw(frame) => {
                        let scf = SharedCowFrame::from_owned_frame(frame);
                        let pa = scf.phys_addr();
                        phys_addrs.push(pa);
                        pinned_frames.push(scf);
                        self.resident
                            .insert(page_va, ResidentPage::ExternalPhys { phys_addr: pa, writable: vma_prot.writable });
                    }
                    ResidentPage::SharedHw { frame, .. } => {
                        // Copy out of `GLOBAL_FILE_PAGE_CACHE` / CoW `SharedHw` into a private shared frame
                        // so a later `mprotect(PROT_WRITE)` on `ExternalPhys` can never corrupt the page cache!
                        let priv_frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                        let pa = priv_frame.phys_addr();
                        if let Err(e) = fault_io::copy_phys_page(frame.phys_addr(), pa) {
                            dealloc_frame(priv_frame);
                            return Err(e);
                        }
                        if !vma_prot.is_none() {
                            let perms = vma_prot.to_page_perms_allow_jit(vma_jit)?;
                            if self.pmap_mode.map_4k_for_vma(page_va, pa, perms, vma_jit).is_err() {
                                dealloc_frame(priv_frame);
                                return Err(KernReturn::ResourceShortage);
                            }
                        }
                        let priv_scf = SharedCowFrame::from_owned_frame(priv_frame);
                        phys_addrs.push(pa);
                        pinned_frames.push(priv_scf);
                        self.resident
                            .insert(page_va, ResidentPage::ExternalPhys { phys_addr: pa, writable: vma_prot.writable });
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
                    ResidentPage::SimulatedShared { bytes, .. } => Arc::new(IrqSpinLock::new(*bytes)),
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
                    phys_addrs.push(NEXT_PINNED_SIM_PA.fetch_add(PAGE_SIZE as u64, Ordering::Relaxed));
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
                let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                let pa = frame.phys_addr();
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                self.pmap_mode.map_4k(va, pa, PagePerms::USER_RO).map_err(|_| KernReturn::ResourceShortage)?;
                let chunk_start = i * PAGE_SIZE;
                let slice = &data[chunk_start..(chunk_start + PAGE_SIZE).min(size)];
                if rxnu_hal::mm::copy_to_phys(pa, slice).is_err() {
                    self.pmap_mode.copy_to_mapped_vaddr(va, slice).map_err(|_| KernReturn::Failure)?;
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
                self.resident.insert(va, ResidentPage::SimulatedPrivate(Box::new(page_buf)));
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
                source: VmaSource::StaticBuffer { data, data_offset: 0 },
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
                source: VmaSource::AnonymousZero,
            },
        );
        Ok(vaddr)
    }

    /// Maximum Out-of-Line (`MACH_MSG_OOL_DESCRIPTOR`) transfer size (`16 MiB`) preventing kernel heap DoS.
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

impl Drop for TaskVmSpace {
    fn drop(&mut self) {
        self.vmas.clear();
        self.clear_all_resident_pages_batched();
    }
}
