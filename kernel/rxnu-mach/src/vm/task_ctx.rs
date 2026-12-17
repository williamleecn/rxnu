//! `MachTaskContext` and `TaskVmSpace` lifecycle, fast exclusive-`CR3` teardown, `fork` CoW,
//! `MAP_JIT`-aware `mprotect`, `PTE_BORROWED_RO` range updates, and OOL helpers.

use super::*;

static FAST_EXCLUSIVE_CR3_DROPS: AtomicU64 = AtomicU64::new(0);

/// Returns total `TaskVmSpace::drop` executions that took the `O(R)` fast exclusive-`CR3` teardown path.
#[inline]
pub fn fast_exclusive_cr3_drop_count() -> u64 {
    FAST_EXCLUSIVE_CR3_DROPS.load(Ordering::Acquire)
}

/// Bundled user/kernel `MachTask` context combining `IpcSpace` + `TaskVmSpace` + credentials.
pub struct MachTaskContext {
    pub pid: u32,
    pub uid: u32,
    euid: core::sync::atomic::AtomicU32,
    pub audit_token: crate::AuditToken,
    audit_live: IrqSpinLock<crate::AuditToken>,
    pub ipc: IrqSpinLock<crate::IpcSpace>,
    pub vm: IrqSpinLock<TaskVmSpace>,
    is_isolated_cr3_cached: bool,
    mig_registered: core::sync::atomic::AtomicBool,
    mig_registered_server_id: core::sync::atomic::AtomicUsize,
    single_user_null_bootstrap: core::sync::atomic::AtomicBool,
    suspended: core::sync::atomic::AtomicBool,
    suspended_thread_count: core::sync::atomic::AtomicU32,
    suspended_threads: IrqSpinLock<BTreeMap<u64, u32>>,
    dyld_all_image_info: IrqSpinLock<(u64, u64)>,
    suppress_remote_dyld_walk: core::sync::atomic::AtomicBool,
    special_ports: IrqSpinLock<BTreeMap<i32, Arc<crate::IpcPort>>>,
    exception_ports: IrqSpinLock<Vec<(u32, Arc<crate::IpcPort>, i32, i32)>>,
    registered_ports: IrqSpinLock<Vec<Option<Arc<crate::IpcPort>>>>,
}

impl MachTaskContext {
    fn from_vm(pid: u32, uid: u32, vm: TaskVmSpace) -> Arc<Self> {
        let gid = if uid == 0 { 0 } else { 20 };
        let tok = crate::AuditToken::for_task(pid, uid, gid);
        let is_iso = vm.is_isolated_cr3();
        Arc::new(Self {
            pid,
            uid,
            euid: core::sync::atomic::AtomicU32::new(uid),
            audit_token: tok,
            audit_live: IrqSpinLock::new(tok),
            ipc: IrqSpinLock::new(crate::IpcSpace::new(pid)),
            vm: IrqSpinLock::new(vm),
            is_isolated_cr3_cached: is_iso,
            mig_registered: core::sync::atomic::AtomicBool::new(false),
            mig_registered_server_id: core::sync::atomic::AtomicUsize::new(0),
            single_user_null_bootstrap: core::sync::atomic::AtomicBool::new(false),
            suspended: core::sync::atomic::AtomicBool::new(false),
            suspended_thread_count: core::sync::atomic::AtomicU32::new(0),
            suspended_threads: IrqSpinLock::new(BTreeMap::new()),
            dyld_all_image_info: IrqSpinLock::new((0, 0)),
            suppress_remote_dyld_walk: core::sync::atomic::AtomicBool::new(false),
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
        let is_iso = child_vm.is_isolated_cr3();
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
            is_isolated_cr3_cached: is_iso,
            mig_registered: core::sync::atomic::AtomicBool::new(false),
            mig_registered_server_id: core::sync::atomic::AtomicUsize::new(0),
            single_user_null_bootstrap: core::sync::atomic::AtomicBool::new(su),
            suspended: core::sync::atomic::AtomicBool::new(false),
            suspended_thread_count: core::sync::atomic::AtomicU32::new(0),
            suspended_threads: IrqSpinLock::new(BTreeMap::new()),
            dyld_all_image_info: IrqSpinLock::new(di),
            suppress_remote_dyld_walk: core::sync::atomic::AtomicBool::new(self.suppress_remote_dyld_walk()),
            special_ports: IrqSpinLock::new(self.special_ports.lock().clone()),
            exception_ports: IrqSpinLock::new(self.exception_ports.lock().clone()),
            registered_ports: IrqSpinLock::new(self.registered_ports.lock().clone()),
        }))
    }

    #[inline]
    pub fn is_mig_registered(&self) -> bool {
        self.mig_registered.load(Ordering::Acquire)
    }

    #[inline]
    pub fn mark_mig_registered(&self) {
        let _ = self
            .mig_registered_server_id
            .compare_exchange(0, usize::MAX, Ordering::AcqRel, Ordering::Acquire);
        self.mig_registered.store(true, Ordering::Release);
    }

    #[inline]
    pub fn is_mig_registered_for_server(&self, server_id: usize) -> bool {
        let cur = self.mig_registered_server_id.load(Ordering::Acquire);
        cur != 0 && (cur == server_id || cur == usize::MAX)
    }

    #[inline]
    pub fn mark_mig_registered_for_server(&self, server_id: usize) {
        self.mig_registered_server_id.store(server_id, Ordering::Release);
        self.mig_registered.store(true, Ordering::Release);
    }

    #[inline]
    pub fn is_native_ipc(&self) -> bool {
        self.is_single_user_null_bootstrap() || self.is_isolated_cr3_cached
    }

    #[inline]
    pub fn current_audit_token(&self) -> crate::AuditToken {
        *self.audit_live.lock()
    }

    pub fn update_audit_credentials(&self, ruid: u32, euid: u32, rgid: u32, egid: u32) {
        let mut g = self.audit_live.lock();
        (g.vals[1], g.vals[2], g.vals[3], g.vals[4]) = (euid, egid, ruid, rgid);
    }

    pub fn update_audit_session(&self, auid: u32, asid: u32) {
        let mut g = self.audit_live.lock();
        (g.vals[0], g.vals[6]) = (auid, asid);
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

    #[inline]
    pub fn set_suppress_remote_dyld_walk(&self, val: bool) {
        self.suppress_remote_dyld_walk.store(val, Ordering::Release);
    }

    #[inline]
    pub fn suppress_remote_dyld_walk(&self) -> bool {
        self.suppress_remote_dyld_walk.load(Ordering::Acquire)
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
                self.suspended_thread_count.store(g.len() as u32, Ordering::Release);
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
            self.suspended_thread_count.store(g.len() as u32, Ordering::Release);
        }
    }

    pub fn clear_suspended_threads(&self) {
        if self.suspended_thread_count.load(Ordering::Acquire) == 0 {
            return;
        }
        self.suspended_threads.lock().clear();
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
            demand_faults_resolved: 0,
            cow_faults_resolved: 0,
            file_faults_resolved: 0,
        }
    }

    fn reset_vm_space_inner(&mut self, is_final_drop: bool) {
        if is_final_drop
            && matches!(&self.pmap_mode, VmPmapMode::IsolatedCr3(up) if Arc::strong_count(up) == 1)
        {
            let _ = core::mem::take(&mut self.resident);
            self.vmas.clear();
            self.borrowed_ro_pages = 0;
            FAST_EXCLUSIVE_CR3_DROPS.fetch_add(1, Ordering::Relaxed);
            return;
        }

        let mut min_va: Option<u64> = None;
        let mut max_va: u64 = 0;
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
        let _ = core::mem::take(&mut self.resident);
        self.borrowed_ro_pages = 0;
        if let Some(lo) = min_va {
            let page_count = (((max_va - lo) / (PAGE_SIZE as u64)) + 1) as usize;
            self.pmap_mode.shootdown_tlb_range(lo, page_count);
        }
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
        self.mprotect_region_inner(vaddr, size_bytes, prot, false)
    }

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

    /// Clones this `TaskVmSpace` into a brand-new isolated `CR3` (`UserPmap`) in `O(resident.len())`
    /// (`PTE_BORROWED_RO` immutable file pages re-fault in `32`-page clusters on demand in the child!).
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
                let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                let pa = frame.phys_addr();
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                self.pmap_mode
                    .map_4k(va, pa, PagePerms::USER_RO)
                    .map_err(|_| KernReturn::ResourceShortage)?;
                let chunk_start = i * PAGE_SIZE;
                let slice = &data[chunk_start..(chunk_start + PAGE_SIZE).min(size)];
                if rxnu_hal::mm::copy_to_phys(pa, slice).is_err() {
                    self.pmap_mode
                        .copy_to_mapped_vaddr(va, slice)
                        .map_err(|_| KernReturn::Failure)?;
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
                let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                let pa = frame.phys_addr();
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                if self.pmap_mode.map_4k(va, pa, PagePerms::USER_RW).is_err() {
                    dealloc_frame(frame);
                    return Err(KernReturn::ResourceShortage);
                }
                let mut page_buf = [0u8; PAGE_SIZE];
                let chunk_start = i * PAGE_SIZE;
                if chunk_start < size {
                    let take = (size - chunk_start).min(PAGE_SIZE);
                    page_buf[..take].copy_from_slice(&data[chunk_start..chunk_start + take]);
                }
                if rxnu_hal::mm::copy_to_phys(pa, &page_buf).is_err() {
                    self.pmap_mode
                        .copy_to_mapped_vaddr(va, &page_buf)
                        .map_err(|_| KernReturn::Failure)?;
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
        self.reset_vm_space_inner(true);
    }
}
