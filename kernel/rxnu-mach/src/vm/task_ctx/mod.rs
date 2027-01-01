#![forbid(unsafe_code)]

//! `MachTaskContext` and `TaskVmSpace` lifecycle, fast exclusive-`CR3` teardown, `fork` CoW,
//! `MAP_JIT`-aware `mprotect`, `PTE_BORROWED_RO` range updates, and OOL helpers.

use super::*;

mod vm_ops;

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
        let special = parent.special_ports.lock().clone();
        let exception = parent.exception_ports.lock().clone();
        let registered = parent.registered_ports.lock().clone();
        *self.special_ports.lock() = special;
        *self.exception_ports.lock() = exception;
        *self.registered_ports.lock() = registered;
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
