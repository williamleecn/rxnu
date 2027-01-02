#![forbid(unsafe_code)]

//! `MachTaskContext` and `TaskVmSpace` lifecycle, fast exclusive-`CR3` teardown, `fork` CoW,
//! `MAP_JIT`-aware `mprotect`, `PTE_BORROWED_RO` range updates, and OOL helpers.

use super::*;
use rxnu_hal::sync::IrqSpinLock;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, fence};
use rxnu_hal::sync::IrqRwLock;

mod vm_ops;

static FAST_EXCLUSIVE_CR3_DROPS: AtomicU64 = AtomicU64::new(0);

/// Returns total `TaskVmSpace::drop` executions that took the `O(R)` fast exclusive-`CR3` teardown path.
#[inline]
pub fn fast_exclusive_cr3_drop_count() -> u64 {
    FAST_EXCLUSIVE_CR3_DROPS.load(Ordering::Acquire)
}

/// Reader/writer lock wrapper for a task's `IpcSpace`, matching Apple XNU
/// `is_read_lock(space)` / `is_write_lock(space)` (`osfmk/ipc/ipc_space.h`).
///
/// Mutating callers retain `.lock()` as an alias for `.write()` for compatibility.
pub struct TaskIpcLock(IrqRwLock<crate::IpcSpace>);

impl TaskIpcLock {
    #[inline]
    pub const fn new(space: crate::IpcSpace) -> Self {
        Self(IrqRwLock::new(space))
    }

    #[inline]
    pub fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, crate::IpcSpace> {
        self.0.read()
    }

    #[inline]
    pub fn write(&self) -> rxnu_hal::sync::IrqRwWriteGuard<'_, crate::IpcSpace> {
        self.0.write()
    }

    #[inline]
    pub fn try_read(&self) -> Option<rxnu_hal::sync::IrqRwReadGuard<'_, crate::IpcSpace>> {
        self.0.try_read()
    }

    #[inline]
    pub fn try_write(&self) -> Option<rxnu_hal::sync::IrqRwWriteGuard<'_, crate::IpcSpace>> {
        self.0.try_write()
    }

    #[inline]
    pub fn try_lock(&self) -> Option<rxnu_hal::sync::IrqRwWriteGuard<'_, crate::IpcSpace>> {
        self.0.try_write()
    }

    #[inline]
    pub fn lock(&self) -> rxnu_hal::sync::IrqRwWriteGuard<'_, crate::IpcSpace> {
        self.0.write()
    }
}

/// Spinlock wrapper around `TaskVmSpace` maintaining `O(1)` Release-synced atomic mirrors
/// on every guard `Drop`, preserving `IrqSpinLock` semantics (`rw_write_delta == 0`).
pub struct TaskVmLock {
    inner: IrqSpinLock<TaskVmSpace>,
    uses_hw_pmap: AtomicBool,
    cr3_phys: AtomicU64,
    vma_count: AtomicUsize,
    resident_pages: AtomicUsize,
    demand_faults: AtomicU64,
    cow_faults: AtomicU64,
    file_faults: AtomicU64,
}

impl TaskVmLock {
    #[inline]
    pub fn new(vm: TaskVmSpace) -> Self {
        let uses_hw_pmap = vm.uses_hardware_pmap();
        let cr3_phys = vm.cr3_phys();
        let vma_count = vm.vma_count();
        let resident_pages = vm.resident_page_count();
        let demand_faults = vm.demand_faults_resolved;
        let cow_faults = vm.cow_faults_resolved;
        let file_faults = vm.file_faults_resolved;
        Self {
            inner: IrqSpinLock::new(vm),
            uses_hw_pmap: AtomicBool::new(uses_hw_pmap),
            cr3_phys: AtomicU64::new(cr3_phys),
            vma_count: AtomicUsize::new(vma_count),
            resident_pages: AtomicUsize::new(resident_pages),
            demand_faults: AtomicU64::new(demand_faults),
            cow_faults: AtomicU64::new(cow_faults),
            file_faults: AtomicU64::new(file_faults),
        }
    }

    pub fn sync_mirrors_from(&self, vm: &TaskVmSpace) {
        let hw = vm.uses_hardware_pmap();
        if self.uses_hw_pmap.load(Ordering::Relaxed) != hw {
            self.uses_hw_pmap.store(hw, Ordering::Release);
        }
        let cr3 = vm.cr3_phys();
        if self.cr3_phys.load(Ordering::Relaxed) != cr3 {
            self.cr3_phys.store(cr3, Ordering::Release);
        }
        let vmas = vm.vma_count();
        if self.vma_count.load(Ordering::Relaxed) != vmas {
            self.vma_count.store(vmas, Ordering::Release);
        }
        let res = vm.resident_page_count();
        if self.resident_pages.load(Ordering::Relaxed) != res {
            self.resident_pages.store(res, Ordering::Release);
        }
        let df = vm.demand_faults_resolved;
        if self.demand_faults.load(Ordering::Relaxed) != df {
            self.demand_faults.store(df, Ordering::Release);
        }
        let cf = vm.cow_faults_resolved;
        if self.cow_faults.load(Ordering::Relaxed) != cf {
            self.cow_faults.store(cf, Ordering::Release);
        }
        let ff = vm.file_faults_resolved;
        if self.file_faults.load(Ordering::Relaxed) != ff {
            self.file_faults.store(ff, Ordering::Release);
        }
    }

    #[inline]
    pub fn lock(&self) -> TaskVmLockGuard<'_> {
        TaskVmLockGuard {
            owner: self,
            guard: self.inner.lock(),
        }
    }

    #[inline]
    pub fn try_lock(&self) -> Option<TaskVmLockGuard<'_>> {
        self.inner.try_lock().map(|guard| TaskVmLockGuard { owner: self, guard })
    }

    #[inline]
    pub fn uses_hardware_pmap_lockfree(&self) -> bool {
        self.uses_hw_pmap.load(Ordering::Acquire)
    }

    #[inline]
    pub fn cr3_phys_lockfree(&self) -> u64 {
        self.cr3_phys.load(Ordering::Acquire)
    }

    #[inline]
    pub fn vma_count_lockfree(&self) -> usize {
        self.vma_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn resident_page_count_lockfree(&self) -> usize {
        self.resident_pages.load(Ordering::Acquire)
    }

    #[inline]
    pub fn fault_counters_lockfree(&self) -> (u64, u64, u64) {
        (
            self.demand_faults.load(Ordering::Acquire),
            self.cow_faults.load(Ordering::Acquire),
            self.file_faults.load(Ordering::Acquire),
        )
    }
}

/// Guard returned by [`TaskVmLock::lock`] and [`TaskVmLock::try_lock`].
/// Synchronizes all `O(1)` atomic mirrors before releasing the underlying `IrqSpinLock`.
pub struct TaskVmLockGuard<'a> {
    owner: &'a TaskVmLock,
    guard: rxnu_hal::sync::IrqSpinGuard<'a, TaskVmSpace>,
}

impl core::ops::Deref for TaskVmLockGuard<'_> {
    type Target = TaskVmSpace;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl core::ops::DerefMut for TaskVmLockGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for TaskVmLockGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.owner.sync_mirrors_from(&self.guard);
    }
}

/// Bundled user/kernel `MachTask` context combining `IpcSpace` + `TaskVmSpace` + credentials.
pub struct MachTaskContext {
    pub pid: u32,
    pub uid: u32,
    euid: AtomicU32,
    pub audit_token: crate::AuditToken,
    audit_live: IrqRwLock<crate::AuditToken>,
    pub ipc: TaskIpcLock,
    pub vm: TaskVmLock,
    is_isolated_cr3_cached: bool,
    mig_registered: AtomicBool,
    mig_registered_server_id: AtomicUsize,
    single_user_null_bootstrap: AtomicBool,
    suspended: AtomicBool,
    suspended_thread_count: AtomicUsize,
    suspended_threads: IrqRwLock<BTreeMap<u64, u32>>,
    dyld_all_image_info: IrqRwLock<(u64, u64)>,
    dyld_all_image_info_seq: AtomicU64,
    dyld_all_image_info_addr: AtomicU64,
    dyld_all_image_info_size: AtomicU64,
    suppress_remote_dyld_walk: AtomicBool,
    special_ports_count: AtomicUsize,
    special_ports: IrqRwLock<BTreeMap<i32, Arc<crate::IpcPort>>>,
    exception_ports_mask: AtomicU32,
    exception_ports: IrqRwLock<Vec<(u32, Arc<crate::IpcPort>, i32, i32)>>,
    registered_ports_count: AtomicUsize,
    registered_ports: IrqRwLock<Vec<Option<Arc<crate::IpcPort>>>>,
}

impl MachTaskContext {
    fn from_vm(pid: u32, uid: u32, vm: TaskVmSpace) -> Arc<Self> {
        let gid = if uid == 0 { 0 } else { 20 };
        let tok = crate::AuditToken::for_task(pid, uid, gid);
        let is_iso = vm.is_isolated_cr3();
        Arc::new(Self {
            pid,
            uid,
            euid: AtomicU32::new(uid),
            audit_token: tok,
            audit_live: IrqRwLock::new(tok),
            ipc: TaskIpcLock::new(crate::IpcSpace::new(pid)),
            vm: TaskVmLock::new(vm),
            is_isolated_cr3_cached: is_iso,
            mig_registered: AtomicBool::new(false),
            mig_registered_server_id: AtomicUsize::new(0),
            single_user_null_bootstrap: AtomicBool::new(false),
            suspended: AtomicBool::new(false),
            suspended_thread_count: AtomicUsize::new(0),
            suspended_threads: IrqRwLock::new(BTreeMap::new()),
            dyld_all_image_info: IrqRwLock::new((0, 0)),
            dyld_all_image_info_seq: AtomicU64::new(0),
            dyld_all_image_info_addr: AtomicU64::new(0),
            dyld_all_image_info_size: AtomicU64::new(0),
            suppress_remote_dyld_walk: AtomicBool::new(false),
            special_ports_count: AtomicUsize::new(0),
            special_ports: IrqRwLock::new(BTreeMap::new()),
            exception_ports_mask: AtomicU32::new(0),
            exception_ports: IrqRwLock::new(Vec::new()),
            registered_ports_count: AtomicUsize::new(0),
            registered_ports: IrqRwLock::new(Vec::new()),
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
        let di = self.dyld_all_image_info();
        let cur_euid = self.effective_uid();
        let gid = if cur_euid == 0 { 0 } else { 20 };
        let p = self.current_audit_token().vals;
        let fresh_pv = crate::AuditToken::for_task(child_pid, cur_euid, gid).vals[7];
        let child_tok = crate::AuditToken {
            vals: [p[0], p[1], p[2], p[3], p[4], child_pid, p[6], fresh_pv],
        };
        let special = self.special_ports.read().clone();
        let special_cnt = special.len();
        let exception = self.exception_ports.read().clone();
        let exc_mask = exception.iter().fold(0u32, |acc, (m, _, _, _)| acc | *m);
        let registered = self.registered_ports.read().clone();
        let reg_cnt = registered.len();
        Ok(Arc::new(Self {
            pid: child_pid,
            uid: cur_euid,
            euid: AtomicU32::new(cur_euid),
            audit_token: child_tok,
            audit_live: IrqRwLock::new(child_tok),
            ipc: TaskIpcLock::new(crate::IpcSpace::new(child_pid)),
            vm: TaskVmLock::new(child_vm),
            is_isolated_cr3_cached: is_iso,
            mig_registered: AtomicBool::new(false),
            mig_registered_server_id: AtomicUsize::new(0),
            single_user_null_bootstrap: AtomicBool::new(su),
            suspended: AtomicBool::new(false),
            suspended_thread_count: AtomicUsize::new(0),
            suspended_threads: IrqRwLock::new(BTreeMap::new()),
            dyld_all_image_info: IrqRwLock::new(di),
            dyld_all_image_info_seq: AtomicU64::new(0),
            dyld_all_image_info_addr: AtomicU64::new(di.0),
            dyld_all_image_info_size: AtomicU64::new(di.1),
            suppress_remote_dyld_walk: AtomicBool::new(self.suppress_remote_dyld_walk()),
            special_ports_count: AtomicUsize::new(special_cnt),
            special_ports: IrqRwLock::new(special),
            exception_ports_mask: AtomicU32::new(exc_mask),
            exception_ports: IrqRwLock::new(exception),
            registered_ports_count: AtomicUsize::new(reg_cnt),
            registered_ports: IrqRwLock::new(registered),
        }))
    }

    #[inline]
    pub fn uses_hardware_pmap_lockfree(&self) -> bool {
        self.vm.uses_hardware_pmap_lockfree()
    }

    #[inline]
    pub fn cr3_phys_lockfree(&self) -> u64 {
        self.vm.cr3_phys_lockfree()
    }

    #[inline]
    pub fn vma_count_lockfree(&self) -> usize {
        self.vm.vma_count_lockfree()
    }

    #[inline]
    pub fn resident_page_count_lockfree(&self) -> usize {
        self.vm.resident_page_count_lockfree()
    }

    #[inline]
    pub fn fault_counters_lockfree(&self) -> (u64, u64, u64) {
        self.vm.fault_counters_lockfree()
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
        *self.audit_live.read()
    }

    pub fn update_audit_credentials(&self, ruid: u32, euid: u32, rgid: u32, egid: u32) {
        let mut g = self.audit_live.write();
        (g.vals[1], g.vals[2], g.vals[3], g.vals[4]) = (euid, egid, ruid, rgid);
    }

    pub fn update_audit_session(&self, auid: u32, asid: u32) {
        let mut g = self.audit_live.write();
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
        let mut g = self.dyld_all_image_info.write();
        let s = self.dyld_all_image_info_seq.load(Ordering::Relaxed);
        self.dyld_all_image_info_seq.store(s.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        self.dyld_all_image_info_addr.store(addr, Ordering::Relaxed);
        self.dyld_all_image_info_size.store(size, Ordering::Relaxed);
        *g = (addr, size);
        fence(Ordering::Release);
        self.dyld_all_image_info_seq.store(s.wrapping_add(2), Ordering::Release);
    }

    #[inline]
    pub fn dyld_all_image_info(&self) -> (u64, u64) {
        loop {
            let s1 = self.dyld_all_image_info_seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                core::hint::spin_loop();
                continue;
            }
            let addr = self.dyld_all_image_info_addr.load(Ordering::Relaxed);
            let size = self.dyld_all_image_info_size.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            let s2 = self.dyld_all_image_info_seq.load(Ordering::Relaxed);
            if s1 == s2 {
                return (addr, size);
            }
            core::hint::spin_loop();
        }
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
        let mut g = self.special_ports.write();
        if let Some(p) = port {
            g.insert(which, p);
        } else {
            g.remove(&which);
        }
        self.special_ports_count.store(g.len(), Ordering::Release);
    }

    #[inline]
    pub fn get_special_port(&self, which: i32) -> Option<Arc<crate::IpcPort>> {
        if self.special_ports_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.special_ports.read().get(&which).filter(|p| p.is_active()).cloned()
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
        let mut g = self.suspended_threads.write();
        let entry = g.entry(tid).or_insert(0);
        if *entry == 0 {
            self.suspended_thread_count.fetch_add(1, Ordering::Release);
        }
        *entry = entry.saturating_add(1);
    }

    pub fn resume_thread(&self, tid: u64) {
        let mut g = self.suspended_threads.write();
        if let Some(cnt) = g.get_mut(&tid) {
            if *cnt <= 1 {
                g.remove(&tid);
                self.suspended_thread_count.store(g.len(), Ordering::Release);
            } else {
                *cnt -= 1;
            }
        }
    }

    pub fn clear_thread_suspended(&self, tid: u64) {
        if self.suspended_thread_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut g = self.suspended_threads.write();
        if g.remove(&tid).is_some() {
            self.suspended_thread_count.store(g.len(), Ordering::Release);
        }
    }

    pub fn clear_suspended_threads(&self) {
        if self.suspended_thread_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut g = self.suspended_threads.write();
        g.clear();
        self.suspended_thread_count.store(0, Ordering::Release);
    }

    #[inline]
    pub fn thread_suspend_count(&self, tid: u64) -> u32 {
        if self.suspended_thread_count.load(Ordering::Acquire) == 0 {
            return 0;
        }
        self.suspended_threads.read().get(&tid).copied().unwrap_or(0)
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
        let special = parent.special_ports.read().clone();
        let exception = parent.exception_ports.read().clone();
        let registered = parent.registered_ports.read().clone();
        let special_cnt = special.len();
        let exc_mask = exception.iter().fold(0u32, |acc, (m, _, _, _)| acc | *m);
        let reg_cnt = registered.len();
        {
            let mut g = self.special_ports.write();
            *g = special;
            self.special_ports_count.store(special_cnt, Ordering::Release);
        }
        {
            let mut g = self.exception_ports.write();
            *g = exception;
            self.exception_ports_mask.store(exc_mask, Ordering::Release);
        }
        {
            let mut g = self.registered_ports.write();
            *g = registered;
            self.registered_ports_count.store(reg_cnt, Ordering::Release);
        }
    }

    pub fn set_exception_port(
        &self,
        mask: u32,
        port: Option<Arc<crate::IpcPort>>,
        behavior: i32,
        flavor: i32,
    ) {
        let mut g = self.exception_ports.write();
        g.retain(|(m, _, _, _)| (*m & mask) == 0);
        if let Some(p) = port {
            g.push((mask, p, behavior, flavor));
        }
        let new_mask = g.iter().fold(0u32, |acc, (m, _, _, _)| acc | *m);
        self.exception_ports_mask.store(new_mask, Ordering::Release);
    }

    #[inline]
    pub fn get_exception_ports(&self, mask: u32) -> Vec<(u32, Arc<crate::IpcPort>, i32, i32)> {
        if (self.exception_ports_mask.load(Ordering::Acquire) & mask) == 0 {
            return Vec::new();
        }
        self.exception_ports
            .read()
            .iter()
            .filter(|(m, p, _, _)| (*m & mask) != 0 && p.is_active())
            .cloned()
            .collect()
    }

    #[inline]
    pub fn set_registered_ports(&self, ports: Vec<Option<Arc<crate::IpcPort>>>) {
        let mut g = self.registered_ports.write();
        self.registered_ports_count.store(ports.len(), Ordering::Release);
        *g = ports;
    }

    #[inline]
    pub fn get_registered_ports(&self) -> Vec<Option<Arc<crate::IpcPort>>> {
        if self.registered_ports_count.load(Ordering::Acquire) == 0 {
            return Vec::new();
        }
        self.registered_ports.read().clone()
    }
}

