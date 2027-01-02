#![forbid(unsafe_code)]

//! `BsdProcess` & Dual-Mode XNU-compliant `execve` image activator supporting:
//! 1. Native Apple `dyld4` (`dyld-1241.17`) dual-image demand-paged 6-segment activation
//!    (`0` upfront file reads, `0` kernel `__DATA` modification, `8 MiB` lazy user stack,
//!    and exact 8-key `apple[]` + `KernelArgs` ABI -> `dyld_base + 0x5000`).
//! 2. `#!` shebang script interpreter activation (`#!/bin/bash`, `#!/bin/sh`).
//! 3. Legacy RXNU synthetic `MH_DYLINKER` / kernel `LC_DYLD_CHAINED_FIXUPS` pre-linking for M4–M22 regression suites.

mod atomic_rw_fields;
pub use atomic_rw_fields::{
    AtomicTlsBase, AtomicTlsBaseGuard, ProcPthreadReg, ProcPthreadRegWriteGuard, ProcRwField,
};
mod exec_macho;
mod fork_threads_p64;
#[path = "../proc_exec_stack.rs"]
mod proc_exec_stack;
pub use proc_exec_stack::{
    build_xnu_execve_stack, build_xnu_execve_stack_at, build_xnu_lazy_execve_stack_at,
};

use crate::errno::{BsdResult, Errno};
use crate::kqueue::KqueueInstance;
use crate::psynch::PsynchTable;
use crate::shared_region::SharedRegionState;
use crate::signal::SignalTable;
use crate::vfs::{FdTable, RamFs};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::OnceCell;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::{IpcPort, KernelObject, PortName};

pub const USER_STACK_TOP_X86_64: u64 = 0x0000_7FFF_5FC0_0000;
pub const USER_STACK_SIZE_BYTES: usize = 64 * 1024;
pub const NATIVE_USER_STACK_SIZE_BYTES: usize = 8 * 1024 * 1024;
pub const DEFAULT_PIE_SLIDE: u64 = 0x0001_0000;
pub const NATIVE_DYLD_BASE_X86_64: u64 = 0x0000_0001_0800_0000;
pub const DEFAULT_DYLIB_BASE_X86_64: u64 = 0x0000_0001_2000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BsdThreadMeta {
    pub tid: u64,
    pub is_main: bool,
    pub user_gs_base: u64,
    pub last_cpu_slot: usize,
    pub active: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PthreadRegistration {
    pub threadstart: u64,
    pub wqthread: u64,
    pub pthsize: u32,
    pub stack_addr_hint: u64,
    pub targetconc_ptr: u64,
    pub dispatchqueue_offset: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct ExecLaunchState {
    pub mh_execute_header_vaddr: u64,
    pub entry_rip: u64,
    pub initial_user_rsp: u64,
    pub dyld_header_vaddr: Option<u64>,
    pub loaded_dylib_count: usize,
    pub chained_binds: usize,
    pub chained_rebases: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastWqSlotState {
    Running,
    Parked,
    Blocked,
}

#[derive(Debug, Clone, Copy)]
pub struct FastWqSlot {
    pub task_idx: usize,
    pub tid: u64,
    pub kport: u32,
    pub stacklow_va: u64,
    pub initial_rsp: u64,
    pub self_va: u64,
    pub sigmask_epoch: u64,
    pub state: FastWqSlotState,
}

#[derive(Debug, Clone, Copy)]
pub struct FastPlainReq {
    pub prio: i32,
    pub cooperative: bool,
}

/// Per-process XNU `workqueue` fast-path state protected by its own `workq_fast` ticket spinlock
/// (`xnu/bsd/pthread/pthread_workqueue.c` `workq_lock_spin(wq)`), decoupling steady-state
/// `WQOPS_QUEUE_REQTHREADS` / `WQOPS_THREAD_RETURN` from `GLOBAL_PREEMPT_SCHED`.
pub mod synced_workq_fast;
pub use synced_workq_fast::SyncedWorkqFast;
pub mod pthread_workq_priority_darwin25;

#[derive(Debug, Default)]
pub struct ProcFastWorkq {
    pub compact_gen: u64,
    pub slots: Vec<FastWqSlot>,
    pub pending_plain: VecDeque<FastPlainReq>,
}

pub const WORKLOOP_KQUEUE_SHARDS: usize = 8;
pub const CLUTCH_ROLE_DIRTY: u8 = 0xFF;

#[repr(align(64))]
struct WorkloopKqueueShard(IrqRwLock<BTreeMap<u64, Arc<KqueueInstance>>>);

impl WorkloopKqueueShard {
    #[inline]
    fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

/// 8-shard 64B-cache-aligned workloop kqueue table hashed by `wl_id`, eliminating
/// per-process single-spinlock contention during concurrent `SYS_KEVENT_ID` dispatch.
pub struct WorkloopKqueueTable {
    shards: [WorkloopKqueueShard; WORKLOOP_KQUEUE_SHARDS],
    len: AtomicUsize,
}

impl WorkloopKqueueTable {
    #[inline]
    pub fn new() -> Self {
        Self {
            shards: core::array::from_fn(|_| WorkloopKqueueShard::new()),
            len: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub const fn shard_index(wl_id: u64) -> usize {
        let mixed = wl_id ^ (wl_id >> 6) ^ (wl_id >> 16) ^ (wl_id >> 32);
        (mixed as usize) & (WORKLOOP_KQUEUE_SHARDS - 1)
    }

    #[inline]
    pub fn shard_addr(&self, idx: usize) -> usize {
        (&self.shards[idx] as *const WorkloopKqueueShard) as usize
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn get_workloop(&self, wl_id: u64) -> Option<Arc<KqueueInstance>> {
        let idx = Self::shard_index(wl_id);
        self.shards[idx].0.read().get(&wl_id).cloned()
    }

    #[inline]
    pub fn contains_key(&self, wl_id: &u64) -> bool {
        let idx = Self::shard_index(*wl_id);
        self.shards[idx].0.read().contains_key(wl_id)
    }

    pub fn insert(&self, wl_id: u64, kq: Arc<KqueueInstance>) -> Option<Arc<KqueueInstance>> {
        let idx = Self::shard_index(wl_id);
        let prev = self.shards[idx].0.write().insert(wl_id, kq);
        if prev.is_none() {
            self.len.fetch_add(1, Ordering::AcqRel);
        }
        prev
    }

    /// Atomically resolves an existing workloop `KqueueInstance` or creates one under the
    /// target shard's exclusive `IrqRwLock`, matching XNU `kqworkloop_get_or_create` and
    /// preventing SMP check-then-insert TOCTOU races where a second thread could overwrite
    /// a newly created workloop kqueue and orphan its `EVFILT_WORKLOOP` knotes.
    pub fn resolve_or_create_kevent_id<F: FnOnce(&Arc<KqueueInstance>)>(
        &self,
        wl_id: u64,
        must_exist: bool,
        must_not_exist: bool,
        on_created: F,
    ) -> crate::errno::BsdResult<Arc<KqueueInstance>> {
        if must_exist && must_not_exist {
            return Err(crate::errno::Errno::Einval);
        }
        let idx = Self::shard_index(wl_id);
        if !must_not_exist {
            if let Some(existing) = self.shards[idx].0.read().get(&wl_id) {
                return Ok(Arc::clone(existing));
            }
            if must_exist {
                return Err(crate::errno::Errno::Enoent);
            }
        }
        let mut w = self.shards[idx].0.write();
        if let Some(existing) = w.get(&wl_id) {
            if must_not_exist {
                return Err(crate::errno::Errno::Eexist);
            }
            return Ok(Arc::clone(existing));
        }
        if must_exist {
            return Err(crate::errno::Errno::Enoent);
        }
        let created = KqueueInstance::new();
        on_created(&created);
        w.insert(wl_id, Arc::clone(&created));
        self.len.fetch_add(1, Ordering::AcqRel);
        Ok(created)
    }

    pub fn get_or_insert_with<F: FnOnce() -> Arc<KqueueInstance>>(
        &self,
        wl_id: u64,
        default: F,
    ) -> Arc<KqueueInstance> {
        let idx = Self::shard_index(wl_id);
        if let Some(existing) = self.shards[idx].0.read().get(&wl_id) {
            return Arc::clone(existing);
        }
        let mut w = self.shards[idx].0.write();
        if let Some(existing) = w.get(&wl_id) {
            return Arc::clone(existing);
        }
        let created = default();
        w.insert(wl_id, Arc::clone(&created));
        self.len.fetch_add(1, Ordering::AcqRel);
        created
    }

    pub fn remove(&self, wl_id: &u64) -> Option<Arc<KqueueInstance>> {
        let idx = Self::shard_index(*wl_id);
        let prev = self.shards[idx].0.write().remove(wl_id);
        if prev.is_some() {
            self.len.fetch_sub(1, Ordering::AcqRel);
        }
        prev
    }

    pub fn clear(&self) {
        let mut removed = 0usize;
        for shard in &self.shards {
            let mut w = shard.0.write();
            removed += w.len();
            w.clear();
        }
        if removed > 0 {
            self.len.store(0, Ordering::Release);
        }
    }

    pub fn snapshot(&self) -> Vec<(u64, Arc<KqueueInstance>)> {
        let mut out = Vec::with_capacity(self.len());
        for shard in &self.shards {
            let r = shard.0.read();
            for (&k, v) in r.iter() {
                out.push((k, Arc::clone(v)));
            }
        }
        out
    }

    #[inline]
    pub fn read(&self) -> WorkloopKqueueGuard<'_> {
        self.lock()
    }

    #[inline]
    pub fn lock(&self) -> WorkloopKqueueGuard<'_> {
        WorkloopKqueueGuard {
            table: self,
            single_cache: OnceCell::new(),
            snapshot: OnceCell::new(),
        }
    }

    #[inline]
    pub fn try_lock(&self) -> Option<WorkloopKqueueGuard<'_>> {
        Some(self.lock())
    }
}

impl Default for WorkloopKqueueTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Lightweight zero-lock guard delegating single-key operations to the target shard
/// while keeping full source compatibility with existing `BTreeMap` callers.
pub struct WorkloopKqueueGuard<'a> {
    table: &'a WorkloopKqueueTable,
    single_cache: OnceCell<(u64, Option<Arc<KqueueInstance>>)>,
    snapshot: OnceCell<Vec<(u64, Arc<KqueueInstance>)>>,
}

pub struct WorkloopKqueueEntry<'a> {
    table: &'a WorkloopKqueueTable,
    wl_id: u64,
}

impl<'a> WorkloopKqueueEntry<'a> {
    #[inline]
    pub fn or_insert_with<F: FnOnce() -> Arc<KqueueInstance>>(
        self,
        default: F,
    ) -> Arc<KqueueInstance> {
        self.table.get_or_insert_with(self.wl_id, default)
    }
}

impl<'a> WorkloopKqueueGuard<'a> {
    #[inline]
    pub fn len(&self) -> usize {
        self.table.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    #[inline]
    pub fn contains_key(&self, wl_id: &u64) -> bool {
        self.table.contains_key(wl_id)
    }

    #[inline]
    pub fn get(&self, wl_id: &u64) -> Option<&Arc<KqueueInstance>> {
        let entry = self
            .single_cache
            .get_or_init(|| (*wl_id, self.table.get_workloop(*wl_id)));
        if entry.0 == *wl_id {
            entry.1.as_ref()
        } else {
            let snap = self.snapshot.get_or_init(|| self.table.snapshot());
            snap.iter().find(|(k, _)| k == wl_id).map(|(_, v)| v)
        }
    }

    #[inline]
    pub fn insert(&mut self, wl_id: u64, kq: Arc<KqueueInstance>) -> Option<Arc<KqueueInstance>> {
        self.single_cache = OnceCell::new();
        self.snapshot = OnceCell::new();
        self.table.insert(wl_id, kq)
    }

    #[inline]
    pub fn remove(&mut self, wl_id: &u64) -> Option<Arc<KqueueInstance>> {
        self.single_cache = OnceCell::new();
        self.snapshot = OnceCell::new();
        self.table.remove(wl_id)
    }

    #[inline]
    pub fn clear(&mut self) {
        self.single_cache = OnceCell::new();
        self.snapshot = OnceCell::new();
        self.table.clear();
    }

    #[inline]
    pub fn entry(&mut self, wl_id: u64) -> WorkloopKqueueEntry<'_> {
        self.single_cache = OnceCell::new();
        self.snapshot = OnceCell::new();
        WorkloopKqueueEntry {
            table: self.table,
            wl_id,
        }
    }

    #[inline]
    pub fn iter(
        &self,
    ) -> core::iter::Map<
        core::slice::Iter<'_, (u64, Arc<KqueueInstance>)>,
        fn(&(u64, Arc<KqueueInstance>)) -> (&u64, &Arc<KqueueInstance>),
    > {
        let snap = self.snapshot.get_or_init(|| self.table.snapshot());
        snap.iter().map(|entry| (&entry.0, &entry.1))
    }

    #[inline]
    pub fn values(
        &self,
    ) -> core::iter::Map<
        core::slice::Iter<'_, (u64, Arc<KqueueInstance>)>,
        fn(&(u64, Arc<KqueueInstance>)) -> &Arc<KqueueInstance>,
    > {
        let snap = self.snapshot.get_or_init(|| self.table.snapshot());
        snap.iter().map(|entry| &entry.1)
    }
}

pub struct BsdProcess {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub ruid: AtomicU32,
    pub suid: AtomicU32,
    pub euid: Arc<AtomicU32>,
    pub gid: Arc<AtomicU32>,
    pub egid: Arc<AtomicU32>,
    pub sgid: AtomicU32,
    pub slot: u64,
    pub task: Arc<MachTaskContext>,
    pub vfs: Arc<RamFs>,
    pub fds: Arc<ProcRwField<FdTable>>,
    pub cwd: Arc<ProcRwField<String>>,
    pub comm: Arc<ProcRwField<String>>,
    pub exec_path: Arc<ProcRwField<String>>,
    pub cmdline_args: Arc<ProcRwField<Vec<String>>>,
    pub shared_region: ProcRwField<SharedRegionState>,
    pub pgid: Arc<AtomicU32>,
    pub sid: Arc<AtomicU32>,
    pub is_session_leader: AtomicBool,
    pub ctty_dev: ProcRwField<Option<String>>,
    pub code_sig: Arc<ProcRwField<crate::codesign::MachOCodeSignature>>,
    pub cthread_tls_base: AtomicTlsBase,
    pub pthread_reg: ProcPthreadReg,
    pub wqthread_rip_cached: AtomicU64,
    pub cr3_phys_cached: AtomicU64,
    pub nonmain_sigmask_epoch: AtomicU64,
    pub user_stack_top: AtomicU64,
    pub signals: Arc<ProcRwField<SignalTable>>,
    pub sig_pending_mirror: Arc<AtomicU32>,
    pub(crate) next_tid: AtomicU64,
    pub host_self_port: PortName,
    pub task_self_port: PortName,
    pub thread_self_port: PortName,
    pub workq_kqueue: ProcRwField<Arc<KqueueInstance>>,
    pub workloop_kqueues: WorkloopKqueueTable,
    pub cached_clutch_role: AtomicU8,
    pub wq_clean_pid_gen: AtomicU64,
    pub wq_clean_anon_gen: AtomicU64,
    pub wq_clean_fd_gen: AtomicU64,
    pub wq_clean_timer_dl_ns: AtomicU64,
    pub workq_fast_active: AtomicBool,
    pub workq_fast: SyncedWorkqFast,
    pub threads: ProcRwField<Vec<BsdThreadMeta>>,
    pub psynch: PsynchTable,
    pub umask: AtomicU16,
    pub sandbox_active: AtomicBool,
    pub sandbox: ProcRwField<crate::sandbox::SandboxProcessState>,
    pub exit_phase: AtomicU8,
}

impl BsdProcess {
    fn from_task(
        pid: u32,
        ppid: u32,
        uid: u32,
        slot: u64,
        vfs: Arc<RamFs>,
        task: Arc<MachTaskContext>,
    ) -> Arc<Self> {
        crate::sandbox::clear_sandbox_pid_entry(pid);
        let (host_self_port, task_self_port, thread_self_port) = {
            let mut ipc = task.ipc.lock();
            let hp = ipc
                .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
                .unwrap();
            let tp = ipc
                .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid, uid }))
                .unwrap();
            let thp = ipc
                .insert_send_right(IpcPort::new_kobject(KernelObject::Thread {
                    tid: ((pid as u64) << 16) | 1,
                    pid,
                }))
                .unwrap();
            (hp, tp, thp)
        };

        let init_gid = if uid == 0 { 0 } else { 20 };
        let euid = Arc::new(AtomicU32::new(uid));
        let gid = Arc::new(AtomicU32::new(init_gid));
        let egid = Arc::new(AtomicU32::new(init_gid));
        let pgid = Arc::new(AtomicU32::new(pid));
        let sid = Arc::new(AtomicU32::new(pid));
        let code_sig = Arc::new(ProcRwField::new(crate::codesign::MachOCodeSignature::default()));
        let comm = Arc::new(ProcRwField::new(format!("proc-{}", pid)));
        let exec_path = Arc::new(ProcRwField::new(String::new()));
        let cmdline_args = Arc::new(ProcRwField::new(Vec::new()));
        let sig_tbl = SignalTable::new();
        let sig_pending_mirror = sig_tbl.pending_mirror();
        let signals = Arc::new(ProcRwField::new(sig_tbl));
        vfs.register_process_meta(
            pid,
            ppid,
            Arc::clone(&euid),
            Arc::clone(&gid),
            Arc::clone(&pgid),
            Arc::clone(&sid),
            Arc::clone(&code_sig),
            Arc::clone(&comm),
            Arc::clone(&exec_path),
            Arc::clone(&cmdline_args),
            &signals,
        );
        vfs.set_registered_task(pid, &task);
        if ppid > 0 {
            vfs.bsm_audit.inherit_on_fork_to_task(ppid, pid, &task);
        }
        let mut fdt = FdTable::new_with_stdio(Arc::clone(&vfs));
        fdt.set_owner_pid(pid);
        let init_fds = Arc::new(ProcRwField::new(fdt));
        let init_cwd = Arc::new(ProcRwField::new(String::from("/")));
        vfs.set_registered_fds_and_cwd(pid, &init_fds, &init_cwd);
        let init_cr3 = task.cr3_phys_lockfree();
        let init_wkq = KqueueInstance::new();
        vfs.register_kqueue_watcher_for_pid(pid, &init_wkq);
        vfs.bind_proc_egid_and_workq(pid, &egid, &init_wkq);
        Arc::new(Self {
            pid,
            ppid,
            uid,
            ruid: AtomicU32::new(uid),
            suid: AtomicU32::new(uid),
            euid,
            gid,
            egid,
            sgid: AtomicU32::new(init_gid),
            slot,
            task,
            fds: init_fds,
            cwd: init_cwd,
            comm,
            exec_path,
            cmdline_args,
            vfs,
            shared_region: ProcRwField::new(SharedRegionState::default()),
            pgid,
            sid,
            is_session_leader: AtomicBool::new(false),
            ctty_dev: ProcRwField::new(None),
            code_sig,
            cthread_tls_base: AtomicTlsBase::new(0),
            pthread_reg: ProcPthreadReg::new(PthreadRegistration::default()),
            wqthread_rip_cached: AtomicU64::new(0),
            cr3_phys_cached: AtomicU64::new(init_cr3),
            nonmain_sigmask_epoch: AtomicU64::new(0),
            user_stack_top: AtomicU64::new(USER_STACK_TOP_X86_64),
            signals,
            sig_pending_mirror,
            next_tid: AtomicU64::new(((pid as u64) << 16) | 2),
            host_self_port,
            task_self_port,
            thread_self_port,
            workq_kqueue: ProcRwField::new(init_wkq),
            workloop_kqueues: WorkloopKqueueTable::new(),
            cached_clutch_role: AtomicU8::new(CLUTCH_ROLE_DIRTY),
            wq_clean_pid_gen: AtomicU64::new(0),
            wq_clean_anon_gen: AtomicU64::new(0),
            wq_clean_fd_gen: AtomicU64::new(u64::MAX),
            wq_clean_timer_dl_ns: AtomicU64::new(u64::MAX),
            workq_fast_active: AtomicBool::new(false),
            workq_fast: SyncedWorkqFast::new(),
            threads: ProcRwField::new(vec![BsdThreadMeta {
                tid: ((pid as u64) << 16) | 1,
                is_main: true,
                user_gs_base: 0,
                last_cpu_slot: 0,
                active: true,
            }]),
            psynch: PsynchTable::new(),
            umask: AtomicU16::new(0o022),
            sandbox_active: AtomicBool::new(false),
            sandbox: ProcRwField::new(crate::sandbox::SandboxProcessState::default()),
            exit_phase: AtomicU8::new(0),
        })
    }

    #[inline]
    pub fn invalidate_cached_clutch_role(&self) {
        self.cached_clutch_role
            .store(CLUTCH_ROLE_DIRTY, Ordering::Release);
    }

    #[inline]
    pub fn invalidate_wq_clean_cache(&self) {
        self.wq_clean_pid_gen.store(0, Ordering::Release);
    }

    #[inline]
    pub fn pending_sigmask_lockfree(&self) -> u32 {
        self.sig_pending_mirror.load(Ordering::Acquire)
    }

    #[inline]
    pub fn has_any_pending_signal_lockfree(&self) -> bool {
        self.pending_sigmask_lockfree() != 0
    }

    #[inline]
    pub fn may_have_deliverable_signal_lockfree(&self) -> bool {
        self.pending_sigmask_lockfree() != 0
            || crate::macos_cli_go_py::has_any_thread_pending_signal_globally()
    }

    #[inline]
    pub fn current_umask(&self) -> u16 {
        self.umask.load(Ordering::Acquire) & 0o0777
    }

    #[inline]
    pub fn swap_umask(&self, new_mask: u16) -> u16 {
        self.umask.swap(new_mask & 0o0777, Ordering::AcqRel) & 0o0777
    }

    #[inline]
    pub fn is_sandboxed(&self) -> bool {
        self.sandbox_active.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_sandboxed(&self, active: bool) {
        self.sandbox_active.store(active, Ordering::Release);
    }

    #[inline]
    pub fn is_exiting(&self) -> bool {
        self.exit_phase.load(Ordering::Acquire) != 0
    }

    #[inline]
    pub fn try_claim_exit_drain(&self) -> bool {
        let claimed = self
            .exit_phase
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        if claimed {
            crate::sched::note_task_marked_exited();
        }
        claimed
    }

    #[inline]
    pub fn try_commit_exit_bookkeeping(&self, owns_drain: bool) -> bool {
        let expected = if owns_drain { 1 } else { 0 };
        self.exit_phase
            .compare_exchange(expected, 2, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub fn spawn_new(pid: u32, uid: u32, vfs: Arc<RamFs>, use_hardware_pmap: bool) -> Arc<Self> {
        Self::spawn_new_with_ppid(pid, 1, uid, vfs, use_hardware_pmap)
    }

    pub fn spawn_new_with_ppid(
        pid: u32,
        ppid: u32,
        uid: u32,
        vfs: Arc<RamFs>,
        use_hardware_pmap: bool,
    ) -> Arc<Self> {
        let slot = vfs.alloc_proc_slot();
        if use_hardware_pmap {
            vfs.shared_region_vm.set_use_hardware_pmap(true);
        }
        let task = MachTaskContext::new_with_slot(pid, uid, use_hardware_pmap, slot);
        Self::from_task(pid, ppid, uid, slot, vfs, task)
    }

    /// Spawns a process with its own dedicated hardware `CR3` 4-level page table (`UserPmap`).
    pub fn spawn_isolated_cr3(pid: u32, uid: u32, vfs: Arc<RamFs>) -> BsdResult<Arc<Self>> {
        Self::spawn_isolated_cr3_with_ppid(pid, 1, uid, vfs)
    }

    pub fn spawn_isolated_cr3_with_ppid(
        pid: u32,
        ppid: u32,
        uid: u32,
        vfs: Arc<RamFs>,
    ) -> BsdResult<Arc<Self>> {
        vfs.shared_region_vm.set_use_hardware_pmap(true);
        let task = MachTaskContext::new_isolated_cr3(pid, uid).map_err(Errno::from_kern_return)?;
        Ok(Self::from_task(pid, ppid, uid, 0, vfs, task))
    }
}
