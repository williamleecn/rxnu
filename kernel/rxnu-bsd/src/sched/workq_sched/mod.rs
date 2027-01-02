#![forbid(unsafe_code)]

//! Darwin `libpthread` / `libdispatch` Kernel Workqueue & Workloop Upcall Engine (`#366/#368/#374/#375`).
//!
//! Implements the XNU `bsd/pthread/workqueue_syscalls.h` + `darwin-libpthread/src/pthread.c`
//! `_pthread_wqthread(self, kport, stacklowaddr, keventlist, flags, nkevents)` Ring 3 upcall contract:
//! - Lazily allocates per-worker `524 KiB` (`0x83000`) anonymous user VM slots (`4 KiB` guard +
//!   `512 KiB` stack + `8 KiB` `pthread_t`) matching `PTHREAD_ALLOCADDR` / `PTHREAD_ALLOCSIZE`.
//! - Carves `[base + 0x78b70 .. base + 0x80b70)` (`32 KiB` `WQ_KEVENT_DATA_SIZE`) for inline
//!   `EVFILT_MACHPORT` (`MACH_RCV_MSG`) message copy-out, `base + 0x80b78` for `kqueue_id_t`, and
//!   `[base + 0x80b80 .. base + 0x81000)` (`16 * 72` B `WQ_KEVENT_LIST_LEN`) for `struct kevent_qos_s`.
//! - Enforces serial 1-worker-per-`kqid` ownership across `WQ_FLAG_THREAD_WORKLOOP` via `O(1)`
//!   single-pass `ActiveWorkqOwners` tracking (`Wave 13 M244`).

mod fast_wq;
mod kernreturn;
mod pump;

pub(crate) use fast_wq::try_fast_workq_kernreturn;

use super::smp_preempt::PidSeenSet;
use super::{SchedProcState, ScheduledProcess, SchedulerInner};
use crate::kqueue::KeventQosWire;
use crate::proc::BsdProcess;
use crate::psynch_consts::*;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rxnu_hal::arch::SavedRing3Context;
use rxnu_mach::vm::VmProt;
use rxnu_mach::{IpcPort, KernelObject};

/// Maximum concurrent + parked `wqthread` worker slots allocated per process.
const MAX_ACTIVE_WORKQ_SLOTS_PER_PROC: usize = 64;

/// Single-pass `O(N)` snapshot of active (`!Exited && !ParkedWorkq`) `EventManager` and `Workloop(kqid)`
/// owners, eliminating nested `O(N * W)` `self.tasks` scans inside `pump_workqueues_filtered` & timer checks.
struct ActiveWorkqOwners {
    event_mgr_pids: PidSeenSet,
    workq_kevent_pids: PidSeenSet,
    owned_workloops: Vec<(u32, u64)>,
}

impl ActiveWorkqOwners {
    #[inline]
    const fn new() -> Self {
        Self {
            event_mgr_pids: PidSeenSet::new(),
            workq_kevent_pids: PidSeenSet::new(),
            owned_workloops: Vec::new(),
        }
    }

    #[inline]
    fn has_any_owner(&self, pid: u32) -> bool {
        self.event_mgr_pids.contains(pid)
            || self.workq_kevent_pids.contains(pid)
            || self.owned_workloops.iter().any(|&(p, _)| p == pid)
    }

    #[inline]
    fn observe_task(&mut self, t: &ScheduledProcess, pool: &BTreeMap<u64, WorkqThreadBinding>) {
        if matches!(t.state, SchedProcState::Exited(_) | SchedProcState::ParkedWorkq) {
            return;
        }
        if let Some(b) = pool.get(&t.tid) {
            match b.owner {
                WorkqOwner::EventManager => {
                    let _ = self.event_mgr_pids.insert(t.proc.pid);
                }
                WorkqOwner::WorkqKevent => {
                    let _ = self.workq_kevent_pids.insert(t.proc.pid);
                }
                WorkqOwner::Workloop(kqid) => {
                    self.mark_workloop(t.proc.pid, kqid);
                }
                _ => {}
            }
        }
    }

    fn for_pid_indices(
        tasks: &[ScheduledProcess],
        indices: &[usize],
        pool: &BTreeMap<u64, WorkqThreadBinding>,
    ) -> Self {
        let mut out = Self::new();
        for &idx in indices {
            if let Some(t) = tasks.get(idx) {
                out.observe_task(t, pool);
            }
        }
        out
    }

    fn for_pid(
        tasks: &[ScheduledProcess],
        pool: &BTreeMap<u64, WorkqThreadBinding>,
        pid: u32,
    ) -> Self {
        let mut out = Self::new();
        for t in tasks {
            if t.proc.pid == pid {
                out.observe_task(t, pool);
            }
        }
        out
    }

    #[inline]
    fn has_event_mgr(&self, pid: u32) -> bool {
        self.event_mgr_pids.contains(pid)
    }

    #[inline]
    fn mark_event_mgr(&mut self, pid: u32) {
        let _ = self.event_mgr_pids.insert(pid);
    }

    #[inline]
    fn has_workq_kevent(&self, pid: u32) -> bool {
        self.workq_kevent_pids.contains(pid)
    }

    #[inline]
    fn mark_workq_kevent(&mut self, pid: u32) {
        let _ = self.workq_kevent_pids.insert(pid);
    }

    #[inline]
    fn has_workloop(&self, pid: u32, kqid: u64) -> bool {
        self.owned_workloops.contains(&(pid, kqid))
    }

    #[inline]
    fn mark_workloop(&mut self, pid: u32, kqid: u64) {
        if !self.owned_workloops.contains(&(pid, kqid)) {
            self.owned_workloops.push((pid, kqid));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkqOwner {
    Idle,
    Workloop(u64),
    EventManager,
    WorkqKevent,
    PlainWorker,
}

#[derive(Debug, Clone)]
pub struct WorkqThreadBinding {
    pub pid: u32,
    pub tid: u64,
    pub kport: u32,
    pub stacklow_va: u64,
    pub initial_rsp: u64,
    pub msg_data_va: u64,
    pub kqid_va: u64,
    pub keventlist_va: u64,
    pub self_va: u64,
    pub initialized: bool,
    pub sigmask_epoch: u64,
    pub owner: WorkqOwner,
}

#[derive(Debug, Clone, Copy)]
pub struct PlainWorkqRequest {
    pub prio: i32,
    pub cooperative: bool,
}

impl SchedulerInner {
    pub(crate) fn remove_workq_pool_binding(&mut self, proc: &BsdProcess, tid: u64) {
        if let Some(b) = self.workq_pool.remove(&tid) {
            if let WorkqOwner::Workloop(kqid) = b.owner {
                if let Some(kq) = proc.workloop_kqueues.lock().get(&kqid).cloned() {
                    kq.clear_bound_servicer_tid(tid);
                    kq.retire_uncontested_in_flight_oneshots_for_tid(tid);
                }
            }
        }
    }

    pub fn cleanup_workq_for_pid(&mut self, pid: u32) {
        self.workq_pool.retain(|_, b| b.pid != pid);
        self.workq_pending_plain.remove(&pid);
        self.smp_balancer.workq_parked_by_pid.remove(&pid);
        self.smp_balancer.workq_tasks_by_pid.remove(&pid);
        if let Some(t) = self.tasks.iter().find(|t| t.proc.pid == pid) {
            t.proc
                .workq_fast_active
                .store(false, core::sync::atomic::Ordering::Release);
            let mut fq = t.proc.workq_fast.lock();
            fq.slots.clear();
            fq.pending_plain.clear();
        }
    }

    #[inline]
    pub(super) fn note_workq_slot_parked(&mut self, pid: u32, tid: u64, task_idx: usize) {
        let stack = self
            .smp_balancer
            .workq_parked_by_pid
            .entry(pid)
            .or_default();
        if let Some(slot) = stack.iter_mut().find(|(t, _)| *t == tid) {
            slot.1 = task_idx;
        } else {
            stack.push((tid, task_idx));
        }
    }

    pub fn earliest_workq_timer_deadline_ns(&self) -> Option<u64> {
        let mut owners = ActiveWorkqOwners::new();
        let mut seen = PidSeenSet::new();
        let mut procs: Vec<&Arc<BsdProcess>> = Vec::new();
        for t in &self.tasks {
            if matches!(t.state, SchedProcState::Exited(_)) {
                continue;
            }
            owners.observe_task(t, &self.workq_pool);
            if seen.insert(t.proc.pid)
                && t.proc.task.is_single_user_null_bootstrap()
                && t.proc.psynch.is_workq_opened()
                && t.proc.pthread_reg.wqthread_lockfree() != 0
            {
                procs.push(&t.proc);
            }
        }
        let mut best: Option<u64> = None;
        for proc in procs {
            let wq_kq = Arc::clone(&proc.workq_kqueue.read());
            if !owners.has_event_mgr(proc.pid) {
                if let Some(d) = wq_kq.earliest_timer_deadline_ns_for_bucket(Some(true)) {
                    best = Some(best.map_or(d, |cur| cur.min(d)));
                }
            }
            if !owners.has_workq_kevent(proc.pid) {
                if let Some(d) = wq_kq.earliest_timer_deadline_ns_for_bucket(Some(false)) {
                    best = Some(best.map_or(d, |cur| cur.min(d)));
                }
            }
            for (&kqid, kq) in proc.workloop_kqueues.lock().iter() {
                if !owners.has_workloop(proc.pid, kqid) {
                    if let Some(d) = kq.earliest_timer_deadline_ns() {
                        best = Some(best.map_or(d, |cur| cur.min(d)));
                    }
                }
            }
        }
        best
    }

    fn can_acquire_or_spawn_workq_slot(&self, proc: &Arc<BsdProcess>) -> bool {
        if proc
            .workq_fast_active
            .load(core::sync::atomic::Ordering::Acquire)
            && proc.workq_fast.has_slots_lockfree()
            && proc
                .workq_fast
                .read()
                .slots
                .iter()
                .any(|s| s.state == crate::proc::FastWqSlotState::Parked)
        {
            return true;
        }
        let mut live_slots = 0usize;
        for t in &self.tasks {
            if t.proc.pid != proc.pid || matches!(t.state, SchedProcState::Exited(_)) {
                continue;
            }
            if self.workq_pool.contains_key(&t.tid) {
                if t.state == SchedProcState::ParkedWorkq {
                    return true;
                }
                live_slots += 1;
            }
        }
        live_slots < MAX_ACTIVE_WORKQ_SLOTS_PER_PROC
    }

    fn acquire_or_spawn_workq_slot(&mut self, proc: &Arc<BsdProcess>) -> Option<usize> {
        // Single source of truth: any slot tracked by `proc.workq_fast` is owned exclusively by it.
        // Reclaim a `Parked` slot (detaching it from `fq.slots` so `arm_workq_upcall` re-registers
        // it only if armed as `PlainWorker`), and NEVER steal a `tid` still live inside `fq.slots`!
        let mut fast_owned_tids: [u64; MAX_ACTIVE_WORKQ_SLOTS_PER_PROC] =
            [0u64; MAX_ACTIVE_WORKQ_SLOTS_PER_PROC];
        let mut fast_owned_len = 0usize;
        if proc
            .workq_fast_active
            .load(core::sync::atomic::Ordering::Acquire)
            && proc.workq_fast.has_slots_lockfree()
        {
            let mut fq = proc.workq_fast.lock();
            if let Some(si) = fq
                .slots
                .iter()
                .position(|s| s.state == crate::proc::FastWqSlotState::Parked)
            {
                let s = fq.slots.swap_remove(si);
                let tid = s.tid;
                let hint = s.task_idx;
                let pos_opt = if self.tasks.get(hint).is_some_and(|t| {
                    t.tid == tid
                        && t.proc.pid == proc.pid
                        && !matches!(t.state, SchedProcState::Exited(_))
                }) {
                    Some(hint)
                } else {
                    self.tasks.iter().position(|t| {
                        t.tid == tid
                            && t.proc.pid == proc.pid
                            && !matches!(t.state, SchedProcState::Exited(_))
                    })
                };
                drop(fq);
                if let Some(pos) = pos_opt {
                    self.tasks[pos].state = SchedProcState::ParkedWorkq;
                    return Some(pos);
                }
            } else {
                for s in &fq.slots {
                    if fast_owned_len < fast_owned_tids.len() {
                        fast_owned_tids[fast_owned_len] = s.tid;
                        fast_owned_len += 1;
                    }
                }
            }
        }
        let is_fast_owned = |tid: u64| -> bool { fast_owned_tids[..fast_owned_len].contains(&tid) };
        if let Some(stack) = self.smp_balancer.workq_parked_by_pid.get_mut(&proc.pid) {
            while let Some((tid, hint_idx)) = stack.pop() {
                if is_fast_owned(tid) || !self.workq_pool.contains_key(&tid) {
                    continue;
                }
                if let Some(t) = self.tasks.get(hint_idx) {
                    if t.tid == tid
                        && t.proc.pid == proc.pid
                        && t.state == SchedProcState::ParkedWorkq
                    {
                        return Some(hint_idx);
                    }
                }
                if let Some(pos) = self.tasks.iter().position(|t| {
                    t.tid == tid
                        && t.proc.pid == proc.pid
                        && t.state == SchedProcState::ParkedWorkq
                }) {
                    return Some(pos);
                }
            }
        }
        let mut live_slots = 0usize;
        for (idx, t) in self.tasks.iter().enumerate() {
            if t.proc.pid != proc.pid || matches!(t.state, SchedProcState::Exited(_)) {
                continue;
            }
            if self.workq_pool.contains_key(&t.tid) {
                if !is_fast_owned(t.tid) && t.state == SchedProcState::ParkedWorkq {
                    return Some(idx);
                }
                live_slots += 1;
            }
        }
        if live_slots >= MAX_ACTIVE_WORKQ_SLOTS_PER_PROC {
            return None;
        }

        let reg = *proc.pthread_reg.read();
        if reg.wqthread == 0 {
            return None;
        }
        let alloc_size = 0x81000usize + (reg.pthsize as usize).max(0x2000);
        let base_va = proc
            .task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(
                reg.stack_addr_hint,
                true,
                false,
                alloc_size,
                0xFFF,
                VmProt {
                    readable: true,
                    writable: true,
                    executable: false,
                },
            )
            .ok()?;

        let stacklow_va = base_va + 0x01000;
        let initial_rsp = base_va + 0x78B60;
        let msg_data_va = base_va + 0x78B70;
        let kqid_va = base_va + 0x80B78;
        let keventlist_va = base_va + 0x80B80;
        let self_va = base_va + 0x81000;

        let tid = proc.alloc_tid();
        let kport = proc
            .task
            .ipc
            .lock()
            .insert_send_right(IpcPort::new_kobject(KernelObject::Thread {
                tid,
                pid: proc.pid,
            }))
            .ok()?
            .raw();

        proc.task
            .vm
            .lock()
            .write_user_bytes(self_va + 0xf8, &kport.to_le_bytes())
            .ok()?;
        proc.register_thread(tid, self_va + 0xe0);
        proc.signals
            .lock()
            .set_blocked_mask_for_thread(tid, false, !crate::signal::UNBLOCKABLE_SIG_MASK);

        let placeholder_ctx =
            SavedRing3Context::new_entry(reg.wqthread, initial_rsp, self_va, proc.cr3_phys());
        let idx = self.push_task(ScheduledProcess {
            proc: Arc::clone(proc),
            tid,
            is_main_thread: false,
            ctx: placeholder_ctx,
            state: SchedProcState::ParkedWorkq,
            preemptions_taken: 0,
            syscalls_made: 0,
            io_wait_deadline_ns: None,
            sleep_is_post_syscall: false,
        });
        let cur_sig_epoch = proc
            .nonmain_sigmask_epoch
            .load(core::sync::atomic::Ordering::Acquire);
        self.workq_pool.insert(
            tid,
            WorkqThreadBinding {
                pid: proc.pid,
                tid,
                kport,
                stacklow_va,
                initial_rsp,
                msg_data_va,
                kqid_va,
                keventlist_va,
                self_va,
                initialized: false,
                sigmask_epoch: cur_sig_epoch,
                owner: WorkqOwner::Idle,
            },
        );
        self.smp_balancer
            .workq_tasks_by_pid
            .entry(proc.pid)
            .or_default()
            .push((tid, idx));
        Some(idx)
    }

    fn arm_workq_upcall(
        &mut self,
        task_idx: usize,
        wqthread_rip: u64,
        owner: WorkqOwner,
        kqid: u64,
        events: Option<&[KeventQosWire]>,
        mode_flags: u64,
    ) -> bool {
        let tid = self.tasks[task_idx].tid;
        let Some(slot) = self.workq_pool.get_mut(&tid) else {
            return false;
        };
        let (kport, stacklow_va, initial_rsp, kqid_va, keventlist_va, self_va, initialized) = (
            slot.kport,
            slot.stacklow_va,
            slot.initial_rsp,
            slot.kqid_va,
            slot.keventlist_va,
            slot.self_va,
            slot.initialized,
        );

        let (rcx_keventlist, r9_nkevents) = if let Some(ev_slice) = events {
            let mut buf = Vec::with_capacity(ev_slice.len() * KeventQosWire::SIZE);
            for ev in ev_slice {
                ev.encode(&mut buf);
            }
            let mut vm = self.tasks[task_idx].proc.task.vm.lock();
            if vm.write_user_bytes(kqid_va, &kqid.to_le_bytes()).is_err()
                || vm.write_user_bytes(keventlist_va, &buf).is_err()
            {
                return false;
            }
            (keventlist_va, ev_slice.len() as u64)
        } else {
            (0, 0)
        };

        let reuse_bit = if initialized {
            WQ_FLAG_THREAD_REUSE
        } else {
            0
        };
        let full_flags = WQ_FLAG_THREAD_TSD_BASE_SET
            | WQ_FLAG_THREAD_NEWSPI
            | WQ_FLAG_THREAD_PRIO_QOS
            | reuse_bit
            | mode_flags;

        let cr3_phys = self.tasks[task_idx].proc.cr3_phys();
        let mut ctx = SavedRing3Context::new_entry(wqthread_rip, initial_rsp, self_va, cr3_phys);
        ctx.rdi = self_va;
        ctx.rsi = kport as u64;
        ctx.rdx = stacklow_va;
        ctx.rcx = rcx_keventlist;
        ctx.r8 = full_flags;
        ctx.r9 = r9_nkevents;
        ctx.rflags |= 0x200;
        ctx.user_gs_base = self_va + 0xe0;

        let cur_sig_epoch = self.tasks[task_idx]
            .proc
            .nonmain_sigmask_epoch
            .load(core::sync::atomic::Ordering::Acquire);
        let need_sigmask_reset = !initialized || cur_sig_epoch != slot.sigmask_epoch;
        let prev_owner = slot.owner;
        slot.initialized = true;
        slot.sigmask_epoch = cur_sig_epoch;
        slot.owner = owner;
        if need_sigmask_reset {
            self.tasks[task_idx]
                .proc
                .signals
                .lock()
                .set_blocked_mask_for_thread(tid, false, !crate::signal::UNBLOCKABLE_SIG_MASK);
        }
        self.tasks[task_idx].ctx = ctx;
        self.tasks[task_idx].io_wait_deadline_ns = None;
        self.tasks[task_idx].state = SchedProcState::Ready;
        self.smp_balancer.note_ready_idx(task_idx);
        let proc_ref = &self.tasks[task_idx].proc;
        if let WorkqOwner::Workloop(old_id) = prev_owner {
            if owner != WorkqOwner::Workloop(old_id) {
                if let Some(kq) = proc_ref.workloop_kqueues.lock().get(&old_id).cloned() {
                    kq.clear_bound_servicer_tid(tid);
                }
            }
        }
        if let WorkqOwner::Workloop(new_id) = owner {
            if let Some(kq) = proc_ref.workloop_kqueues.lock().get(&new_id).cloned() {
                kq.set_bound_servicer_tid(tid);
            }
        }
        if owner == WorkqOwner::PlainWorker {
            let cg = super::ap_preempt::task_compact_gen();
            let mut fq = proc_ref.workq_fast.lock();
            if fq.compact_gen != cg {
                fq.slots.clear();
                fq.compact_gen = cg;
            }
            if let Some(existing) = fq.slots.iter_mut().find(|s| s.tid == tid) {
                existing.task_idx = task_idx;
                existing.sigmask_epoch = cur_sig_epoch;
                existing.state = crate::proc::FastWqSlotState::Running;
            } else {
                fq.slots.push(crate::proc::FastWqSlot {
                    task_idx,
                    tid,
                    kport,
                    stacklow_va,
                    initial_rsp,
                    self_va,
                    sigmask_epoch: cur_sig_epoch,
                    state: crate::proc::FastWqSlotState::Running,
                });
            }
            proc_ref
                .workq_fast_active
                .store(true, core::sync::atomic::Ordering::Release);
        } else if proc_ref
            .workq_fast_active
            .load(core::sync::atomic::Ordering::Acquire)
            && proc_ref.workq_fast.has_slots_lockfree()
        {
            let mut fq = proc_ref.workq_fast.lock();
            if let Some(p) = fq.slots.iter().position(|s| s.tid == tid) {
                fq.slots.swap_remove(p);
            }
        }
        true
    }
}
