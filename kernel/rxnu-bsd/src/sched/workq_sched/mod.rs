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


mod kernreturn;

use super::smp_preempt::{
    decode_wq_qos_and_overcommit, materialize_worker_machport_kevents, PidSeenSet,
};
use super::{SchedProcState, ScheduledProcess, SchedulerInner};
use crate::kqueue::{KeventQosWire, KqueueInstance};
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

#[inline]
fn pid_matches_slice(pid: u32, pids: &[u32]) -> bool {
    pid != 0 && pids.iter().any(|&p| p == pid)
}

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
    pub owner: WorkqOwner,
}

#[derive(Debug, Clone, Copy)]
pub struct PlainWorkqRequest {
    pub prio: i32,
}

impl SchedulerInner {
    pub fn cleanup_workq_for_pid(&mut self, pid: u32) {
        self.workq_pool.retain(|_, b| b.pid != pid);
        self.workq_pending_plain.remove(&pid);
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
                && t.proc.pthread_reg.lock().wqthread != 0
            {
                procs.push(&t.proc);
            }
        }
        let mut best: Option<u64> = None;
        for proc in procs {
            let wq_kq = Arc::clone(&proc.workq_kqueue.lock());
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
        let mut live_slots = 0usize;
        for (idx, t) in self.tasks.iter().enumerate() {
            if t.proc.pid != proc.pid || matches!(t.state, SchedProcState::Exited(_)) {
                continue;
            }
            if self.workq_pool.contains_key(&t.tid) {
                if t.state == SchedProcState::ParkedWorkq {
                    return Some(idx);
                }
                live_slots += 1;
            }
        }
        if live_slots >= MAX_ACTIVE_WORKQ_SLOTS_PER_PROC {
            return None;
        }

        let reg = *proc.pthread_reg.lock();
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
        let idx = self.tasks.len();
        self.tasks.push(ScheduledProcess {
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
                owner: WorkqOwner::Idle,
            },
        );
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
        let proc = Arc::clone(&self.tasks[task_idx].proc);
        let Some(slot) = self.workq_pool.get(&tid).cloned() else {
            return false;
        };

        let (rcx_keventlist, r9_nkevents) = if let Some(ev_slice) = events {
            let mut buf = Vec::with_capacity(ev_slice.len() * KeventQosWire::SIZE);
            for ev in ev_slice {
                ev.encode(&mut buf);
            }
            let mut vm = proc.task.vm.lock();
            if vm.write_user_bytes(slot.kqid_va, &kqid.to_le_bytes()).is_err()
                || vm.write_user_bytes(slot.keventlist_va, &buf).is_err()
            {
                return false;
            }
            (slot.keventlist_va, ev_slice.len() as u64)
        } else {
            (0, 0)
        };

        let reuse_bit = if slot.initialized {
            WQ_FLAG_THREAD_REUSE
        } else {
            0
        };
        let full_flags = WQ_FLAG_THREAD_TSD_BASE_SET
            | WQ_FLAG_THREAD_NEWSPI
            | WQ_FLAG_THREAD_PRIO_QOS
            | reuse_bit
            | mode_flags;

        let mut ctx = SavedRing3Context::new_entry(
            wqthread_rip,
            slot.initial_rsp,
            slot.self_va,
            proc.cr3_phys(),
        );
        ctx.rdi = slot.self_va;
        ctx.rsi = slot.kport as u64;
        ctx.rdx = slot.stacklow_va;
        ctx.rcx = rcx_keventlist;
        ctx.r8 = full_flags;
        ctx.r9 = r9_nkevents;
        ctx.rflags |= 0x200;
        ctx.user_gs_base = slot.self_va + 0xe0;

        if let Some(mut_slot) = self.workq_pool.get_mut(&tid) {
            mut_slot.initialized = true;
            mut_slot.owner = owner;
        }
        proc.signals
            .lock()
            .set_blocked_mask_for_thread(tid, false, !crate::signal::UNBLOCKABLE_SIG_MASK);
        self.tasks[task_idx].ctx = ctx;
        self.tasks[task_idx].io_wait_deadline_ns = None;
        self.tasks[task_idx].state = SchedProcState::Ready;
        true
    }

    /// Evaluates pending `workloop_kqueues`, `workq_kqueue`, and plain `REQTHREADS` requests for `proc`,
    /// arming `wqthread` workers into `SchedProcState::Ready`. Returns number of workers woken.
    pub fn pump_process_workqueues(&mut self, proc: &Arc<BsdProcess>) -> usize {
        if !proc.task.is_single_user_null_bootstrap() || !proc.psynch.is_workq_opened() {
            return 0;
        }
        let mut owners = ActiveWorkqOwners::for_pid(&self.tasks, &self.workq_pool, proc.pid);
        self.pump_process_workqueues_with_owners(proc, super::monotonic_ns(), &mut owners)
    }

    fn pump_process_workqueues_with_owners(
        &mut self,
        proc: &Arc<BsdProcess>,
        now_ns: u64,
        owners: &mut ActiveWorkqOwners,
    ) -> usize {
        let wqthread_rip = proc.pthread_reg.lock().wqthread;
        if wqthread_rip == 0 {
            return 0;
        }
        let mut woken = 0usize;

        // 1. Drain global `workq_kqueue` (`KEVENT_FLAG_WORKQ`) FIRST: `EventManager` is serial (`<= 1` owner),
        //    while `WorkqKevent` (`want_mgr = false`, e.g. `launchd` `EVFILT_PROC`) is concurrent!
        let wq_kq = Arc::clone(&proc.workq_kqueue.lock());
        let wq_may_ready =
            !wq_kq.is_empty() && wq_kq.may_have_ready_events(&proc.task.ipc.lock(), now_ns);
        if wq_may_ready {
            if !owners.has_event_mgr(proc.pid) && self.can_acquire_or_spawn_workq_slot(proc) {
                let mut ready = {
                    let fds_guard = proc.fds.lock();
                    let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                    wq_kq.process_workq_qos_bucket(
                        &proc.task.ipc.lock(),
                        Some(&poll_cb),
                        true,
                        WQ_KEVENT_LIST_LEN,
                    )
                };
                if !ready.is_empty() {
                    if let Some(worker_idx) = self.acquire_or_spawn_workq_slot(proc) {
                        let msg_data_va = self
                            .workq_pool
                            .get(&self.tasks[worker_idx].tid)
                            .map_or(0, |s| s.msg_data_va);
                        materialize_worker_machport_kevents(proc, &wq_kq, &mut ready, msg_data_va);
                        if !ready.is_empty()
                            && self.arm_workq_upcall(
                                worker_idx,
                                wqthread_rip,
                                WorkqOwner::EventManager,
                                0,
                                Some(&ready),
                                WQ_FLAG_THREAD_KEVENT
                                    | WQ_FLAG_THREAD_EVENT_MANAGER
                                    | WQ_FLAG_THREAD_OVERCOMMIT
                                    | WQ_THREAD_QOS_USER_INITIATED,
                            )
                        {
                            wq_kq.record_in_flight_oneshots_for_tid(
                                self.tasks[worker_idx].tid,
                                &ready,
                            );
                            owners.mark_event_mgr(proc.pid);
                            woken += 1;
                        }
                    }
                }
            }
            if !owners.has_workq_kevent(proc.pid)
                && wq_kq.may_have_ready_events(&proc.task.ipc.lock(), now_ns)
                && self.can_acquire_or_spawn_workq_slot(proc)
            {
                let mut ready = {
                    let fds_guard = proc.fds.lock();
                    let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                    wq_kq.process_workq_qos_bucket(
                        &proc.task.ipc.lock(),
                        Some(&poll_cb),
                        false,
                        WQ_KEVENT_LIST_LEN,
                    )
                };
                if !ready.is_empty() {
                    if let Some(worker_idx) = self.acquire_or_spawn_workq_slot(proc) {
                        let msg_data_va = self
                            .workq_pool
                            .get(&self.tasks[worker_idx].tid)
                            .map_or(0, |s| s.msg_data_va);
                        materialize_worker_machport_kevents(proc, &wq_kq, &mut ready, msg_data_va);
                        if !ready.is_empty()
                            && self.arm_workq_upcall(
                                worker_idx,
                                wqthread_rip,
                                WorkqOwner::WorkqKevent,
                                0,
                                Some(&ready),
                                WQ_FLAG_THREAD_KEVENT | WQ_THREAD_QOS_USER_INITIATED,
                            )
                        {
                            wq_kq.record_in_flight_oneshots_for_tid(
                                self.tasks[worker_idx].tid,
                                &ready,
                            );
                            owners.mark_workq_kevent(proc.pid);
                            woken += 1;
                        }
                    }
                }
            }
        }

        // 2. Drain serial `workloop_kqueues` (`<= 1` active worker per `kqid`) using `O(1)` `owners`
        let mut workloops: Vec<(u64, Arc<KqueueInstance>)> = Vec::new();
        {
            let wl_guard = proc.workloop_kqueues.lock();
            if !wl_guard.is_empty() {
                let ipc_guard = proc.task.ipc.lock();
                for (&id, kq) in wl_guard.iter() {
                    if !owners.has_workloop(proc.pid, id)
                        && kq.may_have_ready_events(&ipc_guard, now_ns)
                    {
                        workloops.push((id, Arc::clone(kq)));
                    }
                }
            }
        }

        for (kqid, kq) in workloops {
            if owners.has_workloop(proc.pid, kqid)
                || !kq.may_have_ready_events(&proc.task.ipc.lock(), now_ns)
            {
                continue;
            }
            let sync_owned = {
                let vm_read_cb = |uaddr: u64| -> Option<u64> {
                    proc.task.vm.lock().read_user_u64(uaddr).ok()
                };
                kq.has_active_workloop_sync_owner(kqid, Some(&vm_read_cb))
            };
            if sync_owned {
                continue;
            }
            if !self.can_acquire_or_spawn_workq_slot(proc) {
                break;
            }
            let mut ready = {
                let fds_guard = proc.fds.lock();
                let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                let vm_read_cb = |uaddr: u64| -> Option<u64> {
                    proc.task.vm.lock().read_user_u64(uaddr).ok()
                };
                kq.process_qos_full(
                    &proc.task.ipc.lock(),
                    Some(&poll_cb),
                    Some(&vm_read_cb),
                    &[],
                    WQ_KEVENT_LIST_LEN,
                    false,
                )
            };
            if ready.is_empty() {
                continue;
            }
            let Some(worker_idx) = self.acquire_or_spawn_workq_slot(proc) else {
                break;
            };
            let msg_data_va = self
                .workq_pool
                .get(&self.tasks[worker_idx].tid)
                .map_or(0, |s| s.msg_data_va);
            materialize_worker_machport_kevents(proc, &kq, &mut ready, msg_data_va);
            if ready.is_empty() {
                continue;
            }
            let mode_flags = WQ_FLAG_THREAD_WORKLOOP
                | WQ_FLAG_THREAD_KEVENT
                | WQ_FLAG_THREAD_OVERCOMMIT
                | WQ_THREAD_QOS_USER_INITIATED;
            if self.arm_workq_upcall(
                worker_idx,
                wqthread_rip,
                WorkqOwner::Workloop(kqid),
                kqid,
                Some(&ready),
                mode_flags,
            ) {
                kq.record_in_flight_oneshots_for_tid(self.tasks[worker_idx].tid, &ready);
                owners.mark_workloop(proc.pid, kqid);
                woken += 1;
            }
        }

        // 3. Drain explicit plain worker requests (`WQOPS_QUEUE_REQTHREADS` / `WQOPS_QUEUE_REQTHREADS2`)
        while let Some(req) = self
            .workq_pending_plain
            .get_mut(&proc.pid)
            .and_then(|q| q.pop_front())
        {
            let Some(worker_idx) = self.acquire_or_spawn_workq_slot(proc) else {
                self.workq_pending_plain
                    .entry(proc.pid)
                    .or_default()
                    .push_front(req);
                break;
            };
            let (qos, overcommit) = decode_wq_qos_and_overcommit(req.prio);
            if self.arm_workq_upcall(
                worker_idx,
                wqthread_rip,
                WorkqOwner::PlainWorker,
                0,
                None,
                overcommit | qos,
            ) {
                woken += 1;
            }
        }

        woken
    }
}
