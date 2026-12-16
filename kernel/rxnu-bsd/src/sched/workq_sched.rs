//! Darwin `libpthread` / `libdispatch` Kernel Workqueue & Workloop Upcall Engine (`#366/#368/#374/#375`).
//!
//! Implements the XNU `bsd/pthread/workqueue_syscalls.h` + `darwin-libpthread/src/pthread.c`
//! `_pthread_wqthread(self, kport, stacklowaddr, keventlist, flags, nkevents)` Ring 3 upcall contract:
//! - Lazily allocates per-worker `524 KiB` (`0x83000`) anonymous user VM slots (`4 KiB` guard +
//!   `512 KiB` stack + `8 KiB` `pthread_t`) matching `PTHREAD_ALLOCADDR` / `PTHREAD_ALLOCSIZE`.
//! - Carves `[base + 0x78b70 .. base + 0x80b70)` (`32 KiB` `WQ_KEVENT_DATA_SIZE`) for inline
//!   `EVFILT_MACHPORT` (`MACH_RCV_MSG`) message copy-out, `base + 0x80b78` for `kqueue_id_t`, and
//!   `[base + 0x80b80 .. base + 0x81000)` (`16 * 72` B `WQ_KEVENT_LIST_LEN`) for `struct kevent_qos_s`.
//! - Enforces serial 1-worker-per-`kqid` ownership across `WQ_FLAG_THREAD_WORKLOOP` until the
//!   servicing worker returns via `WQOPS_THREAD_WORKLOOP_RETURN` (`0x100`).

use super::{SchedProcState, ScheduledProcess, SchedulerInner};
use crate::kqueue::{KeventQosWire, KqueueInstance, EVFILT_MACHPORT, EV_DISPATCH, MACH_RCV_MSG_FFLAG};
use crate::proc::BsdProcess;
use crate::psynch_consts::*;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rxnu_hal::arch::{SavedRing3Context, SyscallAction, SyscallFrame};
use rxnu_mach::vm::VmProt;
use rxnu_mach::{IpcPort, KernelObject, PortName};

/// Maximum concurrent + parked `wqthread` worker slots allocated per process.
const MAX_ACTIVE_WORKQ_SLOTS_PER_PROC: usize = 64;

#[inline]
fn pid_matches_slice(pid: u32, pids: &[u32]) -> bool {
    pid != 0 && pids.iter().any(|&p| p == pid)
}

struct PidSeenSet {
    low_bits: [u64; 8],
    high_overflow: Vec<u32>,
}

impl PidSeenSet {
    #[inline]
    const fn new() -> Self {
        Self { low_bits: [0; 8], high_overflow: Vec::new() }
    }

    #[inline]
    fn insert(&mut self, pid: u32) -> bool {
        let idx = (pid as usize) >> 6;
        if idx < 8 {
            let bit = 1u64 << (pid & 63);
            let fresh = (self.low_bits[idx] & bit) == 0;
            self.low_bits[idx] |= bit;
            fresh
        } else if self.high_overflow.contains(&pid) {
            false
        } else {
            self.high_overflow.push(pid);
            true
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

fn decode_wq_qos_and_overcommit(raw_prio: i32) -> (u64, u64) {
    let bits = raw_prio as u32;
    let overcommit = if (bits & 0x8000_0000) != 0 { WQ_FLAG_THREAD_OVERCOMMIT } else { 0 };
    let class_mask = (bits >> 8) & 0x3F;
    let qos = if class_mask != 0 {
        ((class_mask.trailing_zeros() as u64) + 1).clamp(1, 6)
    } else {
        WQ_THREAD_QOS_DEFAULT
    };
    (qos, overcommit)
}

fn materialize_worker_machport_kevents(
    proc: &Arc<BsdProcess>,
    kq: &KqueueInstance,
    ready: &mut Vec<KeventQosWire>,
    msg_data_va: u64,
) {
    let mut cursor = msg_data_va;
    let mut rem = WQ_KEVENT_DATA_SIZE;
    for ev in ready.iter_mut() {
        if ev.filter != EVFILT_MACHPORT || (ev.fflags & MACH_RCV_MSG_FFLAG) == 0 {
            continue;
        }
        let (dest_va, cap, from_stack) = if ev.ext[0] >= 0x1000 && ev.ext[1] >= 24 {
            (ev.ext[0], ev.ext[1] as usize, false)
        } else if rem >= 24 {
            (cursor, rem, true)
        } else {
            (0, 0, false)
        };
        if dest_va == 0 {
            if (ev.flags & EV_DISPATCH) != 0 {
                kq.set_knote_enabled(EVFILT_MACHPORT, ev.ident, true);
            }
            ev.filter = 0;
            continue;
        }
        let popped = proc
            .task
            .ipc
            .lock()
            .try_recv_kmsg_from_port_or_pset(PortName(ev.ident as u32))
            .ok()
            .flatten();
        if let Some((qmsg, member_port, member_ctx)) = popped {
            let rcv_opts = ev.fflags as u64;
            let req_tr = rxnu_mach::kmsg::rcv_trailer_len_for_options(rcv_opts);
            match rxnu_mach::kmsg::copyout_mach_message_with_trailer(
                &proc.task, qmsg, member_port, member_ctx, cap, req_tr, req_tr,
            ) {
                Ok(wire) => {
                    if proc.task.vm.lock().write_user_bytes(dest_va, &wire).is_ok() {
                        ev.ext = [dest_va, wire.len() as u64, 0, 0];
                        ev.data = member_port.raw() as i64;
                        ev.fflags = 0;
                        if from_stack {
                            let adv = (wire.len() + 15) & !15;
                            cursor = cursor.saturating_add(adv as u64);
                            rem = rem.saturating_sub(adv);
                        }
                    }
                }
                Err((unconsumed_qmsg, needed_len)) => {
                    if (rcv_opts & rxnu_mach::kmsg::MACH_RCV_LARGE) != 0 {
                        if let Ok(port) = proc.task.ipc.lock().lookup_receive_or_send(member_port) {
                            port.requeue_kmsg_front(unconsumed_qmsg);
                        }
                    }
                    ev.ext = [0, needed_len as u64, 0, 0];
                    ev.data = member_port.raw() as i64;
                    ev.fflags = rxnu_mach::kmsg::MACH_RCV_TOO_LARGE;
                }
            }
        } else {
            if (ev.flags & EV_DISPATCH) != 0 {
                kq.set_knote_enabled(EVFILT_MACHPORT, ev.ident, true);
            }
            ev.filter = 0;
        }
    }
    ready.retain(|ev| ev.filter != 0);
}

impl SchedulerInner {
    pub fn cleanup_workq_for_pid(&mut self, pid: u32) {
        self.workq_pool.retain(|_, b| b.pid != pid);
        self.workq_pending_plain.remove(&pid);
    }

    pub fn earliest_workq_timer_deadline_ns(&self) -> Option<u64> {
        let mut best: Option<u64> = None;
        let mut seen = PidSeenSet::new();
        for t in &self.tasks {
            if matches!(t.state, SchedProcState::Exited(_)) || !seen.insert(t.proc.pid) {
                continue;
            }
            if !t.proc.task.is_single_user_null_bootstrap() || !t.proc.psynch.is_workq_opened() {
                continue;
            }
            if t.proc.pthread_reg.lock().wqthread == 0 {
                continue;
            }
            let wq_kq = Arc::clone(&t.proc.workq_kqueue.lock());
            if !self.is_workq_event_manager_currently_owned(t.proc.pid) {
                if let Some(d) = wq_kq.earliest_timer_deadline_ns_for_bucket(Some(true)) {
                    best = Some(best.map_or(d, |cur| cur.min(d)));
                }
            }
            if let Some(d) = wq_kq.earliest_timer_deadline_ns_for_bucket(Some(false)) {
                best = Some(best.map_or(d, |cur| cur.min(d)));
            }
            for (&kqid, kq) in t.proc.workloop_kqueues.lock().iter() {
                if !self.is_workloop_currently_owned(t.proc.pid, kqid) {
                    if let Some(d) = kq.earliest_timer_deadline_ns() {
                        best = Some(best.map_or(d, |cur| cur.min(d)));
                    }
                }
            }
        }
        best
    }

    fn is_workloop_currently_owned(&self, pid: u32, kqid: u64) -> bool {
        self.tasks.iter().any(|t| {
            t.proc.pid == pid
                && !matches!(t.state, SchedProcState::Exited(_) | SchedProcState::ParkedWorkq)
                && self.workq_pool.get(&t.tid).map_or(false, |b| b.owner == WorkqOwner::Workloop(kqid))
        })
    }

    fn is_workq_event_manager_currently_owned(&self, pid: u32) -> bool {
        self.tasks.iter().any(|t| {
            t.proc.pid == pid
                && !matches!(t.state, SchedProcState::Exited(_) | SchedProcState::ParkedWorkq)
                && self.workq_pool.get(&t.tid).map_or(false, |b| b.owner == WorkqOwner::EventManager)
        })
    }

    fn can_acquire_or_spawn_workq_slot(&self, proc: &Arc<BsdProcess>) -> bool {
        if self.tasks.iter().any(|t| {
            t.proc.pid == proc.pid
                && t.state == SchedProcState::ParkedWorkq
                && self.workq_pool.contains_key(&t.tid)
        }) {
            return true;
        }
        let live_slots = self
            .tasks
            .iter()
            .filter(|t| {
                t.proc.pid == proc.pid
                    && !matches!(t.state, SchedProcState::Exited(_))
                    && self.workq_pool.contains_key(&t.tid)
            })
            .count();
        live_slots < MAX_ACTIVE_WORKQ_SLOTS_PER_PROC
    }

    fn acquire_or_spawn_workq_slot(&mut self, proc: &Arc<BsdProcess>) -> Option<usize> {
        for (idx, t) in self.tasks.iter().enumerate() {
            if t.proc.pid == proc.pid
                && t.state == SchedProcState::ParkedWorkq
                && self.workq_pool.contains_key(&t.tid)
            {
                return Some(idx);
            }
        }

        let live_slots = self
            .tasks
            .iter()
            .filter(|t| {
                t.proc.pid == proc.pid
                    && !matches!(t.state, SchedProcState::Exited(_))
                    && self.workq_pool.contains_key(&t.tid)
            })
            .count();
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
                VmProt { readable: true, writable: true, executable: false },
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
            .insert_send_right(IpcPort::new_kobject(KernelObject::Thread { tid, pid: proc.pid }))
            .ok()?
            .raw();

        proc.task.vm.lock().write_user_bytes(self_va + 0xf8, &kport.to_le_bytes()).ok()?;
        proc.register_thread(tid, self_va + 0xe0);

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

        let reuse_bit = if slot.initialized { WQ_FLAG_THREAD_REUSE } else { 0 };
        let full_flags = WQ_FLAG_THREAD_TSD_BASE_SET
            | WQ_FLAG_THREAD_NEWSPI
            | WQ_FLAG_THREAD_PRIO_QOS
            | reuse_bit
            | mode_flags;

        let mut ctx =
            SavedRing3Context::new_entry(wqthread_rip, slot.initial_rsp, slot.self_va, proc.cr3_phys());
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
        let wqthread_rip = proc.pthread_reg.lock().wqthread;
        if wqthread_rip == 0 {
            return 0;
        }

        let now_ns = super::monotonic_ns();
        let mut woken = 0usize;

        // 1. Drain global `workq_kqueue` (`KEVENT_FLAG_WORKQ`) FIRST: `EventManager` is serial (`<= 1` owner),
        //    while `WorkqKevent` (`want_mgr = false`, e.g. `launchd` `EVFILT_PROC`) is concurrent (`EV_DISPATCH`/`EV_ONESHOT`)!
        let wq_kq = Arc::clone(&proc.workq_kqueue.lock());
        let wq_may_ready =
            !wq_kq.is_empty() && wq_kq.may_have_ready_events(&proc.task.ipc.lock(), now_ns);
        if wq_may_ready {
            if !self.is_workq_event_manager_currently_owned(proc.pid)
                && self.can_acquire_or_spawn_workq_slot(proc)
            {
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
                            woken += 1;
                        }
                    }
                }
            }
            while wq_kq.may_have_ready_events(&proc.task.ipc.lock(), now_ns)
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
                if ready.is_empty() {
                    break;
                }
                let Some(worker_idx) = self.acquire_or_spawn_workq_slot(proc) else {
                    break;
                };
                let msg_data_va = self
                    .workq_pool
                    .get(&self.tasks[worker_idx].tid)
                    .map_or(0, |s| s.msg_data_va);
                materialize_worker_machport_kevents(proc, &wq_kq, &mut ready, msg_data_va);
                if ready.is_empty() {
                    break;
                }
                if self.arm_workq_upcall(
                    worker_idx,
                    wqthread_rip,
                    WorkqOwner::WorkqKevent,
                    0,
                    Some(&ready),
                    WQ_FLAG_THREAD_KEVENT | WQ_THREAD_QOS_USER_INITIATED,
                ) {
                    woken += 1;
                } else {
                    break;
                }
            }
        }

        // 2. Drain serial `workloop_kqueues` (`<= 1` active worker per `kqid`)
        let mut workloops: Vec<(u64, Arc<KqueueInstance>)> = Vec::new();
        {
            let wl_guard = proc.workloop_kqueues.lock();
            if !wl_guard.is_empty() {
                let ipc_guard = proc.task.ipc.lock();
                for (&id, kq) in wl_guard.iter() {
                    if !self.is_workloop_currently_owned(proc.pid, id)
                        && kq.may_have_ready_events(&ipc_guard, now_ns)
                    {
                        workloops.push((id, Arc::clone(kq)));
                    }
                }
            }
        }

        for (kqid, kq) in workloops {
            if self.is_workloop_currently_owned(proc.pid, kqid) {
                continue;
            }
            if !kq.may_have_ready_events(&proc.task.ipc.lock(), now_ns) {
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
                self.workq_pending_plain.entry(proc.pid).or_default().push_front(req);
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

    #[inline]
    fn proc_has_ready_workqueue(&self, proc: &BsdProcess, now_ns: u64) -> bool {
        if self.workq_pending_plain.get(&proc.pid).map_or(false, |q| !q.is_empty()) {
            return true;
        }
        let wq_ready = {
            let wq_kq = proc.workq_kqueue.lock();
            !wq_kq.is_empty() && wq_kq.may_have_ready_events(&proc.task.ipc.lock(), now_ns)
        };
        if wq_ready {
            return true;
        }
        let wl = proc.workloop_kqueues.lock();
        if wl.is_empty() {
            return false;
        }
        let ipc = proc.task.ipc.lock();
        wl.iter().any(|(&kqid, kq)| {
            !self.is_workloop_currently_owned(proc.pid, kqid)
                && kq.may_have_ready_events(&ipc, now_ns)
        })
    }

    fn pump_workqueues_filtered(&mut self, filter_pids: Option<&[u32]>) -> usize {
        if let Some(allowed) = filter_pids {
            if !allowed.iter().any(|&p| p != 0) {
                return 0;
            }
        }
        let now_ns = super::monotonic_ns();
        let mut seen = PidSeenSet::new();
        let mut procs: Vec<Arc<BsdProcess>> = Vec::new();
        for t in &self.tasks {
            let pid = t.proc.pid;
            if let Some(allowed) = filter_pids {
                if !pid_matches_slice(pid, allowed) {
                    continue;
                }
            }
            if matches!(t.state, SchedProcState::Exited(_)) || !seen.insert(pid) {
                continue;
            }
            if t.proc.task.is_single_user_null_bootstrap()
                && t.proc.psynch.is_workq_opened()
                && t.proc.pthread_reg.lock().wqthread != 0
                && self.proc_has_ready_workqueue(&t.proc, now_ns)
            {
                procs.push(Arc::clone(&t.proc));
            }
        }
        let mut total = 0usize;
        for t in &mut self.tasks {
            if let Some(allowed) = filter_pids {
                if !pid_matches_slice(t.proc.pid, allowed) {
                    continue;
                }
            }
            if let SchedProcState::BlockedWorkloopSync { wl_id, waiter_ident } = t.state {
                let woke = t
                    .proc
                    .workloop_kqueues
                    .lock()
                    .get(&wl_id)
                    .map_or(true, |kq| kq.try_consume_workloop_sync_wake(waiter_ident));
                if woke {
                    t.ctx.rax = 0;
                    t.ctx.rflags &= !1u64;
                    t.state = SchedProcState::Ready;
                    total += 1;
                }
            }
        }
        for p in procs {
            total += self.pump_process_workqueues(&p);
        }
        total
    }

    /// Pumps workqueues for a targeted slice of PIDs (ignoring `0`s and deduplicating).
    pub(crate) fn pump_targeted_workqueues_slice(&mut self, pids: &[u32]) -> usize {
        self.pump_workqueues_filtered(Some(pids))
    }

    /// Pumps workqueues for a targeted pair of PIDs (`0` entries ignored).
    pub fn pump_targeted_workqueues(&mut self, pid_a: u32, pid_b: u32) -> usize {
        self.pump_targeted_workqueues_slice(&[pid_a, pid_b])
    }

    /// Pumps workqueues across all live native `libdispatch` processes with ready events.
    pub fn pump_all_workqueues(&mut self) -> usize {
        self.pump_workqueues_filtered(None)
    }

    /// Handles `SYS_WORKQ_KERNRETURN (#368)` for native `libpthread` / `libdispatch` processes.
    pub fn handle_native_workq_kernreturn(
        &mut self,
        proc: &Arc<BsdProcess>,
        frame: &SyscallFrame,
    ) -> SyscallAction {
        let op = frame.arg0_rdi as i32;
        let item_uptr = frame.arg1_rsi;
        let arg2 = frame.arg2_rdx as i32;
        let arg3 = frame.arg3_r10 as i32;

        if let Err(e) = proc.psynch.workq_kernreturn(op, item_uptr, arg2, arg3) {
            return SyscallAction::ReturnBsdError(e.code());
        }

        match op {
            WQOPS_QUEUE_REQTHREADS | WQOPS_QUEUE_REQTHREADS2 => {
                let count = (arg2.max(1) as usize).min(8);
                let q = self
                    .workq_pending_plain
                    .entry(proc.pid)
                    .or_insert_with(VecDeque::new);
                for _ in 0..count {
                    if q.len() < MAX_ACTIVE_WORKQ_SLOTS_PER_PROC {
                        q.push_back(PlainWorkqRequest { prio: arg3 });
                    }
                }
                let _ = self.pump_process_workqueues(proc);
                self.notify_idle_aps_if_ready();
                SyscallAction::ReturnToUser(0)
            }
            WQOPS_THREAD_RETURN | WQOPS_THREAD_KEVENT_RETURN | WQOPS_THREAD_WORKLOOP_RETURN => {
                let cur = self.active_idx();
                let cur_tid = self.tasks[cur].tid;
                let prev_owner = self
                    .workq_pool
                    .get_mut(&cur_tid)
                    .map(|b| {
                        let o = b.owner;
                        b.owner = WorkqOwner::Idle;
                        o
                    })
                    .unwrap_or(WorkqOwner::Idle);

                // Apply piggybacked `kevent_qos_s` changes returned from userland before releasing!
                let nchanges = (arg2.max(0) as usize).min(WQ_KEVENT_LIST_LEN);
                if item_uptr >= 0x1000
                    && nchanges > 0
                    && matches!(op, WQOPS_THREAD_KEVENT_RETURN | WQOPS_THREAD_WORKLOOP_RETURN)
                {
                    let mut changes = Vec::with_capacity(nchanges);
                    if let Ok(raw) = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(item_uptr, nchanges * KeventQosWire::SIZE)
                    {
                        for chunk in raw.chunks_exact(KeventQosWire::SIZE) {
                            if let Ok(ev) = KeventQosWire::decode(chunk) {
                                changes.push(ev);
                            }
                        }
                    }
                    if !changes.is_empty() {
                        let target_kq = match (op, prev_owner) {
                            (WQOPS_THREAD_WORKLOOP_RETURN, WorkqOwner::Workloop(kqid)) => {
                                proc.workloop_kqueues.lock().get(&kqid).cloned()
                            }
                            _ => Some(Arc::clone(&proc.workq_kqueue.lock())),
                        };
                        if let Some(kq) = target_kq {
                            let err_ready = {
                                let fds_guard = proc.fds.lock();
                                let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                                let vpath_cb = |fd: i32| fds_guard.canonical_vnode_path_for_fd(fd);
                                let vm_read_cb = |uaddr: u64| -> Option<u64> {
                                    proc.task.vm.lock().read_user_u64(uaddr).ok()
                                };
                                kq.process_qos_with_vnode(
                                    &proc.task.ipc.lock(),
                                    Some(&poll_cb),
                                    Some(&vpath_cb),
                                    Some(&vm_read_cb),
                                    &changes,
                                    WQ_KEVENT_LIST_LEN,
                                    true,
                                )
                            };
                            for c in &changes {
                                if (c.flags & (crate::kqueue::EV_ADD | crate::kqueue::EV_ENABLE)) != 0
                                    && (c.flags & crate::kqueue::EV_DELETE) == 0
                                    && c.filter == crate::kqueue::EVFILT_PROC
                                {
                                    if let Some(ws) = proc.vfs.peek_exited_or_missing_proc_wstatus(c.ident as u32) {
                                        kq.notify_proc_exit(c.ident as u32, ws);
                                    }
                                }
                            }
                            if !err_ready.is_empty() {
                                let wqthread_rip = proc.pthread_reg.lock().wqthread;
                                let (re_owner, re_kqid, re_flags) = match prev_owner {
                                    WorkqOwner::Workloop(kqid) => (
                                        WorkqOwner::Workloop(kqid),
                                        kqid,
                                        WQ_FLAG_THREAD_WORKLOOP
                                            | WQ_FLAG_THREAD_KEVENT
                                            | WQ_FLAG_THREAD_OVERCOMMIT
                                            | WQ_THREAD_QOS_USER_INITIATED,
                                    ),
                                    WorkqOwner::EventManager => (
                                        WorkqOwner::EventManager,
                                        0,
                                        WQ_FLAG_THREAD_KEVENT
                                            | WQ_FLAG_THREAD_EVENT_MANAGER
                                            | WQ_FLAG_THREAD_OVERCOMMIT
                                            | WQ_THREAD_QOS_USER_INITIATED,
                                    ),
                                    _ => (
                                        WorkqOwner::WorkqKevent,
                                        0,
                                        WQ_FLAG_THREAD_KEVENT | WQ_THREAD_QOS_USER_INITIATED,
                                    ),
                                };
                                if wqthread_rip != 0
                                    && self.arm_workq_upcall(
                                        cur, wqthread_rip, re_owner, re_kqid, Some(&err_ready), re_flags,
                                    )
                                {
                                    self.tasks[cur].state = SchedProcState::Running;
                                    self.context_switches += 1;
                                    return SyscallAction::SwitchToRing3Context(self.tasks[cur].ctx);
                                }
                            }
                        }
                    }
                }

                // Wake any `BlockedWorkloopSync` waiters satisfied by piggybacked `NOTE_WL_SYNC_WAKE`
                // changes immediately, even if this worker is re-armed on another queue below!
                let mut woke_wl_sync = false;
                for t in &mut self.tasks {
                    if t.proc.pid == proc.pid {
                        if let SchedProcState::BlockedWorkloopSync { wl_id, waiter_ident } = t.state {
                            let woke = t
                                .proc
                                .workloop_kqueues
                                .lock()
                                .get(&wl_id)
                                .map_or(true, |kq| kq.try_consume_workloop_sync_wake(waiter_ident));
                            if woke {
                                t.ctx.rax = 0;
                                t.ctx.rflags &= !1u64;
                                t.state = SchedProcState::Ready;
                                woke_wl_sync = true;
                            }
                        }
                    }
                }
                if woke_wl_sync {
                    super::note_sched_async_wake();
                }

                // Park this worker thread! Never return `0` to `__workq_kernreturn` user callsite!
                self.tasks[cur].state = SchedProcState::ParkedWorkq;
                self.tasks[cur].io_wait_deadline_ns = None;
                let _ = self.pump_process_workqueues(proc);
                if matches!(self.tasks[cur].state, SchedProcState::Ready)
                    && !self.tasks[cur]
                        .proc
                        .task
                        .is_task_or_thread_suspended(self.tasks[cur].tid)
                {
                    self.tasks[cur].state = SchedProcState::Running;
                    self.context_switches += 1;
                    self.notify_idle_aps_if_ready();
                    return SyscallAction::SwitchToRing3Context(self.tasks[cur].ctx);
                }

                if super::ap_preempt::is_ap_preempt_session_active() {
                    return self.switch_to_next_ready_or_park_cpu(cur);
                }
                if let Some(next_idx) = self.next_ready_or_wake_sleeper_after(cur) {
                    self.set_active_idx(next_idx);
                    self.tasks[next_idx].state = SchedProcState::Running;
                    self.context_switches += 1;
                    return SyscallAction::SwitchToRing3Context(self.tasks[next_idx].ctx);
                }

                // If only a future `EVFILT_TIMER` on a workloop/workq kqueue remains, wait until it fires!
                while let Some(dl) = self.earliest_workq_timer_deadline_ns() {
                    let entered_past = rxnu_hal::time::monotonic_ns() >= dl;
                    while rxnu_hal::time::monotonic_ns() < dl {
                        crate::vfs::pump_hw_network_io();
                        self.wake_expired_sleepers(rxnu_hal::time::monotonic_ns());
                        if self.pump_all_workqueues() > 0 || self.next_ready_after(cur).is_some() {
                            break;
                        }
                        core::hint::spin_loop();
                    }
                    self.wake_expired_sleepers(rxnu_hal::time::monotonic_ns());
                    let _ = self.pump_all_workqueues();
                    if let Some(next_idx) = self.next_ready_after(cur) {
                        self.set_active_idx(next_idx);
                        self.tasks[next_idx].state = SchedProcState::Running;
                        self.context_switches += 1;
                        return SyscallAction::SwitchToRing3Context(self.tasks[next_idx].ctx);
                    }
                    if entered_past {
                        break;
                    }
                }

                SyscallAction::ExitRing3Session(0)
            }
            _ => {
                let _ = self.pump_process_workqueues(proc);
                self.notify_idle_aps_if_ready();
                SyscallAction::ReturnToUser(0)
            }
        }
    }
}
