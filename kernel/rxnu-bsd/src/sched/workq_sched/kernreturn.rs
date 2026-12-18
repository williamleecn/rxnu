#![forbid(unsafe_code)]

//! Filtered Workqueue Pumping (`pump_workqueues_filtered`, `pump_targeted_workqueues*`,
//! `pump_all_workqueues`) and Native `#368 workq_kernreturn` Dispatcher.

use super::*;
use alloc::collections::VecDeque;
use core::sync::atomic::Ordering;
use rxnu_hal::arch::{SyscallAction, SyscallFrame};

impl SchedulerInner {
    #[inline]
    fn proc_has_ready_workqueue_fast(
        pending_plain: &BTreeMap<u32, VecDeque<PlainWorkqRequest>>,
        proc: &BsdProcess,
        now_ns: u64,
        owners: &ActiveWorkqOwners,
    ) -> bool {
        if pending_plain.get(&proc.pid).map_or(false, |q| !q.is_empty()) {
            return true;
        }
        let wq_ready = if !owners.has_event_mgr(proc.pid) || !owners.has_workq_kevent(proc.pid) {
            let wq_kq = proc.workq_kqueue.lock();
            !wq_kq.is_empty() && wq_kq.may_have_ready_events(&proc.task.ipc.lock(), now_ns)
        } else {
            false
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
            !owners.has_workloop(proc.pid, kqid) && kq.may_have_ready_events(&ipc, now_ns)
        })
    }

    fn pump_workqueues_filtered(&mut self, filter_pids: Option<&[u32]>) -> usize {
        if let Some(allowed) = filter_pids {
            if !allowed.iter().any(|&p| p != 0) {
                return 0;
            }
        }
        let now_ns = super::super::monotonic_ns();
        if filter_pids.is_none() {
            self.smp_balancer.last_workq_pump_ns = now_ns;
            self.smp_balancer.last_workq_async_gen =
                super::super::SCHED_ASYNC_WAKE_GEN.load(Ordering::Acquire);
        }

        let mut seen = PidSeenSet::new();
        let mut owners = ActiveWorkqOwners::new();
        let mut candidates: Vec<Arc<BsdProcess>> = Vec::new();
        let mut total = 0usize;

        for t in &mut self.tasks {
            let pid = t.proc.pid;
            if let Some(allowed) = filter_pids {
                if !pid_matches_slice(pid, allowed) {
                    continue;
                }
            }
            if matches!(t.state, SchedProcState::Exited(_)) {
                continue;
            }
            owners.observe_task(t, &self.workq_pool);
            if let SchedProcState::BlockedWorkloopSync {
                wl_id,
                waiter_ident,
            } = t.state
            {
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
            if seen.insert(pid)
                && t.proc.task.is_single_user_null_bootstrap()
                && t.proc.psynch.is_workq_opened()
                && t.proc.pthread_reg.lock().wqthread != 0
            {
                candidates.push(Arc::clone(&t.proc));
            }
        }

        for p in candidates {
            if Self::proc_has_ready_workqueue_fast(&self.workq_pending_plain, &p, now_ns, &owners) {
                total += self.pump_process_workqueues_with_owners(&p, now_ns, &mut owners);
            }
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
                match prev_owner {
                    WorkqOwner::Workloop(kqid) => {
                        if let Some(kq) = proc.workloop_kqueues.lock().get(&kqid).cloned() {
                            kq.clear_in_flight_oneshots_for_tid(cur_tid);
                        }
                    }
                    WorkqOwner::EventManager | WorkqOwner::WorkqKevent => {
                        proc.workq_kqueue
                            .lock()
                            .clear_in_flight_oneshots_for_tid(cur_tid);
                    }
                    _ => {}
                }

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
                                let vpath_cb =
                                    |fd: i32| fds_guard.canonical_vnode_path_for_fd(fd);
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
                                if (c.flags & (crate::kqueue::EV_ADD | crate::kqueue::EV_ENABLE))
                                    != 0
                                    && (c.flags & crate::kqueue::EV_DELETE) == 0
                                    && c.filter == crate::kqueue::EVFILT_PROC
                                {
                                    if let Some(ws) =
                                        proc.vfs.peek_exited_or_missing_proc_wstatus(c.ident as u32)
                                    {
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
                                        cur,
                                        wqthread_rip,
                                        re_owner,
                                        re_kqid,
                                        Some(&err_ready),
                                        re_flags,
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

                let mut woke_wl_sync = false;
                for t in &mut self.tasks {
                    if t.proc.pid == proc.pid {
                        if let SchedProcState::BlockedWorkloopSync {
                            wl_id,
                            waiter_ident,
                        } = t.state
                        {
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
                    super::super::note_sched_async_wake();
                }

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

                if crate::sched::ap_preempt::is_ap_preempt_session_active() {
                    return self.switch_to_next_ready_or_park_cpu(cur);
                }
                if let Some(next_idx) = self.next_ready_or_wake_sleeper_after(cur) {
                    self.set_active_idx(next_idx);
                    self.tasks[next_idx].state = SchedProcState::Running;
                    self.context_switches += 1;
                    return SyscallAction::SwitchToRing3Context(self.tasks[next_idx].ctx);
                }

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
