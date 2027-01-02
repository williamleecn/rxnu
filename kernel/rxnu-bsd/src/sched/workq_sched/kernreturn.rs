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
        if pending_plain.get(&proc.pid).map_or(false, |q| !q.is_empty())
            || (proc.workq_fast_active.load(Ordering::Acquire)
                && proc.workq_fast.has_pending_plain_lockfree())
        {
            return true;
        }
        let wq_ready = if !owners.has_event_mgr(proc.pid) || !owners.has_workq_kevent(proc.pid) {
            let wq_kq = proc.workq_kqueue.read();
            match wq_kq.may_have_ready_events_lockfree(now_ns) {
                Some(v) => v,
                None => wq_kq.may_have_ready_events(&proc.task.ipc.read(), now_ns),
            }
        } else {
            false
        };
        if wq_ready {
            return true;
        }
        let wl = proc.workloop_kqueues.read();
        if wl.is_empty() {
            return false;
        }
        let mut need_ipc = false;
        for (&kqid, kq) in wl.iter() {
            if owners.has_workloop(proc.pid, kqid) {
                continue;
            }
            match kq.may_have_ready_events_lockfree(now_ns) {
                Some(true) => return true,
                Some(false) => {}
                None => need_ipc = true,
            }
        }
        if !need_ipc {
            return false;
        }
        let ipc = proc.task.ipc.read();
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

        if let Some(allowed) = filter_pids {
            // O(threads_of_target_pids) fast path via `tasks_by_pid` instead of scanning all 1,100+ tasks!
            let mut visited_pids = PidSeenSet::new();
            for &pid in allowed {
                if pid == 0 || !visited_pids.insert(pid) {
                    continue;
                }
                let Some(idxs) = self.smp_balancer.tasks_by_pid.get(&pid).cloned() else {
                    continue;
                };
                for idx in idxs {
                    let Some(t) = self.tasks.get_mut(idx) else {
                        continue;
                    };
                    if t.proc.pid != pid || matches!(t.state, SchedProcState::Exited(_)) {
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
                            self.smp_balancer.note_ready_idx(idx);
                            total += 1;
                        }
                    }
                    if seen.insert(pid)
                        && t.proc.task.is_single_user_null_bootstrap()
                        && t.proc.psynch.is_workq_opened()
                        && t.proc.wqthread_rip_fast() != 0
                    {
                        candidates.push(Arc::clone(&t.proc));
                    }
                }
            }
            for p in candidates {
                total += self.pump_process_workqueues_with_owners(&p, now_ns, &mut owners);
            }
            return total;
        }

        for (idx, t) in self.tasks.iter_mut().enumerate() {
            let pid = t.proc.pid;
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
                    self.smp_balancer.note_ready_idx(idx);
                    total += 1;
                }
            }
            if seen.insert(pid)
                && t.proc.task.is_single_user_null_bootstrap()
                && t.proc.psynch.is_workq_opened()
                && t.proc.wqthread_rip_fast() != 0
            {
                candidates.push(Arc::clone(&t.proc));
            }
        }

        let mut min_wq_dl = u64::MAX;
        let cur_fd_gen = super::super::fd_io_wake_gen();
        for p in candidates {
            let (cur_pgen, cur_agen) = rxnu_mach::pid_ipc_gen(p.pid);
            if !self.workq_pending_plain.get(&p.pid).map_or(false, |q| !q.is_empty())
                && !owners.has_any_owner(p.pid)
            {
                let cp = p.wq_clean_pid_gen.load(Ordering::Acquire);
                if cp != 0
                    && cp == cur_pgen
                    && p.wq_clean_anon_gen.load(Ordering::Acquire) == cur_agen
                {
                    let cfd = p.wq_clean_fd_gen.load(Ordering::Acquire);
                    if cfd == u64::MAX || cfd == cur_fd_gen {
                        let fast_pending = p.workq_fast_active.load(Ordering::Acquire)
                            && p.workq_fast.has_pending_plain_lockfree();
                        if !fast_pending {
                            let cdl = p.wq_clean_timer_dl_ns.load(Ordering::Acquire);
                            if now_ns < cdl {
                                min_wq_dl = min_wq_dl.min(cdl);
                                continue;
                            }
                        }
                    }
                }
            }

            let pumped = if Self::proc_has_ready_workqueue_fast(
                &self.workq_pending_plain,
                &p,
                now_ns,
                &owners,
            ) {
                self.pump_process_workqueues_with_owners(&p, now_ns, &mut owners)
            } else {
                0
            };
            total += pumped;

            let mut p_min_dl = u64::MAX;
            let mut has_triggered = false;
            let mut has_fd_rw = false;
            {
                let wq_kq = p.workq_kqueue.read();
                if wq_kq.has_triggered() {
                    has_triggered = true;
                }
                if wq_kq.has_fd_rw() {
                    has_fd_rw = true;
                }
                if !owners.has_event_mgr(p.pid) {
                    if let Some(d) = wq_kq.earliest_timer_deadline_ns_for_bucket(Some(true)) {
                        p_min_dl = p_min_dl.min(d);
                    }
                }
                if !owners.has_workq_kevent(p.pid) {
                    if let Some(d) = wq_kq.earliest_timer_deadline_ns_for_bucket(Some(false)) {
                        p_min_dl = p_min_dl.min(d);
                    }
                }
            }
            {
                let wl = p.workloop_kqueues.read();
                for (&kqid, kq) in wl.iter() {
                    if kq.has_triggered() {
                        has_triggered = true;
                    }
                    if kq.has_fd_rw() {
                        has_fd_rw = true;
                    }
                    if !owners.has_workloop(p.pid, kqid) {
                        if let Some(d) = kq.earliest_timer_deadline_ns() {
                            p_min_dl = p_min_dl.min(d);
                        }
                    }
                }
            }
            min_wq_dl = min_wq_dl.min(p_min_dl);
            if pumped == 0 && !has_triggered && !owners.has_any_owner(p.pid) {
                if let Some(mk_dl) = p.task.ipc.read().next_mk_timer_deadline_ns() {
                    p_min_dl = p_min_dl.min(mk_dl);
                    min_wq_dl = min_wq_dl.min(mk_dl);
                }
                p.wq_clean_timer_dl_ns.store(p_min_dl, Ordering::Release);
                p.wq_clean_fd_gen.store(
                    if has_fd_rw { cur_fd_gen } else { u64::MAX },
                    Ordering::Release,
                );
                p.wq_clean_anon_gen.store(cur_agen, Ordering::Release);
                p.wq_clean_pid_gen.store(cur_pgen, Ordering::Release);
            } else {
                p.invalidate_wq_clean_cache();
            }
        }
        self.smp_balancer.min_workq_timer_deadline_ns = min_wq_dl;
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
        let (act, wake_hint) = self.handle_native_workq_kernreturn_deferred(proc, frame);
        if wake_hint > 0 {
            crate::sched::ap_preempt::wake_idle_aps_for_ready_count(wake_hint);
        }
        act
    }

    /// Deferred-wakeup variant for `preempt_syscall_bridge` so idle CPUs are woken AFTER
    /// releasing `GLOBAL_PREEMPT_SCHED.lock()`.
    pub(crate) fn handle_native_workq_kernreturn_deferred(
        &mut self,
        proc: &Arc<BsdProcess>,
        frame: &SyscallFrame,
    ) -> (SyscallAction, usize) {
        let op = frame.arg0_rdi as i32;
        let item_uptr = frame.arg1_rsi;
        let arg2 = frame.arg2_rdx as i32;
        let arg3 = frame.arg3_r10 as i32;

        if let Err(e) = proc.psynch.workq_kernreturn(op, item_uptr, arg2, arg3) {
            return (SyscallAction::ReturnBsdError(e.code()), 0);
        }
        proc.invalidate_wq_clean_cache();

        match op {
            WQOPS_QUEUE_REQTHREADS | WQOPS_QUEUE_REQTHREADS2 => {
                let is_overcommit = ((arg3 as u32) & 0x8000_0000) != 0;
                let cooperative = op == WQOPS_QUEUE_REQTHREADS2
                    || ((arg3 as u32) & PTHREAD_PRIORITY_COOPERATIVE_FLAG) != 0;
                let cap_cpus = self.smp_balancer.online_cpus().max(1);
                let count = if !is_overcommit {
                    let req_n = (arg2.max(1) as usize).min(cap_cpus);
                    let same_bucket_pending = self
                        .workq_pending_plain
                        .get(&proc.pid)
                        .map_or(0, |q| {
                            q.iter()
                                .filter(|r| r.prio == arg3 && r.cooperative == cooperative)
                                .count()
                        });
                    req_n.saturating_sub(same_bucket_pending)
                } else {
                    (arg2.max(1) as usize).min(8)
                };
                if count > 0 {
                    let q = self
                        .workq_pending_plain
                        .entry(proc.pid)
                        .or_insert_with(VecDeque::new);
                    for _ in 0..count {
                        if q.len() < MAX_ACTIVE_WORKQ_SLOTS_PER_PROC {
                            q.push_back(PlainWorkqRequest {
                                prio: arg3,
                                cooperative,
                            });
                        }
                    }
                }
                let woken = self.pump_process_plain_workqueues_fast(proc);
                (SyscallAction::ReturnToUser(0), woken)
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
                        let target_kq = match prev_owner {
                            WorkqOwner::Workloop(kqid) => {
                                proc.workloop_kqueues.lock().get(&kqid).cloned()
                            }
                            _ => Some(Arc::clone(&proc.workq_kqueue.read())),
                        };
                        if let Some(kq) = target_kq {
                            let wl_addrs = kq.collect_workloop_addrs(&changes);
                            let wl_vals: Vec<(u64, u64)> = if wl_addrs.is_empty() {
                                Vec::new()
                            } else {
                                let mut vm = proc.task.vm.lock();
                                wl_addrs
                                    .into_iter()
                                    .filter_map(|va| vm.read_user_u64(va).ok().map(|v| (va, v)))
                                    .collect()
                            };
                            let vm_snap_cb = |uaddr: u64| -> Option<u64> {
                                wl_vals.iter().find(|&&(a, _)| a == uaddr).map(|&(_, v)| v)
                            };
                            let err_ready = {
                                let fds_guard = proc.fds.read();
                                let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                                let sock_cb = |fd: i32| fds_guard.poll_fd_sock_state(fd);
                                let vpath_cb =
                                    |fd: i32| fds_guard.canonical_vnode_path_for_fd(fd);
                                kq.process_qos_with_vnode_sock(
                                    &proc.task.ipc.read(),
                                    Some(&poll_cb),
                                    Some(&sock_cb),
                                    Some(&vpath_cb),
                                    Some(&vm_snap_cb),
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
                                let wqthread_rip = proc.wqthread_rip_fast();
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
                                    self.smp_balancer.clear_ready_idx(cur);
                                    self.context_switches += 1;
                                    return (SyscallAction::SwitchToRing3Context(self.tasks[cur].ctx), 0);
                                }
                            }
                        }
                    }
                }

                match prev_owner {
                    WorkqOwner::Workloop(kqid) => {
                        if let Some(kq) = proc.workloop_kqueues.read().get(&kqid).cloned() {
                            kq.clear_bound_servicer_tid(cur_tid);
                            kq.finish_upcall_in_flight_oneshots_for_tid(cur_tid);
                        }
                    }
                    WorkqOwner::EventManager | WorkqOwner::WorkqKevent => {
                        let wkq = Arc::clone(&proc.workq_kqueue.read());
                        wkq.finish_upcall_in_flight_oneshots_for_tid(cur_tid);
                    }
                    _ => {}
                }

                let is_fast_plain = proc.workq_fast_active.load(Ordering::Acquire)
                    && proc.workq_fast.has_slots_lockfree()
                    && proc.workq_fast.read().slots.iter().any(|s| s.tid == cur_tid);
                if op == WQOPS_THREAD_RETURN
                    && (prev_owner == WorkqOwner::PlainWorker || is_fast_plain)
                {
                    // Hot-reuse fast path for `dispatch_apply` plain workers: if another plain
                    // request is already queued for this process, re-arm `cur` directly in `O(1)`
                    // without parking, scanning `self.tasks`, or touching any kqueues!
                    let next_req = self
                        .workq_pending_plain
                        .get_mut(&proc.pid)
                        .and_then(|q| q.pop_front())
                        .or_else(|| {
                            if proc.workq_fast_active.load(Ordering::Acquire)
                                && proc.workq_fast.has_pending_plain_lockfree()
                            {
                                proc.workq_fast.lock().pending_plain.pop_front().map(|r| {
                                    PlainWorkqRequest {
                                        prio: r.prio,
                                        cooperative: r.cooperative,
                                    }
                                })
                            } else {
                                None
                            }
                        });
                    if let Some(req) = next_req {
                        let wqthread_rip = proc.wqthread_rip_fast();
                        let (qos, overcommit) =
                            super::super::smp_preempt::decode_wq_qos_and_overcommit(req.prio);
                        let mode_flags = if req.cooperative {
                            WQ_FLAG_THREAD_COOPERATIVE | qos
                        } else {
                            overcommit | qos
                        };
                        if wqthread_rip != 0
                            && self.arm_workq_upcall(
                                cur,
                                wqthread_rip,
                                WorkqOwner::PlainWorker,
                                0,
                                None,
                                mode_flags,
                            )
                        {
                            self.tasks[cur].state = SchedProcState::Running;
                            self.smp_balancer.clear_ready_idx(cur);
                            self.context_switches += 1;
                            return (SyscallAction::SwitchToRing3Context(self.tasks[cur].ctx), 0);
                        }
                    }
                    self.tasks[cur].state = SchedProcState::ParkedWorkq;
                    self.tasks[cur].io_wait_deadline_ns = None;
                    self.note_workq_slot_parked(proc.pid, cur_tid, cur);
                    if crate::sched::ap_preempt::is_ap_preempt_session_active() {
                        // Do NOT publish `FastWqSlotState::Parked` before `switch_to_next_ready_or_park_cpu`
                        // detaches `cur` from this CPU; otherwise a peer CPU in `fast_wq` could wake
                        // `cur` while this CPU is still switching away from `cur`!
                        return (self.switch_to_next_ready_or_park_cpu(cur), 0);
                    }
                    if proc.workq_fast_active.load(Ordering::Acquire)
                        && proc.workq_fast.has_slots_lockfree()
                    {
                        let mut fq = proc.workq_fast.lock();
                        if let Some(s) = fq.slots.iter_mut().find(|s| s.tid == cur_tid) {
                            s.task_idx = cur;
                            s.state = crate::proc::FastWqSlotState::Parked;
                        }
                    }
                }

                if prev_owner != WorkqOwner::PlainWorker {
                    if let Some(idxs) = self.smp_balancer.tasks_by_pid.get(&proc.pid).cloned() {
                        for idx in idxs {
                            let Some(t) = self.tasks.get_mut(idx) else {
                                continue;
                            };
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
                                        .map_or(true, |kq| {
                                            kq.try_consume_workloop_sync_wake(waiter_ident)
                                        });
                                    if woke {
                                        t.ctx.rax = 0;
                                        t.ctx.rflags &= !1u64;
                                        t.state = SchedProcState::Ready;
                                        self.smp_balancer.note_ready_idx(idx);
                                    }
                                }
                            }
                        }
                    }
                }

                self.tasks[cur].state = SchedProcState::ParkedWorkq;
                self.tasks[cur].io_wait_deadline_ns = None;
                self.note_workq_slot_parked(proc.pid, cur_tid, cur);
                let _ = self.pump_process_workqueues(proc);
                if matches!(self.tasks[cur].state, SchedProcState::Ready)
                    && !self.tasks[cur]
                        .proc
                        .task
                        .is_task_or_thread_suspended(self.tasks[cur].tid)
                {
                    self.tasks[cur].state = SchedProcState::Running;
                    self.smp_balancer.clear_ready_idx(cur);
                    self.context_switches += 1;
                    let idle = crate::sched::ap_preempt::idle_other_cpu_count();
                    let rem = if idle > 0 {
                        self.ready_runnable_count_capped(idle)
                    } else {
                        0
                    };
                    return (SyscallAction::SwitchToRing3Context(self.tasks[cur].ctx), rem);
                }

                if crate::sched::ap_preempt::is_ap_preempt_session_active() {
                    return (self.switch_to_next_ready_or_park_cpu(cur), 0);
                }
                if proc.workq_fast_active.load(Ordering::Acquire)
                    && proc.workq_fast.has_slots_lockfree()
                {
                    let mut fq = proc.workq_fast.lock();
                    if let Some(s) = fq.slots.iter_mut().find(|s| s.tid == cur_tid) {
                        s.task_idx = cur;
                        s.state = crate::proc::FastWqSlotState::Parked;
                    }
                }
                if let Some(next_idx) = self.next_ready_or_wake_sleeper_after(cur) {
                    self.set_active_idx(next_idx);
                    self.tasks[next_idx].state = SchedProcState::Running;
                    self.context_switches += 1;
                    return (SyscallAction::SwitchToRing3Context(self.tasks[next_idx].ctx), 0);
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
                        return (SyscallAction::SwitchToRing3Context(self.tasks[next_idx].ctx), 0);
                    }
                    if entered_past {
                        break;
                    }
                }

                (SyscallAction::ExitRing3Session(0), 0)
            }
            _ => {
                let woken = self.pump_process_plain_workqueues_fast(proc);
                (SyscallAction::ReturnToUser(0), woken)
            }
        }
    }
}
