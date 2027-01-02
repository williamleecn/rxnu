#![forbid(unsafe_code)]

//! Per-Process Workqueue, `EventManager`, `WorkqKevent`, Serial `Workloop(kqid)`, and Plain
//! `REQTHREADS` Upcall Draining Engine (`pump_process_workqueues*`).

use super::super::smp_preempt::{
    decode_wq_qos_and_overcommit, materialize_worker_machport_kevents,
};
use super::{ActiveWorkqOwners, SchedulerInner, WorkqOwner};
use crate::kqueue::KqueueInstance;
use crate::proc::BsdProcess;
use crate::psynch_consts::*;
use crate::sched::SchedProcState;
use alloc::sync::Arc;
use alloc::vec::Vec;

impl SchedulerInner {
    /// Fast path for `WQOPS_QUEUE_REQTHREADS` / `WQOPS_QUEUE_REQTHREADS2`: drains ONLY pending
    /// plain worker requests for `proc.pid` without scanning `workq_kqueue` / `workloop_kqueues`
    /// or locking `proc.task.ipc`.
    pub(crate) fn pump_process_plain_workqueues_fast(&mut self, proc: &Arc<BsdProcess>) -> usize {
        if !proc.task.is_single_user_null_bootstrap() || !proc.psynch.is_workq_opened() {
            return 0;
        }
        let wqthread_rip = proc.wqthread_rip_fast();
        if wqthread_rip == 0 {
            return 0;
        }
        // Drain any pending plain requests queued under per-process `proc.workq_fast`.
        if proc
            .workq_fast_active
            .load(core::sync::atomic::Ordering::Acquire)
            && proc.workq_fast.has_pending_plain_lockfree()
        {
            let mut fq = proc.workq_fast.lock();
            if !fq.pending_plain.is_empty() {
                let dst = self.workq_pending_plain.entry(proc.pid).or_default();
                while let Some(r) = fq.pending_plain.pop_front() {
                    if dst.len() < super::MAX_ACTIVE_WORKQ_SLOTS_PER_PROC {
                        dst.push_back(super::PlainWorkqRequest {
                            prio: r.prio,
                            cooperative: r.cooperative,
                        });
                    }
                }
            }
        }
        let cap_cpus = self.smp_balancer.online_cpus().max(1);
        let mut active_plain_opt: Option<usize> = None;
        let mut woken = 0usize;
        loop {
            let next_idx = {
                let Some(q) = self.workq_pending_plain.get(&proc.pid) else {
                    break;
                };
                if q.is_empty() {
                    break;
                }
                let mut chosen = None;
                for (q_i, req) in q.iter().enumerate() {
                    let is_overcommit = ((req.prio as u32) & 0x8000_0000) != 0;
                    if is_overcommit {
                        chosen = Some(q_i);
                        break;
                    }
                    let active_plain = if let Some(v) = active_plain_opt {
                        v
                    } else {
                        let mut cnt = 0usize;
                        if let Some(slots) = self.smp_balancer.workq_tasks_by_pid.get_mut(&proc.pid)
                        {
                            let mut i = 0usize;
                            while i < slots.len() {
                                let (tid, hint) = slots[i];
                                let Some(b) = self.workq_pool.get(&tid) else {
                                    slots.swap_remove(i);
                                    continue;
                                };
                                let pos_opt = if self
                                    .tasks
                                    .get(hint)
                                    .is_some_and(|t| t.tid == tid && t.proc.pid == proc.pid)
                                {
                                    Some(hint)
                                } else {
                                    self.tasks
                                        .iter()
                                        .position(|t| t.tid == tid && t.proc.pid == proc.pid)
                                };
                                let Some(pos) = pos_opt else {
                                    slots.swap_remove(i);
                                    continue;
                                };
                                slots[i].1 = pos;
                                let fast_state_opt = if proc
                                    .workq_fast_active
                                    .load(core::sync::atomic::Ordering::Acquire)
                                    && proc.workq_fast.has_slots_lockfree()
                                {
                                    proc.workq_fast
                                        .read()
                                        .slots
                                        .iter()
                                        .find(|s| s.tid == tid)
                                        .map(|s| s.state)
                                } else {
                                    None
                                };
                                let is_active = match fast_state_opt {
                                    Some(crate::proc::FastWqSlotState::Running) => true,
                                    Some(_) => false,
                                    None => {
                                        b.owner == WorkqOwner::PlainWorker
                                            && matches!(
                                                self.tasks[pos].state,
                                                SchedProcState::Running | SchedProcState::Ready
                                            )
                                    }
                                };
                                if is_active {
                                    cnt += 1;
                                }
                                i += 1;
                            }
                        }
                        active_plain_opt = Some(cnt);
                        cnt
                    };
                    if active_plain < cap_cpus {
                        chosen = Some(q_i);
                        break;
                    }
                }
                chosen
            };
            let Some(idx) = next_idx else {
                break;
            };
            let Some(worker_idx) = self.acquire_or_spawn_workq_slot(proc) else {
                break;
            };
            let Some(req) = self
                .workq_pending_plain
                .get_mut(&proc.pid)
                .and_then(|q| q.remove(idx))
            else {
                break;
            };
            let is_overcommit = ((req.prio as u32) & 0x8000_0000) != 0;
            let (qos, overcommit) = decode_wq_qos_and_overcommit(req.prio);
            let mode_flags = if req.cooperative {
                WQ_FLAG_THREAD_COOPERATIVE | qos
            } else {
                overcommit | qos
            };
            if self.arm_workq_upcall(
                worker_idx,
                wqthread_rip,
                WorkqOwner::PlainWorker,
                0,
                None,
                mode_flags,
            ) {
                let mut handed_off = false;
                if worker_idx != self.active_idx()
                    && super::super::ap_preempt::is_ap_preempt_session_active()
                    && !crate::signal::has_any_pending_signal_globally()
                    && !proc
                        .task
                        .is_task_or_thread_suspended(self.tasks[worker_idx].tid)
                {
                    let cur_cpu = rxnu_hal::arch::current_cpu_slot();
                    if let Some((target_cpu, needs_ipi)) =
                        super::super::ap_preempt::try_claim_idle_ap_and_handoff(
                            cur_cpu,
                            worker_idx,
                            self.tasks[worker_idx].tid,
                            self.tasks[worker_idx].ctx,
                            Arc::clone(proc),
                        )
                    {
                        self.tasks[worker_idx].state = SchedProcState::Running;
                        self.smp_balancer.clear_ready_idx(worker_idx);
                        if needs_ipi {
                            super::super::ap_preempt::queue_deferred_ap_wake_mask_on_current_cpu(
                                1u64 << target_cpu,
                            );
                        }
                        handed_off = true;
                    }
                }
                if !handed_off {
                    woken += 1;
                }
                if !is_overcommit {
                    if let Some(a) = active_plain_opt.as_mut() {
                        *a += 1;
                    }
                }
            }
        }
        woken
    }

    /// Evaluates pending `workloop_kqueues`, `workq_kqueue`, and plain `REQTHREADS` requests for `proc`,
    /// arming `wqthread` workers into `SchedProcState::Ready`. Returns number of workers woken.
    pub fn pump_process_workqueues(&mut self, proc: &Arc<BsdProcess>) -> usize {
        if !proc.task.is_single_user_null_bootstrap() || !proc.psynch.is_workq_opened() {
            return 0;
        }
        let mut owners = if let Some(idxs) = self.smp_balancer.tasks_by_pid.get(&proc.pid) {
            ActiveWorkqOwners::for_pid_indices(&self.tasks, idxs, &self.workq_pool)
        } else {
            ActiveWorkqOwners::for_pid(&self.tasks, &self.workq_pool, proc.pid)
        };
        self.pump_process_workqueues_with_owners(proc, super::super::monotonic_ns(), &mut owners)
    }

    pub(super) fn pump_process_workqueues_with_owners(
        &mut self,
        proc: &Arc<BsdProcess>,
        now_ns: u64,
        owners: &mut ActiveWorkqOwners,
    ) -> usize {
        let wqthread_rip = proc.wqthread_rip_fast();
        if wqthread_rip == 0 {
            return 0;
        }
        let mut woken = 0usize;

        // 1. Drain global `workq_kqueue` (`KEVENT_FLAG_WORKQ`) FIRST: `EventManager` is serial (`<= 1` owner),
        //    while `WorkqKevent` (`want_mgr = false`, e.g. `launchd` `EVFILT_PROC`) is concurrent!
        let wq_kq = Arc::clone(&proc.workq_kqueue.read());
        let wq_may_ready = if let Some(ipc_guard) = proc.task.ipc.try_read() {
            !wq_kq.is_empty() && wq_kq.may_have_ready_events(&ipc_guard, now_ns)
        } else {
            false
        };
        if wq_may_ready {
            if !owners.has_event_mgr(proc.pid) && self.can_acquire_or_spawn_workq_slot(proc) {
                let mut ready = if let (Some(fds_guard), Some(ipc_guard)) =
                    (proc.fds.try_read(), proc.task.ipc.try_read())
                {
                    let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                    let sock_cb = |fd: i32| fds_guard.poll_fd_sock_state(fd);
                    wq_kq.process_workq_qos_bucket_with_sock(
                        &ipc_guard,
                        Some(&poll_cb),
                        Some(&sock_cb),
                        true,
                        WQ_KEVENT_LIST_LEN,
                    )
                } else {
                    Vec::new()
                };
                if !ready.is_empty() {
                    if let Some(worker_idx) = self.acquire_or_spawn_workq_slot(proc) {
                        let worker_tid = self.tasks[worker_idx].tid;
                        let msg_data_va = self
                            .workq_pool
                            .get(&worker_tid)
                            .map_or(0, |s| s.msg_data_va);
                        materialize_worker_machport_kevents(proc, &wq_kq, &mut ready, msg_data_va);
                        wq_kq.claim_or_prune_in_flight_oneshots_for_tid(worker_tid, &mut ready);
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
                            owners.mark_event_mgr(proc.pid);
                            woken += 1;
                        } else {
                            self.note_workq_slot_parked(proc.pid, worker_tid, worker_idx);
                            wq_kq.rollback_unarmed_workq_events(worker_tid, &ready);
                        }
                    } else {
                        wq_kq.rollback_unarmed_workq_events(0, &ready);
                    }
                }
            }
            let still_ready = proc
                .task
                .ipc
                .try_read()
                .is_some_and(|ipc| wq_kq.may_have_ready_events(&ipc, now_ns));
            if !owners.has_workq_kevent(proc.pid)
                && still_ready
                && self.can_acquire_or_spawn_workq_slot(proc)
            {
                let mut ready = if let (Some(fds_guard), Some(ipc_guard)) =
                    (proc.fds.try_read(), proc.task.ipc.try_read())
                {
                    let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                    let sock_cb = |fd: i32| fds_guard.poll_fd_sock_state(fd);
                    wq_kq.process_workq_qos_bucket_with_sock(
                        &ipc_guard,
                        Some(&poll_cb),
                        Some(&sock_cb),
                        false,
                        WQ_KEVENT_LIST_LEN,
                    )
                } else {
                    Vec::new()
                };
                if !ready.is_empty() {
                    if let Some(worker_idx) = self.acquire_or_spawn_workq_slot(proc) {
                        let worker_tid = self.tasks[worker_idx].tid;
                        let msg_data_va = self
                            .workq_pool
                            .get(&worker_tid)
                            .map_or(0, |s| s.msg_data_va);
                        materialize_worker_machport_kevents(proc, &wq_kq, &mut ready, msg_data_va);
                        wq_kq.claim_or_prune_in_flight_oneshots_for_tid(worker_tid, &mut ready);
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
                            owners.mark_workq_kevent(proc.pid);
                            woken += 1;
                        } else {
                            self.note_workq_slot_parked(proc.pid, worker_tid, worker_idx);
                            wq_kq.rollback_unarmed_workq_events(worker_tid, &ready);
                        }
                    } else {
                        wq_kq.rollback_unarmed_workq_events(0, &ready);
                    }
                }
            }
        }

        // 2. Drain serial `workloop_kqueues` (`<= 1` active worker per `kqid`) using `O(1)` `owners`
        let mut workloops: Vec<(u64, Arc<KqueueInstance>)> = Vec::new();
        if let Some(wl_guard) = proc.workloop_kqueues.try_lock() {
            if !wl_guard.is_empty() {
                if let Some(ipc_guard) = proc.task.ipc.try_read() {
                    for (&id, kq) in wl_guard.iter() {
                        if !owners.has_workloop(proc.pid, id)
                            && kq.bound_servicer_tid() == 0
                            && kq.may_have_ready_events(&ipc_guard, now_ns)
                        {
                            workloops.push((id, Arc::clone(kq)));
                        }
                    }
                }
            }
        }

        let multi_wl = workloops.len() > 1;
        for (kqid, kq) in workloops {
            let wl_ready_now = !multi_wl
                || proc
                    .task
                    .ipc
                    .try_read()
                    .is_some_and(|ipc| kq.may_have_ready_events(&ipc, now_ns));
            if owners.has_workloop(proc.pid, kqid) || kq.bound_servicer_tid() != 0 || !wl_ready_now {
                continue;
            }
            let wl_va = kq.effective_workloop_state_va();
            let wl_dq_snap: Option<u64> = if wl_va >= 0x1000 {
                // Fail closed when `proc.task.vm` is contended on another CPU so we NEVER bypass
                // the `DISPATCH_QUEUE_DRAIN_OWNER_MASK` check while a `dispatch_sync` owner holds
                // `*wl_va` and buffers `dsl_deleted_head` in TLS (`_dispatch_kq_unote_update`).
                let Some(mut vm_guard) = proc.task.vm.try_lock() else {
                    continue;
                };
                vm_guard.read_user_u64(wl_va).ok()
            } else {
                None
            };
            if wl_dq_snap.is_some_and(|dq| {
                (dq >> 32) != 0
                    && (dq & crate::psynch_consts::DISPATCH_QUEUE_DRAIN_OWNER_MASK) != 0
            }) {
                continue;
            }
            let vm_snap_cb = |uaddr: u64| -> Option<u64> {
                if uaddr == wl_va {
                    wl_dq_snap
                } else {
                    proc.task.vm.try_lock()?.read_user_u64(uaddr).ok()
                }
            };
            if kq.has_active_workloop_sync_owner(kqid, Some(&vm_snap_cb)) {
                continue;
            }
            if !self.can_acquire_or_spawn_workq_slot(proc) {
                break;
            }
            let mut ready = if let (Some(fds_guard), Some(ipc_guard)) =
                (proc.fds.try_read(), proc.task.ipc.try_read())
            {
                let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                let sock_cb = |fd: i32| fds_guard.poll_fd_sock_state(fd);
                kq.process_workloop_qos_for_workq_with_sock(
                    &ipc_guard,
                    Some(&poll_cb),
                    Some(&sock_cb),
                    Some(&vm_snap_cb),
                    WQ_KEVENT_LIST_LEN,
                )
            } else {
                Vec::new()
            };
            if ready.is_empty() {
                continue;
            }
            let Some(worker_idx) = self.acquire_or_spawn_workq_slot(proc) else {
                kq.rollback_unarmed_workq_events(0, &ready);
                break;
            };
            let worker_tid = self.tasks[worker_idx].tid;
            let msg_data_va = self
                .workq_pool
                .get(&worker_tid)
                .map_or(0, |s| s.msg_data_va);
            materialize_worker_machport_kevents(proc, &kq, &mut ready, msg_data_va);
            kq.claim_or_prune_in_flight_oneshots_for_tid(worker_tid, &mut ready);
            if ready.is_empty() {
                self.note_workq_slot_parked(proc.pid, worker_tid, worker_idx);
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
                owners.mark_workloop(proc.pid, kqid);
                woken += 1;
            } else {
                self.note_workq_slot_parked(proc.pid, worker_tid, worker_idx);
                kq.rollback_unarmed_workq_events(worker_tid, &ready);
            }
        }

        // 3. Drain explicit plain worker requests (`WQOPS_QUEUE_REQTHREADS` / `WQOPS_QUEUE_REQTHREADS2`)
        woken += self.pump_process_plain_workqueues_fast(proc);

        woken
    }
}
