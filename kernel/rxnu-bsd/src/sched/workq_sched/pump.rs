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
use alloc::sync::Arc;
use alloc::vec::Vec;

impl SchedulerInner {
    /// Evaluates pending `workloop_kqueues`, `workq_kqueue`, and plain `REQTHREADS` requests for `proc`,
    /// arming `wqthread` workers into `SchedProcState::Ready`. Returns number of workers woken.
    pub fn pump_process_workqueues(&mut self, proc: &Arc<BsdProcess>) -> usize {
        if !proc.task.is_single_user_null_bootstrap() || !proc.psynch.is_workq_opened() {
            return 0;
        }
        let mut owners = ActiveWorkqOwners::for_pid(&self.tasks, &self.workq_pool, proc.pid);
        self.pump_process_workqueues_with_owners(proc, super::super::monotonic_ns(), &mut owners)
    }

    pub(super) fn pump_process_workqueues_with_owners(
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
