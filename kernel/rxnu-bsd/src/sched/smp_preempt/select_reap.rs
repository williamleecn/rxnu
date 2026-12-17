#![forbid(unsafe_code)]

//! Per-CPU RunQueue Selection, Work-Stealing Dispatch & Single-Pass Exited-Task Compaction.

use super::{take_deferred_reaped_tasks, SmpPreemptBalancer, DEFERRED_REAPED_TASKS};
use crate::sched::qos_clutch_consts::{
    CLUTCH_REMOTE_STEAL_PRIO_MARGIN, COMPACT_FAST_REMAP_CAP, SCHED_FAST_WAKE_SWEEP_INTERVAL_NS,
};
use crate::sched::{
    ap_preempt, note_sched_async_wake, qos_clutch, SchedProcState, ScheduledProcess, SchedulerInner,
};
use alloc::vec::Vec;
use rxnu_hal::smp_tlb::MAX_SMP_CPUS;

impl SmpPreemptBalancer {
    /// Hardware CPU-slot-aware run-queue selection (`local_cpu_raw` from `SIDT` `0..online_cpus`).
    pub fn select_next_ready_task_for_cpu(
        &mut self,
        local_cpu_raw: usize,
        tasks: &[ScheduledProcess],
        from_idx: usize,
    ) -> Option<(usize, usize, bool)> {
        let n = tasks.len();
        if n == 0 {
            return None;
        }
        self.refresh_pid_classifications(tasks);
        let local_cpu = local_cpu_raw % self.online_cpus;
        let has_from = from_idx < n;
        let mut ready_tids = [0u64; 65];
        let mut ready_len = 0usize;
        if has_from {
            let ft = &tasks[from_idx];
            if ft.state == SchedProcState::Ready && !ft.proc.task.is_task_or_thread_suspended(ft.tid) {
                ready_tids[ready_len] = ft.tid;
                ready_len += 1;
            }
            for offset in 1..n {
                let idx = (from_idx + offset) % n;
                let t = &tasks[idx];
                if t.state == SchedProcState::Ready && !t.proc.task.is_task_or_thread_suspended(t.tid) {
                    let cpu = self.task_home_cpu(t);
                    self.enqueue_ready_hint(cpu, t.tid, idx);
                    if ready_len < ready_tids.len() {
                        ready_tids[ready_len] = t.tid;
                        ready_len += 1;
                    }
                }
            }
        } else {
            for (idx, t) in tasks.iter().enumerate() {
                if t.state == SchedProcState::Ready && !t.proc.task.is_task_or_thread_suspended(t.tid) {
                    let cpu = self.task_home_cpu(t);
                    self.enqueue_ready_hint(cpu, t.tid, idx);
                    if ready_len < ready_tids.len() {
                        ready_tids[ready_len] = t.tid;
                        ready_len += 1;
                    }
                }
            }
        }

        let collect_skipped = |chosen_tid: u64| -> ([u64; 64], usize) {
            let mut buf = [0u64; 64];
            let mut cnt = 0usize;
            for &rtid in &ready_tids[..ready_len] {
                if rtid != chosen_tid {
                    buf[cnt] = rtid;
                    cnt += 1;
                    if cnt == buf.len() {
                        break;
                    }
                }
            }
            (buf, cnt)
        };

        let best_local = self.find_best_in_deque(local_cpu, local_cpu, tasks, from_idx, has_from, false);
        if let Some((_, _, _, local_prio, _, _)) = best_local {
            let mut best_urgent_remote: Option<(usize, usize, usize, u64, u8, i8)> = None;
            for delta in 1..self.online_cpus {
                let cand_cpu = (local_cpu + delta) % self.online_cpus;
                if let Some((rq_idx, rpos, rtid, rprio, rbias, _)) =
                    self.find_best_in_deque(cand_cpu, local_cpu, tasks, from_idx, has_from, true)
                {
                    if rprio >= local_prio.saturating_add(CLUTCH_REMOTE_STEAL_PRIO_MARGIN)
                        && best_urgent_remote.is_none_or(|(_, _, _, _, bp, _)| rprio > bp)
                    {
                        best_urgent_remote = Some((cand_cpu, rq_idx, rpos, rtid, rprio, rbias));
                    }
                }
            }
            if let Some((victim_cpu, rq_idx, rpos, rtid, _, rbias)) = best_urgent_remote {
                let _ = self.ready_deques[victim_cpu].remove(rq_idx);
                self.work_steals += 1;
                self.per_cpu_dispatches[local_cpu] += 1;
                tasks[rpos].proc.record_thread_cpu(rtid, local_cpu);
                let (skipped_buf, skipped_cnt) = collect_skipped(rtid);
                qos_clutch::commit_clutch_dispatch_with_bias(
                    rtid, local_cpu, self.online_cpus, rbias, &skipped_buf[..skipped_cnt],
                );
                return Some((rpos, local_cpu, true));
            }
        }

        if let Some((q_idx, pos, tid, _, bias, _)) = best_local {
            let _ = self.ready_deques[local_cpu].remove(q_idx);
            self.per_cpu_dispatches[local_cpu] += 1;
            tasks[pos].proc.record_thread_cpu(tid, local_cpu);
            let (skipped_buf, skipped_cnt) = collect_skipped(tid);
            qos_clutch::commit_clutch_dispatch_with_bias(
                tid, local_cpu, self.online_cpus, bias, &skipped_buf[..skipped_cnt],
            );
            return Some((pos, local_cpu, false));
        }
        self.ready_deques[local_cpu].clear();

        let mut cpu_order = [0usize; MAX_SMP_CPUS];
        let mut order_len = 0usize;
        for delta in 1..self.online_cpus {
            let cand_cpu = (local_cpu + delta) % self.online_cpus;
            if !self.ready_deques[cand_cpu].is_empty() {
                cpu_order[order_len] = cand_cpu;
                order_len += 1;
            }
        }
        cpu_order[..order_len].sort_by(|&a, &b| self.ready_deques[b].len().cmp(&self.ready_deques[a].len()));

        for &victim_cpu in &cpu_order[..order_len] {
            if let Some((rq_idx, pos, tid, _, bias, _)) =
                self.find_best_in_deque(victim_cpu, local_cpu, tasks, from_idx, has_from, true)
            {
                let _ = self.ready_deques[victim_cpu].remove(rq_idx);
                self.work_steals += 1;
                self.per_cpu_dispatches[local_cpu] += 1;
                tasks[pos].proc.record_thread_cpu(tid, local_cpu);
                let (skipped_buf, skipped_cnt) = collect_skipped(tid);
                qos_clutch::commit_clutch_dispatch_with_bias(
                    tid, local_cpu, self.online_cpus, bias, &skipped_buf[..skipped_cnt],
                );
                return Some((pos, local_cpu, true));
            }
            self.ready_deques[victim_cpu].clear();
        }

        if has_from {
            let ft = &tasks[from_idx];
            if ft.state == SchedProcState::Ready && !ft.proc.task.is_task_or_thread_suspended(ft.tid) {
                let home = self.task_home_cpu(ft);
                let stole = home != local_cpu;
                if stole {
                    self.work_steals += 1;
                }
                let bias = self.task_clutch_prio_bias(ft);
                self.per_cpu_dispatches[local_cpu] += 1;
                ft.proc.record_thread_cpu(ft.tid, local_cpu);
                qos_clutch::commit_clutch_dispatch_with_bias(
                    ft.tid, local_cpu, self.online_cpus, bias, &[],
                );
                return Some((from_idx, local_cpu, stole));
            }
        }

        None
    }

    /// Virtual round-robin CPU selector used in host unit tests when hardware AP session is inactive.
    pub fn select_next_ready_task(
        &mut self,
        tasks: &[ScheduledProcess],
        from_idx: usize,
    ) -> Option<(usize, usize, bool)> {
        let local_cpu = self.virtual_cpu_cursor % self.online_cpus;
        self.virtual_cpu_cursor = (self.virtual_cpu_cursor + 1) % self.online_cpus;
        self.select_next_ready_task_for_cpu(local_cpu, tasks, from_idx)
    }

    #[inline]
    fn task_home_cpu(&self, t: &ScheduledProcess) -> usize {
        let pid_part = t.proc.pid as usize;
        let thr_part = (t.tid & 0xFFFF) as usize;
        let fallback = (pid_part.wrapping_add(thr_part.saturating_sub(1))) % self.online_cpus;
        qos_clutch::preferred_cpu_for_thread(t.tid, fallback, self.online_cpus)
    }
}

impl Default for SmpPreemptBalancer {
    fn default() -> Self { Self::new_detected() }
}

impl SchedulerInner {
    #[inline]
    pub(crate) fn note_sleep_deadline(&mut self, dl: u64) {
        self.smp_balancer.min_sleep_deadline_ns = self.smp_balancer.min_sleep_deadline_ns.min(dl);
    }

    #[inline]
    pub(crate) fn note_blocked_state(&mut self, st: SchedProcState) {
        match st {
            SchedProcState::SleepingUntilNs(dl)
            | SchedProcState::BlockedSemaphore { deadline_ns: Some(dl), .. }
            | SchedProcState::BlockedPsynch { is_cv: true, deadline_ns: Some(dl), .. }
            | SchedProcState::BlockedUlock { deadline_ns: Some(dl), .. } => {
                self.note_sleep_deadline(dl);
            }
            SchedProcState::BlockedWorkloopSync { .. } => note_sched_async_wake(),
            _ => {}
        }
    }

    #[inline]
    pub(crate) fn note_has_exited_tasks(&mut self) {
        self.smp_balancer.has_exited_tasks = true;
        let pending = self.smp_balancer.pending_exec_pid;
        if pending != 0 {
            self.smp_balancer.pending_exec_pid = 0;
            self.smp_balancer.invalidate_pid_classification(pending);
        }
    }

    #[inline]
    pub(in crate::sched) fn should_run_wake_sweep(&self, now_ns: u64, async_gen: u64) -> bool {
        self.smp_balancer.last_full_wake_sweep_ns == 0
            || now_ns >= self.smp_balancer.min_sleep_deadline_ns
            || async_gen != self.smp_balancer.last_wake_async_gen
            || now_ns.saturating_sub(self.smp_balancer.last_full_wake_sweep_ns)
                >= SCHED_FAST_WAKE_SWEEP_INTERVAL_NS
    }

    pub(crate) fn has_other_active_or_timed_peers(&self, exclude_idx: usize) -> bool {
        if self.earliest_workq_timer_deadline_ns().is_some() {
            return true;
        }
        self.tasks.iter().enumerate().any(|(i, t)| {
            i != exclude_idx
                && (matches!(
                    t.state,
                    SchedProcState::Running
                        | SchedProcState::SleepingUntilNs(_)
                        | SchedProcState::BlockedUlock { deadline_ns: Some(_), .. }
                        | SchedProcState::BlockedSemaphore { deadline_ns: Some(_), .. }
                        | SchedProcState::BlockedPsynch { is_cv: true, deadline_ns: Some(_), .. }
                ) || (t.state == SchedProcState::Ready
                    && !t.proc.task.is_task_or_thread_suspended(t.tid)))
        })
    }

    fn collect_inactive_exited_tasks_into(&mut self, reaped: &mut Vec<ScheduledProcess>) {
        let old_len = self.tasks.len();
        if !self.prune_exited || !self.smp_balancer.has_exited_tasks || old_len <= 1 {
            return;
        }
        let cur_idx = self.current_idx.min(old_len - 1);
        let cur_cr3 = self.tasks[cur_idx].ctx.cr3_phys;
        let (active_idxs, active_cr3s) = ap_preempt::snapshot_active_state_for_compaction();
        let mut new_active_idxs = active_idxs;
        let mut new_cur = cur_idx;
        let mut still_has_exited = false;
        let use_fast_remap = old_len <= COMPACT_FAST_REMAP_CAP;
        let mut fast_remap = [u16::MAX; COMPACT_FAST_REMAP_CAP];
        let mut write = 0usize;

        for read in 0..old_len {
            let can_drop = if matches!(self.tasks[read].state, SchedProcState::Exited(_)) {
                let t_cr3 = self.tasks[read].ctx.cr3_phys;
                let active_on_cpu =
                    active_idxs.contains(&read) || (t_cr3 != 0 && active_cr3s.contains(&t_cr3));
                read != cur_idx && t_cr3 != cur_cr3 && !active_on_cpu
            } else {
                false
            };
            if can_drop {
                let dead_tid = self.tasks[read].tid;
                self.workq_pool.remove(&dead_tid);
            } else {
                if matches!(self.tasks[read].state, SchedProcState::Exited(_)) {
                    still_has_exited = true;
                }
                if read == cur_idx {
                    new_cur = write;
                }
                for slot in 0..MAX_SMP_CPUS {
                    if active_idxs[slot] == read {
                        new_active_idxs[slot] = write;
                    }
                }
                if use_fast_remap {
                    fast_remap[read] = write as u16;
                }
                if write != read {
                    self.tasks.swap(write, read);
                }
                write += 1;
            }
        }

        self.smp_balancer.has_exited_tasks = still_has_exited;
        if write == old_len {
            return;
        }
        let reaped_start = reaped.len();
        reaped.extend(self.tasks.drain(write..));
        self.current_idx = new_cur;
        ap_preempt::remap_active_indices_after_compaction(&active_idxs, &new_active_idxs);

        for deque in &mut self.smp_balancer.ready_deques {
            let mut qi = 0usize;
            while qi < deque.len() {
                let (tid, old_hint) = deque[qi];
                let mut new_hint_opt = None;
                if use_fast_remap && old_hint < old_len {
                    let mapped = fast_remap[old_hint];
                    if mapped != u16::MAX {
                        let m_idx = mapped as usize;
                        if self.tasks.get(m_idx).is_some_and(|t| {
                            t.tid == tid && !matches!(t.state, SchedProcState::Exited(_))
                        }) {
                            new_hint_opt = Some(m_idx);
                        }
                    } else if reaped[reaped_start..].iter().any(|r| r.tid == tid) {
                        let _ = deque.remove(qi);
                        continue;
                    }
                }
                if new_hint_opt.is_none() {
                    new_hint_opt = self.tasks.iter().position(|t| {
                        t.tid == tid && !matches!(t.state, SchedProcState::Exited(_))
                    });
                }
                if let Some(nh) = new_hint_opt {
                    deque[qi].1 = nh;
                    qi += 1;
                } else {
                    let _ = deque.remove(qi);
                }
            }
        }
    }

    pub(crate) fn take_pruned_inactive_exited_tasks(&mut self) -> Vec<ScheduledProcess> {
        let mut reaped = take_deferred_reaped_tasks();
        self.collect_inactive_exited_tasks_into(&mut reaped);
        reaped
    }

    pub(crate) fn prune_inactive_exited_tasks(&mut self) -> Vec<ScheduledProcess> {
        let mut reaped = Vec::new();
        self.collect_inactive_exited_tasks_into(&mut reaped);
        if !reaped.is_empty() && ap_preempt::is_ap_preempt_session_active() {
            DEFERRED_REAPED_TASKS.lock().append(&mut reaped);
        }
        reaped
    }
}
