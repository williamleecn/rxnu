#![forbid(unsafe_code)]

//! Per-CPU RunQueue Selection, Work-Stealing Dispatch & Single-Pass Exited-Task Compaction.

use super::{
    push_deferred_reaped_tasks, set_global_ready_hint, take_deferred_reaped_tasks, PidSeenSet,
    SmpPreemptBalancer, READY_BITMAP_CAP, READY_BITMAP_WORDS,
};
use crate::sched::qos_clutch_consts::{
    CLUTCH_AGING_MAX_BOOST, CLUTCH_AGING_SKIP_THRESHOLD, CLUTCH_AGING_STEP,
    CLUTCH_BAND_QUANTUM_TICKS, CLUTCH_REMOTE_STEAL_PRIO_MARGIN, COMPACT_FAST_REMAP_CAP,
    SCHED_FAST_WAKE_SWEEP_INTERVAL_NS,
};
use crate::sched::{
    ap_preempt, note_sched_async_wake, qos_clutch, SchedProcState, ScheduledProcess, SchedulerInner,
};
use alloc::vec::Vec;
use rxnu_hal::smp_tlb::MAX_SMP_CPUS;

impl SmpPreemptBalancer {
    #[inline]
    pub(in crate::sched) fn enable_ready_bitmap(&mut self) {
        self.ready_bitmap_enabled = true;
        self.ready_bitmap_synced = false;
        self.ready_bitmap = [0u64; READY_BITMAP_WORDS];
    }

    #[inline]
    pub(in crate::sched) fn note_ready_idx(&mut self, idx: usize) {
        if !self.ready_bitmap_enabled {
            return;
        }
        set_global_ready_hint(true);
        if idx < READY_BITMAP_CAP {
            self.ready_bitmap[idx >> 6] |= 1u64 << (idx & 63);
        } else {
            self.ready_bitmap_synced = false;
        }
    }

    #[inline]
    pub(in crate::sched) fn clear_ready_idx(&mut self, idx: usize) {
        if idx < READY_BITMAP_CAP {
            self.ready_bitmap[idx >> 6] &= !(1u64 << (idx & 63));
        }
    }

    #[inline]
    pub(in crate::sched) fn invalidate_ready_bitmap(&mut self) {
        self.ready_bitmap_synced = false;
        if self.ready_bitmap_enabled {
            set_global_ready_hint(true);
        }
    }

    /// Commits a Clutch dispatch inline on `task_clutch_slots` with zero global RwLocks or
    /// `proc.threads.lock()` acquisitions.
    #[inline]
    fn commit_inline_dispatch(
        &mut self,
        pos: usize,
        tid: u64,
        local_cpu: usize,
        bias: i8,
        skipped: &[(usize, u64)],
    ) {
        let cpus = self.online_cpus.max(1);
        let (band, aff_hit) = {
            let slot = self.ensure_inline_clutch_slot(pos, tid);
            let hit = slot.last_cpu == (local_cpu as u8)
                || (slot.affinity_tag != 0 && ((slot.affinity_tag as usize) % cpus) == local_cpu);
            let (_, band) = qos_clutch::compute_dynamic_priority_from_cached(
                slot.cached_qos,
                slot.cached_eff_prio,
                slot.realtime,
                slot.prec_offset,
                slot.cpu_decay,
                slot.wakeup_boost,
                slot.aging_boost,
                bias,
            );
            if slot.quantum_rem == 0 {
                slot.quantum_rem = CLUTCH_BAND_QUANTUM_TICKS[band];
            }
            slot.last_cpu = local_cpu as u8;
            slot.wakeup_boost = 0;
            slot.wait_skips = 0;
            slot.aging_boost = 0;
            (band, hit)
        };
        qos_clutch::record_inline_clutch_dispatch(band, aff_hit);

        for &(sidx, stid) in skipped {
            if stid == tid {
                continue;
            }
            let sm = self.ensure_inline_clutch_slot(sidx, stid);
            sm.wait_skips = sm.wait_skips.saturating_add(1);
            if sm.wait_skips >= CLUTCH_AGING_SKIP_THRESHOLD {
                sm.wait_skips = 0;
                if sm.aging_boost < CLUTCH_AGING_MAX_BOOST {
                    sm.aging_boost = (sm.aging_boost + CLUTCH_AGING_STEP).min(CLUTCH_AGING_MAX_BOOST);
                    qos_clutch::record_inline_aging_promotion();
                }
            }
        }
    }

    /// Hardware CPU-slot-aware run-queue selection (`local_cpu_raw` from `SIDT` `0..online_cpus`),
    /// returning `(selected_idx, local_cpu, stole, remaining_ready_count)`.
    pub fn select_next_ready_task_for_cpu_with_rem(
        &mut self,
        local_cpu_raw: usize,
        tasks: &[ScheduledProcess],
        from_idx: usize,
    ) -> Option<(usize, usize, bool, usize)> {
        let n = tasks.len();
        if n == 0 {
            return None;
        }
        self.refresh_pid_classifications(tasks);
        let local_cpu = local_cpu_raw % self.online_cpus;
        let has_from = from_idx < n;
        let mut ready_entries = [(0usize, 0u64); 65];
        let mut ready_len = 0usize;
        let mut from_ready = false;
        let mut other_ready_cnt = 0usize;
        let mut first_other_idx = 0usize;
        let mut first_other_tid = 0u64;
        if self.ready_bitmap_enabled && self.ready_bitmap_synced && n <= READY_BITMAP_CAP {
            let words = (n + 63) >> 6;
            for w in 0..words {
                let mut bits = self.ready_bitmap[w];
                while bits != 0 {
                    let bit = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let idx = (w << 6) | bit;
                    if idx >= n {
                        self.ready_bitmap[w] &= !(1u64 << bit);
                        continue;
                    }
                    let t = &tasks[idx];
                    if t.state != SchedProcState::Ready {
                        self.ready_bitmap[w] &= !(1u64 << bit);
                        continue;
                    }
                    if t.proc.task.is_task_or_thread_suspended(t.tid) {
                        continue;
                    }
                    if has_from && idx == from_idx {
                        from_ready = true;
                        if ready_len < ready_entries.len() {
                            ready_entries[ready_len] = (idx, t.tid);
                            ready_len += 1;
                        }
                    } else {
                        other_ready_cnt += 1;
                        if other_ready_cnt == 1 {
                            first_other_idx = idx;
                            first_other_tid = t.tid;
                        } else {
                            if other_ready_cnt == 2 {
                                let fcpu = self.task_home_cpu(&tasks[first_other_idx]);
                                self.enqueue_ready_hint(fcpu, first_other_tid, first_other_idx);
                            }
                            let cpu = self.task_home_cpu(t);
                            self.enqueue_ready_hint(cpu, t.tid, idx);
                        }
                        if ready_len < ready_entries.len() {
                            ready_entries[ready_len] = (idx, t.tid);
                            ready_len += 1;
                        }
                    }
                }
            }
        } else {
            let track_bm = self.ready_bitmap_enabled && n <= READY_BITMAP_CAP;
            if track_bm {
                self.ready_bitmap = [0u64; READY_BITMAP_WORDS];
            }
            if has_from {
                let ft = &tasks[from_idx];
                if ft.state == SchedProcState::Ready {
                    if track_bm {
                        self.ready_bitmap[from_idx >> 6] |= 1u64 << (from_idx & 63);
                    }
                    if !ft.proc.task.is_task_or_thread_suspended(ft.tid) {
                        from_ready = true;
                        ready_entries[ready_len] = (from_idx, ft.tid);
                        ready_len += 1;
                    }
                }
                for offset in 1..n {
                    let idx = (from_idx + offset) % n;
                    let t = &tasks[idx];
                    if t.state == SchedProcState::Ready {
                        if track_bm {
                            self.ready_bitmap[idx >> 6] |= 1u64 << (idx & 63);
                        }
                        if !t.proc.task.is_task_or_thread_suspended(t.tid) {
                            other_ready_cnt += 1;
                            if other_ready_cnt == 1 {
                                first_other_idx = idx;
                                first_other_tid = t.tid;
                            } else {
                                if other_ready_cnt == 2 {
                                    let fcpu = self.task_home_cpu(&tasks[first_other_idx]);
                                    self.enqueue_ready_hint(fcpu, first_other_tid, first_other_idx);
                                }
                                let cpu = self.task_home_cpu(t);
                                self.enqueue_ready_hint(cpu, t.tid, idx);
                            }
                            if ready_len < ready_entries.len() {
                                ready_entries[ready_len] = (idx, t.tid);
                                ready_len += 1;
                            }
                        }
                    }
                }
            } else {
                for (idx, t) in tasks.iter().enumerate() {
                    if t.state == SchedProcState::Ready {
                        if track_bm {
                            self.ready_bitmap[idx >> 6] |= 1u64 << (idx & 63);
                        }
                        if !t.proc.task.is_task_or_thread_suspended(t.tid) {
                            other_ready_cnt += 1;
                            if other_ready_cnt == 1 {
                                first_other_idx = idx;
                                first_other_tid = t.tid;
                            } else {
                                if other_ready_cnt == 2 {
                                    let fcpu = self.task_home_cpu(&tasks[first_other_idx]);
                                    self.enqueue_ready_hint(fcpu, first_other_tid, first_other_idx);
                                }
                                let cpu = self.task_home_cpu(t);
                                self.enqueue_ready_hint(cpu, t.tid, idx);
                            }
                            if ready_len < ready_entries.len() {
                                ready_entries[ready_len] = (idx, t.tid);
                                ready_len += 1;
                            }
                        }
                    }
                }
            }
            if track_bm {
                self.ready_bitmap_synced = true;
            }
        }

        let rem_ready = other_ready_cnt
            .saturating_add(usize::from(from_ready))
            .saturating_sub(1);
        if self.ready_bitmap_enabled {
            set_global_ready_hint(rem_ready > 0);
        }

        if other_ready_cnt == 0 {
            if from_ready {
                let ft = &tasks[from_idx];
                let home = self.task_home_cpu(ft);
                let stole = home != local_cpu;
                if stole {
                    self.work_steals += 1;
                }
                let bias = self.task_clutch_prio_bias(ft);
                self.per_cpu_dispatches[local_cpu] += 1;
                self.commit_inline_dispatch(from_idx, ft.tid, local_cpu, bias, &[]);
                return Some((from_idx, local_cpu, stole, rem_ready));
            }
            return None;
        }

        if other_ready_cnt == 1 {
            let ot = &tasks[first_other_idx];
            let home = self.task_home_cpu(ot);
            if let Some(pos) = self.ready_deques[home]
                .iter()
                .position(|&(q_tid, _)| q_tid == first_other_tid)
            {
                let _ = self.ready_deques[home].remove(pos);
            }
            let stole = home != local_cpu;
            if stole {
                self.work_steals += 1;
            }
            let bias = self.task_clutch_prio_bias(ot);
            self.per_cpu_dispatches[local_cpu] += 1;
            let mut skipped_buf = [(0usize, 0u64); 1];
            let skipped_cnt = if from_ready {
                skipped_buf[0] = (from_idx, tasks[from_idx].tid);
                1
            } else {
                0
            };
            self.commit_inline_dispatch(
                first_other_idx,
                first_other_tid,
                local_cpu,
                bias,
                &skipped_buf[..skipped_cnt],
            );
            return Some((first_other_idx, local_cpu, stole, rem_ready));
        }

        let collect_skipped = |chosen_tid: u64| -> ([(usize, u64); 64], usize) {
            let mut buf = [(0usize, 0u64); 64];
            let mut cnt = 0usize;
            for &(ridx, rtid) in &ready_entries[..ready_len] {
                if rtid != chosen_tid {
                    buf[cnt] = (ridx, rtid);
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
                let (skipped_buf, skipped_cnt) = collect_skipped(rtid);
                self.commit_inline_dispatch(
                    rpos,
                    rtid,
                    local_cpu,
                    rbias,
                    &skipped_buf[..skipped_cnt],
                );
                return Some((rpos, local_cpu, true, rem_ready));
            }
        }

        if let Some((q_idx, pos, tid, _, bias, _)) = best_local {
            let _ = self.ready_deques[local_cpu].remove(q_idx);
            self.per_cpu_dispatches[local_cpu] += 1;
            let (skipped_buf, skipped_cnt) = collect_skipped(tid);
            self.commit_inline_dispatch(pos, tid, local_cpu, bias, &skipped_buf[..skipped_cnt]);
            return Some((pos, local_cpu, false, rem_ready));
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
                let (skipped_buf, skipped_cnt) = collect_skipped(tid);
                self.commit_inline_dispatch(
                    pos,
                    tid,
                    local_cpu,
                    bias,
                    &skipped_buf[..skipped_cnt],
                );
                return Some((pos, local_cpu, true, rem_ready));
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
                self.commit_inline_dispatch(from_idx, ft.tid, local_cpu, bias, &[]);
                return Some((from_idx, local_cpu, stole, rem_ready));
            }
        }

        None
    }

    /// Hardware CPU-slot-aware run-queue selection (`local_cpu_raw` from `SIDT` `0..online_cpus`).
    pub fn select_next_ready_task_for_cpu(
        &mut self,
        local_cpu_raw: usize,
        tasks: &[ScheduledProcess],
        from_idx: usize,
    ) -> Option<(usize, usize, bool)> {
        self.select_next_ready_task_for_cpu_with_rem(local_cpu_raw, tasks, from_idx)
            .map(|(idx, cpu, stole, _)| (idx, cpu, stole))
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
        crate::sched::note_task_marked_exited();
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
        if ap_preempt::is_ap_preempt_session_active()
            && ap_preempt::has_other_active_cpu_or_handoff(rxnu_hal::arch::current_cpu_slot())
        {
            return true;
        }
        if self.tasks.iter().enumerate().any(|(i, t)| {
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
        }) {
            return true;
        }
        if self.smp_balancer.last_workq_pump_ns != 0 {
            self.smp_balancer.min_workq_timer_deadline_ns < u64::MAX
        } else {
            self.earliest_workq_timer_deadline_ns().is_some()
        }
    }

    fn collect_inactive_exited_tasks_into(&mut self, reaped: &mut Vec<ScheduledProcess>) {
        let old_len = self.tasks.len();
        if !self.prune_exited || !self.smp_balancer.has_exited_tasks || old_len <= 1 {
            return;
        }
        let _quiesce = ap_preempt::begin_compaction_quiesce();
        // Flush any fast-parked `ProcFastWorkq` slots back to `ParkedWorkq` before compaction.
        {
            let mut seen = PidSeenSet::new();
            let mut to_sync = Vec::new();
            for t in &self.tasks {
                if t.proc
                    .workq_fast_active
                    .load(core::sync::atomic::Ordering::Acquire)
                    && seen.insert(t.proc.pid)
                {
                    to_sync.push(alloc::sync::Arc::clone(&t.proc));
                }
            }
            for p in &to_sync {
                if !p.workq_fast.has_slots_lockfree() { continue; }
                let wq = p.workq_fast.read();
                for s in &wq.slots {
                    if s.state == crate::proc::FastWqSlotState::Parked
                        && s.task_idx < self.tasks.len()
                        && self.tasks[s.task_idx].tid == s.tid
                        && !matches!(self.tasks[s.task_idx].state, SchedProcState::Exited(_))
                    {
                        self.tasks[s.task_idx].state = SchedProcState::ParkedWorkq;
                        if let Some(b) = self.workq_pool.get_mut(&s.tid) {
                            if let crate::sched::workq_sched::WorkqOwner::Workloop(kqid) = b.owner {
                                if let Some(kq) = self.tasks[s.task_idx].proc.workloop_kqueues.read().get(&kqid).cloned() {
                                    kq.clear_bound_servicer_tid(s.tid);
                                }
                            }
                            b.owner = crate::sched::workq_sched::WorkqOwner::Idle;
                        }
                    }
                }
            }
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
                let dead_proc = alloc::sync::Arc::clone(&self.tasks[read].proc);
                self.remove_workq_pool_binding(&dead_proc, dead_tid);
                crate::sched::ulock_turnstile::remove_exited_turnstile_thread(dead_tid);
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
        self.smp_balancer.invalidate_ready_bitmap();
        self.smp_balancer.tasks_by_pid.clear();
        for (i, t) in self.tasks.iter().enumerate() {
            if !matches!(t.state, SchedProcState::Exited(_)) {
                self.smp_balancer
                    .tasks_by_pid
                    .entry(t.proc.pid)
                    .or_default()
                    .push(i);
            }
        }
        ap_preempt::remap_active_indices_after_compaction(&active_idxs, &new_active_idxs);
        let new_compact_gen = ap_preempt::bump_task_compact_gen();
        {
            let mut seen = PidSeenSet::new();
            for t in &self.tasks {
                if !t
                    .proc
                    .workq_fast_active
                    .load(core::sync::atomic::Ordering::Acquire)
                    || !seen.insert(t.proc.pid)
                {
                    continue;
                }
                let mut wq = t.proc.workq_fast.lock();
                wq.compact_gen = new_compact_gen;
                let mut si = 0usize;
                while si < wq.slots.len() {
                    let old_idx = wq.slots[si].task_idx;
                    let tid = wq.slots[si].tid;
                    let mut new_idx_opt = None;
                    if use_fast_remap && old_idx < old_len {
                        let m = fast_remap[old_idx];
                        if m != u16::MAX
                            && self
                                .tasks
                                .get(m as usize)
                                .is_some_and(|x| x.tid == tid && !matches!(x.state, SchedProcState::Exited(_)))
                        {
                            new_idx_opt = Some(m as usize);
                        }
                    }
                    if new_idx_opt.is_none() {
                        new_idx_opt = self.tasks.iter().position(|x| {
                            x.tid == tid && !matches!(x.state, SchedProcState::Exited(_))
                        });
                    }
                    if let Some(ni) = new_idx_opt {
                        wq.slots[si].task_idx = ni;
                        si += 1;
                    } else {
                        wq.slots.swap_remove(si);
                    }
                }
            }
        }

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
            push_deferred_reaped_tasks(core::mem::take(&mut reaped));
        }
        reaped
    }
}
