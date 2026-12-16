//! Stage M36 (`v6.1.0`) & Stage M47 (`v8.2.0`) — Unified 4-Core Per-CPU Preemptive RunQueue
//! & Hardware AP Work-Stealing Load Balancer (`xnu/osfmk/kern/sched_prim.c`).

use crate::sched::{SchedProcState, ScheduledProcess};
use alloc::collections::VecDeque;
use rxnu_hal::apic::online_cpu_count;
use rxnu_hal::smp_tlb::MAX_SMP_CPUS;

#[inline]
fn resolve_ready_task_idx(
    tasks: &[ScheduledProcess],
    tid: u64,
    hint_idx: usize,
) -> Option<usize> {
    if let Some(t) = tasks.get(hint_idx).filter(|t| t.tid == tid) {
        return (t.state == SchedProcState::Ready && !t.proc.task.is_task_or_thread_suspended(t.tid))
            .then_some(hint_idx);
    }
    tasks.iter().position(|t| {
        t.tid == tid && t.state == SchedProcState::Ready && !t.proc.task.is_task_or_thread_suspended(t.tid)
    })
}

/// Per-CPU RunQueue & Work-Stealing Telemetry integrated into `SchedulerInner`.
#[derive(Debug, Clone)]
pub struct SmpPreemptBalancer {
    online_cpus: usize,
    virtual_cpu_cursor: usize,
    spawn_cpu_rr: usize,
    ready_deques: [VecDeque<(u64, usize)>; MAX_SMP_CPUS],
    work_steals: u64,
    per_cpu_dispatches: [u64; MAX_SMP_CPUS],
    pub(crate) min_sleep_deadline_ns: u64,
    pub(crate) last_reaped_sig_gen: u64,
    pub(crate) has_exited_tasks: bool,
}

impl SmpPreemptBalancer {
    pub fn new_detected() -> Self {
        Self::with_online_cpus(online_cpu_count() as usize)
    }

    pub fn with_online_cpus(cpus: usize) -> Self {
        let clamped = cpus.clamp(1, MAX_SMP_CPUS);
        Self {
            online_cpus: clamped,
            virtual_cpu_cursor: 0,
            spawn_cpu_rr: 0,
            ready_deques: core::array::from_fn(|_| VecDeque::new()),
            work_steals: 0,
            per_cpu_dispatches: [0; MAX_SMP_CPUS],
            min_sleep_deadline_ns: u64::MAX,
            last_reaped_sig_gen: 0,
            has_exited_tasks: true,
        }
    }

    #[inline]
    pub const fn online_cpus(&self) -> usize {
        self.online_cpus
    }

    #[inline]
    pub const fn work_steals(&self) -> u64 {
        self.work_steals
    }

    #[inline]
    pub const fn per_cpu_dispatches(&self) -> [u64; MAX_SMP_CPUS] {
        self.per_cpu_dispatches
    }

    /// Assigns a newly spawned process or worker thread to the next logical CPU in round-robin order (`0..online_cpus`).
    pub fn assign_initial_cpu(&mut self) -> usize {
        let slot = self.spawn_cpu_rr % self.online_cpus;
        self.spawn_cpu_rr = (self.spawn_cpu_rr + 1) % self.online_cpus;
        slot
    }

    #[inline]
    fn enqueue_ready_hint(&mut self, cpu: usize, tid: u64, idx: usize) {
        if let Some(slot) = self.ready_deques[cpu]
            .iter_mut()
            .find(|(q_tid, _)| *q_tid == tid)
        {
            slot.1 = idx;
        } else {
            self.ready_deques[cpu].push_back((tid, idx));
        }
    }

    /// Hardware CPU-slot-aware run-queue selection (`local_cpu_raw` from `SIDT` `0..online_cpus`).
    /// When `from_idx >= tasks.len()` (idle CPU claiming work from Ring 0), all `0..tasks.len()`
    /// `Ready` tasks are eligible immediately.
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

        // 1. Pick the highest Clutch-scored runnable task from local core's deque (affinity + FIFO tie-break)!
        let mut best_local: Option<(usize, usize, u64, u8, bool)> = None;
        for (q_idx, &(tid, hint_idx)) in self.ready_deques[local_cpu].iter().enumerate() {
            if let Some(pos) = resolve_ready_task_idx(tasks, tid, hint_idx) {
                if has_from && pos == from_idx && n > 1 {
                    continue;
                }
                let (dyn_prio, _band, aff) =
                    super::qos_clutch::evaluate_thread_clutch_score(tid, local_cpu, self.online_cpus);
                let better = match best_local {
                    None => true,
                    Some((_, _, _, bp, baff)) => dyn_prio > bp || (dyn_prio == bp && aff && !baff),
                };
                if better {
                    best_local = Some((q_idx, pos, tid, dyn_prio, aff));
                }
            }
        }
        if let Some((q_idx, pos, tid, _, _)) = best_local {
            let _ = self.ready_deques[local_cpu].remove(q_idx);
            self.per_cpu_dispatches[local_cpu] += 1;
            tasks[pos].proc.record_thread_cpu(tid, local_cpu);
            let (skipped_buf, skipped_cnt) = collect_skipped(tid);
            super::qos_clutch::commit_clutch_dispatch(
                tid,
                local_cpu,
                self.online_cpus,
                &skipped_buf[..skipped_cnt],
            );
            return Some((pos, local_cpu, false));
        }
        self.ready_deques[local_cpu].clear();

        // 2. Local deque has no waiting peer: steal from the tail of the busiest remote core!
        let mut best_victim: Option<(usize, usize)> = None;
        for delta in 1..self.online_cpus {
            let cand_cpu = (local_cpu + delta) % self.online_cpus;
            let qlen = self.ready_deques[cand_cpu].len();
            if qlen > 0 && best_victim.map_or(true, |(_, best_len)| qlen > best_len) {
                best_victim = Some((cand_cpu, qlen));
            }
        }

        if let Some((victim_cpu, vlen)) = best_victim {
            for _ in 0..vlen {
                if let Some((tid, hint_idx)) = self.ready_deques[victim_cpu].pop_back() {
                    if let Some(pos) = resolve_ready_task_idx(tasks, tid, hint_idx) {
                        if has_from && pos == from_idx && n > 1 {
                            continue;
                        }
                        self.work_steals += 1;
                        self.per_cpu_dispatches[local_cpu] += 1;
                        tasks[pos].proc.record_thread_cpu(tid, local_cpu);
                        let (skipped_buf, skipped_cnt) = collect_skipped(tid);
                        super::qos_clutch::commit_clutch_dispatch(
                            tid,
                            local_cpu,
                            self.online_cpus,
                            &skipped_buf[..skipped_cnt],
                        );
                        return Some((pos, local_cpu, true));
                    }
                }
            }
        }

        // 3. Scan any remaining non-empty remote core for a runnable peer
        for delta in 1..self.online_cpus {
            let cand_cpu = (local_cpu + delta) % self.online_cpus;
            while let Some((tid, hint_idx)) = self.ready_deques[cand_cpu].pop_front() {
                if let Some(pos) = resolve_ready_task_idx(tasks, tid, hint_idx) {
                    if has_from && pos == from_idx && n > 1 {
                        continue;
                    }
                    self.work_steals += 1;
                    self.per_cpu_dispatches[local_cpu] += 1;
                    tasks[pos].proc.record_thread_cpu(tid, local_cpu);
                    let (skipped_buf, skipped_cnt) = collect_skipped(tid);
                    super::qos_clutch::commit_clutch_dispatch(
                        tid,
                        local_cpu,
                        self.online_cpus,
                        &skipped_buf[..skipped_cnt],
                    );
                    return Some((pos, local_cpu, true));
                }
            }
        }

        // 4. No waiting peer is runnable: continue `from_idx` if it is still `Ready`
        if has_from {
            let ft = &tasks[from_idx];
            if ft.state == SchedProcState::Ready && !ft.proc.task.is_task_or_thread_suspended(ft.tid) {
                let home = self.task_home_cpu(ft);
                let stole = home != local_cpu;
                if stole {
                    self.work_steals += 1;
                }
                self.per_cpu_dispatches[local_cpu] += 1;
                ft.proc.record_thread_cpu(ft.tid, local_cpu);
                super::qos_clutch::commit_clutch_dispatch(ft.tid, local_cpu, self.online_cpus, &[]);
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
        super::qos_clutch::preferred_cpu_for_thread(t.tid, fallback, self.online_cpus)
    }
}

impl Default for SmpPreemptBalancer {
    fn default() -> Self {
        Self::new_detected()
    }
}
