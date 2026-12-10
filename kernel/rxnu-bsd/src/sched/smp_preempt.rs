//! Stage M36 (`v6.1.0`) — Unified 4-Core Per-CPU Preemptive RunQueue & Work-Stealing Load Balancer
//! (`xnu/osfmk/kern/sched_prim.c` Per-Processor RunQueue + Work-Stealing Rebalance).
//!
//! Unifies `SchedulerInner` (`GLOBAL_PREEMPT_SCHED`) with RXNU's `MAX_SMP_CPUS` per-core run-queue model:
//! - Distributes spawned processes, `bsdthread_create` pthreads, and `workq` workers across `0..online_cpus`.
//! - Maintains per-CPU ready deques (`[VecDeque<u64>; MAX_SMP_CPUS]` keyed by `tid`), popping waiting peers in O(1)
//!   from the front of `active_cpu` and stealing from the tail of the busiest remote core when `active_cpu` drains.
//! - Prevents self-stealing of the just-preempted `from_idx` whenever any peer task (`idx != from_idx`) is `Ready`.
//! - Records per-CPU Ring 3 dispatch counts, work-steal migrations, and thread CPU affinity (`record_thread_cpu`).

use crate::sched::{SchedProcState, ScheduledProcess};
use alloc::collections::VecDeque;
use rxnu_hal::apic::online_cpu_count;
use rxnu_hal::smp_tlb::MAX_SMP_CPUS;

/// Per-CPU RunQueue & Work-Stealing Telemetry integrated into `SchedulerInner`.
#[derive(Debug, Clone)]
pub struct SmpPreemptBalancer {
    online_cpus: usize,
    virtual_cpu_cursor: usize,
    spawn_cpu_rr: usize,
    ready_deques: [VecDeque<u64>; MAX_SMP_CPUS],
    work_steals: u64,
    per_cpu_dispatches: [u64; MAX_SMP_CPUS],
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

    /// Synchronizes per-CPU ready deques with `tasks` and selects the next `Ready` task index (`Some((idx, cpu, stole))`):
    /// 1. Enqueues all `Ready` waiting peers (`idx != from_idx`) in round-robin order starting after `from_idx`.
    /// 2. Pops `Ready` peers from the front of `local_cpu`'s deque (`O(1)` cache-warm fast path).
    /// 3. If `local_cpu` has no ready peer, steals from the tail of the busiest remote core (`work_steals += 1`).
    /// 4. Falls back to `from_idx` only when no other peer task (`idx != from_idx`) is runnable.
    pub fn select_next_ready_task(
        &mut self,
        tasks: &[ScheduledProcess],
        from_idx: usize,
    ) -> Option<(usize, usize, bool)> {
        let n = tasks.len();
        if n == 0 {
            return None;
        }
        let base = if from_idx < n { from_idx } else { 0 };
        for offset in 1..n {
            let idx = (base + offset) % n;
            let t = &tasks[idx];
            if t.state == SchedProcState::Ready && !t.proc.task.is_suspended() {
                let cpu = self.task_home_cpu(t);
                if !self.ready_deques[cpu].contains(&t.tid) {
                    self.ready_deques[cpu].push_back(t.tid);
                }
            }
        }

        let local_cpu = self.virtual_cpu_cursor % self.online_cpus;
        self.virtual_cpu_cursor = (self.virtual_cpu_cursor + 1) % self.online_cpus;

        // 1. Try local core's deque front first (excluding `from_idx` so waiting peers never starve)
        let local_len = self.ready_deques[local_cpu].len();
        for _ in 0..local_len {
            if let Some(tid) = self.ready_deques[local_cpu].pop_front() {
                if let Some(pos) = tasks.iter().position(|t| {
                    t.tid == tid && t.state == SchedProcState::Ready && !t.proc.task.is_suspended()
                }) {
                    if pos == from_idx && n > 1 {
                        continue;
                    }
                    self.per_cpu_dispatches[local_cpu] += 1;
                    tasks[pos].proc.record_thread_cpu(tid, local_cpu);
                    return Some((pos, local_cpu, false));
                }
            }
        }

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
                if let Some(tid) = self.ready_deques[victim_cpu].pop_back() {
                    if let Some(pos) = tasks.iter().position(|t| {
                        t.tid == tid
                            && t.state == SchedProcState::Ready
                            && !t.proc.task.is_suspended()
                    }) {
                        if pos == from_idx && n > 1 {
                            continue;
                        }
                        self.work_steals += 1;
                        self.per_cpu_dispatches[local_cpu] += 1;
                        tasks[pos].proc.record_thread_cpu(tid, local_cpu);
                        return Some((pos, local_cpu, true));
                    }
                }
            }
        }

        // 3. Scan any remaining non-empty remote core for a runnable peer
        for delta in 1..self.online_cpus {
            let cand_cpu = (local_cpu + delta) % self.online_cpus;
            while let Some(tid) = self.ready_deques[cand_cpu].pop_front() {
                if let Some(pos) = tasks.iter().position(|t| {
                    t.tid == tid && t.state == SchedProcState::Ready && !t.proc.task.is_suspended()
                }) {
                    if pos == from_idx && n > 1 {
                        continue;
                    }
                    self.work_steals += 1;
                    self.per_cpu_dispatches[local_cpu] += 1;
                    tasks[pos].proc.record_thread_cpu(tid, local_cpu);
                    return Some((pos, local_cpu, true));
                }
            }
        }

        // 4. No waiting peer is runnable: continue `from_idx` if it is still `Ready`
        if from_idx < n {
            let ft = &tasks[from_idx];
            if ft.state == SchedProcState::Ready && !ft.proc.task.is_suspended() {
                let home = self.task_home_cpu(ft);
                let stole = home != local_cpu;
                if stole {
                    self.work_steals += 1;
                }
                self.per_cpu_dispatches[local_cpu] += 1;
                ft.proc.record_thread_cpu(ft.tid, local_cpu);
                return Some((from_idx, local_cpu, stole));
            }
        }

        None
    }

    #[inline]
    fn task_home_cpu(&self, t: &ScheduledProcess) -> usize {
        let pid_part = t.proc.pid as usize;
        let thr_part = (t.tid & 0xFFFF) as usize;
        (pid_part.wrapping_add(thr_part.saturating_sub(1))) % self.online_cpus
    }
}

impl Default for SmpPreemptBalancer {
    fn default() -> Self {
        Self::new_detected()
    }
}
