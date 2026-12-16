//! Stage M36 (`v6.1.0`), Stage M47 (`v8.2.0`) & Wave 13 (`M244`) — Unified 4-Core Per-CPU
//! Preemptive RunQueue, Priority-Aware Work-Stealing Load Balancer, Wake-Sweep Gate Telemetry,
//! Zero-Lock Interactive Console (`PID 18` / PTY) Role Classification, and Workqueue Helpers.

use crate::kqueue::{
    KeventQosWire, KqueueInstance, EVFILT_MACHPORT, EV_DISPATCH, MACH_RCV_MSG_FFLAG,
};
use crate::proc::BsdProcess;
use crate::psynch_consts::{
    WQ_FLAG_THREAD_OVERCOMMIT, WQ_KEVENT_DATA_SIZE, WQ_THREAD_QOS_DEFAULT,
};
use crate::sched::qos_clutch_consts::{
    CLUTCH_CONSOLE_INTERACTIVE_BOOST, CLUTCH_LINGERING_BOOT_APP_PENALTY,
    CLUTCH_REMOTE_STEAL_PRIO_MARGIN, SCHED_FAST_WAKE_SWEEP_INTERVAL_NS,
};
use crate::sched::{ap_preempt, note_sched_async_wake, SchedProcState, ScheduledProcess, SchedulerInner};
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use rxnu_hal::apic::online_cpu_count;
use rxnu_hal::smp_tlb::MAX_SMP_CPUS;
use rxnu_mach::PortName;

static DEFERRED_REAPED_TASKS: rxnu_hal::sync::IrqSpinLock<Vec<ScheduledProcess>> =
    rxnu_hal::sync::IrqSpinLock::new(Vec::new());

/// Drains exited `ScheduledProcess` entries queued during `GLOBAL_PREEMPT_SCHED`-locked fast paths
/// so their `TaskVmSpace` allocations drop completely outside `GLOBAL_PREEMPT_SCHED`.
pub(crate) fn take_deferred_reaped_tasks() -> Vec<ScheduledProcess> {
    let mut g = DEFERRED_REAPED_TASKS.lock();
    if g.is_empty() {
        Vec::new()
    } else {
        core::mem::take(&mut *g)
    }
}

pub(super) struct PidSeenSet {
    low_bits: [u64; 8],
    high_overflow: Vec<u32>,
}

impl PidSeenSet {
    #[inline]
    pub(super) const fn new() -> Self {
        Self {
            low_bits: [0; 8],
            high_overflow: Vec::new(),
        }
    }

    #[inline]
    pub(super) fn contains(&self, pid: u32) -> bool {
        let idx = (pid as usize) >> 6;
        if idx < 8 {
            (self.low_bits[idx] & (1u64 << (pid & 63))) != 0
        } else {
            self.high_overflow.contains(&pid)
        }
    }

    #[inline]
    pub(super) fn insert(&mut self, pid: u32) -> bool {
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

pub(super) fn decode_wq_qos_and_overcommit(raw_prio: i32) -> (u64, u64) {
    let bits = raw_prio as u32;
    let overcommit = if (bits & 0x8000_0000) != 0 {
        WQ_FLAG_THREAD_OVERCOMMIT
    } else {
        0
    };
    let class_mask = (bits >> 8) & 0x3F;
    let qos = if class_mask != 0 {
        ((class_mask.trailing_zeros() as u64) + 1).clamp(1, 6)
    } else {
        WQ_THREAD_QOS_DEFAULT
    };
    (qos, overcommit)
}

pub(super) fn materialize_worker_machport_kevents(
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
                &proc.task,
                qmsg,
                member_port,
                member_ctx,
                cap,
                req_tr,
                req_tr,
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

#[inline]
fn resolve_ready_task_idx(
    tasks: &[ScheduledProcess],
    tid: u64,
    hint_idx: usize,
) -> Option<usize> {
    if let Some(t) = tasks.get(hint_idx).filter(|t| t.tid == tid) {
        return (t.state == SchedProcState::Ready
            && !t.proc.task.is_task_or_thread_suspended(t.tid))
        .then_some(hint_idx);
    }
    tasks.iter().position(|t| {
        t.tid == tid
            && t.state == SchedProcState::Ready
            && !t.proc.task.is_task_or_thread_suspended(t.tid)
    })
}

/// Per-CPU RunQueue, Wake-Gate State & Work-Stealing Telemetry integrated into `SchedulerInner`.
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
    pub(crate) last_full_wake_sweep_ns: u64,
    pub(crate) last_wake_async_gen: u64,
    pub(crate) last_workq_pump_ns: u64,
    pub(crate) last_workq_async_gen: u64,
    max_classified_pid: u32,
    lang_chooser_pid: u32,
    springboard_pid: u32,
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
            last_full_wake_sweep_ns: 0,
            last_wake_async_gen: 0,
            last_workq_pump_ns: 0,
            last_workq_async_gen: 0,
            max_classified_pid: 0,
            lang_chooser_pid: 0,
            springboard_pid: 0,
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

    /// Latches `Language Chooser` and `Recovery Springboard` PIDs incrementally only when new PIDs spawn
    /// (and clears `springboard_pid` if Springboard ever exits, e.g. `Choose Language...` `exit(76)`).
    pub(crate) fn refresh_pid_classifications(&mut self, tasks: &[ScheduledProcess]) {
        if self.springboard_pid != 0 {
            let sb_alive = tasks.iter().any(|t| {
                t.proc.pid == self.springboard_pid && !matches!(t.state, SchedProcState::Exited(_))
            });
            if !sb_alive {
                self.springboard_pid = 0;
            }
        }
        let newest_pid = tasks
            .last()
            .map_or(0, |t| t.proc.pid)
            .max(tasks.first().map_or(0, |t| t.proc.pid));
        if newest_pid <= self.max_classified_pid && self.springboard_pid != 0 {
            return;
        }
        if newest_pid <= self.max_classified_pid
            && tasks.iter().all(|t| t.proc.pid <= self.max_classified_pid)
        {
            return;
        }
        let prev_max = self.max_classified_pid;
        let mut new_max = prev_max;
        for t in tasks {
            let pid = t.proc.pid;
            if pid <= prev_max || matches!(t.state, SchedProcState::Exited(_)) {
                continue;
            }
            if pid > new_max {
                new_max = pid;
            }
            if self.lang_chooser_pid == 0 || self.springboard_pid == 0 {
                let ep = t.proc.exec_path.lock();
                if ep.ends_with("Language Chooser") {
                    self.lang_chooser_pid = pid;
                } else if ep.ends_with("Recovery Springboard") {
                    self.springboard_pid = pid;
                }
            }
        }
        self.max_classified_pid = new_max;
    }

    /// Computes process-role Clutch priority bias in `O(1)` for runnable/running thread `t`:
    /// - `+18` (`CLUTCH_CONSOLE_INTERACTIVE_BOOST`) for serial-console `PID 18` session processes
    ///   (`pid == 18`, `ppid == 18`, `sid == 18`, `pgid == 18`) and active `Terminal.app` PTY (`ttys`/`pts`) shells/commands.
    /// - `-12` (`CLUTCH_LINGERING_BOOT_APP_PENALTY`) for lingering `Language Chooser` threads once
    ///   `Recovery Springboard` is active.
    #[inline]
    pub(crate) fn task_clutch_prio_bias(&self, t: &ScheduledProcess) -> i8 {
        let pid = t.proc.pid;
        if pid <= 1 {
            return 0;
        }
        if pid == 18
            || t.proc.ppid == 18
            || t.proc.sid.load(Ordering::Relaxed) == 18
            || t.proc.pgid.load(Ordering::Relaxed) == 18
        {
            return CLUTCH_CONSOLE_INTERACTIVE_BOOST;
        }
        if self.springboard_pid != 0 && self.lang_chooser_pid != 0 && pid == self.lang_chooser_pid {
            return CLUTCH_LINGERING_BOOT_APP_PENALTY;
        }
        if t.proc
            .ctty_dev
            .lock()
            .as_deref()
            .is_some_and(|s| s.contains("ttys") || s.contains("pts"))
        {
            return CLUTCH_CONSOLE_INTERACTIVE_BOOST;
        }
        0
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

    /// Finds the highest Clutch-scored runnable task inside `ready_deques[cand_cpu]`.
    /// When `tie_break_tail` is `true` (remote work-stealing), equal-priority ties prefer the tail!
    fn find_best_in_deque(
        &self,
        cand_cpu: usize,
        eval_cpu: usize,
        tasks: &[ScheduledProcess],
        from_idx: usize,
        has_from: bool,
        tie_break_tail: bool,
    ) -> Option<(usize, usize, u64, u8, i8, bool)> {
        let n = tasks.len();
        let mut best: Option<(usize, usize, u64, u8, i8, bool)> = None;
        for (q_idx, &(tid, hint_idx)) in self.ready_deques[cand_cpu].iter().enumerate() {
            let Some(pos) = resolve_ready_task_idx(tasks, tid, hint_idx) else {
                continue;
            };
            if has_from && pos == from_idx && n > 1 {
                continue;
            }
            let bias = self.task_clutch_prio_bias(&tasks[pos]);
            let (dyn_prio, _band, aff) = super::qos_clutch::evaluate_thread_clutch_score_with_bias(
                tid,
                eval_cpu,
                self.online_cpus,
                bias,
            );
            let better = match best {
                None => true,
                Some((_, _, _, bp, _, baff)) => {
                    if dyn_prio != bp {
                        dyn_prio > bp
                    } else if tie_break_tail {
                        true
                    } else {
                        aff && !baff
                    }
                }
            };
            if better {
                best = Some((q_idx, pos, tid, dyn_prio, bias, aff));
            }
        }
        best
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
        self.refresh_pid_classifications(tasks);
        let local_cpu = local_cpu_raw % self.online_cpus;
        let has_from = from_idx < n;
        let mut ready_tids = [0u64; 65];
        let mut ready_len = 0usize;
        if has_from {
            let ft = &tasks[from_idx];
            if ft.state == SchedProcState::Ready && !ft.proc.task.is_task_or_thread_suspended(ft.tid)
            {
                ready_tids[ready_len] = ft.tid;
                ready_len += 1;
            }
            for offset in 1..n {
                let idx = (from_idx + offset) % n;
                let t = &tasks[idx];
                if t.state == SchedProcState::Ready
                    && !t.proc.task.is_task_or_thread_suspended(t.tid)
                {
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
                if t.state == SchedProcState::Ready
                    && !t.proc.task.is_task_or_thread_suspended(t.tid)
                {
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

        // 1. Evaluate best local candidate on `local_cpu`
        let best_local =
            self.find_best_in_deque(local_cpu, local_cpu, tasks, from_idx, has_from, false);

        // 1b. High-QoS cross-core rescue: if a remote core holds an interactive console/UI thread
        //     outranking our best local task by `>= CLUTCH_REMOTE_STEAL_PRIO_MARGIN`, steal it immediately!
        if let Some((_, _, _, local_prio, _, _)) = best_local {
            let mut best_urgent_remote: Option<(usize, usize, usize, u64, u8, i8)> = None;
            for delta in 1..self.online_cpus {
                let cand_cpu = (local_cpu + delta) % self.online_cpus;
                if let Some((rq_idx, rpos, rtid, rprio, rbias, _)) =
                    self.find_best_in_deque(cand_cpu, local_cpu, tasks, from_idx, has_from, true)
                {
                    if rprio >= local_prio.saturating_add(CLUTCH_REMOTE_STEAL_PRIO_MARGIN)
                        && best_urgent_remote.map_or(true, |(_, _, _, _, bp, _)| rprio > bp)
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
                super::qos_clutch::commit_clutch_dispatch_with_bias(
                    rtid,
                    local_cpu,
                    self.online_cpus,
                    rbias,
                    &skipped_buf[..skipped_cnt],
                );
                return Some((rpos, local_cpu, true));
            }
        }

        if let Some((q_idx, pos, tid, _, bias, _)) = best_local {
            let _ = self.ready_deques[local_cpu].remove(q_idx);
            self.per_cpu_dispatches[local_cpu] += 1;
            tasks[pos].proc.record_thread_cpu(tid, local_cpu);
            let (skipped_buf, skipped_cnt) = collect_skipped(tid);
            super::qos_clutch::commit_clutch_dispatch_with_bias(
                tid,
                local_cpu,
                self.online_cpus,
                bias,
                &skipped_buf[..skipped_cnt],
            );
            return Some((pos, local_cpu, false));
        }
        self.ready_deques[local_cpu].clear();

        // 2. Local deque has no waiting peer: steal highest-priority runnable task from busiest remote core (tail tie-break)!
        let mut cpu_order = [0usize; MAX_SMP_CPUS];
        let mut order_len = 0usize;
        for delta in 1..self.online_cpus {
            let cand_cpu = (local_cpu + delta) % self.online_cpus;
            if !self.ready_deques[cand_cpu].is_empty() {
                cpu_order[order_len] = cand_cpu;
                order_len += 1;
            }
        }
        cpu_order[..order_len].sort_by(|&a, &b| {
            self.ready_deques[b]
                .len()
                .cmp(&self.ready_deques[a].len())
        });

        for &victim_cpu in &cpu_order[..order_len] {
            if let Some((rq_idx, pos, tid, _, bias, _)) =
                self.find_best_in_deque(victim_cpu, local_cpu, tasks, from_idx, has_from, true)
            {
                let _ = self.ready_deques[victim_cpu].remove(rq_idx);
                self.work_steals += 1;
                self.per_cpu_dispatches[local_cpu] += 1;
                tasks[pos].proc.record_thread_cpu(tid, local_cpu);
                let (skipped_buf, skipped_cnt) = collect_skipped(tid);
                super::qos_clutch::commit_clutch_dispatch_with_bias(
                    tid,
                    local_cpu,
                    self.online_cpus,
                    bias,
                    &skipped_buf[..skipped_cnt],
                );
                return Some((pos, local_cpu, true));
            }
            self.ready_deques[victim_cpu].clear();
        }

        // 3. No waiting peer is runnable: continue `from_idx` if it is still `Ready`
        if has_from {
            let ft = &tasks[from_idx];
            if ft.state == SchedProcState::Ready && !ft.proc.task.is_task_or_thread_suspended(ft.tid)
            {
                let home = self.task_home_cpu(ft);
                let stole = home != local_cpu;
                if stole {
                    self.work_steals += 1;
                }
                let bias = self.task_clutch_prio_bias(ft);
                self.per_cpu_dispatches[local_cpu] += 1;
                ft.proc.record_thread_cpu(ft.tid, local_cpu);
                super::qos_clutch::commit_clutch_dispatch_with_bias(
                    ft.tid,
                    local_cpu,
                    self.online_cpus,
                    bias,
                    &[],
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
        super::qos_clutch::preferred_cpu_for_thread(t.tid, fallback, self.online_cpus)
    }
}

impl Default for SmpPreemptBalancer {
    fn default() -> Self {
        Self::new_detected()
    }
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
            | SchedProcState::BlockedSemaphore {
                deadline_ns: Some(dl),
                ..
            }
            | SchedProcState::BlockedPsynch {
                is_cv: true,
                deadline_ns: Some(dl),
                ..
            }
            | SchedProcState::BlockedUlock {
                deadline_ns: Some(dl),
                ..
            } => {
                self.note_sleep_deadline(dl);
            }
            SchedProcState::BlockedWorkloopSync { .. } => {
                note_sched_async_wake();
            }
            _ => {}
        }
    }

    #[inline]
    pub(crate) fn note_has_exited_tasks(&mut self) {
        self.smp_balancer.has_exited_tasks = true;
    }

    #[inline]
    pub(super) fn should_run_wake_sweep(&self, now_ns: u64, async_gen: u64) -> bool {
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
                        | SchedProcState::BlockedUlock {
                            deadline_ns: Some(_),
                            ..
                        }
                        | SchedProcState::BlockedSemaphore {
                            deadline_ns: Some(_),
                            ..
                        }
                        | SchedProcState::BlockedPsynch {
                            is_cv: true,
                            deadline_ns: Some(_),
                            ..
                        }
                ) || (t.state == SchedProcState::Ready
                    && !t.proc.task.is_task_or_thread_suspended(t.tid)))
        })
    }

    fn collect_inactive_exited_tasks_into(&mut self, reaped: &mut Vec<ScheduledProcess>) {
        if !self.prune_exited || !self.smp_balancer.has_exited_tasks || self.tasks.len() <= 1 {
            return;
        }
        let cur_idx = self.current_idx.min(self.tasks.len() - 1);
        let cur_cr3 = self.tasks[cur_idx].ctx.cr3_phys;
        let mut new_cur = cur_idx;
        let mut still_has_exited = false;
        let mut idx = 0usize;
        while idx < self.tasks.len() {
            if !matches!(self.tasks[idx].state, SchedProcState::Exited(_)) {
                idx += 1;
                continue;
            }
            let t_cr3 = self.tasks[idx].ctx.cr3_phys;
            let can_drop = idx != new_cur
                && t_cr3 != cur_cr3
                && !ap_preempt::is_idx_or_cr3_active_on_any_cpu(idx, t_cr3);
            if can_drop {
                let dead_tid = self.tasks[idx].tid;
                self.workq_pool.remove(&dead_tid);
                reaped.push(self.tasks.remove(idx));
                ap_preempt::adjust_active_indices_after_remove(idx);
                if idx < new_cur {
                    new_cur -= 1;
                }
            } else {
                still_has_exited = true;
                idx += 1;
            }
        }
        self.current_idx = new_cur;
        self.smp_balancer.has_exited_tasks = still_has_exited;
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
