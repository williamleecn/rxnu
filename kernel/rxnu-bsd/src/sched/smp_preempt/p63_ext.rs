#![forbid(unsafe_code)]

//! Generation-gated `WindowServer` / Aqua / TTY role refresh, `O(1)` Clutch priority bias,
//! and per-CPU runqueue deque selection for `SmpPreemptBalancer`.

use super::*;
use crate::sched::qos_clutch_consts::{
    CLUTCH_CONSOLE_INTERACTIVE_BOOST, CLUTCH_FG_AQUA_APP_BOOST, CLUTCH_IDLE_DAEMON_PENALTY,
    CLUTCH_LINGERING_BOOT_APP_PENALTY, CLUTCH_OCCLUDED_SPRINGBOARD_PENALTY,
    CLUTCH_WINDOWSERVER_COMPOSITOR_BOOST,
};

impl SmpPreemptBalancer {
    /// Generation-gated (`O(1)` fast return on steady-state ticks/switches) role & interactive
    /// serial-console / PTY session refresh across unique live PIDs.
    pub(crate) fn refresh_pid_classifications(&mut self, tasks: &[ScheduledProcess]) {
        let last_tid = tasks.last().map_or(0, |t| t.tid);
        let gen = PROC_CLASSIFY_GEN.load(Ordering::Acquire);
        let key = (tasks.len(), last_tid, gen);
        if key == self.last_classify_key {
            return;
        }
        self.last_classify_key = key;

        let (mut ws_pid, mut sb_pid, mut lc_pid, mut any_fg_util) = (0u32, 0u32, 0u32, false);
        let (mut seen_pids, mut ctty_pids, mut has_any_ctty) =
            (PidSeenSet::new(), PidSeenSet::new(), false);
        let mut live_tree = [(0u32, 0u32, 0u32); 128];
        let mut live_len = 0usize;

        for t in tasks {
            if matches!(t.state, SchedProcState::Exited(_)) {
                continue;
            }
            let pid = t.proc.pid;
            if pid <= 1 || !seen_pids.insert(pid) {
                continue;
            }
            let mut role = self.cached_role(pid);
            if role == ClutchProcRole::Unclassified {
                role = classify_bsd_process(&t.proc);
                if role != ClutchProcRole::Unclassified {
                    self.set_cached_role(pid, role);
                }
            }
            match role {
                ClutchProcRole::WindowServer => ws_pid = pid,
                ClutchProcRole::RecoverySpringboard => sb_pid = pid,
                ClutchProcRole::LanguageChooser => lc_pid = pid,
                ClutchProcRole::ForegroundAquaUtility => any_fg_util = true,
                _ => {}
            }
            let (ppid, sid) = (t.proc.ppid, t.proc.sid.load(Ordering::Relaxed));
            let is_root_console = role == ClutchProcRole::ConsoleShell && ppid <= 1;
            let has_ctty = is_root_console
                || (!matches!(
                    role,
                    ClutchProcRole::WindowServer
                        | ClutchProcRole::RecoverySpringboard
                        | ClutchProcRole::LanguageChooser
                        | ClutchProcRole::ForegroundAquaUtility
                        | ClutchProcRole::IdleDaemon
                ) && t.proc.ctty_dev.read().as_deref().is_some_and(is_interactive_tty_path));
            if has_ctty {
                ctty_pids.insert(pid);
                if sid > 1 {
                    ctty_pids.insert(sid);
                }
                has_any_ctty = true;
            } else if live_len < live_tree.len() {
                live_tree[live_len] = (pid, ppid, sid);
                live_len += 1;
            }
        }
        if has_any_ctty {
            for _ in 0..3 {
                let mut changed = false;
                for &(pid, ppid, sid) in &live_tree[..live_len] {
                    if ((ppid > 1 && ctty_pids.contains(ppid)) || (sid > 1 && ctty_pids.contains(sid)))
                        && ctty_pids.insert(pid)
                    {
                        changed = true;
                    }
                }
                if live_len == live_tree.len() {
                    for t in tasks {
                        if matches!(t.state, SchedProcState::Exited(_)) {
                            continue;
                        }
                        let (pid, ppid, sid) =
                            (t.proc.pid, t.proc.ppid, t.proc.sid.load(Ordering::Relaxed));
                        if pid > 1
                            && ((ppid > 1 && ctty_pids.contains(ppid))
                                || (sid > 1 && ctty_pids.contains(sid)))
                            && ctty_pids.insert(pid)
                        {
                            changed = true;
                        }
                    }
                }
                if !changed {
                    break;
                }
            }
        }
        self.windowserver_pid = ws_pid;
        self.springboard_pid = sb_pid;
        self.lang_chooser_pid = lc_pid;
        self.has_active_fg_utility = any_fg_util;
        self.console_session_pids = ctty_pids;
    }

    /// 100% lock-free `O(1)` Clutch priority bias for runnable/running thread `t`.
    #[inline]
    pub(crate) fn task_clutch_prio_bias(&self, t: &ScheduledProcess) -> i8 {
        let pid = t.proc.pid;
        if pid <= 1 {
            return 0;
        }
        match self.cached_role(pid) {
            ClutchProcRole::WindowServer => return CLUTCH_WINDOWSERVER_COMPOSITOR_BOOST,
            ClutchProcRole::ForegroundAquaUtility => return CLUTCH_FG_AQUA_APP_BOOST,
            ClutchProcRole::RecoverySpringboard => {
                return if self.has_active_fg_utility {
                    CLUTCH_OCCLUDED_SPRINGBOARD_PENALTY
                } else {
                    CLUTCH_FG_AQUA_APP_BOOST
                };
            }
            ClutchProcRole::LanguageChooser if self.springboard_pid != 0 => {
                return CLUTCH_LINGERING_BOOT_APP_PENALTY;
            }
            ClutchProcRole::IdleDaemon if self.windowserver_pid != 0 || self.springboard_pid != 0 => {
                return CLUTCH_IDLE_DAEMON_PENALTY;
            }
            _ => {}
        }
        if self.console_session_pids.contains(pid) {
            return CLUTCH_CONSOLE_INTERACTIVE_BOOST;
        }
        0
    }

    #[inline]
    pub(in crate::sched) fn enqueue_ready_hint(&mut self, cpu: usize, tid: u64, idx: usize) {
        if let Some(slot) = self.ready_deques[cpu].iter_mut().find(|(q_tid, _)| *q_tid == tid) {
            slot.1 = idx;
        } else {
            self.ready_deques[cpu].push_back((tid, idx));
        }
    }

    /// Finds the highest Clutch-scored runnable task inside `ready_deques[cand_cpu]` using the
    /// lock-free inline `task_clutch_slots` cache (zero `GLOBAL_CLUTCH_ENGINE` / `GLOBAL_TURNSTILE_ENGINE`
    /// locks in steady state).
    /// When `tie_break_tail` is `true` (remote work-stealing), equal-priority ties prefer the tail!
    pub(in crate::sched) fn find_best_in_deque(
        &mut self,
        cand_cpu: usize,
        eval_cpu: usize,
        tasks: &[ScheduledProcess],
        from_idx: usize,
        has_from: bool,
        tie_break_tail: bool,
    ) -> Option<(usize, usize, u64, u8, i8, bool)> {
        let n = tasks.len();
        let cpus = self.online_cpus.max(1);
        let q_len = self.ready_deques[cand_cpu].len();
        let mut best: Option<(usize, usize, u64, u8, i8, bool)> = None;
        for q_idx in 0..q_len {
            let (tid, hint_idx) = self.ready_deques[cand_cpu][q_idx];
            let Some(pos) = resolve_ready_task_idx(tasks, tid, hint_idx) else {
                continue;
            };
            if has_from && pos == from_idx && n > 1 {
                continue;
            }
            let bias = self.task_clutch_prio_bias(&tasks[pos]);
            let slot = *self.ensure_inline_clutch_slot(pos, tid);
            let (dyn_prio, _band) = qos_clutch::compute_dynamic_priority_from_cached(
                slot.cached_qos,
                slot.cached_eff_prio,
                slot.realtime,
                slot.prec_offset,
                slot.cpu_decay,
                slot.wakeup_boost,
                slot.aging_boost,
                bias,
            );
            let tag_match =
                slot.affinity_tag != 0 && ((slot.affinity_tag as usize) % cpus) == eval_cpu;
            let last_match = slot.last_cpu == (eval_cpu as u8);
            let aff = tag_match || last_match;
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
}
