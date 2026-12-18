#![forbid(unsafe_code)]

//! Stage M36 (`v6.1.0`), Stage M47 (`v8.2.0`), Wave 13 (`M244`) & Wave 15 (`Phase LI`, `M254`) —
//! Unified Per-CPU Preemptive RunQueue, Priority-Aware Work-Stealing Load Balancer, Wake-Sweep
//! Gate Telemetry, Dual-vCPU `WindowServer` / Foreground Aqua / Console Role Classification,
//! Single-Pass Exited-Task Compaction, and Workqueue Helpers.

mod select_reap;

use crate::kqueue::{KeventQosWire, KqueueInstance, EVFILT_MACHPORT, EV_DISPATCH, MACH_RCV_MSG_FFLAG};
use crate::proc::BsdProcess;
use crate::psynch_consts::{WQ_FLAG_THREAD_OVERCOMMIT, WQ_KEVENT_DATA_SIZE, WQ_THREAD_QOS_DEFAULT};
use crate::sched::qos_clutch_consts::{
    CLUTCH_CONSOLE_INTERACTIVE_BOOST, CLUTCH_FG_AQUA_APP_BOOST, CLUTCH_IDLE_DAEMON_PENALTY,
    CLUTCH_LINGERING_BOOT_APP_PENALTY, CLUTCH_OCCLUDED_SPRINGBOARD_PENALTY,
    CLUTCH_ROLE_CACHE_PIDS, CLUTCH_WINDOWSERVER_COMPOSITOR_BOOST,
};
use crate::sched::{SchedProcState, ScheduledProcess};
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::apic::online_cpu_count;
use rxnu_hal::smp_tlb::MAX_SMP_CPUS;
use rxnu_mach::PortName;

pub(in crate::sched) static DEFERRED_REAPED_TASKS: rxnu_hal::sync::IrqSpinLock<
    Vec<ScheduledProcess>,
> = rxnu_hal::sync::IrqSpinLock::new(Vec::new());
static PROC_CLASSIFY_GEN: AtomicU64 = AtomicU64::new(1);

#[inline]
pub(crate) fn note_proc_classify_dirty() {
    PROC_CLASSIFY_GEN.fetch_add(1, Ordering::Release);
}

/// Drains exited `ScheduledProcess` entries queued during `GLOBAL_PREEMPT_SCHED`-locked fast paths
/// so their `TaskVmSpace` allocations drop completely outside `GLOBAL_PREEMPT_SCHED`.
pub(crate) fn take_deferred_reaped_tasks() -> Vec<ScheduledProcess> {
    let mut g = DEFERRED_REAPED_TASKS.lock();
    if g.is_empty() { Vec::new() } else { core::mem::take(&mut *g) }
}

#[derive(Debug, Clone)]
pub(in crate::sched) struct PidSeenSet {
    low_bits: [u64; 8],
    high_overflow: Vec<u32>,
}

impl PidSeenSet {
    #[inline]
    pub(in crate::sched) const fn new() -> Self {
        Self { low_bits: [0; 8], high_overflow: Vec::new() }
    }

    #[inline]
    pub(in crate::sched) fn contains(&self, pid: u32) -> bool {
        let idx = (pid as usize) >> 6;
        if idx < 8 {
            (self.low_bits[idx] & (1u64 << (pid & 63))) != 0
        } else {
            self.high_overflow.contains(&pid)
        }
    }

    #[inline]
    pub(in crate::sched) fn insert(&mut self, pid: u32) -> bool {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ClutchProcRole {
    Unclassified = 0,
    Normal = 1,
    WindowServer = 2,
    RecoverySpringboard = 3,
    ForegroundAquaUtility = 4,
    LanguageChooser = 5,
    IdleDaemon = 6,
    ConsoleShell = 7,
}

#[inline]
fn is_interactive_tty_path(s: &str) -> bool {
    s.contains("ttys") || s.contains("pts") || s.contains("console")
}

pub fn classify_exec_basename(base: &str) -> ClutchProcRole {
    if base.is_empty() {
        return ClutchProcRole::Unclassified;
    }
    match base {
        "WindowServer" => ClutchProcRole::WindowServer,
        "Recovery Springboard" => ClutchProcRole::RecoverySpringboard,
        "Language Chooser" => ClutchProcRole::LanguageChooser,
        "Disk Utility" | "Safari" | "Web Browser" | "TextEdit" | "Activity Monitor"
        | "Time Machine" | "Time Machine System Restore" | "InstallAssistant"
        | "Startup Disk" | "Startup Security Utility" | "Terminal" => {
            ClutchProcRole::ForegroundAquaUtility
        }
        "logd" | "logd_helper" | "recoverylogd" | "fseventsd" | "launchprogresswindow" => {
            ClutchProcRole::IdleDaemon
        }
        "bash" | "-bash" | "sh" | "-sh" | "zsh" | "-zsh" | "rxsh" | "-rxsh" => {
            ClutchProcRole::ConsoleShell
        }
        _ if base.starts_with("com.apple.WebKit") => ClutchProcRole::ForegroundAquaUtility,
        _ => ClutchProcRole::Normal,
    }
}

fn classify_bsd_process(proc: &BsdProcess) -> ClutchProcRole {
    let ep = proc.exec_path.lock();
    if !ep.is_empty() {
        return classify_exec_basename(ep.rsplit('/').next().unwrap_or(ep.as_str()));
    }
    drop(ep);
    let comm = proc.comm.lock();
    if comm.is_empty() || (comm.starts_with("proc-") && comm[5..].bytes().all(|b| b.is_ascii_digit())) {
        return ClutchProcRole::Unclassified;
    }
    classify_exec_basename(comm.rsplit('/').next().unwrap_or(comm.as_str()))
}

pub(in crate::sched) fn decode_wq_qos_and_overcommit(raw_prio: i32) -> (u64, u64) {
    let bits = raw_prio as u32;
    let overcommit = if (bits & 0x8000_0000) != 0 { WQ_FLAG_THREAD_OVERCOMMIT } else { 0 };
    let class_mask = (bits >> 8) & 0x3F;
    let qos = if class_mask != 0 {
        ((class_mask.trailing_zeros() as u64) + 1).clamp(1, 6)
    } else {
        WQ_THREAD_QOS_DEFAULT
    };
    (qos, overcommit)
}

pub(in crate::sched) fn materialize_worker_machport_kevents(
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
                kq.set_knote_enabled_for_udata(EVFILT_MACHPORT, ev.ident, ev.udata, (ev.flags & crate::kqueue::EV_UDATA_SPECIFIC) != 0, true);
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
                &proc.task, qmsg, member_port, member_ctx, cap, req_tr, req_tr,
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
                kq.set_knote_enabled_for_udata(EVFILT_MACHPORT, ev.ident, ev.udata, (ev.flags & crate::kqueue::EV_UDATA_SPECIFIC) != 0, true);
            }
            ev.filter = 0;
        }
    }
    ready.retain(|ev| ev.filter != 0);
}

#[inline]
fn resolve_ready_task_idx(tasks: &[ScheduledProcess], tid: u64, hint_idx: usize) -> Option<usize> {
    if let Some(t) = tasks.get(hint_idx).filter(|t| t.tid == tid) {
        return (t.state == SchedProcState::Ready && !t.proc.task.is_task_or_thread_suspended(t.tid))
            .then_some(hint_idx);
    }
    tasks.iter().position(|t| {
        t.tid == tid && t.state == SchedProcState::Ready && !t.proc.task.is_task_or_thread_suspended(t.tid)
    })
}

/// Per-CPU RunQueue, Wake-Gate State & Work-Stealing Telemetry integrated into `SchedulerInner`.
#[derive(Debug, Clone)]
pub struct SmpPreemptBalancer {
    pub(super) online_cpus: usize,
    pub(super) virtual_cpu_cursor: usize,
    spawn_cpu_rr: usize,
    pub(super) ready_deques: [VecDeque<(u64, usize)>; MAX_SMP_CPUS],
    pub(super) work_steals: u64,
    pub(super) per_cpu_dispatches: [u64; MAX_SMP_CPUS],
    pub(crate) min_sleep_deadline_ns: u64,
    pub(crate) last_reaped_sig_gen: u64,
    pub(crate) has_exited_tasks: bool,
    pub(crate) last_full_wake_sweep_ns: u64,
    pub(crate) last_wake_async_gen: u64,
    pub(crate) last_workq_pump_ns: u64,
    pub(crate) last_workq_async_gen: u64,
    last_classify_key: (usize, u64, u64),
    classify_call_counter: u32,
    pub(super) pending_exec_pid: u32,
    pid_roles: [ClutchProcRole; CLUTCH_ROLE_CACHE_PIDS],
    overflow_roles: Vec<(u32, ClutchProcRole)>,
    console_session_pids: PidSeenSet,
    windowserver_pid: u32,
    lang_chooser_pid: u32,
    springboard_pid: u32,
    has_active_fg_utility: bool,
}

impl SmpPreemptBalancer {
    pub fn new_detected() -> Self { Self::with_online_cpus(online_cpu_count() as usize) }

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
            last_classify_key: (0, 0, 0),
            classify_call_counter: 0,
            pending_exec_pid: 0,
            pid_roles: [ClutchProcRole::Unclassified; CLUTCH_ROLE_CACHE_PIDS],
            overflow_roles: Vec::new(),
            console_session_pids: PidSeenSet::new(),
            windowserver_pid: 0,
            lang_chooser_pid: 0,
            springboard_pid: 0,
            has_active_fg_utility: false,
        }
    }

    #[inline]
    pub const fn online_cpus(&self) -> usize { self.online_cpus }

    #[inline]
    pub const fn work_steals(&self) -> u64 { self.work_steals }

    #[inline]
    pub const fn per_cpu_dispatches(&self) -> [u64; MAX_SMP_CPUS] { self.per_cpu_dispatches }

    /// Assigns a newly spawned process or worker thread to the next logical CPU in round-robin order (`0..online_cpus`).
    pub fn assign_initial_cpu(&mut self) -> usize {
        let slot = self.spawn_cpu_rr % self.online_cpus;
        self.spawn_cpu_rr = (self.spawn_cpu_rr + 1) % self.online_cpus;
        slot
    }

    #[inline]
    fn cached_role(&self, pid: u32) -> ClutchProcRole {
        let idx = pid as usize;
        if idx < CLUTCH_ROLE_CACHE_PIDS {
            self.pid_roles[idx]
        } else {
            self.overflow_roles
                .iter()
                .find(|&&(p, _)| p == pid)
                .map_or(ClutchProcRole::Unclassified, |&(_, r)| r)
        }
    }

    #[inline]
    fn set_cached_role(&mut self, pid: u32, role: ClutchProcRole) {
        let idx = pid as usize;
        if idx < CLUTCH_ROLE_CACHE_PIDS {
            self.pid_roles[idx] = role;
        } else if let Some(slot) = self.overflow_roles.iter_mut().find(|(p, _)| *p == pid) {
            slot.1 = role;
        } else {
            self.overflow_roles.push((pid, role));
        }
    }

    #[inline]
    pub(crate) fn note_pending_exec(&mut self, pid: u32) {
        self.pending_exec_pid = pid;
        self.invalidate_pid_classification(pid);
    }

    #[inline]
    pub(crate) fn invalidate_pid_classification(&mut self, pid: u32) {
        self.set_cached_role(pid, ClutchProcRole::Unclassified);
        self.last_classify_key = (0, 0, 0);
        note_proc_classify_dirty();
    }

    /// Generation-gated (`O(1)` fast return on steady-state ticks/switches) role & interactive
    /// serial-console / PTY session refresh across unique live PIDs.
    pub(crate) fn refresh_pid_classifications(&mut self, tasks: &[ScheduledProcess]) {
        let last_tid = tasks.last().map_or(0, |t| t.tid);
        let gen = PROC_CLASSIFY_GEN.load(Ordering::Acquire);
        let key = (tasks.len(), last_tid, gen);
        self.classify_call_counter = self.classify_call_counter.wrapping_add(1);
        if key == self.last_classify_key && (self.classify_call_counter & 63) != 0 {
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
                ) && t.proc.ctty_dev.lock().as_deref().is_some_and(is_interactive_tty_path));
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
    pub(super) fn enqueue_ready_hint(&mut self, cpu: usize, tid: u64, idx: usize) {
        if let Some(slot) = self.ready_deques[cpu].iter_mut().find(|(q_tid, _)| *q_tid == tid) {
            slot.1 = idx;
        } else {
            self.ready_deques[cpu].push_back((tid, idx));
        }
    }

    /// Finds the highest Clutch-scored runnable task inside `ready_deques[cand_cpu]`.
    /// When `tie_break_tail` is `true` (remote work-stealing), equal-priority ties prefer the tail!
    pub(super) fn find_best_in_deque(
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
            let Some(pos) = resolve_ready_task_idx(tasks, tid, hint_idx) else { continue };
            if has_from && pos == from_idx && n > 1 {
                continue;
            }
            let bias = self.task_clutch_prio_bias(&tasks[pos]);
            let (dyn_prio, _band, aff) = super::qos_clutch::evaluate_thread_clutch_score_with_bias(
                tid, eval_cpu, self.online_cpus, bias,
            );
            let better = match best {
                None => true,
                Some((_, _, _, bp, _, baff)) => {
                    if dyn_prio != bp { dyn_prio > bp } else if tie_break_tail { true } else { aff && !baff }
                }
            };
            if better {
                best = Some((q_idx, pos, tid, dyn_prio, bias, aff));
            }
        }
        best
    }
}
