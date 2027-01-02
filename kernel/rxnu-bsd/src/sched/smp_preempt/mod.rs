#![forbid(unsafe_code)]

//! Stage M36 (`v6.1.0`), Stage M47 (`v8.2.0`), Wave 13 (`M244`) & Wave 15 (`Phase LI`, `M254`) —
//! Unified Per-CPU Preemptive RunQueue, Priority-Aware Work-Stealing Load Balancer, Wake-Sweep
//! Gate Telemetry, Dual-vCPU `WindowServer` / Foreground Aqua / Console Role Classification,
//! Single-Pass Exited-Task Compaction, and Workqueue Helpers.

mod select_reap;
mod p63_ext;

use crate::kqueue::{KeventQosWire, KqueueInstance, EVFILT_MACHPORT, EV_DISPATCH, MACH_RCV_MSG_FFLAG};
use crate::proc::BsdProcess;
use crate::psynch_consts::{WQ_FLAG_THREAD_OVERCOMMIT, WQ_KEVENT_DATA_SIZE, WQ_THREAD_QOS_DEFAULT};
use crate::sched::qos_clutch_consts::{CLUTCH_BAND_LEGACY, CLUTCH_BAND_QUANTUM_TICKS, CLUTCH_ROLE_CACHE_PIDS};
use crate::sched::ulock_consts::{BASEPRI_DEFAULT, THREAD_QOS_LEGACY};
use crate::sched::{qos_clutch, ulock_turnstile, SchedProcState, ScheduledProcess};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::apic::online_cpu_count;
use rxnu_hal::smp_tlb::MAX_SMP_CPUS;

pub(in crate::sched) static DEFERRED_REAPED_TASKS: rxnu_hal::sync::IrqRwLock<
    Vec<ScheduledProcess>,
> = rxnu_hal::sync::IrqRwLock::new(Vec::new());
static DEFERRED_REAPED_COUNT: AtomicUsize = AtomicUsize::new(0);
static PROC_CLASSIFY_GEN: AtomicU64 = AtomicU64::new(1);
static GLOBAL_READY_HINT: AtomicBool = AtomicBool::new(false);

#[inline]
pub(crate) fn has_global_ready_hint() -> bool {
    GLOBAL_READY_HINT.load(Ordering::Acquire)
}

#[inline]
pub(in crate::sched) fn set_global_ready_hint(ready: bool) {
    if GLOBAL_READY_HINT.load(Ordering::Relaxed) != ready {
        GLOBAL_READY_HINT.store(ready, Ordering::Release);
    }
}

#[inline]
pub(crate) fn note_proc_classify_dirty() {
    PROC_CLASSIFY_GEN.fetch_add(1, Ordering::Release);
}

#[inline]
pub(in crate::sched) fn push_deferred_reaped_tasks(mut reaped: Vec<ScheduledProcess>) {
    if reaped.is_empty() {
        return;
    }
    let mut g = DEFERRED_REAPED_TASKS.write();
    g.append(&mut reaped);
    DEFERRED_REAPED_COUNT.store(g.len(), Ordering::Release);
}

/// Drains exited `ScheduledProcess` entries queued during `GLOBAL_PREEMPT_SCHED`-locked fast paths
/// so their `TaskVmSpace` allocations drop completely outside `GLOBAL_PREEMPT_SCHED`.
#[inline]
pub(crate) fn take_deferred_reaped_tasks() -> Vec<ScheduledProcess> {
    if DEFERRED_REAPED_COUNT.load(Ordering::Acquire) == 0 {
        return Vec::new();
    }
    let mut g = DEFERRED_REAPED_TASKS.write();
    let out = if g.is_empty() {
        Vec::new()
    } else {
        core::mem::take(&mut *g)
    };
    DEFERRED_REAPED_COUNT.store(0, Ordering::Release);
    out
}

/// Public zero-lock-when-empty wrapper for draining deferred reaped tasks.
#[inline]
pub fn drain_deferred_reaped_tasks() -> Vec<ScheduledProcess> {
    take_deferred_reaped_tasks()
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

impl ClutchProcRole {
    #[inline]
    pub const fn from_cached_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Unclassified),
            1 => Some(Self::Normal),
            2 => Some(Self::WindowServer),
            3 => Some(Self::RecoverySpringboard),
            4 => Some(Self::ForegroundAquaUtility),
            5 => Some(Self::LanguageChooser),
            6 => Some(Self::IdleDaemon),
            7 => Some(Self::ConsoleShell),
            _ => None,
        }
    }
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
        "Dock" | "Finder" | "ControlCenter" | "WindowManager" | "SystemUIServer"
        | "loginwindow" | "WallpaperAgent" | "CoreServicesUIAgent" | "Spotlight"
        | "Calculator" | "System Settings" | "Preview" | "Console"
        | "Disk Utility" | "Safari" | "Web Browser" | "TextEdit" | "Activity Monitor"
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
        _ if base.starts_with("com.apple.WebKit") || base.starts_with("com.apple.dock") => {
            ClutchProcRole::ForegroundAquaUtility
        }
        _ => ClutchProcRole::Normal,
    }
}

pub fn classify_bsd_process(proc: &BsdProcess) -> ClutchProcRole {
    let cached = proc.cached_clutch_role.load(Ordering::Acquire);
    if let Some(role) = ClutchProcRole::from_cached_u8(cached) {
        if role != ClutchProcRole::Unclassified {
            return role;
        }
    }
    let ep = proc.exec_path.read();
    let computed = if !ep.is_empty() {
        classify_exec_basename(ep.rsplit('/').next().unwrap_or(ep.as_str()))
    } else {
        drop(ep);
        let comm = proc.comm.read();
        if comm.is_empty()
            || (comm.starts_with("proc-") && comm[5..].bytes().all(|b| b.is_ascii_digit()))
        {
            ClutchProcRole::Unclassified
        } else {
            classify_exec_basename(comm.rsplit('/').next().unwrap_or(comm.as_str()))
        }
    };
    proc.cached_clutch_role.store(computed as u8, Ordering::Release);
    computed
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
        if ev.filter != EVFILT_MACHPORT
            || (ev.flags & crate::kqueue::EV_ERROR) != 0
            || (ev.fflags & MACH_RCV_MSG_FFLAG) == 0
        {
            continue;
        }
        let (dest_va, cap, from_stack) = if ev.ext[0] >= 0x1000 && ev.ext[1] >= 24 {
            (ev.ext[0], ev.ext[1] as usize, false)
        } else if rem >= 24 {
            (cursor, rem, true)
        } else {
            (0, 0, false)
        };
        let rollback_machport_ev = |ev: &mut KeventQosWire, port_live: bool| {
            if (ev.flags & (crate::kqueue::EV_ONESHOT | crate::kqueue::EV_DELETE)) != 0 {
                kq.restore_or_retire_undelivered_oneshot(0, ev, port_live);
            } else if port_live && (ev.flags & EV_DISPATCH) != 0 {
                kq.set_knote_enabled_for_udata(
                    EVFILT_MACHPORT,
                    ev.ident,
                    ev.udata,
                    (ev.flags & crate::kqueue::EV_UDATA_SPECIFIC) != 0,
                    true,
                );
            }
            ev.filter = 0;
        };
        if dest_va == 0 {
            rollback_machport_ev(ev, true);
            continue;
        }
        let popped_res = {
            let mut ipc_guard = proc.task.ipc.lock();
            kq.try_recv_machport_kmsg_if_knote_or_in_flight_live(
                &mut ipc_guard,
                ev.ident,
                ev.udata,
                ev.flags,
            )
        };
        match popped_res {
            Ok(Some((qmsg, member_port, member_ctx))) => {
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
                        } else {
                            rollback_machport_ev(ev, false);
                        }
                    }
                    Err((unconsumed_qmsg, needed_len)) => {
                        if (rcv_opts & rxnu_mach::kmsg::MACH_RCV_LARGE) != 0 {
                            if let Ok(port) = proc.task.ipc.read().lookup_receive_or_send(member_port) {
                                port.requeue_kmsg_front(unconsumed_qmsg);
                            }
                        }
                        ev.ext = [0, needed_len as u64, 0, 0];
                        ev.data = member_port.raw() as i64;
                        ev.fflags = rxnu_mach::kmsg::MACH_RCV_TOO_LARGE;
                    }
                }
            }
            Ok(None) => rollback_machport_ev(ev, true),
            Err(()) => rollback_machport_ev(ev, false),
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

/// Compact inline per-task Clutch & Turnstile priority cache owned directly by
/// `SmpPreemptBalancer` (already protected by `GLOBAL_PREEMPT_SCHED.lock()`), eliminating
/// `GLOBAL_CLUTCH_ENGINE.write()`/`read()`, `GLOBAL_TURNSTILE_ENGINE.read()`, and redundant
/// `proc.threads.lock()` acquisitions on every task dispatch.
#[derive(Debug, Clone, Copy)]
pub(super) struct InlineClutchSlot {
    pub tid: u64,
    pub last_cpu: u8,
    pub quantum_rem: u8,
    pub cpu_decay: u8,
    pub wakeup_boost: u8,
    pub aging_boost: u8,
    pub wait_skips: u16,
    pub cached_qos: u8,
    pub cached_eff_prio: u8,
    pub prec_offset: i8,
    pub realtime: bool,
    pub affinity_tag: u32,
    pub ts_gen: u64,
    pub pol_gen: u64,
}

impl Default for InlineClutchSlot {
    fn default() -> Self {
        Self {
            tid: 0,
            last_cpu: u8::MAX,
            quantum_rem: CLUTCH_BAND_QUANTUM_TICKS[CLUTCH_BAND_LEGACY],
            cpu_decay: 0,
            wakeup_boost: 0,
            aging_boost: 0,
            wait_skips: 0,
            cached_qos: THREAD_QOS_LEGACY,
            cached_eff_prio: BASEPRI_DEFAULT,
            prec_offset: 0,
            realtime: false,
            affinity_tag: 0,
            ts_gen: 0,
            pol_gen: 0,
        }
    }
}

pub(in crate::sched) const READY_BITMAP_WORDS: usize = 64;
pub(in crate::sched) const READY_BITMAP_CAP: usize = READY_BITMAP_WORDS * 64;

/// Per-CPU RunQueue, Wake-Gate State & Work-Stealing Telemetry integrated into `SchedulerInner`.
#[derive(Debug, Clone)]
pub struct SmpPreemptBalancer {
    pub(super) online_cpus: usize,
    pub(super) virtual_cpu_cursor: usize,
    spawn_cpu_rr: usize,
    pub(super) ready_deques: [VecDeque<(u64, usize)>; MAX_SMP_CPUS],
    pub(super) task_clutch_slots: Vec<InlineClutchSlot>,
    pub(in crate::sched) ready_bitmap_enabled: bool,
    pub(in crate::sched) ready_bitmap_synced: bool,
    pub(in crate::sched) ready_bitmap: [u64; READY_BITMAP_WORDS],
    pub(super) work_steals: u64,
    pub(super) per_cpu_dispatches: [u64; MAX_SMP_CPUS],
    pub(crate) min_sleep_deadline_ns: u64,
    pub(crate) min_workq_timer_deadline_ns: u64,
    pub(crate) workq_parked_by_pid: BTreeMap<u32, Vec<(u64, usize)>>,
    pub(crate) workq_tasks_by_pid: BTreeMap<u32, Vec<(u64, usize)>>,
    pub(crate) tasks_by_pid: BTreeMap<u32, Vec<usize>>,
    pub(crate) last_reaped_sig_gen: u64,
    pub(crate) has_exited_tasks: bool,
    pub(crate) last_full_wake_sweep_ns: u64,
    pub(crate) last_ipc_poll_sweep_ns: u64,
    pub(crate) last_wake_async_gen: u64,
    pub(crate) last_workq_pump_ns: u64,
    pub(crate) last_workq_async_gen: u64,
    last_classify_key: (usize, u64, u64),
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
            task_clutch_slots: Vec::new(),
            ready_bitmap_enabled: false,
            ready_bitmap_synced: false,
            ready_bitmap: [0u64; READY_BITMAP_WORDS],
            work_steals: 0,
            per_cpu_dispatches: [0; MAX_SMP_CPUS],
            min_sleep_deadline_ns: u64::MAX,
            min_workq_timer_deadline_ns: u64::MAX,
            workq_parked_by_pid: BTreeMap::new(),
            workq_tasks_by_pid: BTreeMap::new(),
            tasks_by_pid: BTreeMap::new(),
            last_reaped_sig_gen: 0,
            has_exited_tasks: true,
            last_full_wake_sweep_ns: 0,
            last_ipc_poll_sweep_ns: 0,
            last_wake_async_gen: 0,
            last_workq_pump_ns: 0,
            last_workq_async_gen: 0,
            last_classify_key: (0, 0, 0),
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
    pub(super) fn ensure_inline_clutch_slot(
        &mut self,
        idx: usize,
        tid: u64,
    ) -> &mut InlineClutchSlot {
        if self.task_clutch_slots.len() <= idx {
            self.task_clutch_slots
                .resize(idx + 1, InlineClutchSlot::default());
        }
        let slot = &mut self.task_clutch_slots[idx];
        if slot.tid != tid {
            *slot = InlineClutchSlot {
                tid,
                ..InlineClutchSlot::default()
            };
        }
        let ts_gen = ulock_turnstile::turnstile_prio_gen();
        if slot.ts_gen != ts_gen {
            let snap = ulock_turnstile::thread_priority_snapshot(tid);
            slot.cached_qos = snap.qos_tier;
            slot.cached_eff_prio = snap.effective_prio();
            slot.ts_gen = ts_gen;
        }
        let pol_gen = qos_clutch::clutch_policy_gen();
        if slot.pol_gen != pol_gen {
            let meta = qos_clutch::clutch_thread_snapshot(tid);
            slot.affinity_tag = meta.affinity_tag;
            slot.prec_offset = meta.precedence_offset;
            slot.realtime = meta.realtime_constraint;
            slot.pol_gen = pol_gen;
        }
        slot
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
}
