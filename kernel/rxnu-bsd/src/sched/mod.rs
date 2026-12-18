#![forbid(unsafe_code)]

//! `rxnu-bsd::sched` — 100% `#![forbid(unsafe_code)]` Hardware-Preemptive Multi-Process & Multi-Thread Scheduler
//! supporting `#PF` Demand Paging / CoW, user-mode CPU exception isolation, stackless blocking I/O & `kevent`
//! rescheduling, `ppid`-scoped `wait4`/`waitid`, true `monotonic_ns()` deadline sleep (`hlt`), `bsdthread`,
//! `workq` / `workloop` upcalls (`workq_sched`), `psynch`, and `ulock`!

use crate::errno::Errno;
use crate::proc::{BsdProcess, ExecLaunchState};
use crate::signal::{encode_exit_or_signal_wstatus, SignalDisposition};
use crate::syscall::{
    encode_waitid_siginfo, translate_waitid_target, SyscallStats, XnuSyscallRouter,
    DARWIN_SIGINFO_SIZE, SYS_ACCEPT, SYS_ACCEPT_NOCANCEL, SYS_EXECVE, SYS_EXIT, SYS_FORK,
    SYS_NANOSLEEP, SYS_POLL, SYS_POLL_NOCANCEL, SYS_PSELECT, SYS_PSELECT_NOCANCEL, SYS_READ,
    SYS_READV, SYS_READV_NOCANCEL, SYS_READ_NOCANCEL, SYS_RECVFROM, SYS_RECVFROM_NOCANCEL,
    SYS_RECVMSG, SYS_RECVMSG_NOCANCEL, SYS_SELECT, SYS_SELECT_NOCANCEL, SYS_SEMWAIT_SIGNAL,
    SYS_SEMWAIT_SIGNAL_NOCANCEL, SYS_ULOCK_WAIT2_BSD, SYS_VFORK, SYS_WAIT4, SYS_WAIT4_NOCANCEL,
    SYS_WAITID, SYS_WAITID_NOCANCEL,
};
use crate::vfs::{pump_hw_network_io, ExitedChildInfo};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::arch::{
    current_cpu_slot, current_syscall_user_gs_base, decode_xnu_syscall, PreemptDecision,
    SavedRing3Context, SyscallAction, SyscallFrame, XnuSyscall,
};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_hal::HalError;

pub mod ap_preempt;
#[path = "exit_reap.rs"]
mod exit_reap;
pub mod psynch_sched;
pub mod qos_clutch;
pub mod qos_clutch_consts;
pub mod smp_preempt;
mod timer_runner;
pub mod ulock_consts;
pub mod ulock_turnstile;
pub(crate) mod wait_sig;
pub mod workq_sched;

pub use exit_reap::note_cross_proc_signal_posted;
pub(crate) use exit_reap::notify_proc_all_kqueues_exit;
pub use timer_runner::{run_concurrent_preemptive_processes, run_interactive_preemptive_process};
pub use wait_sig::{prepare_interrupted_restart_ctx_for_signal, sigsuspend_temp_mask_for_thread};
pub(crate) use wait_sig::sleep_until_deadline_or_signal;
use workq_sched::{PlainWorkqRequest, WorkqThreadBinding};

pub const SYS_BSDTHREAD_CREATE: u32 = 360;
pub const SYS_BSDTHREAD_TERMINATE: u32 = 361;
pub const SYS_THREAD_SELFID: u32 = 372;
pub const SYS_ULOCK_WAIT: u32 = 515;
pub const SYS_ULOCK_WAKE: u32 = 516;

pub(crate) static SCHED_ASYNC_WAKE_GEN: AtomicU64 = AtomicU64::new(1);

#[inline]
pub(crate) fn note_sched_async_wake() {
    SCHED_ASYNC_WAKE_GEN.fetch_add(1, Ordering::Release);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedProcState {
    Ready,
    Running,
    ParkedWorkq,
    BlockedUlock { key: u64, deadline_ns: Option<u64>, no_errno: bool, interruptible: bool },
    BlockedSemaphore { sem_kuid: u64, deadline_ns: Option<u64> },
    BlockedPsynch { is_cv: bool, uaddr: u64, deadline_ns: Option<u64> },
    BlockedWorkloopSync { wl_id: u64, waiter_ident: u64 },
    BlockedWait4 {
        target_pid: i32,
        status_uptr: u64,
        rusage_uptr: u64,
        siginfo_uptr: u64,
        is_waitid: bool,
        peek_only: bool,
    },
    SleepingUntilNs(u64),
    Exited(i32),
}

pub struct ScheduledProcess {
    pub proc: Arc<BsdProcess>,
    pub tid: u64,
    pub is_main_thread: bool,
    pub ctx: SavedRing3Context,
    pub state: SchedProcState,
    pub preemptions_taken: u64,
    pub syscalls_made: u64,
    pub io_wait_deadline_ns: Option<u64>,
    pub sleep_is_post_syscall: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PreemptSchedulerReport {
    pub total_processes: usize,
    pub context_switches: u64,
    pub timer_ticks: u64,
    pub total_syscalls: u64,
    pub online_cpus: usize,
    pub smp_work_steals: u64,
}

pub struct SchedulerInner {
    pub router: Arc<XnuSyscallRouter>,
    pub tasks: Vec<ScheduledProcess>,
    pub current_idx: usize,
    pub context_switches: u64,
    pub timer_ticks: u64,
    pub stats: SyscallStats,
    pub prune_exited: bool,
    pub workq_pool: BTreeMap<u64, WorkqThreadBinding>,
    pub workq_pending_plain: BTreeMap<u32, VecDeque<PlainWorkqRequest>>,
    pub smp_balancer: smp_preempt::SmpPreemptBalancer,
}

impl SchedulerInner {
    #[inline]
    pub(crate) fn active_idx(&self) -> usize {
        if ap_preempt::is_ap_preempt_session_active() {
            let slot_idx = ap_preempt::cpu_active_task_idx(current_cpu_slot());
            if slot_idx < self.tasks.len() {
                return slot_idx;
            }
        }
        self.current_idx.min(self.tasks.len().saturating_sub(1))
    }

    #[inline]
    pub(crate) fn set_active_idx(&mut self, next_idx: usize) {
        let cpu = current_cpu_slot();
        if ap_preempt::is_ap_preempt_session_active() {
            ap_preempt::set_cpu_active_task_idx(cpu, next_idx);
            if cpu == 0 {
                self.current_idx = next_idx;
            }
        } else {
            self.current_idx = next_idx;
        }
    }

    #[inline]
    pub(crate) fn clear_active_idx_on_current_cpu(&mut self) {
        if ap_preempt::is_ap_preempt_session_active() {
            ap_preempt::set_cpu_active_task_idx(current_cpu_slot(), usize::MAX);
        }
    }

    #[inline]
    pub(crate) fn ready_runnable_count(&self) -> usize {
        self.tasks
            .iter()
            .filter(|t| t.state == SchedProcState::Ready && !t.proc.task.is_task_or_thread_suspended(t.tid))
            .count()
    }

    #[inline]
    pub(crate) fn notify_idle_aps_if_ready(&self) {
        if ap_preempt::is_ap_preempt_session_active() {
            ap_preempt::wake_idle_aps_for_ready_count(self.ready_runnable_count());
        }
    }

    fn activate_selected_task_for_switch(&mut self, next_idx: usize) -> Option<SavedRing3Context> {
        self.set_active_idx(next_idx);
        self.tasks[next_idx].state = SchedProcState::Running;
        self.context_switches += 1;
        let next_tid = self.tasks[next_idx].tid;
        let proc = Arc::clone(&self.tasks[next_idx].proc);
        let disp_opt = proc
            .signals
            .lock()
            .take_next_disposition_for_thread(proc.pid, next_tid);
        if let Some(disp) = disp_opt {
            match disp {
                SignalDisposition::InvokeHandler { sig, action } => {
                    if self.tasks[next_idx].io_wait_deadline_ns.is_some()
                        && !self.tasks[next_idx].sleep_is_post_syscall
                    {
                        wait_sig::prepare_interrupted_restart_ctx_for_signal(
                            &mut self.tasks[next_idx],
                            action.sa_flags,
                        );
                    }
                    let saved = self.tasks[next_idx].ctx;
                    if let Some(mut sig_ctx) = wait_sig::build_ring3_signal_handler_context_for_thread(
                        &proc, next_tid, sig, &action, 0, 0, 0, 0, saved,
                    ) {
                        sig_ctx.rflags |= 0x200;
                        self.tasks[next_idx].ctx = sig_ctx;
                    }
                }
                SignalDisposition::TerminateDefault { sig } => {
                    self.record_task_exit_bookkeeping(next_idx, -(sig as i32), true);
                    self.clear_active_idx_on_current_cpu();
                    return None;
                }
            }
        }
        self.notify_idle_aps_if_ready();
        Some(self.tasks[next_idx].ctx)
    }

    pub(crate) fn switch_to_next_ready_or_park_cpu(&mut self, from_idx: usize) -> SyscallAction {
        if let Some(t) = self.tasks.get(from_idx) {
            self.note_blocked_state(t.state);
        }
        let limit = self.tasks.len().saturating_add(1);
        if ap_preempt::is_ap_preempt_session_active() {
            let now_ns = monotonic_ns();
            let async_gen = SCHED_ASYNC_WAKE_GEN.load(Ordering::Acquire);
            let mut swept = false;
            if self.should_run_wake_sweep(now_ns, async_gen) {
                self.wake_expired_sleepers(now_ns);
                swept = true;
            }
            let mut pumped = false;
            if async_gen != self.smp_balancer.last_workq_async_gen
                || now_ns.saturating_sub(self.smp_balancer.last_workq_pump_ns)
                    >= qos_clutch_consts::SCHED_FAST_WAKE_SWEEP_INTERVAL_NS
            {
                let _ = self.pump_all_workqueues();
                pumped = true;
            }
            for _ in 0..limit {
                let Some(next_idx) = self.next_ready_after(from_idx) else { break };
                if let Some(ctx) = self.activate_selected_task_for_switch(next_idx) {
                    return SyscallAction::SwitchToRing3Context(ctx);
                }
            }
            if !swept || !pumped {
                let now_fallback = monotonic_ns();
                if !swept {
                    self.wake_expired_sleepers(now_fallback);
                }
                if !pumped {
                    let _ = self.pump_all_workqueues();
                }
                for _ in 0..limit {
                    let Some(next_idx) = self.next_ready_after(from_idx) else { break };
                    if let Some(ctx) = self.activate_selected_task_for_switch(next_idx) {
                        return SyscallAction::SwitchToRing3Context(ctx);
                    }
                }
            }
            self.clear_active_idx_on_current_cpu();
            return SyscallAction::ExitRing3Session(0);
        }
        for _ in 0..limit {
            let Some(next_idx) = self.next_ready_or_wake_sleeper_after(from_idx) else { break };
            if let Some(ctx) = self.activate_selected_task_for_switch(next_idx) {
                return SyscallAction::SwitchToRing3Context(ctx);
            }
        }
        SyscallAction::ExitRing3Session(0)
    }

    pub(crate) fn next_ready_after(&mut self, from: usize) -> Option<usize> {
        if ap_preempt::is_ap_preempt_session_active() {
            self.smp_balancer.select_next_ready_task_for_cpu(current_cpu_slot(), &self.tasks, from).map(|(i, _, _)| i)
        } else {
            self.smp_balancer.select_next_ready_task(&self.tasks, from).map(|(i, _, _)| i)
        }
    }

    pub fn wake_expired_sleepers(&mut self, now_ns: u64) {
        self.reap_cross_proc_fatal_signals();
        self.wake_expired_sleepers_without_reap(now_ns);
    }

    pub(crate) fn wake_expired_sleepers_without_reap(&mut self, now_ns: u64) {
        self.smp_balancer.last_full_wake_sweep_ns = now_ns.max(1);
        self.smp_balancer.last_wake_async_gen = SCHED_ASYNC_WAKE_GEN.load(Ordering::Acquire);
        let mut next_min_dl = u64::MAX;
        for t in &mut self.tasks {
            match t.state {
                SchedProcState::SleepingUntilNs(deadline) => {
                    let expired = now_ns >= deadline;
                    let raw_rax = t.ctx.rax & 0xFFFF_FFFF;
                    let is_mach_rcv = !t.sleep_is_post_syscall && wait_sig::is_mach_rcv_restart_num(raw_rax);
                    let is_sigwait = !t.sleep_is_post_syscall && wait_sig::is_sig_wait_restart_num(raw_rax);
                    let sig_ready = if expired && !is_mach_rcv && !is_sigwait {
                        false
                    } else if is_sigwait {
                        wait_sig::task_has_sigsuspend_wake(&t.proc, t.tid, raw_rax, t.ctx.rdi)
                    } else {
                        t.proc.signals.lock().has_deliverable_for_thread(t.proc.pid, t.tid)
                    };
                    let (mach_rcv_ready, next_mk_dl) = if !sig_ready && is_mach_rcv {
                        let rp = rxnu_mach::PortName(t.ctx.r8 as u32);
                        let ipc = t.proc.task.ipc.lock();
                        let ready = !ipc.is_active_receive_or_pset(rp)
                            || ipc.pending_messages_on_port_or_pset(rp).unwrap_or(0) > 0;
                        let mk_dl = if !ready && expired { ipc.next_mk_timer_deadline_ns() } else { None };
                        (ready, mk_dl)
                    } else {
                        (false, None)
                    };
                    if expired && (is_mach_rcv || is_sigwait) && !sig_ready && !mach_rcv_ready {
                        if let Some(eff_dl) = t.io_wait_deadline_ns.filter(|&d| now_ns < d) {
                            let max_idle = if is_sigwait {
                                2_000_000_000
                            } else {
                                next_mk_dl.map_or(qos_clutch_consts::MACH_RCV_DEFAULT_IDLE_SLICE_NS, |dl| {
                                    dl.saturating_sub(now_ns).clamp(
                                        qos_clutch_consts::MK_TIMER_SLEEP_SLICE_MIN_NS,
                                        qos_clutch_consts::MK_TIMER_SLEEP_SLICE_MAX_NS,
                                    )
                                })
                            };
                            let next_slice = now_ns.saturating_add((eff_dl - now_ns).min(max_idle));
                            t.state = SchedProcState::SleepingUntilNs(next_slice);
                            next_min_dl = next_min_dl.min(next_slice);
                            continue;
                        }
                    }
                    if expired || sig_ready || mach_rcv_ready {
                        let boost_interactive = t.sleep_is_post_syscall || sig_ready || mach_rcv_ready;
                        if t.sleep_is_post_syscall && sig_ready && !expired {
                            t.ctx.rax = Errno::Eintr.code() as u64;
                            t.ctx.rflags |= 1u64;
                        }
                        t.sleep_is_post_syscall = false;
                        t.state = SchedProcState::Ready;
                        if boost_interactive {
                            qos_clutch::note_thread_interactive_wakeup(t.tid);
                        }
                    } else {
                        next_min_dl = next_min_dl.min(deadline);
                    }
                }
                SchedProcState::BlockedSemaphore { sem_kuid, deadline_ns } => {
                    if rxnu_mach::is_semaphore_destroyed(sem_kuid) {
                        t.ctx.rax = rxnu_mach::KernReturn::Terminated.code() as u64;
                        t.ctx.rflags &= !1u64;
                        t.state = SchedProcState::Ready;
                    } else if let Some(deadline) = deadline_ns {
                        if now_ns >= deadline {
                            t.ctx.rax = rxnu_mach::KernReturn::OperationTimedOut.code() as u64;
                            t.ctx.rflags &= !1u64;
                            t.state = SchedProcState::Ready;
                        } else {
                            next_min_dl = next_min_dl.min(deadline);
                        }
                    }
                }
                SchedProcState::BlockedPsynch { is_cv: true, uaddr, deadline_ns } => {
                    if t.proc.signals.lock().has_thread_targeted_deliverable(t.proc.pid, t.tid) {
                        crate::psynch::global_psynch_detach_thread(t.tid, Some(uaddr), false);
                        t.proc.psynch.remove_waiter(uaddr, t.tid);
                        t.ctx.rax = Errno::Eintr.code() as u64;
                        t.ctx.rflags |= 1u64;
                        t.state = SchedProcState::Ready;
                        qos_clutch::note_thread_interactive_wakeup(t.tid);
                    } else if let Some(deadline) = deadline_ns {
                        if now_ns >= deadline {
                            crate::psynch::global_psynch_detach_thread(t.tid, Some(uaddr), false);
                            t.proc.psynch.remove_waiter(uaddr, t.tid);
                            t.ctx.rax = Errno::Etimedout.code() as u64;
                            t.ctx.rflags |= 1u64;
                            t.state = SchedProcState::Ready;
                        } else {
                            next_min_dl = next_min_dl.min(deadline);
                        }
                    }
                }
                SchedProcState::BlockedWorkloopSync { wl_id, waiter_ident } => {
                    let woke = t.proc.workloop_kqueues.lock().get(&wl_id)
                        .map_or(true, |kq| kq.try_consume_workloop_sync_wake(waiter_ident));
                    if woke {
                        t.ctx.rax = 0;
                        t.ctx.rflags &= !1u64;
                        t.state = SchedProcState::Ready;
                    }
                }
                SchedProcState::BlockedUlock { deadline_ns, no_errno, interruptible, .. } => {
                    if interruptible && t.proc.signals.lock().has_deliverable_for_thread(t.proc.pid, t.tid) {
                        ulock_turnstile::detach_turnstile_thread(t.tid, false);
                        if no_errno {
                            t.ctx.rax = (-(Errno::Eintr.code() as i64)) as u64;
                            t.ctx.rflags &= !1u64;
                        } else {
                            t.ctx.rax = Errno::Eintr.code() as u64;
                            t.ctx.rflags |= 1u64;
                        }
                        t.state = SchedProcState::Ready;
                        qos_clutch::note_thread_interactive_wakeup(t.tid);
                    } else if let Some(deadline) = deadline_ns {
                        if now_ns >= deadline {
                            ulock_turnstile::detach_turnstile_thread(t.tid, true);
                            if no_errno {
                                t.ctx.rax = (-(Errno::Etimedout.code() as i64)) as u64;
                                t.ctx.rflags &= !1u64;
                            } else {
                                t.ctx.rax = Errno::Etimedout.code() as u64;
                                t.ctx.rflags |= 1u64;
                            }
                            t.state = SchedProcState::Ready;
                        } else {
                            next_min_dl = next_min_dl.min(deadline);
                        }
                    }
                }
                _ => {}
            }
        }
        self.smp_balancer.min_sleep_deadline_ns = next_min_dl;
    }

    pub fn activate_ready_task_with_signals(&mut self, next_idx: usize, prev_idx: usize) -> PreemptDecision {
        self.tasks[next_idx].state = SchedProcState::Running;
        self.set_active_idx(next_idx);
        if next_idx != prev_idx {
            self.context_switches += 1;
        }
        let next_tid = self.tasks[next_idx].tid;
        let proc = Arc::clone(&self.tasks[next_idx].proc);
        let disp_opt = proc.signals.lock().take_next_disposition_for_thread(proc.pid, next_tid);
        if let Some(disp) = disp_opt {
            match disp {
                SignalDisposition::InvokeHandler { sig, action } => {
                    if self.tasks[next_idx].io_wait_deadline_ns.is_some()
                        && !self.tasks[next_idx].sleep_is_post_syscall
                    {
                        wait_sig::prepare_interrupted_restart_ctx_for_signal(
                            &mut self.tasks[next_idx],
                            action.sa_flags,
                        );
                    }
                    let saved = self.tasks[next_idx].ctx;
                    if let Some(mut sig_ctx) = wait_sig::build_ring3_signal_handler_context_for_thread(
                        &proc, next_tid, sig, &action, 0, 0, 0, 0, saved,
                    ) {
                        sig_ctx.rflags |= 0x200;
                        self.tasks[next_idx].ctx = sig_ctx;
                        return PreemptDecision::SwitchTo(sig_ctx);
                    }
                }
                SignalDisposition::TerminateDefault { sig } => {
                    return match self.terminate_current_entry(-(sig as i32), true) {
                        SyscallAction::SwitchToRing3Context(n) => PreemptDecision::SwitchTo(n),
                        SyscallAction::ExitRing3Session(rc) => PreemptDecision::FinishSchedulerLoop(rc),
                        _ => PreemptDecision::FinishSchedulerLoop(-(sig as i64)),
                    };
                }
            }
        }
        if next_idx != prev_idx {
            PreemptDecision::SwitchTo(self.tasks[next_idx].ctx)
        } else {
            PreemptDecision::ContinueCurrent
        }
    }

    pub(crate) fn next_ready_or_wake_sleeper_after(&mut self, from: usize) -> Option<usize> {
        pump_hw_network_io();
        if let Some(first) = self.tasks.first() {
            if first.proc.vfs.poll_console_serial_rx() > 0 {
                exit_reap::note_cross_proc_signal_posted();
            }
        }
        self.wake_expired_sleepers(monotonic_ns());
        let _ = self.pump_all_workqueues();
        if let Some(idx) = self.next_ready_after(from) {
            return Some(idx);
        }
        while let Some((sleep_idx, deadline)) = self
            .tasks
            .iter()
            .enumerate()
            .filter_map(|(i, t)| match t.state {
                SchedProcState::SleepingUntilNs(d) if i != from => Some((i, d)),
                SchedProcState::BlockedUlock { deadline_ns: Some(d), .. } => Some((i, d)),
                SchedProcState::BlockedSemaphore { deadline_ns: Some(d), .. } => Some((i, d)),
                SchedProcState::BlockedPsynch { is_cv: true, deadline_ns: Some(d), .. } => Some((i, d)),
                _ => None,
            })
            .min_by_key(|&(_, d)| d)
        {
            let now_pre = monotonic_ns();
            let raw_wq_dl = self.earliest_workq_timer_deadline_ns().unwrap_or(u64::MAX);
            let wq_dl = if raw_wq_dl <= now_pre { u64::MAX } else { raw_wq_dl };
            let wait_until = deadline.min(wq_dl);
            while monotonic_ns() < wait_until {
                pump_hw_network_io();
                if self.tasks[sleep_idx].proc.vfs.poll_console_serial_rx() > 0 {
                    exit_reap::note_cross_proc_signal_posted();
                }
                if self.pump_all_workqueues() > 0 {
                    break;
                }
                if self.tasks.iter().any(|t| {
                    (matches!(t.state, SchedProcState::SleepingUntilNs(_))
                        && wait_sig::task_has_sigsuspend_wake(&t.proc, t.tid, t.ctx.rax & 0xFFFF_FFFF, t.ctx.rdi))
                        || (matches!(t.state, SchedProcState::BlockedUlock { interruptible: true, .. })
                            && t.proc.signals.lock().has_deliverable_for_thread(t.proc.pid, t.tid))
                        || (matches!(t.state, SchedProcState::BlockedPsynch { is_cv: true, .. })
                            && t.proc.signals.lock().has_thread_targeted_deliverable(t.proc.pid, t.tid))
                }) {
                    note_sched_async_wake();
                    break;
                }
                core::hint::spin_loop();
            }
            self.wake_expired_sleepers(monotonic_ns());
            let _ = self.pump_all_workqueues();
            if let Some(ready_idx) = self.next_ready_after(from) {
                return Some(ready_idx);
            }
            if matches!(self.tasks[sleep_idx].state, SchedProcState::SleepingUntilNs(d) if monotonic_ns() >= d)
                && !self.tasks[sleep_idx].proc.task.is_task_or_thread_suspended(self.tasks[sleep_idx].tid)
            {
                self.tasks[sleep_idx].state = SchedProcState::Ready;
                return Some(sleep_idx);
            }
        }
        None
    }
}

pub(crate) static GLOBAL_PREEMPT_SCHED: IrqSpinLock<Option<SchedulerInner>> = IrqSpinLock::new(None);
pub(crate) static CACHED_PREEMPT_ROOT_VFS: IrqSpinLock<Option<Arc<crate::vfs::RamFs>>> = IrqSpinLock::new(None);

pub(crate) fn is_multi_task_preempt_active() -> bool {
    GLOBAL_PREEMPT_SCHED
        .lock()
        .as_ref()
        .map(|s| s.tasks.iter().filter(|t| !matches!(t.state, SchedProcState::Exited(_))).count() > 1)
        .unwrap_or(false)
}

mod syscall_bridge;
use syscall_bridge::preempt_syscall_bridge;

mod smp_work;
pub use smp_work::*;
pub mod smp_ring3;
pub use smp_ring3::*;

pub fn with_global_preempt_sched<R>(f: impl FnOnce(&mut Option<SchedulerInner>) -> R) -> R {
    let mut g = GLOBAL_PREEMPT_SCHED.lock();
    f(&mut g)
}

pub fn dispatch_preempt_syscall(frame: &SyscallFrame) -> SyscallAction {
    preempt_syscall_bridge(frame)
}
