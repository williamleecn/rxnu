//! `rxnu-bsd::sched` — 100% `#![forbid(unsafe_code)]` Hardware-Preemptive Multi-Process & Multi-Thread Scheduler
//! supporting `#PF` Demand Paging / CoW, user-mode CPU exception isolation, stackless blocking I/O & `kevent`
//! rescheduling, `ppid`-scoped `wait4`/`waitid`, true `monotonic_ns()` deadline sleep (`hlt`), `bsdthread`,
//! `workq` / `workloop` upcalls (`workq_sched`), `psynch`, and `ulock`!

use crate::commpage::update_global_commpage_preempt_ticks;
use crate::errno::Errno;
use crate::proc::{BsdProcess, ExecLaunchState};
use crate::signal::{encode_exit_or_signal_wstatus, SignalDisposition};
use crate::syscall::{
    encode_waitid_siginfo, translate_waitid_target, SyscallStats, XnuSyscallRouter,
    DARWIN_SIGINFO_SIZE, SYS_ACCEPT, SYS_ACCEPT_NOCANCEL, SYS_EXECVE, SYS_EXIT, SYS_FORK, SYS_VFORK,
    SYS_NANOSLEEP, SYS_POLL, SYS_POLL_NOCANCEL, SYS_PSELECT, SYS_PSELECT_NOCANCEL, SYS_READ,
    SYS_READV, SYS_READV_NOCANCEL, SYS_READ_NOCANCEL, SYS_RECVFROM, SYS_RECVFROM_NOCANCEL,
    SYS_RECVMSG, SYS_RECVMSG_NOCANCEL, SYS_SELECT, SYS_SELECT_NOCANCEL, SYS_SEMWAIT_SIGNAL,
    SYS_SEMWAIT_SIGNAL_NOCANCEL, SYS_ULOCK_WAIT2_BSD, SYS_WAIT4, SYS_WAIT4_NOCANCEL, SYS_WAITID,
    SYS_WAITID_NOCANCEL,
};
use crate::vfs::{pump_hw_network_io, ExitedChildInfo};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::arch::{
    current_cpu_slot, current_syscall_user_gs_base, decode_xnu_syscall, register_page_fault_handler,
    register_preempt_timer_handler, register_syscall_handler, register_user_exception_handler,
    PreemptDecision, SavedRing3Context, SyscallAction, SyscallFrame, XnuSyscall,
};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_hal::HalError;

pub mod ap_preempt;
pub mod psynch_sched;
pub mod qos_clutch;
pub mod qos_clutch_consts;
pub mod smp_preempt;
pub mod ulock_consts;
pub mod ulock_turnstile;
pub(crate) mod wait_sig;
pub mod workq_sched;
pub(crate) use wait_sig::{build_ring3_signal_handler_context, sleep_until_deadline_or_signal};
use wait_sig::preempt_user_exception_bridge;
use workq_sched::{PlainWorkqRequest, WorkqThreadBinding};

pub const SYS_BSDTHREAD_CREATE: u32 = 360;
pub const SYS_BSDTHREAD_TERMINATE: u32 = 361;
pub const SYS_THREAD_SELFID: u32 = 372;
pub(crate) fn notify_proc_all_kqueues_exit(
    target: &BsdProcess,
    exited_pid: u32,
    enc_status: i32,
) {
    target.fds.lock().notify_kqueues_proc_exit(exited_pid, enc_status);
    target.workq_kqueue.lock().notify_proc_exit(exited_pid, enc_status);
    let workloops: Vec<Arc<crate::kqueue::KqueueInstance>> =
        target.workloop_kqueues.lock().values().cloned().collect();
    for kq in workloops {
        kq.notify_proc_exit(exited_pid, enc_status);
    }
}

pub const SYS_ULOCK_WAIT: u32 = 515;
pub const SYS_ULOCK_WAKE: u32 = 516;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedProcState {
    Ready,
    Running,
    ParkedWorkq,
    BlockedUlock {
        key: u64,
        deadline_ns: Option<u64>,
        no_errno: bool,
    },
    BlockedSemaphore {
        sem_kuid: u64,
        deadline_ns: Option<u64>,
    },
    BlockedPsynch {
        is_cv: bool,
        uaddr: u64,
        deadline_ns: Option<u64>,
    },
    BlockedWorkloopSync {
        wl_id: u64,
        waiter_ident: u64,
    },
    BlockedWait4 {
        target_pid: i32,
        status_uptr: u64,
        rusage_uptr: u64,
        siginfo_uptr: u64,
        is_waitid: bool,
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
            .filter(|t| t.state == SchedProcState::Ready && !t.proc.task.is_suspended())
            .count()
    }

    #[inline]
    pub(crate) fn notify_idle_aps_if_ready(&self) {
        if ap_preempt::is_ap_preempt_session_active() {
            ap_preempt::wake_idle_aps_for_ready_count(self.ready_runnable_count());
        }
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
                        | SchedProcState::Ready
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
                ))
        })
    }

    pub(crate) fn switch_to_next_ready_or_park_cpu(&mut self, from_idx: usize) -> SyscallAction {
        if ap_preempt::is_ap_preempt_session_active() {
            self.wake_expired_sleepers(monotonic_ns());
            let _ = self.pump_all_workqueues();
            if matches!(self.tasks[from_idx].state, SchedProcState::Ready)
                && !self.tasks[from_idx].proc.task.is_suspended()
            {
                self.set_active_idx(from_idx);
                self.tasks[from_idx].state = SchedProcState::Running;
                self.context_switches += 1;
                self.notify_idle_aps_if_ready();
                return SyscallAction::SwitchToRing3Context(self.tasks[from_idx].ctx);
            }
            if let Some(next_idx) = self.next_ready_after(from_idx) {
                self.set_active_idx(next_idx);
                self.tasks[next_idx].state = SchedProcState::Running;
                self.context_switches += 1;
                self.notify_idle_aps_if_ready();
                return SyscallAction::SwitchToRing3Context(self.tasks[next_idx].ctx);
            }
            self.clear_active_idx_on_current_cpu();
            return SyscallAction::ExitRing3Session(0);
        }
        if let Some(next_idx) = self.next_ready_or_wake_sleeper_after(from_idx) {
            self.set_active_idx(next_idx);
            self.tasks[next_idx].state = SchedProcState::Running;
            self.context_switches += 1;
            return SyscallAction::SwitchToRing3Context(self.tasks[next_idx].ctx);
        }
        SyscallAction::ExitRing3Session(0)
    }

    pub(crate) fn prune_inactive_exited_tasks(&mut self) {
        if !self.prune_exited || self.tasks.len() <= 1 {
            return;
        }
        let cur_idx = self.current_idx.min(self.tasks.len() - 1);
        let cur_cr3 = self.tasks[cur_idx].ctx.cr3_phys;
        let mut new_cur = cur_idx;
        let mut idx = 0usize;
        while idx < self.tasks.len() {
            let t_cr3 = self.tasks[idx].ctx.cr3_phys;
            let can_drop = idx != new_cur
                && matches!(self.tasks[idx].state, SchedProcState::Exited(_))
                && t_cr3 != cur_cr3
                && !ap_preempt::is_idx_or_cr3_active_on_any_cpu(idx, t_cr3);
            if can_drop {
                let dead_tid = self.tasks[idx].tid;
                self.workq_pool.remove(&dead_tid);
                self.tasks.remove(idx);
                ap_preempt::adjust_active_indices_after_remove(idx);
                if idx < new_cur {
                    new_cur -= 1;
                }
            } else {
                idx += 1;
            }
        }
        self.current_idx = new_cur;
    }

    pub(crate) fn next_ready_after(&mut self, from: usize) -> Option<usize> {
        if ap_preempt::is_ap_preempt_session_active() {
            self.smp_balancer
                .select_next_ready_task_for_cpu(current_cpu_slot(), &self.tasks, from)
                .map(|(idx, _cpu, _stole)| idx)
        } else {
            self.smp_balancer
                .select_next_ready_task(&self.tasks, from)
                .map(|(idx, _cpu, _stole)| idx)
        }
    }

    pub(crate) fn broadcast_proc_exit_to_kqueues(&mut self, exited_pid: u32, enc_status: i32) {
        let mut seen_pids = Vec::new();
        let mut targets = Vec::new();
        for t in &self.tasks {
            let p = t.proc.pid;
            if p != exited_pid && !seen_pids.contains(&p) {
                seen_pids.push(p);
                targets.push(Arc::clone(&t.proc));
            }
        }
        for proc in targets {
            notify_proc_all_kqueues_exit(&proc, exited_pid, enc_status);
        }
        let _ = self.pump_all_workqueues();
        self.notify_idle_aps_if_ready();
    }

    pub(crate) fn reap_cross_proc_fatal_signals(&mut self) {
        if self.tasks.is_empty() {
            return;
        }
        let cur_idx = self.active_idx();
        let cur_pid = self.tasks.get(cur_idx).map_or(0, |t| t.proc.pid);
        let cur_cr3 = self.tasks.get(cur_idx).map_or(0, |t| t.ctx.cr3_phys);
        let mut idx = 0usize;
        while idx < self.tasks.len() {
            let pid = self.tasks[idx].proc.pid;
            let cr3 = self.tasks[idx].ctx.cr3_phys;
            if idx != cur_idx
                && pid > 1
                && pid != cur_pid
                && cr3 != cur_cr3
                && !matches!(self.tasks[idx].state, SchedProcState::Exited(_))
                && !ap_preempt::is_idx_or_cr3_active_on_any_cpu(idx, cr3)
                && !self.tasks.iter().any(|o| o.proc.pid == pid && o.state == SchedProcState::Running)
            {
                let fatal_opt = self.tasks[idx].proc.signals.lock().take_pending_default_terminate();
                if let Some(sig) = fatal_opt {
                    for sib in &self.tasks {
                        if sib.proc.pid == pid && !matches!(sib.state, SchedProcState::Exited(_)) {
                            crate::psynch::global_psynch_detach_thread(sib.tid, None, true);
                            ulock_turnstile::detach_turnstile_thread(sib.tid, false);
                            qos_clutch::detach_clutch_thread(sib.tid);
                        }
                    }
                    self.record_task_exit_bookkeeping(idx, -(sig as i32), true);
                }
            }
            idx += 1;
        }
    }

    pub(crate) fn wake_expired_sleepers(&mut self, now_ns: u64) {
        self.reap_cross_proc_fatal_signals();
        for t in &mut self.tasks {
            match t.state {
                SchedProcState::SleepingUntilNs(deadline) => {
                    let is_sigwait = !t.sleep_is_post_syscall
                        && matches!(t.ctx.rax & 0xFFFF_FFFF, 0x0200_014A | 0x0200_019A);
                    let sig_ready = {
                        let sigs = t.proc.signals.lock();
                        sigs.has_deliverable_for_thread(t.proc.pid, t.tid)
                            || (is_sigwait && sigs.has_any_pending_raw())
                    };
                    let mach_rcv_ready = !t.sleep_is_post_syscall
                        && matches!(t.ctx.rax & 0xFFFF_FFFF, 0x0100_001F | 0x0100_0020)
                        && {
                            let rp = rxnu_mach::PortName(t.ctx.r8 as u32);
                            let ipc = t.proc.task.ipc.lock();
                            !ipc.is_active_receive_or_pset(rp)
                                || ipc.pending_messages_on_port_or_pset(rp).unwrap_or(0) > 0
                        };
                    if now_ns >= deadline || sig_ready || mach_rcv_ready {
                        let boost_interactive = t.sleep_is_post_syscall || sig_ready || mach_rcv_ready;
                        if t.sleep_is_post_syscall && sig_ready && now_ns < deadline {
                            t.ctx.rax = Errno::Eintr.code() as u64;
                            t.ctx.rflags |= 1u64;
                        }
                        t.sleep_is_post_syscall = false;
                        t.state = SchedProcState::Ready;
                        if boost_interactive {
                            qos_clutch::note_thread_interactive_wakeup(t.tid);
                        }
                    }
                }
                SchedProcState::BlockedSemaphore {
                    sem_kuid,
                    deadline_ns,
                } => {
                    if rxnu_mach::is_semaphore_destroyed(sem_kuid) {
                        t.ctx.rax = rxnu_mach::KernReturn::Terminated.code() as u64;
                        t.ctx.rflags &= !1u64;
                        t.state = SchedProcState::Ready;
                    } else if let Some(deadline) = deadline_ns {
                        if now_ns >= deadline {
                            t.ctx.rax = rxnu_mach::KernReturn::OperationTimedOut.code() as u64;
                            t.ctx.rflags &= !1u64;
                            t.state = SchedProcState::Ready;
                        }
                    }
                }
                SchedProcState::BlockedPsynch {
                    is_cv: true,
                    uaddr,
                    deadline_ns: Some(deadline),
                } => {
                    if now_ns >= deadline {
                        crate::psynch::global_psynch_detach_thread(t.tid, Some(uaddr), false);
                        t.proc.psynch.remove_waiter(uaddr, t.tid);
                        t.ctx.rax = Errno::Etimedout.code() as u64;
                        t.ctx.rflags |= 1u64;
                        t.state = SchedProcState::Ready;
                    }
                }
                SchedProcState::BlockedWorkloopSync {
                    wl_id,
                    waiter_ident,
                } => {
                    let still_pending = t
                        .proc
                        .workloop_kqueues
                        .lock()
                        .get(&wl_id)
                        .map_or(false, |kq| kq.is_workloop_sync_wait_pending(waiter_ident));
                    if !still_pending {
                        t.ctx.rax = 0;
                        t.ctx.rflags &= !1u64;
                        t.state = SchedProcState::Ready;
                    }
                }
                SchedProcState::BlockedUlock {
                    deadline_ns: Some(deadline),
                    no_errno,
                    ..
                } => {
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
                    }
                }
                _ => {}
            }
        }
    }

    fn activate_ready_task_with_signals(&mut self, next_idx: usize, prev_idx: usize) -> PreemptDecision {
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
            let _ = first.proc.vfs.poll_console_serial_rx();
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
                SchedProcState::BlockedUlock {
                    deadline_ns: Some(d),
                    ..
                } => Some((i, d)),
                SchedProcState::BlockedSemaphore {
                    deadline_ns: Some(d),
                    ..
                } => Some((i, d)),
                SchedProcState::BlockedPsynch {
                    is_cv: true,
                    deadline_ns: Some(d),
                    ..
                } => Some((i, d)),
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
                let _ = self.tasks[sleep_idx].proc.vfs.poll_console_serial_rx();
                if self.pump_all_workqueues() > 0 {
                    break;
                }
                if self.tasks.iter().any(|t| {
                    matches!(t.state, SchedProcState::SleepingUntilNs(_))
                        && t.proc.signals.lock().has_deliverable_for_thread(t.proc.pid, t.tid)
                }) {
                    break;
                }
                core::hint::spin_loop();
            }
            self.wake_expired_sleepers(monotonic_ns());
            let _ = self.pump_all_workqueues();
            if let Some(ready_idx) = self.next_ready_after(from) {
                return Some(ready_idx);
            }
            if monotonic_ns() >= deadline
                && matches!(self.tasks[sleep_idx].state, SchedProcState::SleepingUntilNs(_))
            {
                self.tasks[sleep_idx].state = SchedProcState::Ready;
                return Some(sleep_idx);
            }
        }
        None
    }

    pub fn on_timer_tick(&mut self, interrupted_ctx: &SavedRing3Context) -> PreemptDecision {
        let cpu = current_cpu_slot();
        rxnu_hal::smp_tlb::record_cpu_preempt_tick(cpu);
        self.timer_ticks += 1;
        if cpu == 0 {
            update_global_commpage_preempt_ticks(self.timer_ticks);
            pump_hw_network_io();
            if let Some(first) = self.tasks.first() {
                let _ = first.proc.vfs.poll_console_serial_rx();
            }
            self.prune_inactive_exited_tasks();
        }

        if self.tasks.is_empty() {
            self.clear_active_idx_on_current_cpu();
            return PreemptDecision::FinishSchedulerLoop(0);
        }
        let now_ns = monotonic_ns();
        self.wake_expired_sleepers(now_ns);
        let _ = self.pump_all_workqueues();

        let cur = self.active_idx();
        if matches!(self.tasks[cur].state, SchedProcState::Exited(_)) {
            if let Some(next_idx) = self.next_ready_after(cur) {
                let dec = self.activate_ready_task_with_signals(next_idx, cur);
                self.notify_idle_aps_if_ready();
                return dec;
            }
            self.clear_active_idx_on_current_cpu();
            return PreemptDecision::FinishSchedulerLoop(0);
        }
        if self.tasks[cur].state == SchedProcState::Running {
            let cur_tid = self.tasks[cur].tid;
            let proc = Arc::clone(&self.tasks[cur].proc);
            let disp_opt = proc.signals.lock().take_next_disposition_for_thread(proc.pid, cur_tid);
            if let Some(disp) = disp_opt {
                match disp {
                    SignalDisposition::InvokeHandler { sig, action } => {
                        if let Some(mut sig_ctx) = wait_sig::build_ring3_signal_handler_context_for_thread(
                            &proc, cur_tid, sig, &action, 0, 0, 0, 0, *interrupted_ctx,
                        ) {
                            sig_ctx.rflags |= 0x200;
                            self.tasks[cur].ctx = sig_ctx;
                            return PreemptDecision::SwitchTo(sig_ctx);
                        }
                    }
                    SignalDisposition::TerminateDefault { sig } => {
                        return match self.terminate_current_entry(-(sig as i32), true) {
                            SyscallAction::SwitchToRing3Context(n) => PreemptDecision::SwitchTo(n),
                            SyscallAction::ExitRing3Session(rc) => {
                                PreemptDecision::FinishSchedulerLoop(rc)
                            }
                            _ => PreemptDecision::FinishSchedulerLoop(-(sig as i64)),
                        };
                    }
                }
            }
            let online_cpus = self.smp_balancer.online_cpus();
            let max_peer_prio = self
                .tasks
                .iter()
                .enumerate()
                .filter(|&(i, t)| {
                    i != cur && t.state == SchedProcState::Ready && !t.proc.task.is_suspended()
                })
                .map(|(_, t)| qos_clutch::evaluate_thread_clutch_score(t.tid, cpu, online_cpus).0)
                .max();
            if max_peer_prio.is_some()
                && qos_clutch::on_running_thread_quantum_tick(self.tasks[cur].tid, max_peer_prio)
            {
                return PreemptDecision::ContinueCurrent;
            }
            self.tasks[cur].ctx = *interrupted_ctx;
            self.tasks[cur].preemptions_taken += 1;
            self.tasks[cur].state = SchedProcState::Ready;
        }

        if let Some(next_idx) = self.next_ready_after(cur) {
            let dec = self.activate_ready_task_with_signals(next_idx, cur);
            self.notify_idle_aps_if_ready();
            return dec;
        }
        if ap_preempt::is_ap_preempt_session_active() {
            self.clear_active_idx_on_current_cpu();
            return PreemptDecision::FinishSchedulerLoop(0);
        }

        if let Some((sleep_idx, deadline)) = self
            .tasks
            .iter()
            .enumerate()
            .filter_map(|(i, t)| match t.state {
                SchedProcState::SleepingUntilNs(d) => Some((i, d)),
                SchedProcState::BlockedUlock {
                    deadline_ns: Some(d),
                    ..
                } => Some((i, d)),
                SchedProcState::BlockedSemaphore {
                    deadline_ns: Some(d),
                    ..
                } => Some((i, d)),
                SchedProcState::BlockedPsynch {
                    is_cv: true,
                    deadline_ns: Some(d),
                    ..
                } => Some((i, d)),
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
                let _ = self.tasks[sleep_idx].proc.vfs.poll_console_serial_rx();
                if self.pump_all_workqueues() > 0 {
                    break;
                }
                if self.tasks.iter().any(|t| {
                    matches!(t.state, SchedProcState::SleepingUntilNs(_))
                        && t.proc.signals.lock().has_deliverable_for_thread(t.proc.pid, t.tid)
                }) {
                    break;
                }
                core::hint::spin_loop();
            }
            self.wake_expired_sleepers(monotonic_ns());
            let _ = self.pump_all_workqueues();
            if let Some(ready_idx) = self.next_ready_after(cur) {
                return self.activate_ready_task_with_signals(ready_idx, cur);
            }
            if monotonic_ns() >= deadline
                && matches!(self.tasks[sleep_idx].state, SchedProcState::SleepingUntilNs(_))
            {
                self.tasks[sleep_idx].state = SchedProcState::Running;
                self.current_idx = sleep_idx;
                self.context_switches += 1;
                return PreemptDecision::SwitchTo(self.tasks[sleep_idx].ctx);
            }
        }

        PreemptDecision::FinishSchedulerLoop(0)
    }

    pub(crate) fn record_task_exit_bookkeeping(
        &mut self,
        cur: usize,
        raw_exit_or_neg_sig: i32,
        terminate_whole_proc: bool,
    ) {
        if self.tasks[cur].is_main_thread || terminate_whole_proc {
            ap_preempt::record_last_main_exit_code(raw_exit_or_neg_sig as i64);
        }
        if terminate_whole_proc {
            let comm_s = self.tasks[cur].proc.comm.lock().clone();
            ap_preempt::record_last_exited_proc(self.tasks[cur].proc.pid, self.tasks[cur].tid, raw_exit_or_neg_sig, self.tasks[cur].ctx.rip, &comm_s);
        }
        let cur_tid = self.tasks[cur].tid;
        let pid = self.tasks[cur].proc.pid;
        let ppid = self.tasks[cur].proc.vfs.get_registered_ppid(pid);
        let pgid = self.tasks[cur].proc.pgid.load(Ordering::Acquire);
        let uid = self.tasks[cur].proc.euid.load(Ordering::Acquire);
        let enc_status = encode_exit_or_signal_wstatus(raw_exit_or_neg_sig as i64);

        self.tasks[cur].state = SchedProcState::Exited(raw_exit_or_neg_sig);
        self.tasks[cur].io_wait_deadline_ns = None;
        self.workq_pool.remove(&cur_tid);
        crate::psynch::global_psynch_detach_thread(cur_tid, None, true);
        ulock_turnstile::detach_turnstile_thread(cur_tid, false);
        qos_clutch::detach_clutch_thread(cur_tid);
        if terminate_whole_proc {
            for t in &mut self.tasks {
                if t.proc.pid == pid && !matches!(t.state, SchedProcState::Exited(_)) {
                    if t.tid != cur_tid {
                        self.workq_pool.remove(&t.tid);
                        crate::psynch::global_psynch_detach_thread(t.tid, None, true);
                        ulock_turnstile::detach_turnstile_thread(t.tid, false);
                        qos_clutch::detach_clutch_thread(t.tid);
                    }
                    t.io_wait_deadline_ns = None;
                    t.state = SchedProcState::Exited(raw_exit_or_neg_sig);
                }
            }
            self.cleanup_workq_for_pid(pid);
            self.tasks[cur].proc.vfs.posix_sem.close_all_for_pid(pid);
            self.tasks[cur].proc.vfs.work_interval.cleanup_for_pid(pid);
            self.tasks[cur].proc.vfs.coalition_persona.record_process_exit(pid);
            self.tasks[cur].proc.vfs.bsm_audit.cleanup_for_pid(pid);
            self.tasks[cur].proc.fds.lock().close_all();
            self.tasks[cur].proc.task.ipc.lock().teardown_all_rights();
            // Reparent children, post SIGCHLD to ppid & fire EVFILT_PROC NOTE_EXIT
            self.tasks[cur]
                .proc
                .vfs
                .record_child_exit_for_proc(pid, ppid, pgid, uid, enc_status);
            self.broadcast_proc_exit_to_kqueues(pid, enc_status);

            // Wake parent if currently blocked in `wait4` / `waitid`!
            for t in &mut self.tasks {
                if t.proc.pid != ppid {
                    continue;
                }
                if let SchedProcState::BlockedWait4 {
                    target_pid,
                    status_uptr,
                    rusage_uptr,
                    siginfo_uptr,
                    is_waitid,
                } = t.state
                {
                    let caller_pgid = t.proc.pgid.load(Ordering::Acquire);
                    if let Some(reaped) =
                        t.proc
                            .vfs
                            .reap_child_for_parent(ppid, caller_pgid, target_pid, false)
                    {
                        if is_waitid {
                            if siginfo_uptr != 0 {
                                let sb = encode_waitid_siginfo(&reaped);
                                let _ = t
                                    .proc
                                    .task
                                    .vm
                                    .lock()
                                    .write_user_bytes(siginfo_uptr, &sb);
                            }
                            t.ctx.rax = 0;
                        } else {
                            let mut vm = t.proc.task.vm.lock();
                            if status_uptr != 0 {
                                let _ = vm.write_user_bytes(status_uptr, &reaped.wstatus.to_le_bytes());
                            }
                            let _ = crate::macos_cli_clang_git::write_darwin_wait4_rusage_if_present(&mut vm, rusage_uptr, 1_000, 500);
                            t.ctx.rax = reaped.pid as u64;
                        }
                        t.ctx.rflags &= !1u64;
                        t.state = SchedProcState::Ready;
                        break;
                    }
                }
            }
            let _ = self.pump_all_workqueues();
        }
        for t in &mut self.tasks {
            if t.io_wait_deadline_ns.is_some()
                && matches!(t.state, SchedProcState::SleepingUntilNs(_))
            {
                t.state = SchedProcState::Ready;
            }
        }
        self.notify_idle_aps_if_ready();
    }

    pub(crate) fn terminate_current_entry(
        &mut self,
        raw_exit_or_neg_sig: i32,
        terminate_whole_proc: bool,
    ) -> SyscallAction {
        let cur = self.active_idx();
        self.record_task_exit_bookkeeping(cur, raw_exit_or_neg_sig, terminate_whole_proc);
        if ap_preempt::is_ap_preempt_session_active() {
            return self.switch_to_next_ready_or_park_cpu(cur);
        }
        if let Some(next_idx) = self.next_ready_or_wake_sleeper_after(cur) {
            self.set_active_idx(next_idx);
            self.tasks[next_idx].state = SchedProcState::Running;
            self.context_switches += 1;
            return SyscallAction::SwitchToRing3Context(self.tasks[next_idx].ctx);
        }
        SyscallAction::ExitRing3Session(raw_exit_or_neg_sig as i64)
    }
}

pub(crate) static GLOBAL_PREEMPT_SCHED: IrqSpinLock<Option<SchedulerInner>> =
    IrqSpinLock::new(None);

pub(crate) fn is_multi_task_preempt_active() -> bool {
    GLOBAL_PREEMPT_SCHED
        .lock()
        .as_ref()
        .map(|s| {
            s.tasks
                .iter()
                .filter(|t| !matches!(t.state, SchedProcState::Exited(_)))
                .count()
                > 1
        })
        .unwrap_or(false)
}

fn preempt_page_fault_bridge(fault_va: u64, error_code: u64, cr3_phys: u64) -> bool {
    let proc_opt = {
        let g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_ref() else {
            return false;
        };
        let cur = sched.active_idx();
        sched
            .tasks
            .get(cur)
            .filter(|t| t.ctx.cr3_phys == cr3_phys)
            .map(|t| Arc::clone(&t.proc))
            .or_else(|| {
                sched
                    .tasks
                    .iter()
                    .find(|t| t.ctx.cr3_phys == cr3_phys)
                    .map(|t| Arc::clone(&t.proc))
            })
    };
    let Some(proc) = proc_opt else {
        return false;
    };
    let resolved = proc.task.vm.lock().handle_page_fault(fault_va, error_code);
    resolved
}

fn preempt_timer_bridge(ctx: &SavedRing3Context) -> PreemptDecision {
    let mut g = GLOBAL_PREEMPT_SCHED.lock();
    let Some(sched) = g.as_mut() else {
        return PreemptDecision::ContinueCurrent;
    };
    sched.on_timer_tick(ctx)
}

mod syscall_bridge;
use syscall_bridge::preempt_syscall_bridge;

pub fn run_concurrent_preemptive_processes(
    router: Arc<XnuSyscallRouter>,
    ready_list: Vec<(Arc<BsdProcess>, ExecLaunchState)>,
    lapic_initial_count: u32,
) -> Result<(PreemptSchedulerReport, Vec<ScheduledProcess>), HalError> {
    run_preemptive_processes_inner(router, ready_list, lapic_initial_count, false)
}

pub fn run_interactive_preemptive_process(
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    launch: ExecLaunchState,
    lapic_initial_count: u32,
) -> Result<PreemptSchedulerReport, HalError> {
    let (rep, _) = run_preemptive_processes_inner(
        router,
        alloc::vec![(proc, launch)],
        lapic_initial_count,
        true,
    )?;
    Ok(rep)
}

fn run_preemptive_processes_inner(
    router: Arc<XnuSyscallRouter>,
    ready_list: Vec<(Arc<BsdProcess>, ExecLaunchState)>,
    lapic_initial_count: u32,
    prune_exited: bool,
) -> Result<(PreemptSchedulerReport, Vec<ScheduledProcess>), HalError> {
    if ready_list.is_empty() {
        return Err(HalError::InvalidArgument);
    }

    let mut tasks = Vec::with_capacity(ready_list.len());
    for (proc, launch) in ready_list.into_iter() {
        router.mig_server_ref().register_task(&proc.task);
        let cr3 = proc.cr3_phys();
        let tid = ((proc.pid as u64) << 16) | 1;
        let ctx = SavedRing3Context::new_entry(
            launch.entry_rip,
            launch.initial_user_rsp,
            launch.mh_execute_header_vaddr,
            cr3,
        );
        tasks.push(ScheduledProcess {
            proc,
            tid,
            is_main_thread: true,
            ctx,
            state: SchedProcState::Ready,
            preemptions_taken: 0,
            syscalls_made: 0,
            io_wait_deadline_ns: None,
            sleep_is_post_syscall: false,
        });
    }

    update_global_commpage_preempt_ticks(0);

    *GLOBAL_PREEMPT_SCHED.lock() = Some(SchedulerInner {
        router,
        tasks,
        current_idx: 0,
        context_switches: 0,
        timer_ticks: 0,
        stats: SyscallStats::default(),
        prune_exited,
        workq_pool: BTreeMap::new(),
        workq_pending_plain: BTreeMap::new(),
        smp_balancer: smp_preempt::SmpPreemptBalancer::new_detected(),
    });

    register_page_fault_handler(Some(preempt_page_fault_bridge));
    register_user_exception_handler(Some(preempt_user_exception_bridge));
    register_syscall_handler(preempt_syscall_bridge);
    register_preempt_timer_handler(Some(preempt_timer_bridge));

    let run_res = ap_preempt::bsp_preempt_supervisor_loop(lapic_initial_count);

    rxnu_hal::apic::stop_lapic_timer();
    register_preempt_timer_handler(None);
    register_user_exception_handler(None);
    register_page_fault_handler(None);

    let finished = GLOBAL_PREEMPT_SCHED
        .lock()
        .take()
        .ok_or(HalError::NotInitialized)?;
    let _ = run_res?;

    let main_procs = finished.tasks.iter().filter(|t| t.is_main_thread).count();
    let report = PreemptSchedulerReport {
        total_processes: main_procs,
        context_switches: finished.context_switches,
        timer_ticks: finished.timer_ticks,
        total_syscalls: finished.stats.mach_traps
            + finished.stats.bsd_syscalls
            + finished.stats.mdep_traps,
        online_cpus: finished.smp_balancer.online_cpus(),
        smp_work_steals: finished.smp_balancer.work_steals(),
    };
    Ok((report, finished.tasks))
}

mod smp_work;
pub use smp_work::*;
pub mod smp_ring3;
pub use smp_ring3::*;
