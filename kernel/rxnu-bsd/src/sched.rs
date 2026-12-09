//! `rxnu-bsd::sched` — 100% `#![forbid(unsafe_code)]` Hardware-Preemptive Multi-Process & Multi-Thread Scheduler
//! supporting `#PF` Demand Paging / Copy-on-Write resolution, stackless blocking stream/pipe/socket I/O restart
//! (`read`/`select`/`poll`/`recvfrom`/`recvmsg`/`accept`), `wait4`/`wait4_nocancel`, `bsdthread_create` (`#360`),
//! `bsdthread_terminate` (`#361`), `thread_selfid` (`#372`), and `__ulock_wait*`/`__ulock_wake` (`#515`/`#516`/`#544`)!

use crate::commpage::update_global_commpage_preempt_ticks;
use crate::errno::Errno;
use crate::proc::{BsdProcess, ExecLaunchState};
use crate::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_ACCEPT, SYS_ACCEPT_NOCANCEL, SYS_EXECVE, SYS_EXIT,
    SYS_FORK, SYS_NANOSLEEP, SYS_POLL, SYS_POLL_NOCANCEL, SYS_PSELECT, SYS_PSELECT_NOCANCEL,
    SYS_READ, SYS_READV, SYS_READV_NOCANCEL, SYS_READ_NOCANCEL, SYS_RECVFROM,
    SYS_RECVFROM_NOCANCEL, SYS_RECVMSG, SYS_RECVMSG_NOCANCEL, SYS_SELECT, SYS_SELECT_NOCANCEL,
    SYS_SEMWAIT_SIGNAL, SYS_SEMWAIT_SIGNAL_NOCANCEL, SYS_ULOCK_WAIT2_BSD, SYS_WAIT4,
    SYS_WAIT4_NOCANCEL,
};
use crate::vfs::pump_hw_network_io;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::arch::{
    current_syscall_user_gs_base, decode_xnu_syscall, register_page_fault_handler,
    register_preempt_timer_handler, register_syscall_handler, run_mapped_ring3_process_with_cr3,
    PreemptDecision, SavedRing3Context, SyscallAction, SyscallFrame, XnuSyscall,
};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_hal::HalError;

pub const SYS_BSDTHREAD_CREATE: u32 = 360;
pub const SYS_BSDTHREAD_TERMINATE: u32 = 361;
pub const SYS_THREAD_SELFID: u32 = 372;
pub const SYS_ULOCK_WAIT: u32 = 515;
pub const SYS_ULOCK_WAKE: u32 = 516;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedProcState {
    Ready,
    Running,
    BlockedUlock(u64),
    BlockedWait4 { target_pid: i32, status_uptr: u64 },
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
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PreemptSchedulerReport {
    pub total_processes: usize,
    pub context_switches: u64,
    pub timer_ticks: u64,
    pub total_syscalls: u64,
}

struct SchedulerInner {
    router: Arc<XnuSyscallRouter>,
    tasks: Vec<ScheduledProcess>,
    current_idx: usize,
    context_switches: u64,
    timer_ticks: u64,
    stats: SyscallStats,
    prune_exited: bool,
}

impl SchedulerInner {
    /// Drops already-exited tasks whose `CR3` is not currently active on this CPU.
    fn prune_inactive_exited_tasks(&mut self) {
        if !self.prune_exited || self.tasks.len() <= 1 {
            return;
        }
        let cur_idx = self.current_idx;
        let cur_cr3 = self.tasks[cur_idx].ctx.cr3_phys;
        let mut new_cur = cur_idx;
        let mut idx = 0usize;
        while idx < self.tasks.len() {
            let can_drop = idx != new_cur
                && matches!(self.tasks[idx].state, SchedProcState::Exited(_))
                && self.tasks[idx].ctx.cr3_phys != cur_cr3;
            if can_drop {
                self.tasks.remove(idx);
                if idx < new_cur {
                    new_cur -= 1;
                }
            } else {
                idx += 1;
            }
        }
        self.current_idx = new_cur;
    }

    fn next_ready_after(&self, from: usize) -> Option<usize> {
        let n = self.tasks.len();
        if n == 0 {
            return None;
        }
        for step in 1..=n {
            let cand = (from + step) % n;
            if self.tasks[cand].state == SchedProcState::Ready {
                return Some(cand);
            }
        }
        None
    }

    fn wake_expired_sleepers(&mut self, now_ns: u64) {
        for t in &mut self.tasks {
            if let SchedProcState::SleepingUntilNs(deadline) = t.state {
                if now_ns >= deadline {
                    t.state = SchedProcState::Ready;
                }
            }
        }
    }

    fn next_ready_or_wake_sleeper_after(&mut self, from: usize) -> Option<usize> {
        pump_hw_network_io();
        self.wake_expired_sleepers(monotonic_ns());
        if let Some(idx) = self.next_ready_after(from) {
            return Some(idx);
        }
        let earliest = self
            .tasks
            .iter()
            .enumerate()
            .filter_map(|(i, t)| match t.state {
                SchedProcState::SleepingUntilNs(d) if i != from => Some((i, d)),
                _ => None,
            })
            .min_by_key(|&(_, d)| d);
        if let Some((sleep_idx, deadline)) = earliest {
            while monotonic_ns() < deadline {
                pump_hw_network_io();
                core::hint::spin_loop();
            }
            self.wake_expired_sleepers(monotonic_ns());
            self.tasks[sleep_idx].state = SchedProcState::Ready;
            return Some(sleep_idx);
        }
        None
    }

    pub fn on_timer_tick(&mut self, interrupted_ctx: &SavedRing3Context) -> PreemptDecision {
        self.timer_ticks += 1;
        update_global_commpage_preempt_ticks(self.timer_ticks);
        pump_hw_network_io();

        if self.tasks.is_empty() {
            return PreemptDecision::FinishSchedulerLoop(0);
        }
        self.prune_inactive_exited_tasks();
        self.wake_expired_sleepers(monotonic_ns());

        let cur = self.current_idx;
        if self.tasks[cur].state == SchedProcState::Running {
            self.tasks[cur].ctx = *interrupted_ctx;
            self.tasks[cur].preemptions_taken += 1;
            self.tasks[cur].state = SchedProcState::Ready;
        }

        if let Some(next_idx) = self.next_ready_after(cur) {
            self.tasks[next_idx].state = SchedProcState::Running;
            if next_idx != cur {
                self.context_switches += 1;
                return PreemptDecision::SwitchTo(self.tasks[next_idx].ctx);
            } else {
                return PreemptDecision::ContinueCurrent;
            }
        }

        // If all non-exited tasks are sleeping, wake the earliest sleeper so we never exit early!
        if let Some((sleep_idx, _)) = self
            .tasks
            .iter()
            .enumerate()
            .filter_map(|(i, t)| match t.state {
                SchedProcState::SleepingUntilNs(d) => Some((i, d)),
                _ => None,
            })
            .min_by_key(|&(_, d)| d)
        {
            self.tasks[sleep_idx].state = SchedProcState::Running;
            self.current_idx = sleep_idx;
            self.context_switches += 1;
            return PreemptDecision::SwitchTo(self.tasks[sleep_idx].ctx);
        }

        PreemptDecision::FinishSchedulerLoop(0)
    }

    fn terminate_current_entry(
        &mut self,
        exit_code: i32,
        terminate_whole_proc: bool,
    ) -> SyscallAction {
        let cur = self.current_idx;
        let pid = self.tasks[cur].proc.pid;
        self.tasks[cur].state = SchedProcState::Exited(exit_code);
        self.tasks[cur].io_wait_deadline_ns = None;
        if terminate_whole_proc {
            self.tasks[cur].proc.fds.lock().close_all();
            for t in &mut self.tasks {
                if t.proc.pid == pid && !matches!(t.state, SchedProcState::Exited(_)) {
                    t.state = SchedProcState::Exited(exit_code);
                }
            }
            let enc_status = (exit_code & 0xFF) << 8;
            let mut woke_waiter = false;
            for t in &mut self.tasks {
                if let SchedProcState::BlockedWait4 {
                    target_pid,
                    status_uptr,
                } = t.state
                {
                    if target_pid <= 0 || (target_pid as u32) == pid {
                        if status_uptr != 0 {
                            let _ = t
                                .proc
                                .task
                                .vm
                                .lock()
                                .write_user_bytes(status_uptr, &enc_status.to_le_bytes());
                        }
                        t.ctx.rax = pid as u64;
                        t.ctx.rflags &= !1u64;
                        t.state = SchedProcState::Ready;
                        woke_waiter = true;
                        break;
                    }
                }
            }
            if !woke_waiter {
                self.tasks[cur].proc.vfs.record_child_exit(pid, enc_status);
            }
        }

        if let Some(next_idx) = self.next_ready_or_wake_sleeper_after(cur) {
            self.current_idx = next_idx;
            self.tasks[next_idx].state = SchedProcState::Running;
            self.context_switches += 1;
            return SyscallAction::SwitchToRing3Context(self.tasks[next_idx].ctx);
        }
        SyscallAction::ExitRing3Session(exit_code as i64)
    }
}

static GLOBAL_PREEMPT_SCHED: IrqSpinLock<Option<SchedulerInner>> = IrqSpinLock::new(None);

fn preempt_page_fault_bridge(fault_va: u64, error_code: u64, cr3_phys: u64) -> bool {
    let proc_opt = {
        let g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_ref() else {
            return false;
        };
        sched
            .tasks
            .iter()
            .find(|t| t.ctx.cr3_phys == cr3_phys)
            .map(|t| Arc::clone(&t.proc))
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
    let dec = sched.on_timer_tick(ctx);
    if let PreemptDecision::SwitchTo(ref next_ctx) = dec {
        if let Some(pos) = sched.tasks.iter().position(|t| {
            t.state == SchedProcState::Running
                && t.ctx.cr3_phys == next_ctx.cr3_phys
                && t.ctx.rsp == next_ctx.rsp
        }) {
            sched.current_idx = pos;
        }
    }
    dec
}

fn resolve_ulock_key(proc: &BsdProcess, uaddr: u64) -> u64 {
    let vm = proc.task.vm.lock();
    vm.translate_vaddr(uaddr).unwrap_or(uaddr)
}

fn build_syscall_restart_context(frame: &SyscallFrame, cr3_phys: u64, gs_base: u64) -> SavedRing3Context {
    let mut saved = frame.to_saved_ring3_context(frame.raw_rax, cr3_phys, gs_base);
    saved.rcx = frame.arg3_r10;
    saved.rip = frame.user_rip.saturating_sub(2); // Rewind 2-byte `0f 05` `syscall` instruction!
    saved.rflags |= 0x200;
    saved
}

fn suspend_or_short_spin_restart(
    frame: &SyscallFrame,
    proc: &BsdProcess,
    slice_ns: u64,
) -> SyscallAction {
    let gs_now = current_syscall_user_gs_base();
    let restart_ctx = build_syscall_restart_context(frame, proc.cr3_phys(), gs_now);
    let wake_at = monotonic_ns().saturating_add(slice_ns);
    {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        if let Some(sched) = g.as_mut() {
            let cur = sched.current_idx;
            if let Some(next_idx) = sched.next_ready_or_wake_sleeper_after(cur) {
                sched.tasks[cur].ctx = restart_ctx;
                sched.tasks[cur].state = SchedProcState::SleepingUntilNs(wake_at);
                sched.current_idx = next_idx;
                sched.tasks[next_idx].state = SchedProcState::Running;
                sched.context_switches += 1;
                return SyscallAction::SwitchToRing3Context(sched.tasks[next_idx].ctx);
            }
            sched.tasks[cur].ctx = restart_ctx;
        }
    }
    while monotonic_ns() < wake_at {
        pump_hw_network_io();
        core::hint::spin_loop();
    }
    SyscallAction::SwitchToRing3Context(restart_ctx)
}

fn preempt_syscall_bridge(frame: &SyscallFrame) -> SyscallAction {
    let decoded = decode_xnu_syscall(frame.raw_rax);


    match decoded {
        XnuSyscall::UnixBsd(SYS_EXIT) => {
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ExitRing3Session(0);
            };
            sched.stats.bsd_syscalls += 1;
            let cur = sched.current_idx;
            sched.tasks[cur].syscalls_made += 1;
            return sched.terminate_current_entry(frame.arg0_rdi as i32, true);
        }
        XnuSyscall::UnixBsd(SYS_BSDTHREAD_TERMINATE) => {
            let proc = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                let Some(sched) = g.as_mut() else {
                    return SyscallAction::ExitRing3Session(0);
                };
                sched.stats.bsd_syscalls += 1;
                let cur = sched.current_idx;
                sched.tasks[cur].syscalls_made += 1;
                Arc::clone(&sched.tasks[cur].proc)
            };
            if proc.task.is_single_user_null_bootstrap() {
                let freeaddr = frame.arg0_rdi;
                let freesize = frame.arg1_rsi as usize;
                let kport = frame.arg2_rdx as u32;
                if freeaddr != 0 && freesize > 0 {
                    let _ = proc.task.vm.lock().unmap_range(freeaddr & !0xFFFu64, freesize);
                }
                if kport != 0 {
                    let _ = proc.task.ipc.lock().deallocate_port(rxnu_mach::PortName(kport));
                }
            }
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ExitRing3Session(0);
            };
            return sched.terminate_current_entry(0, false);
        }
        XnuSyscall::UnixBsd(SYS_THREAD_SELFID) => {
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ReturnBsdError(Errno::Esrch.code());
            };
            sched.stats.bsd_syscalls += 1;
            let cur = sched.current_idx;
            sched.tasks[cur].syscalls_made += 1;
            return SyscallAction::ReturnToUser(sched.tasks[cur].tid as i64);
        }
        XnuSyscall::UnixBsd(SYS_FORK) => {
            let proc = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                let Some(sched) = g.as_mut() else {
                    return SyscallAction::ReturnBsdError(Errno::Esrch.code());
                };
                sched.stats.bsd_syscalls += 1;
                sched.stats.spawned_children += 1;
                let cur = sched.current_idx;
                sched.tasks[cur].syscalls_made += 1;
                Arc::clone(&sched.tasks[cur].proc)
            };
            let child_pid = proc.vfs.alloc_child_pid();
            let child = match proc.fork_cow_child(child_pid) {
                Ok(c) => c,
                Err(e) => return SyscallAction::ReturnBsdError(e.code()),
            };
            let gs_now = current_syscall_user_gs_base();
            let mut child_ctx =
                frame.to_saved_ring3_context(proc.pid as u64, child.cr3_phys(), gs_now);
            child_ctx.rdx = 1;
            child_ctx.rflags |= 0x200; // Keep LAPIC timer preemption enabled in forked child!
            let child_tid = ((child_pid as u64) << 16) | 1;
            {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                if let Some(sched) = g.as_mut() {
                    sched.tasks.push(ScheduledProcess {
                        proc: child,
                        tid: child_tid,
                        is_main_thread: true,
                        ctx: child_ctx,
                        state: SchedProcState::Ready,
                        preemptions_taken: 0,
                        syscalls_made: 0,
                        io_wait_deadline_ns: None,
                    });
                }
            }
            return SyscallAction::ReturnDualToUser(child_pid as i64, 0);
        }
        XnuSyscall::UnixBsd(SYS_WAIT4 | SYS_WAIT4_NOCANCEL) => {
            let req_pid = frame.arg0_rdi as i32;
            let status_uptr = frame.arg1_rsi;
            let options = frame.arg2_rdx as i32;
            let proc = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                let Some(sched) = g.as_mut() else {
                    return SyscallAction::ReturnBsdError(Errno::Esrch.code());
                };
                sched.stats.bsd_syscalls += 1;
                let cur = sched.current_idx;
                sched.tasks[cur].syscalls_made += 1;
                Arc::clone(&sched.tasks[cur].proc)
            };
            if let Some((reaped_pid, wait_st)) = proc.vfs.reap_child_exit(req_pid) {
                if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                    sched.prune_inactive_exited_tasks();
                }
                if status_uptr != 0 {
                    if proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(status_uptr, &wait_st.to_le_bytes())
                        .is_err()
                    {
                        return SyscallAction::ReturnBsdError(Errno::Efault.code());
                    }
                }
                return SyscallAction::ReturnToUser(reaped_pid as i64);
            }
            let has_matching_live = {
                let g = GLOBAL_PREEMPT_SCHED.lock();
                g.as_ref()
                    .map(|sched| {
                        let cur = sched.current_idx;
                        sched.tasks.iter().enumerate().any(|(i, t)| {
                            i != cur
                                && !matches!(t.state, SchedProcState::Exited(_))
                                && (req_pid <= 0 || t.proc.pid == (req_pid as u32))
                        })
                    })
                    .unwrap_or(false)
            };
            if !has_matching_live {
                return SyscallAction::ReturnBsdError(Errno::Echild.code());
            }
            if (options & 1) != 0 {
                return SyscallAction::ReturnToUser(0); // WNOHANG
            }
            let gs_now = current_syscall_user_gs_base();
            let saved = frame.to_saved_ring3_context(0, proc.cr3_phys(), gs_now);
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            if let Some(sched) = g.as_mut() {
                let cur = sched.current_idx;
                if let Some(next_idx) = sched.next_ready_or_wake_sleeper_after(cur) {
                    sched.tasks[cur].ctx = saved;
                    sched.tasks[cur].state = SchedProcState::BlockedWait4 {
                        target_pid: req_pid,
                        status_uptr,
                    };
                    sched.current_idx = next_idx;
                    sched.tasks[next_idx].state = SchedProcState::Running;
                    sched.context_switches += 1;
                    return SyscallAction::SwitchToRing3Context(sched.tasks[next_idx].ctx);
                }
            }
            return SyscallAction::ReturnBsdError(Errno::Echild.code());
        }
        XnuSyscall::UnixBsd(SYS_NANOSLEEP | SYS_SEMWAIT_SIGNAL | SYS_SEMWAIT_SIGNAL_NOCANCEL) => {
            let proc = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                let Some(sched) = g.as_mut() else {
                    return SyscallAction::ReturnToUser(0);
                };
                sched.stats.bsd_syscalls += 1;
                let cur = sched.current_idx;
                sched.tasks[cur].syscalls_made += 1;
                Arc::clone(&sched.tasks[cur].proc)
            };
            if matches!(decoded, XnuSyscall::UnixBsd(SYS_NANOSLEEP))
                && proc.task.is_single_user_null_bootstrap()
            {
                return SyscallAction::ReturnToUser(0); // Native Darwin `#240` is `listxattr` -> 0
            }
            let wait_ns = if matches!(decoded, XnuSyscall::UnixBsd(SYS_NANOSLEEP)) {
                let Ok(raw) = proc.task.vm.lock().read_user_bytes(frame.arg0_rdi, 16) else {
                    return SyscallAction::ReturnBsdError(Errno::Efault.code());
                };
                let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap()).max(0) as u64;
                let nsec = i64::from_le_bytes(raw[8..16].try_into().unwrap()).max(0) as u64;
                sec.saturating_mul(1_000_000_000)
                    .saturating_add(nsec)
                    .min(20_000_000)
            } else {
                let sec = (frame.arg4_r8 as i64).max(0) as u64;
                let nsec = (frame.arg5_r9 as i64).max(0) as u64;
                sec.saturating_mul(1_000_000_000)
                    .saturating_add(nsec)
                    .min(20_000_000)
            };
            let deadline = monotonic_ns().saturating_add(wait_ns);
            let gs_now = current_syscall_user_gs_base();
            let saved = frame.to_saved_ring3_context(0, proc.cr3_phys(), gs_now);
            {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                if let Some(sched) = g.as_mut() {
                    let cur = sched.current_idx;
                    if let Some(next_idx) = sched.next_ready_or_wake_sleeper_after(cur) {
                        sched.tasks[cur].ctx = saved;
                        sched.tasks[cur].state = SchedProcState::SleepingUntilNs(deadline);
                        sched.current_idx = next_idx;
                        sched.tasks[next_idx].state = SchedProcState::Running;
                        sched.context_switches += 1;
                        return SyscallAction::SwitchToRing3Context(sched.tasks[next_idx].ctx);
                    }
                }
            }
            while monotonic_ns() < deadline {
                pump_hw_network_io();
                core::hint::spin_loop();
            }
            return SyscallAction::ReturnToUser(0);
        }
        XnuSyscall::UnixBsd(
            num @ (SYS_SELECT
            | SYS_SELECT_NOCANCEL
            | SYS_PSELECT
            | SYS_PSELECT_NOCANCEL
            | SYS_POLL
            | SYS_POLL_NOCANCEL),
        ) => {
            let (router, proc, existing_dl) = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                let Some(sched) = g.as_mut() else {
                    return SyscallAction::ReturnBsdError(Errno::Esrch.code());
                };
                let cur = sched.current_idx;
                if sched.tasks[cur].io_wait_deadline_ns.is_none() {
                    sched.stats.bsd_syscalls += 1;
                    sched.tasks[cur].syscalls_made += 1;
                }
                (
                    Arc::clone(&sched.router),
                    Arc::clone(&sched.tasks[cur].proc),
                    sched.tasks[cur].io_wait_deadline_ns,
                )
            };
            let is_poll = num == SYS_POLL || num == SYS_POLL_NOCANCEL;
            let is_pselect = num == SYS_PSELECT || num == SYS_PSELECT_NOCANCEL;
            let now = monotonic_ns();
            let res = if is_poll {
                router.evaluate_poll(&proc, frame)
            } else {
                router.evaluate_select(&proc, frame, is_pselect, false)
            };
            match res {
                Ok((ready, wait_ns)) => {
                    let eff_dl = existing_dl.unwrap_or_else(|| now.saturating_add(wait_ns));
                    if ready > 0 || wait_ns == 0 || now >= eff_dl {
                        if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                            let cur = sched.current_idx;
                            sched.tasks[cur].io_wait_deadline_ns = None;
                        }
                        if ready == 0 && !is_poll {
                            let _ = router.evaluate_select(&proc, frame, is_pselect, true);
                        }
                        return SyscallAction::ReturnToUser(ready);
                    }
                    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                        let cur = sched.current_idx;
                        sched.tasks[cur].io_wait_deadline_ns = Some(eff_dl);
                    }
                    let slice = (eff_dl - now).min(1_000_000);
                    return suspend_or_short_spin_restart(frame, &proc, slice);
                }
                Err(e) => {
                    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                        let cur = sched.current_idx;
                        sched.tasks[cur].io_wait_deadline_ns = None;
                    }
                    return SyscallAction::ReturnBsdError(e.code());
                }
            }
        }
        XnuSyscall::UnixBsd(SYS_BSDTHREAD_CREATE) => {
            let proc = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                let Some(sched) = g.as_mut() else {
                    return SyscallAction::ReturnBsdError(Errno::Esrch.code());
                };
                sched.stats.bsd_syscalls += 1;
                let cur = sched.current_idx;
                sched.tasks[cur].syscalls_made += 1;
                Arc::clone(&sched.tasks[cur].proc)
            };
            let cr3 = proc.cr3_phys();
            let tid = proc.alloc_tid();
            let func_rip = frame.arg0_rdi;
            let func_arg = frame.arg1_rsi;
            let stack_top = frame.arg2_rdx & !0xFu64;
            let pthread_or_tls = frame.arg3_r10;

            let (th_ctx, ret_val) = if proc.task.is_single_user_null_bootstrap() {
                let reg = *proc.pthread_reg.lock();
                if reg.threadstart == 0 || pthread_or_tls == 0 {
                    return SyscallAction::ReturnBsdError(Errno::Einval.code());
                }
                let kport = match proc.task.ipc.lock().insert_send_right(
                    rxnu_mach::IpcPort::new_kobject(rxnu_mach::KernelObject::Thread {
                        tid,
                        pid: proc.pid,
                    }),
                ) {
                    Ok(p) => p.raw(),
                    Err(_) => return SyscallAction::ReturnBsdError(Errno::Enomem.code()),
                };
                // Store `kport` into `pthread->kernel_thread` (`tsd_offset 0xe0 + 0x18 = 0xf8`)!
                if proc
                    .task
                    .vm
                    .lock()
                    .write_user_bytes(pthread_or_tls + 0xf8, &kport.to_le_bytes())
                    .is_err()
                {
                    return SyscallAction::ReturnBsdError(Errno::Efault.code());
                }
                let mut ctx =
                    SavedRing3Context::new_entry(reg.threadstart, stack_top, pthread_or_tls, cr3);
                ctx.rsi = kport as u64;
                ctx.rdx = func_rip;
                ctx.rcx = func_arg;
                ctx.r8 = 0;
                ctx.r9 = 0x1000_0000; // PTHREAD_START_CUSTOM_XNU (bit 28 = 1, bit 29 = 0)
                ctx.user_gs_base = pthread_or_tls + 0xe0;
                (ctx, pthread_or_tls as i64)
            } else {
                let mut ctx = SavedRing3Context::new_entry(func_rip, stack_top, func_arg, cr3);
                ctx.user_gs_base = pthread_or_tls;
                (ctx, tid as i64)
            };

            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ReturnBsdError(Errno::Esrch.code());
            };
            sched.tasks.push(ScheduledProcess {
                proc,
                tid,
                is_main_thread: false,
                ctx: th_ctx,
                state: SchedProcState::Ready,
                preemptions_taken: 0,
                syscalls_made: 0,
                io_wait_deadline_ns: None,
            });
            return SyscallAction::ReturnToUser(ret_val);
        }
        XnuSyscall::UnixBsd(SYS_ULOCK_WAIT | SYS_ULOCK_WAIT2_BSD) => {
            let proc = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                let Some(sched) = g.as_mut() else {
                    return SyscallAction::ReturnBsdError(Errno::Esrch.code());
                };
                sched.stats.bsd_syscalls += 1;
                let cur = sched.current_idx;
                sched.tasks[cur].syscalls_made += 1;
                Arc::clone(&sched.tasks[cur].proc)
            };
            let uaddr = frame.arg1_rsi;
            let expected = frame.arg2_rdx as u32;
            let cur_word = match proc.task.vm.lock().read_user_bytes(uaddr, 4) {
                Ok(b) => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                Err(_) => return SyscallAction::ReturnBsdError(Errno::Efault.code()),
            };
            if cur_word != expected {
                return SyscallAction::ReturnToUser(0);
            }
            let key = resolve_ulock_key(&proc, uaddr);
            let gs_now = current_syscall_user_gs_base();
            let cr3 = proc.cr3_phys();
            let saved = frame.to_saved_ring3_context(0, cr3, gs_now);

            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ReturnToUser(0);
            };
            let cur = sched.current_idx;
            if let Some(next_idx) = sched.next_ready_after(cur) {
                sched.tasks[cur].ctx = saved;
                sched.tasks[cur].state = SchedProcState::BlockedUlock(key);
                sched.current_idx = next_idx;
                sched.tasks[next_idx].state = SchedProcState::Running;
                sched.context_switches += 1;
                return SyscallAction::SwitchToRing3Context(sched.tasks[next_idx].ctx);
            }
            return SyscallAction::ReturnToUser(0);
        }
        XnuSyscall::UnixBsd(SYS_ULOCK_WAKE) => {
            let proc = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                let Some(sched) = g.as_mut() else {
                    return SyscallAction::ReturnBsdError(Errno::Esrch.code());
                };
                sched.stats.bsd_syscalls += 1;
                let cur = sched.current_idx;
                sched.tasks[cur].syscalls_made += 1;
                Arc::clone(&sched.tasks[cur].proc)
            };
            let uaddr = frame.arg1_rsi;
            let wake_all = (frame.arg0_rdi & 0x100) != 0;
            let key = resolve_ulock_key(&proc, uaddr);
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            if let Some(sched) = g.as_mut() {
                for t in &mut sched.tasks {
                    if t.state == SchedProcState::BlockedUlock(key) {
                        t.state = SchedProcState::Ready;
                        if !wake_all {
                            break;
                        }
                    }
                }
            }
            return SyscallAction::ReturnToUser(0);
        }
        _ => {}
    }

    let (router, proc, existing_dl) = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return SyscallAction::ReturnBsdError(Errno::Esrch.code());
        };
        let cur = sched.current_idx;
        sched.tasks[cur].syscalls_made += 1;
        (
            Arc::clone(&sched.router),
            Arc::clone(&sched.tasks[cur].proc),
            sched.tasks[cur].io_wait_deadline_ns,
        )
    };

    let mut local = SyscallStats::default();
    let mut act = router.dispatch(&proc, frame, &mut local);

    // Stackless blocking stream/pipe/socket I/O restart when `EAGAIN` is returned on a blocking descriptor!
    if matches!(
        decoded,
        XnuSyscall::UnixBsd(
            SYS_READ
                | SYS_READ_NOCANCEL
                | SYS_READV
                | SYS_READV_NOCANCEL
                | SYS_RECVFROM
                | SYS_RECVFROM_NOCANCEL
                | SYS_RECVMSG
                | SYS_RECVMSG_NOCANCEL
                | SYS_ACCEPT
                | SYS_ACCEPT_NOCANCEL
                | crate::syscall::SYS_WRITE
                | crate::syscall::SYS_WRITE_NOCANCEL
                | crate::syscall::SYS_WRITEV
                | crate::syscall::SYS_WRITEV_NOCANCEL
                | crate::syscall::SYS_SENDTO
                | crate::syscall::SYS_SENDTO_NOCANCEL
                | crate::syscall::SYS_SENDMSG
                | crate::syscall::SYS_SENDMSG_NOCANCEL
        )
    ) && matches!(act, SyscallAction::ReturnBsdError(code) if code == Errno::Eagain.code())
        && proc.fds.lock().is_blocking_stream_fd(frame.arg0_rdi as i32)
    {
        let now = monotonic_ns();
        let eff_dl = existing_dl.unwrap_or_else(|| now.saturating_add(4_000_000_000));
        if now < eff_dl {
            if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                sched.stats.bsd_syscalls += local.bsd_syscalls;
                let cur = sched.current_idx;
                sched.tasks[cur].io_wait_deadline_ns = Some(eff_dl);
            }
            return suspend_or_short_spin_restart(frame, &proc, 1_000_000);
        }
    }

    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
        sched.stats.mach_traps += local.mach_traps;
        sched.stats.bsd_syscalls += local.bsd_syscalls;
        sched.stats.mdep_traps += local.mdep_traps;
        sched.stats.spawned_children += local.spawned_children;
        let cur = sched.current_idx;
        sched.tasks[cur].io_wait_deadline_ns = None;
        if let SyscallAction::ExitRing3Session(code) = act {
            return sched.terminate_current_entry(code as i32, true);
        }
        if let SyscallAction::SwitchToRing3Context(ref mut new_ctx) = act {
            if matches!(decoded, XnuSyscall::UnixBsd(SYS_EXECVE)) {
                new_ctx.rflags |= 0x200; // Keep LAPIC preemptive interrupts enabled after execve!
                sched.tasks[cur].ctx = *new_ctx;
            }
        }
    }
    act
}

/// Runs concurrent isolated-`CR3` `BsdProcess` tasks (and dynamically spawned `bsdthread`s!)
/// with live `#PF` Demand Paging / CoW resolution and `LAPIC` periodic timer preemption!
pub fn run_concurrent_preemptive_processes(
    router: Arc<XnuSyscallRouter>,
    ready_list: Vec<(Arc<BsdProcess>, ExecLaunchState)>,
    lapic_initial_count: u32,
) -> Result<(PreemptSchedulerReport, Vec<ScheduledProcess>), HalError> {
    run_preemptive_processes_inner(router, ready_list, lapic_initial_count, false)
}

/// Runs an interactive isolated-`CR3` session (e.g. `/bin/bash -i` or `/bin/rxsh -i`), automatically pruning exited
/// child tasks after `CR3` switches so memory frames and `ps` stay clean over long sessions.
pub fn run_interactive_preemptive_process(
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    launch: ExecLaunchState,
    lapic_initial_count: u32,
) -> Result<PreemptSchedulerReport, HalError> {
    let (rep, _) =
        run_preemptive_processes_inner(router, alloc::vec![(proc, launch)], lapic_initial_count, true)?;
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
    for (idx, (proc, launch)) in ready_list.into_iter().enumerate() {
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
            state: if idx == 0 {
                SchedProcState::Running
            } else {
                SchedProcState::Ready
            },
            preemptions_taken: 0,
            syscalls_made: 0,
            io_wait_deadline_ns: None,
        });
    }

    let first_ctx = tasks[0].ctx;
    update_global_commpage_preempt_ticks(0);

    *GLOBAL_PREEMPT_SCHED.lock() = Some(SchedulerInner {
        router,
        tasks,
        current_idx: 0,
        context_switches: 0,
        timer_ticks: 0,
        stats: SyscallStats::default(),
        prune_exited,
    });

    register_page_fault_handler(Some(preempt_page_fault_bridge));
    register_syscall_handler(preempt_syscall_bridge);
    register_preempt_timer_handler(Some(preempt_timer_bridge));
    rxnu_hal::apic::start_lapic_periodic_timer(lapic_initial_count);

    let run_res = run_mapped_ring3_process_with_cr3(
        first_ctx.rip,
        first_ctx.rsp,
        first_ctx.rdi,
        first_ctx.cr3_phys,
        true,
    );

    rxnu_hal::apic::stop_lapic_timer();
    register_preempt_timer_handler(None);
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
    };
    Ok((report, finished.tasks))
}

#[derive(Debug, Clone, Copy)]
pub struct SmpComputeJob {
    pub job_id: u32,
    pub seed: u64,
    pub rounds: u32,
}

impl SmpComputeJob {
    pub fn execute(&self, cpu_apic_id: u8) -> u64 {
        let mut x = self.seed ^ ((self.job_id as u64) << 32);
        for r in 0..self.rounds {
            x = x
                .wrapping_mul(0x5851_F42D_4C95_7F2D)
                .wrapping_add(0x1405_7B7E_F767_814F ^ (r as u64));
            x ^= x >> 33;
        }
        let _ = cpu_apic_id;
        x
    }
}

/// Symmetric Multi-Core Per-CPU RunQueue + Chase-Lev-style Back-Stealing Engine (`Stage M11`).
pub struct SmpWorkStealingEngine {
    queues: [IrqSpinLock<VecDeque<SmpComputeJob>>; 4],
    num_cpus: usize,
    pub per_cpu_completed: [AtomicU64; 4],
    pub steals_performed: AtomicU64,
    pub combined_digest: AtomicU64,
}

impl SmpWorkStealingEngine {
    pub const fn new(num_cpus: usize) -> Self {
        Self {
            queues: [
                IrqSpinLock::new(VecDeque::new()),
                IrqSpinLock::new(VecDeque::new()),
                IrqSpinLock::new(VecDeque::new()),
                IrqSpinLock::new(VecDeque::new()),
            ],
            num_cpus,
            per_cpu_completed: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            steals_performed: AtomicU64::new(0),
            combined_digest: AtomicU64::new(0),
        }
    }

    pub fn enqueue_on_cpu(&self, cpu_slot: usize, job: SmpComputeJob) {
        self.queues[cpu_slot % self.num_cpus].lock().push_back(job);
    }

    /// Pops from local front first; if empty, steals from the back of the busiest peer CPU queue!
    pub fn pop_local_or_steal(&self, cpu_slot: usize) -> Option<(SmpComputeJob, bool)> {
        let me = cpu_slot % self.num_cpus;
        if let Some(job) = self.queues[me].lock().pop_front() {
            return Some((job, false));
        }

        let mut best_peer = None;
        let mut best_len = 0usize;
        for peer in 0..self.num_cpus {
            if peer == me {
                continue;
            }
            let len = self.queues[peer].lock().len();
            if len > best_len {
                best_len = len;
                best_peer = Some(peer);
            }
        }
        let peer_idx = best_peer?;
        let stolen = self.queues[peer_idx].lock().pop_back()?;
        self.steals_performed.fetch_add(1, Ordering::AcqRel);
        Some((stolen, true))
    }

    pub fn drain_worker_loop(&self, cpu_slot: usize, apic_id: u8) -> u64 {
        let mut ran = 0u64;
        while let Some((job, _stole)) = self.pop_local_or_steal(cpu_slot) {
            let digest = job.execute(apic_id);
            self.combined_digest.fetch_xor(digest, Ordering::AcqRel);
            self.per_cpu_completed[cpu_slot % self.num_cpus].fetch_add(1, Ordering::AcqRel);
            ran += 1;
        }
        ran
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vfs::RamFs;
    use rio_kit::IoRegistry;
    use rxnu_hal::executor::KernelExecutor;
    use rxnu_mig_iokit::IokitMigServer;

    #[test]
    fn test_round_robin_preempt_state_machine() {
        let vfs = RamFs::new(false);
        let p1 = BsdProcess::spawn_new(201, 501, Arc::clone(&vfs), false);
        let p2 = BsdProcess::spawn_new(202, 501, Arc::clone(&vfs), false);

        let reg = IoRegistry::new();
        let exec = Arc::new(KernelExecutor::new());
        let mig = IokitMigServer::new(reg, exec);
        let router = XnuSyscallRouter::new(mig);

        let mut sched = SchedulerInner {
            router,
            tasks: alloc::vec![
                ScheduledProcess {
                    proc: p1,
                    tid: 1,
                    is_main_thread: true,
                    ctx: SavedRing3Context::new_entry(0x1000, 0x9000, 1, 0xA000),
                    state: SchedProcState::Running,
                    preemptions_taken: 0,
                    syscalls_made: 0,
                    io_wait_deadline_ns: None,
                },
                ScheduledProcess {
                    proc: p2,
                    tid: 2,
                    is_main_thread: true,
                    ctx: SavedRing3Context::new_entry(0x2000, 0x9000, 2, 0xB000),
                    state: SchedProcState::Ready,
                    preemptions_taken: 0,
                    syscalls_made: 0,
                    io_wait_deadline_ns: None,
                },
            ],
            current_idx: 0,
            context_switches: 0,
            timer_ticks: 0,
            stats: SyscallStats::default(),
            prune_exited: false,
        };

        let c0 = SavedRing3Context::new_entry(0x1055, 0x8FF0, 1, 0xA000);
        match sched.on_timer_tick(&c0) {
            PreemptDecision::SwitchTo(next) => {
                assert_eq!(next.cr3_phys, 0xB000);
                sched.current_idx = 1;
            }
            _ => panic!("expected SwitchTo task 1"),
        }
        assert_eq!(sched.tasks[0].ctx.rip, 0x1055);
        assert_eq!(sched.context_switches, 1);
    }

    #[test]
    fn test_smp_work_stealing_load_balance() {
        let eng = SmpWorkStealingEngine::new(2);
        let mut expected_xor = 0u64;
        for id in 0..6u32 {
            let job = SmpComputeJob {
                job_id: id,
                seed: 0xABCD_0000 + (id as u64),
                rounds: 64,
            };
            expected_xor ^= job.execute(0);
            eng.enqueue_on_cpu(0, job);
        }

        let (j_c1, stole1) = eng.pop_local_or_steal(1).unwrap();
        assert!(stole1 && j_c1.job_id == 5);
        eng.combined_digest
            .fetch_xor(j_c1.execute(1), Ordering::SeqCst);
        eng.per_cpu_completed[1].fetch_add(1, Ordering::SeqCst);

        eng.drain_worker_loop(0, 0);
        assert_eq!(eng.steals_performed.load(Ordering::SeqCst), 1);
        assert_eq!(
            eng.per_cpu_completed[0].load(Ordering::SeqCst)
                + eng.per_cpu_completed[1].load(Ordering::SeqCst),
            6
        );
        assert_eq!(eng.combined_digest.load(Ordering::SeqCst), expected_xor);
    }
}
