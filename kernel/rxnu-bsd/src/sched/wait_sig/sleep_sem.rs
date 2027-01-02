#![forbid(unsafe_code)]

//! Preemptive Sleep/Semwait, Syscall Restart Parking, and Task Blocking Helpers.

use super::{deliver_pending_signal_or_eintr, sleep_until_deadline_or_signal};
use crate::sched::*;

pub(crate) fn handle_nanosleep_or_semwait_syscall(
    _decoded: XnuSyscall,
    frame: &SyscallFrame,
) -> SyscallAction {
    let (proc, cur_tid) = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else { return SyscallAction::ReturnToUser(0) };
        sched.stats.bsd_syscalls += 1;
        let cur = sched.active_idx();
        sched.tasks[cur].syscalls_made += 1;
        (Arc::clone(&sched.tasks[cur].proc), sched.tasks[cur].tid)
    };
    let is_timed_semwait = (frame.arg2_rdx as i32) != 0;
    let wait_ns = if is_timed_semwait {
        let sec = (frame.arg4_r8 as i64).max(0) as u64;
        let nsec = (frame.arg5_r9 as i32).max(0) as u64;
        sec.saturating_mul(1_000_000_000).saturating_add(nsec)
    } else {
        10_000_000
    };
    if proc.may_have_deliverable_signal_lockfree() && proc.signals.read().has_deliverable_for_thread(proc.pid, cur_tid) {
        return deliver_pending_signal_or_eintr(&proc, frame);
    }
    let deadline = monotonic_ns().saturating_add(wait_ns);
    let gs_now = current_syscall_user_gs_base();
    let mut saved = if is_timed_semwait {
        let mut c = frame.to_saved_ring3_context(
            Errno::Etimedout.code() as u64,
            proc.cr3_phys(),
            gs_now,
        );
        c.rflags |= 1u64;
        c
    } else {
        frame.to_saved_ring3_context(0, proc.cr3_phys(), gs_now)
    };
    saved.rflags |= 0x200;
    {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        if let Some(sched) = g.as_mut() {
            let cur = sched.active_idx();
            if matches!(sched.tasks[cur].state, SchedProcState::Exited(_))
                || sched.tasks[cur].proc.is_exiting()
            {
                sched.tasks[cur].io_wait_deadline_ns = None;
                if !matches!(sched.tasks[cur].state, SchedProcState::Exited(_)) {
                    sched.tasks[cur].state = SchedProcState::Exited(0);
                    sched.note_has_exited_tasks();
                }
                return sched.switch_to_next_ready_or_park_cpu(cur);
            }
            if ap_preempt::is_ap_preempt_session_active() {
                sched.tasks[cur].ctx = saved;
                sched.tasks[cur].sleep_is_post_syscall = true;
                sched.tasks[cur].state = SchedProcState::SleepingUntilNs(deadline);
                sched.note_sleep_deadline(deadline);
                return sched.switch_to_next_ready_or_park_cpu(cur);
            } else if let Some(next_idx) = sched.next_ready_or_wake_sleeper_after(cur) {
                sched.tasks[cur].ctx = saved;
                sched.tasks[cur].sleep_is_post_syscall = true;
                sched.tasks[cur].state = SchedProcState::SleepingUntilNs(deadline);
                sched.note_sleep_deadline(deadline);
                sched.set_active_idx(next_idx);
                sched.tasks[next_idx].state = SchedProcState::Running;
                sched.context_switches += 1;
                return SyscallAction::SwitchToRing3Context(sched.tasks[next_idx].ctx);
            }
        }
    }
    if sleep_until_deadline_or_signal(deadline, &proc) {
        return deliver_pending_signal_or_eintr(&proc, frame);
    }
    if is_timed_semwait {
        SyscallAction::ReturnBsdError(Errno::Etimedout.code())
    } else {
        SyscallAction::ReturnToUser(0)
    }
}

pub(crate) fn build_syscall_restart_context(
    frame: &SyscallFrame,
    cr3_phys: u64,
    gs_base: u64,
) -> SavedRing3Context {
    let mut saved = frame.to_saved_ring3_context(frame.raw_rax, cr3_phys, gs_base);
    saved.rcx = frame.arg3_r10;
    saved.rip = frame.user_rip.saturating_sub(2);
    saved.rflags |= 0x200;
    saved
}

pub(crate) fn suspend_or_short_spin_restart(
    frame: &SyscallFrame,
    proc: &BsdProcess,
    slice_ns: u64,
) -> SyscallAction {
    suspend_or_short_spin_restart_with_dl(frame, proc, slice_ns, None)
}

pub(crate) fn suspend_or_short_spin_restart_with_dl(
    frame: &SyscallFrame,
    proc: &BsdProcess,
    slice_ns: u64,
    io_wait_dl: Option<u64>,
) -> SyscallAction {
    let gs_now = current_syscall_user_gs_base();
    let restart_ctx = build_syscall_restart_context(frame, proc.cr3_phys(), gs_now);
    let wake_at = monotonic_ns().saturating_add(slice_ns);
    {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        if let Some(sched) = g.as_mut() {
            let cur = sched.active_idx();
            if let Some(dl) = io_wait_dl {
                sched.tasks[cur].io_wait_deadline_ns = Some(dl);
            }
            if matches!(sched.tasks[cur].state, SchedProcState::Exited(_))
                || sched.tasks[cur].proc.is_exiting()
            {
                sched.tasks[cur].io_wait_deadline_ns = None;
                if !matches!(sched.tasks[cur].state, SchedProcState::Exited(_)) {
                    sched.tasks[cur].state = SchedProcState::Exited(0);
                    sched.note_has_exited_tasks();
                }
                return sched.switch_to_next_ready_or_park_cpu(cur);
            }
            if ap_preempt::is_ap_preempt_session_active() {
                sched.tasks[cur].ctx = restart_ctx;
                sched.tasks[cur].sleep_is_post_syscall = false;
                sched.tasks[cur].state = SchedProcState::SleepingUntilNs(wake_at);
                sched.note_sleep_deadline(wake_at);
                return sched.switch_to_next_ready_or_park_cpu(cur);
            }
            if let Some(next_idx) = sched.next_ready_or_wake_sleeper_after(cur) {
                sched.tasks[cur].ctx = restart_ctx;
                sched.tasks[cur].sleep_is_post_syscall = false;
                sched.tasks[cur].state = SchedProcState::SleepingUntilNs(wake_at);
                sched.note_sleep_deadline(wake_at);
                sched.set_active_idx(next_idx);
                sched.tasks[next_idx].state = SchedProcState::Running;
                sched.context_switches += 1;
                return SyscallAction::SwitchToRing3Context(sched.tasks[next_idx].ctx);
            }
            sched.tasks[cur].ctx = restart_ctx;
        }
    }
    let _ = sleep_until_deadline_or_signal(wake_at, proc);
    SyscallAction::SwitchToRing3Context(restart_ctx)
}

pub(crate) fn try_park_post_syscall_retry(
    decoded: XnuSyscall,
    frame: &SyscallFrame,
    proc: &Arc<BsdProcess>,
    cur_tid: u64,
    existing_dl: Option<u64>,
    local: &SyscallStats,
    act: &mut SyscallAction,
) -> Option<SyscallAction> {
    if matches!(
        decoded,
        XnuSyscall::MachTrap(
            rxnu_hal::arch::MACH_TRAP_MACH_MSG | rxnu_hal::arch::MACH_TRAP_MACH_MSG_OVERWRITE
        )
    ) && (frame.arg1_rsi & 0x2) != 0
    {
        if existing_dl.is_some() && matches!(*act, SyscallAction::ReturnToUser(0x1000_4002)) {
            *act = SyscallAction::ReturnToUser(0x1000_4009);
        }
        if matches!(*act, SyscallAction::ReturnToUser(0x1000_4003)) {
            let rcv_port = rxnu_mach::PortName(frame.arg4_r8 as u32);
            let (active_rcv, next_mk_dl) = {
                let ipc = proc.task.ipc.read();
                let active = ipc.is_active_receive_or_pset(rcv_port);
                let mk_dl = if active { ipc.next_mk_timer_deadline_ns() } else { None };
                (active, mk_dl)
            };
            let fatal_sig = if active_rcv && crate::signal::has_any_pending_signal_globally() {
                proc.signals.lock().take_pending_default_terminate()
            } else {
                None
            };
            if !active_rcv {
                *act = SyscallAction::ReturnToUser(0x1000_4009);
            } else if let Some(sig) = fatal_sig {
                if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                    let cur = sched.active_idx();
                    sched.tasks[cur].io_wait_deadline_ns = None;
                    return Some(sched.terminate_current_entry(-(sig as i32), true));
                }
                return Some(SyscallAction::ExitRing3Session(-(sig as i64)));
            } else if is_multi_task_preempt_active()
                || proc.psynch.is_workq_opened()
                || ap_preempt::is_ap_preempt_session_active()
            {
                let has_timeout = (frame.arg1_rsi & 0x0100) != 0;
                let timeout_ms = frame.arg5_r9;
                if !has_timeout || timeout_ms > 0 {
                    let now = monotonic_ns();
                    let eff_dl = if has_timeout {
                        existing_dl
                            .unwrap_or_else(|| now.saturating_add(timeout_ms.saturating_mul(1_000_000)))
                    } else {
                        now.saturating_add(3_600_000_000_000)
                    };
                    if now < eff_dl {
                        record_fast_path_syscalls(local.mach_traps);
                        let mut rcv_only = *frame;
                        if (rcv_only.arg1_rsi & 0x1) != 0 {
                            rcv_only.arg1_rsi &= !1u64;
                            rcv_only.arg2_rdx = 0;
                        }
                        let max_idle = next_mk_dl.map_or(
                            qos_clutch_consts::MACH_RCV_DEFAULT_IDLE_SLICE_NS,
                            |dl| {
                                dl.saturating_sub(now).clamp(
                                    qos_clutch_consts::MK_TIMER_SLEEP_SLICE_MIN_NS,
                                    qos_clutch_consts::MK_TIMER_SLEEP_SLICE_MAX_NS,
                                )
                            },
                        );
                        return Some(suspend_or_short_spin_restart_with_dl(
                            &rcv_only,
                            proc,
                            (eff_dl - now).min(max_idle),
                            Some(eff_dl),
                        ));
                    }
                }
            }
        }
    }
    if matches!(
        decoded,
        XnuSyscall::UnixBsd(crate::syscall::SYS_SIGWAIT | crate::syscall::SYS_SIGWAIT_NOCANCEL)
    ) && matches!(*act, SyscallAction::ReturnBsdError(code) if code == Errno::Eagain.code())
    {
        let now = monotonic_ns();
        let eff_dl = existing_dl.unwrap_or_else(|| now.saturating_add(3_600_000_000_000));
        if now < eff_dl {
            if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                sched.stats.bsd_syscalls += local.bsd_syscalls;
                let cur = sched.active_idx();
                sched.tasks[cur].io_wait_deadline_ns = Some(eff_dl);
            }
            return Some(suspend_or_short_spin_restart(
                frame,
                proc,
                (eff_dl - now).min(30_000_000_000),
            ));
        }
    }
    let msg_dontwait = match decoded {
        XnuSyscall::UnixBsd(
            SYS_RECVFROM
                | SYS_RECVFROM_NOCANCEL
                | crate::syscall::SYS_SENDTO
                | crate::syscall::SYS_SENDTO_NOCANCEL,
        ) => (frame.arg3_r10 as i32 & crate::sock_batch_consts::MSG_DONTWAIT_DARWIN) != 0,
        XnuSyscall::UnixBsd(
            SYS_RECVMSG
                | SYS_RECVMSG_NOCANCEL
                | crate::syscall::SYS_SENDMSG
                | crate::syscall::SYS_SENDMSG_NOCANCEL,
        ) => (frame.arg2_rdx as i32 & crate::sock_batch_consts::MSG_DONTWAIT_DARWIN) != 0,
        _ => false,
    };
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
    ) && matches!(*act, SyscallAction::ReturnBsdError(code) if code == Errno::Eagain.code())
        && !msg_dontwait
        && proc.fds.read().is_blocking_stream_fd(frame.arg0_rdi as i32)
    {
        if proc.may_have_deliverable_signal_lockfree() && proc.signals.read().has_deliverable_for_thread(proc.pid, cur_tid) {
            if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                let cur = sched.active_idx();
                sched.tasks[cur].io_wait_deadline_ns = None;
            }
            return Some(deliver_pending_signal_or_eintr(proc, frame));
        }
        let now = monotonic_ns();
        let eff_dl = existing_dl.unwrap_or_else(|| now.saturating_add(3_600_000_000_000));
        if now < eff_dl {
            if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                sched.stats.bsd_syscalls += local.bsd_syscalls;
                let cur = sched.active_idx();
                sched.tasks[cur].io_wait_deadline_ns = Some(eff_dl);
            }
            return Some(suspend_or_short_spin_restart(
                frame,
                proc,
                (eff_dl - now).min(100_000_000),
            ));
        }
    }
    None
}

pub(crate) fn try_block_task_or_restore(
    sched: &mut SchedulerInner,
    cur: usize,
    saved_ctx: SavedRing3Context,
    blocked_state: SchedProcState,
    has_deadline: bool,
) -> Option<SyscallAction> {
    if matches!(sched.tasks[cur].state, SchedProcState::Exited(_))
        || sched.tasks[cur].proc.is_exiting()
    {
        sched.tasks[cur].io_wait_deadline_ns = None;
        if !matches!(sched.tasks[cur].state, SchedProcState::Exited(_)) {
            sched.tasks[cur].state = SchedProcState::Exited(0);
            sched.note_has_exited_tasks();
        }
        return Some(sched.switch_to_next_ready_or_park_cpu(cur));
    }
    if ap_preempt::is_ap_preempt_session_active()
        && (has_deadline || sched.has_other_active_or_timed_peers(cur))
    {
        sched.tasks[cur].ctx = saved_ctx;
        sched.tasks[cur].state = blocked_state;
        sched.note_blocked_state(blocked_state);
        return Some(sched.switch_to_next_ready_or_park_cpu(cur));
    }
    let prev_ctx = sched.tasks[cur].ctx;
    sched.tasks[cur].ctx = saved_ctx;
    sched.tasks[cur].state = blocked_state;
    sched.note_blocked_state(blocked_state);
    if let Some(next_idx) = sched.next_ready_or_wake_sleeper_after(cur) {
        sched.set_active_idx(next_idx);
        sched.tasks[next_idx].state = SchedProcState::Running;
        sched.context_switches += 1;
        return Some(SyscallAction::SwitchToRing3Context(sched.tasks[next_idx].ctx));
    }
    sched.tasks[cur].ctx = prev_ctx;
    sched.tasks[cur].state = SchedProcState::Running;
    None
}
