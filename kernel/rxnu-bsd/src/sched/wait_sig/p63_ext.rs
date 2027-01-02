#![forbid(unsafe_code)]

//! Signal-interruptible deadline sleep, synchronous/ulock signal delivery,
//! and `#111/#410 sigsuspend` preemptive syscall handler.

use super::*;

pub(crate) fn sleep_until_deadline_or_signal(deadline_ns: u64, proc: &BsdProcess) -> bool {
    let cur_tid = current_sched_tid_for_proc(proc);
    while monotonic_ns() < deadline_ns {
        pump_hw_network_io();
        if proc.vfs.poll_console_serial_rx() > 0 {
            exit_reap::note_cross_proc_signal_posted();
        }
        if (proc.may_have_deliverable_signal_lockfree()
            && proc.signals.read().has_deliverable_for_thread(proc.pid, cur_tid))
            || (proc.may_have_deliverable_signal_lockfree()
                && sigsuspend_temp_mask_for_thread(proc.pid, cur_tid).is_some_and(|eff| {
                    let sigs = proc.signals.read();
                    (sigs.pending_mask & !eff) != 0
                        || crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
                            .has_thread_pending_signal(proc.pid, cur_tid, eff)
                }))
        {
            return true;
        }
        rxnu_hal::arch::wait_for_interrupt_once();
    }
    false
}

pub(crate) fn deliver_sync_self_signal_on_ok0(
    proc: &Arc<BsdProcess>,
    cur_tid: u64,
    frame: &SyscallFrame,
) -> Option<SyscallAction> {
    if !proc.may_have_deliverable_signal_lockfree() || !proc.signals.read().has_deliverable_for_thread(proc.pid, cur_tid) {
        return None;
    }
    match proc.signals.lock().take_next_disposition_for_thread(proc.pid, cur_tid) {
        Some(SignalDisposition::InvokeHandler { sig, action }) => {
            let gs_now = current_syscall_user_gs_base();
            let mut saved_ctx = frame.to_saved_ring3_context(0, proc.cr3_phys(), gs_now);
            saved_ctx.rflags &= !1u64;
            let mut sig_ctx = build_ring3_signal_handler_context_for_thread(
                proc, cur_tid, sig, &action, 0, 0, 0, 0, saved_ctx,
            )?;
            sig_ctx.rflags |= 0x200;
            Some(SyscallAction::SwitchToRing3Context(sig_ctx))
        }
        Some(SignalDisposition::TerminateDefault { sig }) => {
            if sig == crate::signal::SIGABRT {
                rxnu_hal::kprintln!(
                    "[rxnu-bsd] SIGABRT self-terminate pid={} ('{}') tid=0x{:x} rip=0x{:x}",
                    proc.pid, proc.comm.read().as_str(), cur_tid, frame.to_saved_ring3_context(0, 0, 0).rip
                );
            }
            Some(SyscallAction::ExitRing3Session(-(sig as i64)))
        }
        None => None,
    }
}

pub(crate) fn deliver_ulock_signal_or_eintr(
    proc: &Arc<BsdProcess>,
    cur_tid: u64,
    frame: &SyscallFrame,
    no_errno: bool,
) -> SyscallAction {
    let fallback_act = if no_errno {
        SyscallAction::ReturnToUser(-(Errno::Eintr.code() as i64))
    } else {
        SyscallAction::ReturnBsdError(Errno::Eintr.code())
    };
    let disp_opt = proc.signals.lock().take_next_disposition_for_thread(proc.pid, cur_tid);
    match disp_opt {
        Some(SignalDisposition::InvokeHandler { sig, action }) => {
            let gs_now = current_syscall_user_gs_base();
            let eintr_rax = if no_errno {
                (-(Errno::Eintr.code() as i64)) as u64
            } else {
                Errno::Eintr.code() as u64
            };
            let mut saved_ctx = frame.to_saved_ring3_context(eintr_rax, proc.cr3_phys(), gs_now);
            if no_errno {
                saved_ctx.rflags &= !1u64;
            } else {
                saved_ctx.rflags |= 1u64;
            }
            if let Some(mut sig_ctx) = build_ring3_signal_handler_context_for_thread(
                proc, cur_tid, sig, &action, 0, 0, 0, 0, saved_ctx,
            ) {
                sig_ctx.rflags |= 0x200;
                if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                    let cur = sched.active_idx();
                    if cur < sched.tasks.len() && sched.tasks[cur].tid == cur_tid {
                        sched.tasks[cur].ctx = sig_ctx;
                    }
                }
                return SyscallAction::SwitchToRing3Context(sig_ctx);
            }
            fallback_act
        }
        Some(SignalDisposition::TerminateDefault { sig }) => {
            if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                return sched.terminate_current_entry(-(sig as i32), true);
            }
            SyscallAction::ExitRing3Session(-(sig as i64))
        }
        None => fallback_act,
    }
}

pub(crate) fn deliver_pending_signal_or_eintr(
    proc: &Arc<BsdProcess>,
    frame: &SyscallFrame,
) -> SyscallAction {
    let cur_tid = current_sched_tid_for_proc(proc);
    deliver_ulock_signal_or_eintr(proc, cur_tid, frame, false)
}

pub(crate) fn handle_preempt_sigsuspend_syscall(frame: &SyscallFrame) -> SyscallAction {
    let (proc, cur_tid) = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return SyscallAction::ReturnBsdError(Errno::Eintr.code());
        };
        sched.stats.bsd_syscalls += 1;
        let cur = sched.active_idx();
        sched.tasks[cur].syscalls_made += 1;
        let (tid, p) = (sched.tasks[cur].tid, Arc::clone(&sched.tasks[cur].proc));
        let _ = sched.pump_process_workqueues(&p);
        (p, tid)
    };
    let is_main = cur_tid == proc.main_tid();
    let (eff_temp, disp_opt) = {
        let mut sigs = proc.signals.lock();
        let prev = sigs.blocked_mask_for_thread(cur_tid);
        let (eff_temp, _) = proc.vfs.phase23.adjtime_sigsuspend.evaluate_sigsuspend_raw(
            proc.pid,
            prev,
            frame.arg0_rdi as u32,
            sigs.pending_mask,
        );
        sigs.set_blocked_mask_for_thread(cur_tid, is_main, eff_temp);
        let disp = if sigs.has_deliverable_for_thread(proc.pid, cur_tid) {
            sigs.take_next_disposition_for_thread(proc.pid, cur_tid)
        } else {
            None
        };
        sigs.set_blocked_mask_for_thread(cur_tid, is_main, prev);
        (eff_temp, disp)
    };
    if let Some(disp) = disp_opt {
        clear_sigsuspend_temp_mask(proc.pid, cur_tid);
        if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
            let cur = sched.active_idx();
            sched.tasks[cur].io_wait_deadline_ns = None;
        }
        return match disp {
            SignalDisposition::InvokeHandler { sig, action } => {
                let mut saved_ctx = frame.to_saved_ring3_context(
                    Errno::Eintr.code() as u64,
                    proc.cr3_phys(),
                    current_syscall_user_gs_base(),
                );
                saved_ctx.rflags |= 1u64;
                if let Some(mut sig_ctx) = build_ring3_signal_handler_context_for_thread(
                    &proc, cur_tid, sig, &action, 0, 0, 0, 0, saved_ctx,
                ) {
                    sig_ctx.rflags |= 0x200;
                    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                        let cur = sched.active_idx();
                        if cur < sched.tasks.len() && sched.tasks[cur].tid == cur_tid {
                            sched.tasks[cur].ctx = sig_ctx;
                        }
                    }
                    SyscallAction::SwitchToRing3Context(sig_ctx)
                } else {
                    SyscallAction::ReturnBsdError(Errno::Eintr.code())
                }
            }
            SignalDisposition::TerminateDefault { sig } => {
                if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                    return sched.terminate_current_entry(-(sig as i32), true);
                }
                SyscallAction::ExitRing3Session(-(sig as i64))
            }
        };
    }
    set_sigsuspend_temp_mask(proc.pid, cur_tid, eff_temp);
    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
        let cur = sched.active_idx();
        if sched.tasks[cur].io_wait_deadline_ns.is_none() {
            sched.tasks[cur].io_wait_deadline_ns =
                Some(monotonic_ns().saturating_add(3_600_000_000_000));
        }
    }
    suspend_or_short_spin_restart(frame, &proc, 30_000_000_000)
}
