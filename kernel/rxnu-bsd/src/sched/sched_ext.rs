#![forbid(unsafe_code)]

//! Preemptive Scheduler Sleeper Wakeup Sweeps, Signal-Aware Task Activation, Idle Wait Loops,
//! and Global Preemptive Dispatch Entry Points (`sched_ext`).

use super::*;

impl SchedulerInner {
    pub fn wake_expired_sleepers(&mut self, now_ns: u64) {
        self.reap_cross_proc_fatal_signals();
        self.wake_expired_sleepers_without_reap(now_ns);
    }

    pub(crate) fn wake_expired_sleepers_without_reap(&mut self, now_ns: u64) {
        let cur_async_gen = SCHED_ASYNC_WAKE_GEN.load(Ordering::Acquire);
        let async_changed = cur_async_gen != self.smp_balancer.last_wake_async_gen;
        let poll_unexpired_ipc = async_changed
            || self.smp_balancer.last_ipc_poll_sweep_ns == 0
            || now_ns.saturating_sub(self.smp_balancer.last_ipc_poll_sweep_ns) >= 25_000_000;
        self.smp_balancer.last_full_wake_sweep_ns = now_ns.max(1);
        self.smp_balancer.last_wake_async_gen = cur_async_gen;
        if poll_unexpired_ipc {
            self.smp_balancer.last_ipc_poll_sweep_ns = now_ns.max(1);
        }
        let mut next_min_dl = u64::MAX;
        let any_sig_globally = crate::signal::has_any_pending_signal_globally();
        for (idx, t) in self.tasks.iter_mut().enumerate() {
            match t.state {
                SchedProcState::SleepingUntilNs(deadline) => {
                    let expired = now_ns >= deadline;
                    let raw_rax = t.ctx.rax & 0xFFFF_FFFF;
                    let is_mach_rcv = !t.sleep_is_post_syscall && wait_sig::is_mach_rcv_restart_num(raw_rax);
                    let is_sigwait = !t.sleep_is_post_syscall && wait_sig::is_sig_wait_restart_num(raw_rax);
                    if !expired && !poll_unexpired_ipc && (is_mach_rcv || is_sigwait) {
                        next_min_dl = next_min_dl.min(deadline);
                        continue;
                    }
                    let sig_ready = if !any_sig_globally || (expired && !is_mach_rcv && !is_sigwait) {
                        false
                    } else if is_sigwait {
                        wait_sig::task_has_sigsuspend_wake(&t.proc, t.tid, raw_rax, t.ctx.rdi)
                    } else {
                        t.proc.may_have_deliverable_signal_lockfree()
                            && t.proc.signals.read().has_deliverable_for_thread(t.proc.pid, t.tid)
                    };
                    let (mach_rcv_ready, next_mk_dl) = if !sig_ready && is_mach_rcv {
                        let rp = rxnu_mach::PortName(t.ctx.r8 as u32);
                        let ipc = t.proc.task.ipc.read();
                        let ready = !ipc.is_active_receive_or_pset(rp)
                            || ipc.has_pending_messages_on_port_or_pset(rp);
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
                        self.smp_balancer.note_ready_idx(idx);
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
                        self.smp_balancer.note_ready_idx(idx);
                    } else if let Some(deadline) = deadline_ns {
                        if now_ns >= deadline {
                            t.ctx.rax = rxnu_mach::KernReturn::OperationTimedOut.code() as u64;
                            t.ctx.rflags &= !1u64;
                            t.state = SchedProcState::Ready;
                            self.smp_balancer.note_ready_idx(idx);
                        } else {
                            next_min_dl = next_min_dl.min(deadline);
                        }
                    }
                }
                SchedProcState::BlockedPsynch { is_cv: true, uaddr, deadline_ns } => {
                    if crate::macos_cli_go_py::has_any_thread_pending_signal_globally()
                        && t.proc.signals.read().has_thread_targeted_deliverable(t.proc.pid, t.tid)
                    {
                        crate::psynch::global_psynch_detach_thread(t.tid, Some(uaddr), false);
                        t.proc.psynch.remove_waiter(uaddr, t.tid);
                        t.ctx.rax = Errno::Eintr.code() as u64;
                        t.ctx.rflags |= 1u64;
                        t.state = SchedProcState::Ready;
                        self.smp_balancer.note_ready_idx(idx);
                        qos_clutch::note_thread_interactive_wakeup(t.tid);
                    } else if let Some(deadline) = deadline_ns {
                        if now_ns >= deadline {
                            crate::psynch::global_psynch_detach_thread(t.tid, Some(uaddr), false);
                            t.proc.psynch.remove_waiter(uaddr, t.tid);
                            t.ctx.rax = Errno::Etimedout.code() as u64;
                            t.ctx.rflags |= 1u64;
                            t.state = SchedProcState::Ready;
                            self.smp_balancer.note_ready_idx(idx);
                        } else {
                            next_min_dl = next_min_dl.min(deadline);
                        }
                    }
                }
                SchedProcState::BlockedWorkloopSync { wl_id, waiter_ident } => {
                    let woke = t.proc.workloop_kqueues.read().get(&wl_id)
                        .map_or(true, |kq| kq.try_consume_workloop_sync_wake(waiter_ident));
                    if woke {
                        t.ctx.rax = 0;
                        t.ctx.rflags &= !1u64;
                        t.state = SchedProcState::Ready;
                        self.smp_balancer.note_ready_idx(idx);
                    }
                }
                SchedProcState::BlockedUlock { deadline_ns, no_errno, interruptible, .. } => {
                    if interruptible
                        && t.proc.may_have_deliverable_signal_lockfree()
                        && t.proc.signals.read().has_deliverable_for_thread(t.proc.pid, t.tid)
                    {
                        ulock_turnstile::detach_turnstile_thread(t.tid, false);
                        if no_errno {
                            t.ctx.rax = (-(Errno::Eintr.code() as i64)) as u64;
                            t.ctx.rflags &= !1u64;
                        } else {
                            t.ctx.rax = Errno::Eintr.code() as u64;
                            t.ctx.rflags |= 1u64;
                        }
                        t.state = SchedProcState::Ready;
                        self.smp_balancer.note_ready_idx(idx);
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
                            self.smp_balancer.note_ready_idx(idx);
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
        self.smp_balancer.clear_ready_idx(next_idx);
        self.set_active_idx(next_idx);
        if next_idx != prev_idx {
            self.context_switches += 1;
        }
        let next_tid = self.tasks[next_idx].tid;
        let disp_opt = if crate::signal::has_any_pending_signal_globally() {
            let proc = Arc::clone(&self.tasks[next_idx].proc);
            let d = proc.signals.lock().take_next_disposition_for_thread(proc.pid, next_tid);
            d.map(|disp| (proc, disp))
        } else {
            None
        };
        if let Some((proc, disp)) = disp_opt {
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
                        let cpu = current_cpu_slot();
                        ap_preempt::set_cpu_active_exec_deferred(
                            cpu,
                            sig_ctx.cr3_phys,
                            next_tid,
                            self.tasks[next_idx].io_wait_deadline_ns.is_some(),
                            &proc,
                        );
                        if !proc.is_exiting() {
                            record_cpu_syscall_exit_gen(cpu, task_exit_gen());
                        }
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
        let cpu = current_cpu_slot();
        ap_preempt::set_cpu_active_exec_deferred(
            cpu,
            self.tasks[next_idx].ctx.cr3_phys,
            next_tid,
            self.tasks[next_idx].io_wait_deadline_ns.is_some(),
            &self.tasks[next_idx].proc,
        );
        if !self.tasks[next_idx].proc.is_exiting() {
            record_cpu_syscall_exit_gen(cpu, task_exit_gen());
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
            let spin_cap = now_pre.saturating_add(200_000);
            while monotonic_ns() < wait_until.min(spin_cap) {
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
                            && t.proc.may_have_deliverable_signal_lockfree()
                            && t.proc.signals.read().has_deliverable_for_thread(t.proc.pid, t.tid))
                        || (matches!(t.state, SchedProcState::BlockedPsynch { is_cv: true, .. })
                            && crate::macos_cli_go_py::has_any_thread_pending_signal_globally()
                            && t.proc.signals.read().has_thread_targeted_deliverable(t.proc.pid, t.tid))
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
                self.smp_balancer.note_ready_idx(sleep_idx);
                return Some(sleep_idx);
            }
        }
        None
    }
}

pub fn with_global_preempt_sched<R>(f: impl FnOnce(&mut Option<SchedulerInner>) -> R) -> R {
    let mut g = GLOBAL_PREEMPT_SCHED.lock();
    f(&mut g)
}

pub fn dispatch_preempt_syscall(frame: &SyscallFrame) -> SyscallAction {
    preempt_syscall_bridge(frame)
}
