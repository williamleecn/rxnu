#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — AP preempt worker & BSP supervisor loop.

use super::*;

impl SchedulerInner {
    pub fn claim_ready_task_for_cpu(
        &mut self,
        cpu_slot: usize,
    ) -> Option<(SavedRing3Context, usize)> {
        let limit = self.tasks.len().saturating_add(1);
        for _ in 0..limit {
            let (next_idx, _cpu, _stole) = self
                .smp_balancer
                .select_next_ready_task_for_cpu(cpu_slot, &self.tasks, IDLE_TASK_IDX)?;
            self.tasks[next_idx].state = SchedProcState::Running;
            set_cpu_active_task_idx(cpu_slot, next_idx);
            if cpu_slot == 0 {
                self.current_idx = next_idx;
            }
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
                            prepare_interrupted_restart_ctx_for_signal(
                                &mut self.tasks[next_idx],
                                action.sa_flags,
                            );
                        }
                        let saved = self.tasks[next_idx].ctx;
                        if let Some(mut sig_ctx) = build_ring3_signal_handler_context_for_thread(
                            &proc, next_tid, sig, &action, 0, 0, 0, 0, saved,
                        ) {
                            sig_ctx.rflags |= 0x200;
                            self.tasks[next_idx].ctx = sig_ctx;
                        }
                    }
                    SignalDisposition::TerminateDefault { sig } => {
                        self.record_task_exit_bookkeeping(next_idx, -(sig as i32), true);
                        set_cpu_active_task_idx(cpu_slot, IDLE_TASK_IDX);
                        continue;
                    }
                }
            }
            return Some((self.tasks[next_idx].ctx, self.ready_runnable_count()));
        }
        None
    }

    pub(crate) fn has_any_timed_sleeper_or_workq_timer(&self) -> bool {
        if self.earliest_workq_timer_deadline_ns().is_some() {
            return true;
        }
        self.tasks.iter().any(|t| {
            matches!(
                t.state,
                SchedProcState::SleepingUntilNs(_)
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
            )
        })
    }

    /// Breaks an unrecoverable single-threaded self-wait when 0 CPUs are running, 0 tasks are ready,
    /// and 0 timers remain.
    pub(crate) fn break_deadlocked_untimed_waiter(&mut self) -> bool {
        for t in &mut self.tasks {
            match t.state {
                SchedProcState::BlockedSemaphore { .. } => {
                    t.ctx.rax = 0;
                    t.ctx.rflags &= !1u64;
                    t.state = SchedProcState::Ready;
                    return true;
                }
                SchedProcState::BlockedPsynch { is_cv, uaddr, .. } => {
                    crate::psynch::global_psynch_detach_thread(t.tid, Some(uaddr), false);
                    crate::sched::ulock_turnstile::detach_turnstile_thread(t.tid, false);
                    t.proc.psynch.remove_waiter(uaddr, t.tid);
                    t.ctx.rax = if is_cv { crate::psynch_consts::PTHRW_INC as u64 } else { 0 };
                    t.ctx.rflags &= !1u64;
                    t.state = SchedProcState::Ready;
                    return true;
                }
                SchedProcState::BlockedUlock { no_errno, .. } => {
                    crate::sched::ulock_turnstile::detach_turnstile_thread(t.tid, true);
                    if no_errno {
                        t.ctx.rax = (-(Errno::Etimedout.code() as i64)) as u64;
                        t.ctx.rflags &= !1u64;
                    } else {
                        t.ctx.rax = Errno::Etimedout.code() as u64;
                        t.ctx.rflags |= 1u64;
                    }
                    t.state = SchedProcState::Ready;
                    return true;
                }
                SchedProcState::BlockedWait4 { .. } => {
                    t.ctx.rax = Errno::Echild.code() as u64;
                    t.ctx.rflags |= 1u64;
                    t.state = SchedProcState::Ready;
                    return true;
                }
                _ => {}
            }
        }
        false
    }
}

fn ap_preempt_worker_entry(cpu_slot: usize, _apic_id: u8) {
    let lapic_cnt = AP_PREEMPT_LAPIC_COUNT.load(Ordering::Acquire);
    while is_ap_preempt_session_active() {
        let claimed = {
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            g.as_mut().and_then(|s| s.claim_ready_task_for_cpu(cpu_slot))
        };
        drop(crate::sched::smp_preempt::take_deferred_reaped_tasks());
        let Some((ctx, rem_ready)) = claimed else {
            set_cpu_active_task_idx(cpu_slot, IDLE_TASK_IDX);
            break;
        };
        wake_idle_aps_for_ready_count(rem_ready);
        start_lapic_periodic_timer(lapic_cnt);
        let _ = run_forked_ring3_context(&ctx);
        stop_lapic_timer();
        set_cpu_active_task_idx(cpu_slot, IDLE_TASK_IDX);
        drop(crate::sched::smp_preempt::take_deferred_reaped_tasks());
    }
}

pub(crate) fn bsp_preempt_supervisor_loop(lapic_initial_count: u32) -> Result<i64, HalError> {
    for slot in 0..MAX_SMP_CPUS {
        PER_CPU_ACTIVE_TASK_IDX[slot].store(IDLE_TASK_IDX, Ordering::Release);
    }
    LAST_MAIN_EXIT_CODE.store(0, Ordering::Release);
    AP_PREEMPT_LAPIC_COUNT.store(lapic_initial_count, Ordering::Release);
    register_ap_ring3_worker(Some(ap_preempt_worker_entry));
    AP_PREEMPT_SESSION_ACTIVE.store(true, Ordering::SeqCst);

    loop {
        pump_hw_network_io();
        let (vfs_opt, reaped_tasks, step) = {
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                break;
            };
            let vfs_opt = sched.tasks.first().map(|t| Arc::clone(&t.proc.vfs));
            sched.wake_expired_sleepers(monotonic_ns());
            let _ = sched.pump_all_workqueues();
            let reaped_tasks = sched.take_pruned_inactive_exited_tasks();

            let next_step = if let Some((ctx, rem_ready)) = sched.claim_ready_task_for_cpu(0) {
                Some(Ok((ctx, rem_ready)))
            } else {
                set_cpu_active_task_idx(0, IDLE_TASK_IDX);
                let any_running = active_ap_runner_count() > 0
                    || sched.tasks.iter().any(|t| t.state == SchedProcState::Running);
                let any_timed = sched.has_any_timed_sleeper_or_workq_timer();
                if !any_running && !any_timed {
                    if sched.break_deadlocked_untimed_waiter() {
                        Some(Err(true))
                    } else {
                        None
                    }
                } else {
                    let rem = sched.ready_runnable_count();
                    if rem > 0 {
                        wake_idle_aps_for_ready_count(rem);
                    }
                    Some(Err(false))
                }
            };
            (vfs_opt, reaped_tasks, next_step)
        };
        drop(reaped_tasks);
        if let Some(ref vfs) = vfs_opt {
            let _ = vfs.poll_console_serial_rx();
        }

        match step {
            Some(Ok((ctx, rem_ready))) => {
                wake_idle_aps_for_ready_count(rem_ready);
                start_lapic_periodic_timer(lapic_initial_count);
                let _ = run_forked_ring3_context(&ctx)?;
                stop_lapic_timer();
                set_cpu_active_task_idx(0, IDLE_TASK_IDX);
            }
            Some(Err(true)) => continue,
            Some(Err(false)) => {
                // Use a fast idle wakeup cadence (~2.5ms on QEMU HVF) so VirtIO-HID mouse/keyboard
                // polling and 60Hz VBL notifications are never delayed by the full preemption slice.
                let idle_lapic_cnt = (lapic_initial_count / 4).clamp(62_500, 250_000);
                start_lapic_periodic_timer(idle_lapic_cnt);
                pump_hw_network_io();
                if let Some(vfs) = vfs_opt {
                    let _ = vfs.poll_console_serial_rx();
                }
                wait_for_interrupt_once();
            }
            None => break,
        }
    }

    AP_PREEMPT_SESSION_ACTIVE.store(false, Ordering::SeqCst);
    for _ in 0..2_000_000 {
        if active_ap_runner_count() == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    register_ap_ring3_worker(None);
    drop(crate::sched::smp_preempt::take_deferred_reaped_tasks());
    Ok(LAST_MAIN_EXIT_CODE.load(Ordering::Acquire))
}
