#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — AP preempt worker & BSP supervisor loop.

use super::*;

impl SchedulerInner {
    pub fn claim_ready_task_for_cpu(
        &mut self,
        cpu_slot: usize,
    ) -> Option<(SavedRing3Context, usize, Arc<BsdProcess>, u64, bool)> {
        let limit = self.tasks.len().saturating_add(1);
        for _ in 0..limit {
            let (next_idx, _cpu, _stole, rem_ready) = self
                .smp_balancer
                .select_next_ready_task_for_cpu_with_rem(cpu_slot, &self.tasks, IDLE_TASK_IDX)?;
            self.tasks[next_idx].state = SchedProcState::Running;
            self.smp_balancer.clear_ready_idx(next_idx);
            set_cpu_active_task_idx(cpu_slot, next_idx);
            if cpu_slot == 0 {
                self.current_idx = next_idx;
            }
            self.context_switches += 1;

            let next_tid = self.tasks[next_idx].tid;
            let proc = Arc::clone(&self.tasks[next_idx].proc);
            let disp_opt = if crate::signal::has_any_pending_signal_globally() {
                proc.signals
                    .lock()
                    .take_next_disposition_for_thread(proc.pid, next_tid)
            } else {
                None
            };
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
            let idle = idle_other_cpu_count();
            let rem = rem_ready.min(idle);
            let has_io_dl = self.tasks[next_idx].io_wait_deadline_ns.is_some();
            if !proc.is_exiting() {
                super::super::record_cpu_syscall_exit_gen(cpu_slot, super::super::task_exit_gen());
            }
            return Some((self.tasks[next_idx].ctx, rem, proc, next_tid, has_io_dl));
        }
        None
    }

    pub(crate) fn has_any_timed_sleeper_or_workq_timer(&self) -> bool {
        if self.tasks.iter().any(|t| {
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
        }) {
            return true;
        }
        if self.smp_balancer.last_workq_pump_ns != 0 {
            self.smp_balancer.min_workq_timer_deadline_ns < u64::MAX
        } else {
            self.earliest_workq_timer_deadline_ns().is_some()
        }
    }

    /// Breaks an unrecoverable single-threaded self-wait when 0 CPUs are running, 0 tasks are ready,
    /// and 0 timers remain.
    pub(crate) fn break_deadlocked_untimed_waiter(&mut self) -> bool {
        for (idx, t) in self.tasks.iter_mut().enumerate() {
            match t.state {
                SchedProcState::BlockedSemaphore { .. } => {
                    t.ctx.rax = 0;
                    t.ctx.rflags &= !1u64;
                    t.state = SchedProcState::Ready;
                    self.smp_balancer.note_ready_idx(idx);
                    return true;
                }
                SchedProcState::BlockedPsynch { is_cv, uaddr, .. } => {
                    crate::psynch::global_psynch_detach_thread(t.tid, Some(uaddr), false);
                    crate::sched::ulock_turnstile::detach_turnstile_thread(t.tid, false);
                    t.proc.psynch.remove_waiter(uaddr, t.tid);
                    t.ctx.rax = if is_cv { crate::psynch_consts::PTHRW_INC as u64 } else { 0 };
                    t.ctx.rflags &= !1u64;
                    t.state = SchedProcState::Ready;
                    self.smp_balancer.note_ready_idx(idx);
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
                    self.smp_balancer.note_ready_idx(idx);
                    return true;
                }
                SchedProcState::BlockedWait4 { .. } => {
                    t.ctx.rax = Errno::Echild.code() as u64;
                    t.ctx.rflags |= 1u64;
                    t.state = SchedProcState::Ready;
                    self.smp_balancer.note_ready_idx(idx);
                    return true;
                }
                _ => {}
            }
        }
        false
    }
}

/// Adaptive C0 idle spin window before an AP/BSP stops its LAPIC timer and enters `hlt`.
/// Bridges ~0.3–1.0 ms inter-strip `dispatch_apply` gaps with zero LAPIC timer/IPI VMEXITs
/// while still dropping to 0.0% host CPU 1.5 ms after any burst subsides.
const ADAPTIVE_IDLE_POLL_NS: u64 = 1_500_000;

fn ap_preempt_worker_entry(cpu_slot: usize, _apic_id: u8) {
    let lapic_cnt = AP_PREEMPT_LAPIC_COUNT.load(Ordering::Acquire);
    let mut already_stopped = false;
    while is_ap_preempt_session_active() {
        already_stopped = false;
        clear_cpu_ring3_work_armed(cpu_slot);
        while cpu_active_task_idx(cpu_slot) != IDLE_TASK_IDX
            && !has_direct_handoff(cpu_slot)
            && is_ap_preempt_session_active()
        {
            core::hint::spin_loop();
        }
        // XNU `processor->next_thread` fast path: consume a per-CPU direct handoff with ZERO
        // `GLOBAL_PREEMPT_SCHED.lock()` contention!
        if let Some((_tidx, tid, ctx, proc)) = try_take_direct_handoff(cpu_slot) {
            set_cpu_active_exec(cpu_slot, ctx.cr3_phys, tid, false, &proc);
            drop(proc);
            start_lapic_periodic_timer(lapic_cnt);
            let _ = run_forked_ring3_context_keep_timer(&ctx);
            let already_parked = cpu_active_task_idx(cpu_slot) == IDLE_TASK_IDX;
            if !already_parked {
                clear_cpu_active_task_idx_if_no_handoff(cpu_slot);
            }
            drop(crate::sched::smp_preempt::take_deferred_reaped_tasks());
            if !already_parked
                || is_cpu_ring3_work_armed(cpu_slot)
                || has_direct_handoff(cpu_slot)
                || crate::sched::smp_preempt::has_global_ready_hint()
            {
                continue;
            }
        } else {
            let claimed = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                g.as_mut().and_then(|s| s.claim_ready_task_for_cpu(cpu_slot))
            };
            flush_deferred_ap_wake_on_current_cpu();
            drop(crate::sched::smp_preempt::take_deferred_reaped_tasks());
            if let Some((ctx, rem_ready, proc, tid, has_io_dl)) = claimed {
                set_cpu_active_exec(cpu_slot, ctx.cr3_phys, tid, has_io_dl, &proc);
                drop(proc);
                wake_idle_aps_for_ready_count(rem_ready);
                start_lapic_periodic_timer(lapic_cnt);
                let _ = run_forked_ring3_context_keep_timer(&ctx);
                let already_parked = cpu_active_task_idx(cpu_slot) == IDLE_TASK_IDX;
                clear_cpu_active_task_idx_if_no_handoff(cpu_slot);
                drop(crate::sched::smp_preempt::take_deferred_reaped_tasks());
                if !already_parked
                    || is_cpu_ring3_work_armed(cpu_slot)
                    || has_direct_handoff(cpu_slot)
                    || crate::sched::smp_preempt::has_global_ready_hint()
                {
                    continue;
                }
            }
        }
        clear_cpu_active_task_idx_if_no_handoff(cpu_slot);
        set_cpu_idle_polling(cpu_slot, true);
        let mut armed = is_cpu_ring3_work_armed(cpu_slot) || has_direct_handoff(cpu_slot);
        if !armed {
            let poll_deadline = monotonic_ns().saturating_add(ADAPTIVE_IDLE_POLL_NS);
            let mut spins: u32 = 0;
            while is_ap_preempt_session_active() {
                if is_cpu_ring3_work_armed(cpu_slot) || has_direct_handoff(cpu_slot) {
                    armed = true;
                    break;
                }
                spins = spins.wrapping_add(1);
                if (spins & 31) == 0 {
                    let _ = service_local_tlb_shootdown_if_pending(cpu_slot);
                    if monotonic_ns() >= poll_deadline {
                        break;
                    }
                }
                core::hint::spin_loop();
            }
        }
        set_cpu_idle_polling(cpu_slot, false);
        if armed
            || (!can_exit_ap_worker_loop(cpu_slot) && is_ap_preempt_session_active())
        {
            continue;
        }
        finish_warm_ring3_burst();
        clear_cpu_active_proc(cpu_slot);
        stop_lapic_timer();
        deliver_pending_irqs();
        let _ = clear_stale_lapic_isr();
        if !can_exit_ap_worker_loop(cpu_slot) && is_ap_preempt_session_active() {
            continue;
        }
        already_stopped = true;
        break;
    }
    set_cpu_idle_polling(cpu_slot, false);
    if !already_stopped {
        finish_warm_ring3_burst();
        stop_lapic_timer();
        deliver_pending_irqs();
        let _ = clear_stale_lapic_isr();
        clear_cpu_active_proc(cpu_slot);
    }
    clear_cpu_active_task_idx_if_no_handoff(cpu_slot);
}

pub(crate) fn bsp_preempt_supervisor_loop(lapic_initial_count: u32) -> Result<i64, HalError> {
    for slot in 0..MAX_SMP_CPUS {
        PER_CPU_ACTIVE_TASK_IDX[slot].store(IDLE_TASK_IDX, Ordering::Release);
        set_cpu_idle_polling(slot, false);
        clear_cpu_ipi_sent(slot);
        clear_cpu_ring3_work_armed(slot);
    }
    // Only clear BSP (`slot == 0`) halted flag; APs `1..N` already set `PER_CPU_HALTED[slot] = true`
    // before executing `hlt` in `ap_entry_rust` and MUST stay marked halted so the first IPI wakes them!
    set_cpu_halted(0, false);
    LAST_MAIN_EXIT_CODE.store(0, Ordering::Release);
    AP_PREEMPT_LAPIC_COUNT.store(lapic_initial_count, Ordering::Release);
    register_ap_ring3_worker(Some(ap_preempt_worker_entry));
    AP_PREEMPT_SESSION_ACTIVE.store(true, Ordering::SeqCst);

    let mut consecutive_idle_ticks: u32 = 0;
    let mut last_seen_async_gen = crate::sched::SCHED_ASYNC_WAKE_GEN.load(Ordering::Acquire);
    let mut last_seen_net_rx_gen = crate::sched::hw_net_rx_gen();
    loop {
        clear_cpu_ring3_work_armed(0);
        while cpu_active_task_idx(0) != IDLE_TASK_IDX
            && !has_direct_handoff(0)
            && is_ap_preempt_session_active()
        {
            core::hint::spin_loop();
        }
        if let Some((_tidx, tid, ctx, proc)) = try_take_direct_handoff(0) {
            consecutive_idle_ticks = 0;
            set_cpu_active_exec(0, ctx.cr3_phys, tid, false, &proc);
            drop(proc);
            start_lapic_periodic_timer(lapic_initial_count);
            let _ = run_forked_ring3_context_keep_timer(&ctx)?;
            clear_cpu_active_task_idx_if_no_handoff(0);
            continue;
        }
        pump_hw_network_io();
        let now_ns = monotonic_ns();
        let async_gen = crate::sched::SCHED_ASYNC_WAKE_GEN.load(Ordering::Acquire);
        let net_rx_gen = crate::sched::hw_net_rx_gen();
        let net_rx_arrived = net_rx_gen != last_seen_net_rx_gen;
        if net_rx_arrived {
            last_seen_net_rx_gen = net_rx_gen;
            consecutive_idle_ticks = 0;
        }
        if async_gen != last_seen_async_gen {
            last_seen_async_gen = async_gen;
            consecutive_idle_ticks = 0;
        }
        let (vfs_opt, reaped_tasks, step) = {
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                break;
            };
            let vfs_opt = sched.tasks.first().map(|t| Arc::clone(&t.proc.vfs));
            if net_rx_arrived {
                for (idx, t) in sched.tasks.iter_mut().enumerate() {
                    if matches!(t.state, SchedProcState::SleepingUntilNs(_))
                        && !t.sleep_is_post_syscall
                        && t.io_wait_deadline_ns.is_some()
                    {
                        let raw_num = t.ctx.rax & 0xFFFF_FFFF;
                        if !crate::sched::wait_sig::is_mach_rcv_restart_num(raw_num)
                            && !crate::sched::wait_sig::is_sig_wait_restart_num(raw_num)
                        {
                            t.state = SchedProcState::Ready;
                            sched.smp_balancer.note_ready_idx(idx);
                        }
                    }
                }
            }
            if sched.should_run_wake_sweep(now_ns, async_gen) {
                sched.wake_expired_sleepers(now_ns);
            }
            if async_gen != sched.smp_balancer.last_workq_async_gen
                || net_rx_arrived
                || now_ns.saturating_sub(sched.smp_balancer.last_workq_pump_ns) >= 25_000_000
                || now_ns >= sched.smp_balancer.min_workq_timer_deadline_ns
            {
                let _ = sched.pump_all_workqueues();
            }
            let reaped_tasks = sched.take_pruned_inactive_exited_tasks();

            let next_step = if let Some((ctx, rem_ready, proc, tid, has_io_dl)) = sched.claim_ready_task_for_cpu(0) {
                Some(Ok((ctx, rem_ready, proc, tid, has_io_dl)))
            } else {
                clear_cpu_active_task_idx_if_no_handoff(0);
                let any_running = active_ap_runner_count() > 0
                    || any_direct_handoff_pending()
                    || (!is_ap_preempt_session_active()
                        && sched.tasks.iter().any(|t| t.state == SchedProcState::Running));
                let any_timed = sched.has_any_timed_sleeper_or_workq_timer();
                if !any_running && !any_timed {
                    if sched.break_deadlocked_untimed_waiter() {
                        Some(Err((true, false, 0, u64::MAX)))
                    } else {
                        None
                    }
                } else {
                    let idle = idle_other_cpu_count();
                    let rem = if idle > 0 {
                        sched.ready_runnable_count_capped(idle)
                    } else {
                        0
                    };
                    let soonest_dl = sched
                        .smp_balancer
                        .min_sleep_deadline_ns
                        .min(sched.smp_balancer.min_workq_timer_deadline_ns);
                    Some(Err((false, any_running || rem > 0, rem, soonest_dl)))
                }
            };
            (vfs_opt, reaped_tasks, next_step)
        };
        drop(reaped_tasks);
        flush_deferred_ap_wake_on_current_cpu();
        if consecutive_idle_ticks <= 4 || (consecutive_idle_ticks & 3) == 0 {
            if let Some(ref vfs) = vfs_opt {
                if vfs.poll_console_serial_rx() > 0 {
                    consecutive_idle_ticks = 0;
                }
            }
        }

        match step {
            Some(Ok((ctx, rem_ready, proc, tid, has_io_dl))) => {
                consecutive_idle_ticks = 0;
                set_cpu_active_exec(0, ctx.cr3_phys, tid, has_io_dl, &proc);
                drop(proc);
                wake_idle_aps_for_ready_count(rem_ready);
                start_lapic_periodic_timer(lapic_initial_count);
                let _ = run_forked_ring3_context_keep_timer(&ctx)?;
                clear_cpu_active_task_idx_if_no_handoff(0);
            }
            Some(Err((true, _, _, _))) => {
                consecutive_idle_ticks = 0;
                continue;
            }
            Some(Err((false, peers_active, rem_ready, soonest_dl_ns))) => {
                if rem_ready > 0 {
                    wake_idle_aps_for_ready_count(rem_ready);
                }
                if peers_active {
                    consecutive_idle_ticks = 0;
                    set_cpu_idle_polling(0, true);
                    let mut woke_hot = is_cpu_ring3_work_armed(0) || has_direct_handoff(0);
                    if !woke_hot {
                        let poll_deadline = monotonic_ns().saturating_add(ADAPTIVE_IDLE_POLL_NS);
                        let mut spins: u32 = 0;
                        loop {
                            if is_cpu_ring3_work_armed(0)
                                || has_direct_handoff(0)
                                || crate::sched::SCHED_ASYNC_WAKE_GEN.load(Ordering::Acquire)
                                    != last_seen_async_gen
                                || crate::sched::hw_net_rx_gen() != last_seen_net_rx_gen
                            {
                                woke_hot = true;
                                break;
                            }
                            spins = spins.wrapping_add(1);
                            if (spins & 31) == 0 {
                                let _ = service_local_tlb_shootdown_if_pending(0);
                                if monotonic_ns() >= poll_deadline {
                                    break;
                                }
                            }
                            core::hint::spin_loop();
                        }
                    }
                    set_cpu_idle_polling(0, false);
                    if woke_hot || !can_exit_ap_worker_loop(0) {
                        continue;
                    }
                } else {
                    consecutive_idle_ticks = consecutive_idle_ticks.saturating_add(1);
                    if !can_exit_ap_worker_loop(0) {
                        continue;
                    }
                }
                let dl_rem_ns = soonest_dl_ns.saturating_sub(monotonic_ns());
                let idle_lapic_cnt = if consecutive_idle_ticks < 24 || dl_rem_ns <= 22_000_000 {
                    (lapic_initial_count / 3).clamp(125_000, 250_000)
                } else {
                    1_250_000u32
                };
                finish_warm_ring3_burst();
                clear_cpu_active_proc(0);
                let need_rearm = current_lapic_timer_cnt() != idle_lapic_cnt;
                if need_rearm {
                    stop_lapic_timer();
                    deliver_pending_irqs();
                    let _ = clear_stale_lapic_isr();
                    if is_cpu_ring3_work_armed(0) || has_direct_handoff(0) {
                        continue;
                    }
                    start_lapic_periodic_timer(idle_lapic_cnt);
                } else if (consecutive_idle_ticks & 15) == 0 {
                    let _ = clear_stale_lapic_isr();
                }
                clear_cpu_ipi_sent(0);
                if !try_arm_bsp_halt() {
                    continue;
                }
                wait_for_interrupt_once();
                if need_rearm || (consecutive_idle_ticks & 15) == 0 {
                    let _ = clear_stale_lapic_isr();
                }
                set_cpu_halted(0, false);
                clear_cpu_ipi_sent(0);
            }
            None => break,
        }
    }

    finish_warm_ring3_burst();
    stop_lapic_timer();
    set_cpu_idle_polling(0, false);
    set_cpu_halted(0, false);
    clear_cpu_ipi_sent(0);
    AP_PREEMPT_SESSION_ACTIVE.store(false, Ordering::SeqCst);
    for _ in 0..2_000_000 {
        if active_ap_runner_count() == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    register_ap_ring3_worker(None);
    clear_all_direct_handoffs();
    clear_all_cpu_active_procs();
    drop(crate::sched::smp_preempt::take_deferred_reaped_tasks());
    Ok(LAST_MAIN_EXIT_CODE.load(Ordering::Acquire))
}
