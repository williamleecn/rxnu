#![forbid(unsafe_code)]

//! Preemptive LAPIC Timer Tick Handler, IDT Page-Fault Bridge, and Supervisor Entry Loops.

use super::*;
use crate::commpage::update_global_commpage_preempt_ticks;
use rxnu_hal::arch::{
    register_page_fault_handler, register_preempt_timer_handler, register_syscall_handler,
    register_user_exception_handler,
};

impl SchedulerInner {
    pub fn on_timer_tick(&mut self, interrupted_ctx: &SavedRing3Context) -> PreemptDecision {
        let cpu = current_cpu_slot();
        rxnu_hal::smp_tlb::record_cpu_preempt_tick(cpu);
        self.timer_ticks += 1;
        if cpu == 0 {
            update_global_commpage_preempt_ticks(self.timer_ticks);
            self.prune_inactive_exited_tasks();
        }

        if self.tasks.is_empty() {
            self.clear_active_idx_on_current_cpu();
            return PreemptDecision::FinishSchedulerLoop(0);
        }
        let now_ns = monotonic_ns();
        if cpu == 0 {
            if (self.timer_ticks & 63) == 0 {
                exit_reap::note_cross_proc_signal_posted();
            }
            self.reap_cross_proc_fatal_signals();
            self.wake_expired_sleepers_without_reap(now_ns);
        } else if now_ns >= self.smp_balancer.min_sleep_deadline_ns {
            self.wake_expired_sleepers_without_reap(now_ns);
        }
        if cpu == 0
            && (now_ns >= self.smp_balancer.min_workq_timer_deadline_ns
                || now_ns.saturating_sub(self.smp_balancer.last_workq_pump_ns) >= 25_000_000)
        {
            let _ = self.pump_all_workqueues();
        }

        let cur = self.active_idx();
        if matches!(self.tasks[cur].state, SchedProcState::Exited(_))
            || self.tasks[cur].proc.is_exiting()
        {
            self.tasks[cur].io_wait_deadline_ns = None;
            if !matches!(self.tasks[cur].state, SchedProcState::Exited(_)) {
                self.tasks[cur].state = SchedProcState::Exited(0);
                self.note_has_exited_tasks();
            }
            if let Some(next_idx) = self.next_ready_after(cur) {
                let dec = self.activate_ready_task_with_signals(next_idx, cur);
                self.notify_idle_aps_if_ready();
                return dec;
            }
            self.clear_active_idx_on_current_cpu();
            return PreemptDecision::FinishSchedulerLoop(0);
        }
        if matches!(
            self.tasks[cur].state,
            SchedProcState::Running | SchedProcState::ParkedWorkq
        ) {
            let cur_tid = self.tasks[cur].tid;
            let disp_opt = if crate::signal::has_any_pending_signal_globally() {
                let proc = Arc::clone(&self.tasks[cur].proc);
                let d = proc
                    .signals
                    .lock()
                    .take_next_disposition_for_thread(proc.pid, cur_tid);
                d.map(|disp| (proc, disp))
            } else {
                None
            };
            if let Some((proc, disp)) = disp_opt {
                match disp {
                    SignalDisposition::InvokeHandler { sig, action } => {
                        if let Some(mut sig_ctx) =
                            wait_sig::build_ring3_signal_handler_context_for_thread(
                                &proc, cur_tid, sig, &action, 0, 0, 0, 0, *interrupted_ctx,
                            )
                        {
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
            self.smp_balancer.refresh_pid_classifications(&self.tasks);
            let online_cpus = self.smp_balancer.online_cpus();
            let cur_bias = self.smp_balancer.task_clutch_prio_bias(&self.tasks[cur]);
            let max_peer_prio = if self.smp_balancer.ready_bitmap_enabled
                && self.smp_balancer.ready_bitmap_synced
                && self.tasks.len() <= smp_preempt::READY_BITMAP_CAP
            {
                let n = self.tasks.len();
                let words = (n + 63) >> 6;
                let mut best: Option<u8> = None;
                for w in 0..words {
                    let mut bits = self.smp_balancer.ready_bitmap[w];
                    while bits != 0 {
                        let bit = bits.trailing_zeros() as usize;
                        bits &= bits - 1;
                        let idx = (w << 6) | bit;
                        if idx == cur || idx >= n {
                            continue;
                        }
                        let t = &self.tasks[idx];
                        if t.state != SchedProcState::Ready
                            || t.proc.task.is_task_or_thread_suspended(t.tid)
                        {
                            continue;
                        }
                        let bias = self.smp_balancer.task_clutch_prio_bias(t);
                        let p = qos_clutch::evaluate_thread_clutch_score_with_bias(
                            t.tid,
                            cpu,
                            online_cpus,
                            bias,
                        )
                        .0;
                        best = Some(best.map_or(p, |b| b.max(p)));
                    }
                }
                best
            } else {
                self.tasks
                    .iter()
                    .enumerate()
                    .filter(|&(i, t)| {
                        i != cur
                            && t.state == SchedProcState::Ready
                            && !t.proc.task.is_task_or_thread_suspended(t.tid)
                    })
                    .map(|(_, t)| {
                        let bias = self.smp_balancer.task_clutch_prio_bias(t);
                        qos_clutch::evaluate_thread_clutch_score_with_bias(
                            t.tid,
                            cpu,
                            online_cpus,
                            bias,
                        )
                        .0
                    })
                    .max()
            };
            if !self.tasks[cur]
                .proc
                .task
                .is_task_or_thread_suspended(self.tasks[cur].tid)
                && max_peer_prio.is_some()
                && qos_clutch::on_running_thread_quantum_tick_with_bias(
                    self.tasks[cur].tid,
                    cur_bias,
                    max_peer_prio,
                )
            {
                return PreemptDecision::ContinueCurrent;
            }
            self.tasks[cur].ctx = *interrupted_ctx;
            self.tasks[cur].preemptions_taken += 1;
            proc_rusage::record_proc_ctx_switch(self.tasks[cur].proc.pid, true);
            self.tasks[cur].state = SchedProcState::Ready;
            self.smp_balancer.note_ready_idx(cur);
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

        while let Some((sleep_idx, deadline)) = self
            .tasks
            .iter()
            .enumerate()
            .filter_map(|(i, t)| match t.state {
                SchedProcState::SleepingUntilNs(d) => Some((i, d)),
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
                    matches!(t.state, SchedProcState::SleepingUntilNs(_))
                        && wait_sig::task_has_sigsuspend_wake(
                            &t.proc,
                            t.tid,
                            t.ctx.rax & 0xFFFF_FFFF,
                            t.ctx.rdi,
                        )
                }) {
                    note_sched_async_wake();
                    break;
                }
                core::hint::spin_loop();
            }
            self.wake_expired_sleepers(monotonic_ns());
            let _ = self.pump_all_workqueues();
            if let Some(ready_idx) = self.next_ready_after(cur) {
                return self.activate_ready_task_with_signals(ready_idx, cur);
            }
            if matches!(self.tasks[sleep_idx].state, SchedProcState::SleepingUntilNs(d) if monotonic_ns() >= d)
                && !self.tasks[sleep_idx]
                    .proc
                    .task
                    .is_task_or_thread_suspended(self.tasks[sleep_idx].tid)
            {
                self.tasks[sleep_idx].state = SchedProcState::Running;
                self.current_idx = sleep_idx;
                self.context_switches += 1;
                return PreemptDecision::SwitchTo(self.tasks[sleep_idx].ctx);
            }
        }

        PreemptDecision::FinishSchedulerLoop(0)
    }
}

fn preempt_page_fault_bridge(fault_va: u64, error_code: u64, cr3_phys: u64) -> bool {
    let cpu = current_cpu_slot();
    let proc_opt = ap_preempt::lookup_cpu_active_proc_for_cr3(cpu, cr3_phys).or_else(|| {
        let found = {
            let g = GLOBAL_PREEMPT_SCHED.lock();
            let sched = g.as_ref()?;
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
        if let Some(ref p) = found {
            ap_preempt::set_cpu_active_proc(cpu, cr3_phys, p);
        }
        found
    });
    let Some(proc) = proc_opt else {
        return false;
    };
    let ok = rxnu_mach::vm::TaskVmSpace::handle_page_fault_unlocked(
        &proc.task.vm,
        fault_va,
        error_code,
    );
    ok
}

fn preempt_timer_bridge(ctx: &SavedRing3Context) -> PreemptDecision {
    if current_cpu_slot() == 0 {
        pump_hw_network_io();
        let vfs_opt = CACHED_PREEMPT_ROOT_VFS.read().as_ref().cloned();
        if let Some(vfs) = vfs_opt {
            if vfs.poll_console_serial_rx() > 0 {
                exit_reap::note_cross_proc_signal_posted();
            }
        }
    }
    let dec = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return PreemptDecision::ContinueCurrent;
        };
        sched.on_timer_tick(ctx)
    };
    ap_preempt::flush_deferred_ap_wake_on_current_cpu();
    dec
}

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
    reset_fast_path_syscalls();
    *CACHED_PREEMPT_ROOT_VFS.lock() = tasks.first().map(|t| Arc::clone(&t.proc.vfs));
    ap_preempt::set_all_cpu_syscall_routers(&router);

    let mut bal = smp_preempt::SmpPreemptBalancer::new_detected();
    bal.enable_ready_bitmap();
    let mut tid_to_idx = BTreeMap::new();
    for (idx, t) in tasks.iter().enumerate() {
        bal.tasks_by_pid.entry(t.proc.pid).or_default().push(idx);
        tid_to_idx.insert(t.tid, idx);
    }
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
        tid_to_idx,
        smp_balancer: bal,
    });

    register_page_fault_handler(Some(preempt_page_fault_bridge));
    register_user_exception_handler(Some(wait_sig::preempt_user_exception_bridge));
    register_syscall_handler(super::preempt_syscall_bridge);
    register_preempt_timer_handler(Some(preempt_timer_bridge));
    debug_hooks::register_all_debug_mig_hooks();

    let run_res = ap_preempt::bsp_preempt_supervisor_loop(lapic_initial_count);

    rxnu_hal::apic::stop_lapic_timer();
    register_preempt_timer_handler(None);
    register_user_exception_handler(None);
    register_page_fault_handler(None);
    ap_preempt::clear_all_cpu_syscall_routers();
    *CACHED_PREEMPT_ROOT_VFS.lock() = None;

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
            + finished.stats.mdep_traps
            + take_fast_path_syscalls(),
        online_cpus: finished.smp_balancer.online_cpus(),
        smp_work_steals: finished.smp_balancer.work_steals(),
    };
    Ok((report, finished.tasks))
}
