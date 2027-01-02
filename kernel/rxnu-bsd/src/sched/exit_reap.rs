//! Preemptive Scheduler Task Exit Bookkeeping, `EVFILT_PROC` Broadcast & Cross-Process Fatal Signal Reaping.

use super::*;

static PENDING_FATAL_SIG_GEN: AtomicU64 = AtomicU64::new(1);

/// Marks that a cross-process signal may have been posted (bumping both fatal-signal reap
/// generation and async sleeper-wakeup generation).
#[inline]
pub fn note_cross_proc_signal_posted() {
    PENDING_FATAL_SIG_GEN.fetch_add(1, Ordering::Release);
    note_sched_async_wake();
}

struct RunningPidBitset {
    low_bits: [u64; 8],
    high_overflow: Vec<u32>,
}

impl RunningPidBitset {
    fn new() -> Self {
        Self {
            low_bits: [0; 8],
            high_overflow: Vec::new(),
        }
    }

    #[inline]
    fn insert(&mut self, pid: u32) {
        let word = (pid as usize) >> 6;
        if word < self.low_bits.len() {
            self.low_bits[word] |= 1u64 << (pid & 63);
        } else if !self.high_overflow.contains(&pid) {
            self.high_overflow.push(pid);
        }
    }

    #[inline]
    fn contains(&self, pid: u32) -> bool {
        let word = (pid as usize) >> 6;
        if word < self.low_bits.len() {
            (self.low_bits[word] & (1u64 << (pid & 63))) != 0
        } else {
            self.high_overflow.contains(&pid)
        }
    }
}

pub(crate) fn notify_proc_all_kqueues_exit(
    target: &BsdProcess,
    exited_pid: u32,
    enc_status: i32,
) {
    target.fds.read().notify_kqueues_proc_exit(exited_pid, enc_status);
    target.workq_kqueue.read().notify_proc_exit(exited_pid, enc_status);
    let workloops: Vec<Arc<crate::kqueue::KqueueInstance>> =
        target.workloop_kqueues.lock().values().cloned().collect();
    for kq in workloops {
        kq.notify_proc_exit(exited_pid, enc_status);
    }
}

impl SchedulerInner {
    /// Wakes or shortens any sleeping `BlockedMachMsgRecv` thread in `proc.pid` when a new
    /// `mk_timer` deadline is armed via `mk_timer_arm` / `mk_timer_arm_leeway`.
    pub(crate) fn on_mk_timer_armed(
        &mut self,
        proc: &Arc<BsdProcess>,
        now_ns: u64,
        next_mk_dl: Option<u64>,
    ) {
        let mut shortened_min: Option<u64> = None;
        for t in &mut self.tasks {
            if t.proc.pid != proc.pid || t.sleep_is_post_syscall {
                continue;
            }
            let SchedProcState::SleepingUntilNs(cur_dl) = t.state else { continue };
            if !matches!(t.ctx.rax & 0xFFFF_FFFF, 0x0100_001F | 0x0100_0020) {
                continue;
            }
            let rp = rxnu_mach::PortName(t.ctx.r8 as u32);
            let ready = {
                let ipc = t.proc.task.ipc.read();
                !ipc.is_active_receive_or_pset(rp)
                    || ipc.pending_messages_on_port_or_pset(rp).unwrap_or(0) > 0
            };
            if ready {
                t.state = SchedProcState::Ready;
                qos_clutch::note_thread_interactive_wakeup(t.tid);
                self.smp_balancer.invalidate_ready_bitmap();
            } else if let Some(mk_dl) = next_mk_dl {
                let slice = mk_dl.saturating_sub(now_ns).clamp(
                    qos_clutch_consts::MK_TIMER_SLEEP_SLICE_MIN_NS,
                    qos_clutch_consts::MK_TIMER_SLEEP_SLICE_MAX_NS,
                );
                let shortened = now_ns.saturating_add(slice);
                if shortened < cur_dl {
                    t.state = SchedProcState::SleepingUntilNs(shortened);
                    shortened_min = Some(shortened_min.map_or(shortened, |m| m.min(shortened)));
                }
            }
        }
        if let Some(dl) = shortened_min {
            self.note_sleep_deadline(dl);
        }
        let _ = self.pump_process_workqueues(proc);
        self.notify_idle_aps_if_ready();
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
            proc.invalidate_wq_clean_cache();
        }
        let _ = self.pump_all_workqueues();
        self.notify_idle_aps_if_ready();
    }

    pub(crate) fn reap_cross_proc_fatal_signals(&mut self) {
        if self.tasks.is_empty() {
            return;
        }
        let sig_gen = PENDING_FATAL_SIG_GEN.load(Ordering::Acquire);
        if sig_gen == self.smp_balancer.last_reaped_sig_gen {
            return;
        }
        self.smp_balancer.last_reaped_sig_gen = sig_gen;

        let mut running_pids = RunningPidBitset::new();
        for t in &self.tasks {
            if t.state == SchedProcState::Running {
                running_pids.insert(t.proc.pid);
            }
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
                && !running_pids.contains(pid)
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

    pub(crate) fn record_task_exit_bookkeeping(
        &mut self,
        cur: usize,
        raw_exit_or_neg_sig: i32,
        terminate_whole_proc: bool,
    ) {
        self.record_task_exit_bookkeeping_with_drain(cur, raw_exit_or_neg_sig, terminate_whole_proc, false);
    }

    pub(crate) fn record_task_exit_bookkeeping_with_drain(
        &mut self,
        cur: usize,
        raw_exit_or_neg_sig: i32,
        terminate_whole_proc: bool,
        owns_drain: bool,
    ) {
        if terminate_whole_proc && !self.tasks[cur].proc.try_commit_exit_bookkeeping(owns_drain) {
            self.tasks[cur].io_wait_deadline_ns = None;
            if !matches!(self.tasks[cur].state, SchedProcState::Exited(_)) {
                self.tasks[cur].state = SchedProcState::Exited(raw_exit_or_neg_sig);
            }
            self.note_has_exited_tasks();
            return;
        }
        if self.tasks[cur].is_main_thread || terminate_whole_proc {
            ap_preempt::record_last_main_exit_code(raw_exit_or_neg_sig as i64);
        }
        if terminate_whole_proc {
            let comm_s = self.tasks[cur].proc.comm.read().clone();
            ap_preempt::record_last_exited_proc(
                self.tasks[cur].proc.pid,
                self.tasks[cur].tid,
                raw_exit_or_neg_sig,
                self.tasks[cur].ctx.rip,
                &comm_s,
            );
        }
        let cur_tid = self.tasks[cur].tid;
        let pid = self.tasks[cur].proc.pid;
        let ppid = self.tasks[cur].proc.vfs.get_registered_ppid(pid);
        let pgid = self.tasks[cur].proc.pgid.load(Ordering::Acquire);
        let uid = self.tasks[cur].proc.euid.load(Ordering::Acquire);
        let enc_status = encode_exit_or_signal_wstatus(raw_exit_or_neg_sig as i64);

        self.tasks[cur].state = SchedProcState::Exited(raw_exit_or_neg_sig);
        self.tasks[cur].io_wait_deadline_ns = None;
        self.tasks[cur].proc.task.clear_thread_suspended(cur_tid);
        self.note_has_exited_tasks();
        let cur_proc = Arc::clone(&self.tasks[cur].proc);
        self.remove_workq_pool_binding(&cur_proc, cur_tid);
        crate::psynch::global_psynch_detach_thread(cur_tid, None, true);
        ulock_turnstile::detach_turnstile_thread(cur_tid, false);
        qos_clutch::detach_clutch_thread(cur_tid);
        if terminate_whole_proc {
            smp_preempt::note_proc_classify_dirty();
            for t in &mut self.tasks {
                if t.proc.pid == pid {
                    if t.tid != cur_tid {
                        if let Some(b) = self.workq_pool.remove(&t.tid) {
                            if let crate::sched::workq_sched::WorkqOwner::Workloop(kqid) = b.owner {
                                if let Some(kq) = t.proc.workloop_kqueues.read().get(&kqid).cloned() {
                                    kq.clear_bound_servicer_tid(t.tid);
                                }
                            }
                        }
                        crate::psynch::global_psynch_detach_thread(t.tid, None, true);
                        ulock_turnstile::detach_turnstile_thread(t.tid, false);
                        qos_clutch::detach_clutch_thread(t.tid);
                    }
                    t.io_wait_deadline_ns = None;
                    t.state = SchedProcState::Exited(raw_exit_or_neg_sig);
                }
            }
            self.tasks[cur].proc.task.clear_suspended_threads();
            self.cleanup_workq_for_pid(pid);
            self.tasks[cur].proc.vfs.posix_sem.close_all_for_pid(pid);
            self.tasks[cur].proc.vfs.work_interval.cleanup_for_pid(pid);
            self.tasks[cur].proc.vfs.coalition_persona.record_process_exit(pid);
            self.tasks[cur].proc.vfs.bsm_audit.cleanup_for_pid(pid);
            crate::sandbox::clear_sandbox_pid_entry(pid);
            rxnu_mig_iokit::cleanup_iosurface_va_cache_for_pid(pid);
            self.tasks[cur].proc.fds.lock().close_all();
            note_fd_io_wake();
            self.tasks[cur].proc.task.ipc.lock().teardown_all_rights();
            self.tasks[cur]
                .proc
                .vfs
                .record_child_exit_for_proc(pid, ppid, pgid, uid, enc_status);
            note_cross_proc_signal_posted();
            self.broadcast_proc_exit_to_kqueues(pid, enc_status);

            for (idx, t) in self.tasks.iter_mut().enumerate() {
                if t.proc.pid != ppid {
                    continue;
                }
                if let SchedProcState::BlockedWait4 {
                    target_pid,
                    status_uptr,
                    rusage_uptr,
                    siginfo_uptr,
                    is_waitid,
                    peek_only,
                } = t.state
                {
                    let caller_pgid = t.proc.pgid.load(Ordering::Acquire);
                    if let Some(reaped) =
                        t.proc
                            .vfs
                            .reap_child_for_parent(ppid, caller_pgid, target_pid, peek_only)
                    {
                        if is_waitid {
                            if siginfo_uptr != 0 {
                                let sb = encode_waitid_siginfo(&reaped);
                                let _ = t.proc.task.vm.lock().write_user_bytes(siginfo_uptr, &sb);
                            }
                            t.ctx.rax = 0;
                        } else {
                            let mut vm = t.proc.task.vm.lock();
                            if status_uptr != 0 {
                                let _ = vm.write_user_bytes(status_uptr, &reaped.wstatus.to_le_bytes());
                            }
                            let _ = crate::macos_cli_clang_git::write_darwin_wait4_rusage_if_present(
                                &mut vm, rusage_uptr, 1_000, 500,
                            );
                            t.ctx.rax = reaped.pid as u64;
                        }
                        t.ctx.rflags &= !1u64;
                        t.state = SchedProcState::Ready;
                        self.smp_balancer.note_ready_idx(idx);
                        if !peek_only {
                            break;
                        }
                    }
                }
            }
            for (idx, t) in self.tasks.iter_mut().enumerate() {
                if t.io_wait_deadline_ns.is_some()
                    && !t.sleep_is_post_syscall
                    && matches!(t.state, SchedProcState::SleepingUntilNs(_))
                    && !matches!(t.ctx.rax & 0xFFFF_FFFF, 0x0100_001F | 0x0100_0020)
                {
                    t.state = SchedProcState::Ready;
                    self.smp_balancer.note_ready_idx(idx);
                }
            }
            let _ = self.pump_all_workqueues();
        } else {
            note_sched_async_wake();
        }
        self.notify_idle_aps_if_ready();
    }

    pub(crate) fn terminate_current_entry(
        &mut self,
        raw_exit_or_neg_sig: i32,
        terminate_whole_proc: bool,
    ) -> SyscallAction {
        self.terminate_current_entry_with_drain(raw_exit_or_neg_sig, terminate_whole_proc, false)
    }

    pub(crate) fn terminate_current_entry_with_drain(
        &mut self,
        raw_exit_or_neg_sig: i32,
        terminate_whole_proc: bool,
        owns_drain: bool,
    ) -> SyscallAction {
        let cur = self.active_idx();
        self.record_task_exit_bookkeeping_with_drain(cur, raw_exit_or_neg_sig, terminate_whole_proc, owns_drain);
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
