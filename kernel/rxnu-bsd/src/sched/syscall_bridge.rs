#![forbid(unsafe_code)]

//! Preemptive Scheduler Ring 3 Syscall Bridge (`fork`/`wait4`/`waitid`/`select`/`poll`/`kevent`/`pthread`/`workq`/`ulock`).

#[path = "spawn_fork_bridge.rs"] mod spawn_fork_bridge;
#[path = "syscall_post_wake.rs"] mod syscall_post_wake;
#[path = "syscall_bridge_p63.rs"] mod syscall_bridge_p63;

use super::*;

use super::ulock_turnstile::{handle_ulock_wait, handle_ulock_wake};
use super::{
    psynch_sched::handle_psynch_trap,
    wait_sig::{
        handle_mach_semaphore_trap, signal_bsdthread_terminate_sem, suspend_or_short_spin_restart,
    },
};

pub(super) fn preempt_syscall_bridge(frame: &SyscallFrame) -> SyscallAction {
    let trace_ctx = if rxnu_trace::is_tracing_any() {
        GLOBAL_PREEMPT_SCHED.lock().as_ref().and_then(|sched| {
            let cur = sched.active_idx();
            sched.tasks.get(cur).map(|t| {
                let selected = if rxnu_trace::is_comm_mode() {
                    rxnu_trace::comm_matches(t.proc.comm.read().as_str())
                } else {
                    rxnu_trace::is_tracing_pid(t.proc.pid)
                };
                (t.proc.pid, t.tid, selected)
            })
        })
    } else {
        None
    };
    let sys_t0 = monotonic_ns();
    {
        static LAST_APPROX_TIME_NS: core::sync::atomic::AtomicU64 =
            core::sync::atomic::AtomicU64::new(0);
        let last = LAST_APPROX_TIME_NS.load(Ordering::Relaxed);
        if sys_t0.saturating_sub(last) >= 250_000
            && LAST_APPROX_TIME_NS
                .compare_exchange_weak(last, sys_t0, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            crate::commpage::update_global_commpage_approx_time(sys_t0);
        }
    }
    let act = preempt_syscall_bridge_inner(frame);
    let active_pid = ap_preempt::current_cpu_active_pid();
    if active_pid != 0 { proc_rusage::record_proc_sys_slice(active_pid, monotonic_ns().saturating_sub(sys_t0)); }
    ap_preempt::flush_deferred_ap_wake_on_current_cpu();
    if let Some((pid, tid, true)) = trace_ctx {
        rxnu_trace::record_bridge_action(pid, tid, decode_xnu_syscall(frame.raw_rax), frame, &act);
    }
    if matches!(act, SyscallAction::ReturnToUser(_) | SyscallAction::ReturnBsdError(_)) {
        let cpu = current_cpu_slot();
        if !cpu_syscall_exit_gen_clean(cpu) {
            let gen_snap = task_exit_gen();
            let switch_opt = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                if let Some(sched) = g.as_mut() {
                    let cur = sched.active_idx();
                    if cur < sched.tasks.len()
                        && (matches!(sched.tasks[cur].state, SchedProcState::Exited(_))
                            || sched.tasks[cur].proc.is_exiting())
                    {
                        sched.tasks[cur].io_wait_deadline_ns = None;
                        if !matches!(sched.tasks[cur].state, SchedProcState::Exited(_)) {
                            sched.tasks[cur].state = SchedProcState::Exited(0);
                            sched.note_has_exited_tasks();
                        }
                        Some(sched.switch_to_next_ready_or_park_cpu(cur))
                    } else {
                        record_cpu_syscall_exit_gen(cpu, gen_snap);
                        None
                    }
                } else {
                    None
                }
            };
            ap_preempt::flush_deferred_ap_wake_on_current_cpu();
            if let Some(next_act) = switch_opt {
                return next_act;
            }
        }
    }
    act
}

fn preempt_syscall_bridge_inner(frame: &SyscallFrame) -> SyscallAction {
    rxnu_hal::smp_tlb::record_cpu_preempt_syscall(current_cpu_slot());
    let decoded = decode_xnu_syscall(frame.raw_rax);
    if matches!(decoded, XnuSyscall::IokitUserClientTrap) {
        let (router, proc) = {
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ReturnToUser(rxnu_mach::KernReturn::Failure.code() as i64);
            };
            let cur = sched.active_idx();
            if cur < sched.tasks.len()
                && (matches!(sched.tasks[cur].state, SchedProcState::Exited(_))
                    || sched.tasks[cur].proc.is_exiting())
            {
                if !matches!(sched.tasks[cur].state, SchedProcState::Exited(_)) {
                    sched.tasks[cur].state = SchedProcState::Exited(0);
                    sched.note_has_exited_tasks();
                }
                return sched.switch_to_next_ready_or_park_cpu(cur);
            }
            sched.stats.mach_traps += 1;
            sched.tasks[cur].syscalls_made += 1;
            sched.tasks[cur].io_wait_deadline_ns = None;
            (Arc::clone(&sched.router), Arc::clone(&sched.tasks[cur].proc))
        };
        let (p5, p6) = {
            let mut vm = proc.task.vm.lock();
            (
                vm.read_user_u64(frame.user_rsp.wrapping_add(8)).unwrap_or(0),
                vm.read_user_u64(frame.user_rsp.wrapping_add(16)).unwrap_or(0),
            )
        };
        return match router.mig_server_ref().handle_fast_trap_100(
            &proc.task,
            rxnu_mach::PortName(frame.arg0_rdi as u32),
            frame.arg1_rsi as u32,
            frame.arg2_rdx,
            frame.arg3_r10,
            frame.arg4_r8,
            frame.arg5_r9,
            p5,
            p6,
        ) {
            Ok(v) => SyscallAction::ReturnToUser(v as i64),
            Err(kr) => SyscallAction::ReturnToUser(kr.code() as i64),
        };
    }

    let pre_cpu = current_cpu_slot();
    if !cpu_syscall_exit_gen_clean(pre_cpu) {
        let gen_snap = task_exit_gen();
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        if let Some(sched) = g.as_mut() {
            let cur = sched.active_idx();
            if cur < sched.tasks.len()
                && (matches!(sched.tasks[cur].state, SchedProcState::Exited(_))
                    || sched.tasks[cur].proc.is_exiting())
            {
                if !matches!(sched.tasks[cur].state, SchedProcState::Exited(_)) {
                    sched.tasks[cur].state = SchedProcState::Exited(0);
                    sched.note_has_exited_tasks();
                }
                return sched.switch_to_next_ready_or_park_cpu(cur);
            }
            record_cpu_syscall_exit_gen(pre_cpu, gen_snap);
        }
    }
    match decoded {
        XnuSyscall::UnixBsd(SYS_EXIT) => {
            let exit_code = (frame.arg0_rdi as i32) & 0xFF;
            let pid = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                let Some(sched) = g.as_mut() else {
                    return SyscallAction::ExitRing3Session(0);
                };
                sched.stats.bsd_syscalls += 1;
                let cur = sched.active_idx();
                sched.tasks[cur].syscalls_made += 1;
                sched.tasks[cur].ctx.rip = frame.user_rip;
                sched.tasks[cur].ctx.rsp = frame.user_rsp;
                if !sched.tasks[cur].proc.try_claim_exit_drain() {
                    sched.tasks[cur].io_wait_deadline_ns = None;
                    sched.tasks[cur].state = SchedProcState::Exited(exit_code);
                    sched.note_has_exited_tasks();
                    return sched.switch_to_next_ready_or_park_cpu(cur);
                }
                sched.tasks[cur].proc.pid
            };
            ap_preempt::drain_sibling_threads_with_code(pid, exit_code);
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ExitRing3Session(exit_code as i64);
            };
            return sched.terminate_current_entry_with_drain(exit_code, true, true);
        }
        XnuSyscall::UnixBsd(crate::syscall::SYS_REBOOT) => {
            let howto = frame.arg0_rdi as u32;
            if (howto & 0x0800) != 0 {
                let drain_pid_opt = {
                    let mut g = GLOBAL_PREEMPT_SCHED.lock();
                    if let Some(sched) = g.as_mut() {
                        let cur = sched.active_idx();
                        if cur < sched.tasks.len()
                            && sched.tasks[cur].proc.pid > 1
                            && sched.tasks[cur].proc.euid.load(Ordering::Acquire) == 0
                        {
                            sched.stats.bsd_syscalls += 1;
                            sched.tasks[cur].syscalls_made += 1;
                            sched.tasks[cur].ctx.rip = frame.user_rip;
                            sched.tasks[cur].ctx.rsp = frame.user_rsp;
                            if !sched.tasks[cur].proc.try_claim_exit_drain() {
                                sched.tasks[cur].io_wait_deadline_ns = None;
                                sched.tasks[cur].state = SchedProcState::Exited(134);
                                sched.note_has_exited_tasks();
                                return sched.switch_to_next_ready_or_park_cpu(cur);
                            }
                            let pid = sched.tasks[cur].proc.pid;
                            let comm_s = sched.tasks[cur].proc.comm.read().clone();
                            rxnu_hal::kprintln!(
                                "[pid {}: {}] intercepted non-PID-1 daemon SYS_REBOOT(RB_PANIC howto=0x{:x}) -> terminating caller process",
                                pid,
                                comm_s,
                                howto
                            );
                            Some(pid)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(pid) = drain_pid_opt {
                    ap_preempt::drain_sibling_threads_with_code(pid, 134);
                    let mut g = GLOBAL_PREEMPT_SCHED.lock();
                    let Some(sched) = g.as_mut() else {
                        return SyscallAction::ExitRing3Session(134);
                    };
                    return sched.terminate_current_entry_with_drain(134, true, true);
                }
            }
        }
        XnuSyscall::UnixBsd(SYS_BSDTHREAD_TERMINATE) => {
            let (proc, cur_tid) = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                let Some(sched) = g.as_mut() else {
                    return SyscallAction::ExitRing3Session(0);
                };
                sched.stats.bsd_syscalls += 1;
                let cur = sched.active_idx();
                sched.tasks[cur].syscalls_made += 1;
                (Arc::clone(&sched.tasks[cur].proc), sched.tasks[cur].tid)
            };
            proc.signals.lock().remove_thread_mask(cur_tid);
            wait_sig::clear_sigsuspend_temp_mask(proc.pid, cur_tid);
            proc.workq_kqueue.read().clear_in_flight_oneshots_for_tid(cur_tid);
            for kq in proc.workloop_kqueues.lock().values() {
                kq.clear_in_flight_oneshots_for_tid(cur_tid);
            }
            crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.on_thread_exit(proc.pid, cur_tid);
            if proc.task.is_single_user_null_bootstrap() {
                let freeaddr = frame.arg0_rdi;
                let freesize = frame.arg1_rsi as usize;
                let kport = frame.arg2_rdx as u32;
                if freeaddr != 0 && freesize > 0 {
                    let _ = proc.task.vm.lock().unmap_range(freeaddr & !0xFFFu64, freesize);
                }
                signal_bsdthread_terminate_sem(&proc, frame.arg3_r10 as u32);
                if kport != 0 {
                    let _ = proc.task.ipc.lock().deallocate_port(rxnu_mach::PortName(kport));
                }
            }
            proc.vfs.phase20.centennial.record_sched_thread_terminate();
            if proc.workq_fast_active.load(Ordering::Acquire) {
                let mut fq = proc.workq_fast.lock();
                if let Some(p) = fq.slots.iter().position(|s| s.tid == cur_tid) {
                    fq.slots.swap_remove(p);
                }
            }
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ExitRing3Session(0);
            };
            sched.remove_workq_pool_binding(&proc, cur_tid);
            return sched.terminate_current_entry(0, false);
        }
        XnuSyscall::UnixBsd(SYS_THREAD_SELFID) => {
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ReturnBsdError(Errno::Esrch.code());
            };
            sched.stats.bsd_syscalls += 1;
            let cur = sched.active_idx();
            sched.tasks[cur].syscalls_made += 1;
            return SyscallAction::ReturnToUser(sched.tasks[cur].tid as i64);
        }
        XnuSyscall::UnixBsd(crate::syscall::SYS_WORKQ_KERNRETURN) => {
            if let Some(fast_act) = workq_sched::try_fast_workq_kernreturn(frame) {
                return fast_act;
            }
            let is_native_opt = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                g.as_mut().and_then(|sched| {
                    let cur = sched.active_idx();
                    if cur < sched.tasks.len()
                        && matches!(sched.tasks[cur].state, SchedProcState::Exited(_))
                    {
                        return Some((sched.switch_to_next_ready_or_park_cpu(cur), 0));
                    }
                    let proc = Arc::clone(&sched.tasks[cur].proc);
                    if proc.task.is_single_user_null_bootstrap() {
                        sched.stats.bsd_syscalls += 1;
                        sched.tasks[cur].syscalls_made += 1;
                        Some(sched.handle_native_workq_kernreturn_deferred(&proc, frame))
                    } else {
                        None
                    }
                })
            };
            if let Some((act, wake_hint)) = is_native_opt {
                if wake_hint > 0 {
                    ap_preempt::wake_idle_aps_for_ready_count(wake_hint);
                }
                return act;
            }
        }
        XnuSyscall::UnixBsd(crate::syscall::SYS_POSIX_SPAWN) => {
            return spawn_fork_bridge::handle_preempt_posix_spawn(frame);
        }
        XnuSyscall::UnixBsd(fk_num @ (SYS_FORK | SYS_VFORK)) => {
            return spawn_fork_bridge::handle_preempt_fork(fk_num, frame);
        }
        XnuSyscall::UnixBsd(
            num @ (SYS_WAIT4 | SYS_WAIT4_NOCANCEL | SYS_WAITID | SYS_WAITID_NOCANCEL),
        ) => {
            return syscall_bridge_p63::handle_preempt_wait_syscall(num, frame);
        }
        XnuSyscall::UnixBsd(SYS_SEMWAIT_SIGNAL | SYS_SEMWAIT_SIGNAL_NOCANCEL) => {
            return wait_sig::handle_nanosleep_or_semwait_syscall(decoded, frame);
        }
        XnuSyscall::UnixBsd(
            num @ (SYS_SELECT
            | SYS_SELECT_NOCANCEL
            | SYS_PSELECT
            | SYS_PSELECT_NOCANCEL
            | SYS_POLL
            | SYS_POLL_NOCANCEL),
        ) => {
            let (router, proc, cur_tid, existing_dl) = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                let Some(sched) = g.as_mut() else {
                    return SyscallAction::ReturnBsdError(Errno::Esrch.code());
                };
                let cur = sched.active_idx();
                if cur < sched.tasks.len()
                    && matches!(sched.tasks[cur].state, SchedProcState::Exited(_))
                {
                    return sched.switch_to_next_ready_or_park_cpu(cur);
                }
                if sched.tasks[cur].io_wait_deadline_ns.is_none() {
                    sched.stats.bsd_syscalls += 1;
                    sched.tasks[cur].syscalls_made += 1;
                }
                (
                    Arc::clone(&sched.router),
                    Arc::clone(&sched.tasks[cur].proc),
                    sched.tasks[cur].tid,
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
                            let cur = sched.active_idx();
                            sched.tasks[cur].io_wait_deadline_ns = None;
                        }
                        if ready == 0 && !is_poll {
                            let _ = router.evaluate_select(&proc, frame, is_pselect, true);
                        }
                        return SyscallAction::ReturnToUser(ready);
                    }
                    if proc.may_have_deliverable_signal_lockfree() && proc.signals.lock().has_deliverable_for_thread(proc.pid, cur_tid) {
                        if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                            let cur = sched.active_idx();
                            sched.tasks[cur].io_wait_deadline_ns = None;
                        }
                        return wait_sig::deliver_pending_signal_or_eintr(&proc, frame);
                    }
                    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                        let cur = sched.active_idx();
                        sched.tasks[cur].io_wait_deadline_ns = Some(eff_dl);
                    }
                    let slice = eff_dl.saturating_sub(now).min(250_000_000);
                    return suspend_or_short_spin_restart(frame, &proc, slice);
                }
                Err(e) => {
                    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                        let cur = sched.active_idx();
                        sched.tasks[cur].io_wait_deadline_ns = None;
                    }
                    return SyscallAction::ReturnBsdError(e.code());
                }
            }
        }
        XnuSyscall::UnixBsd(
            num @ (crate::syscall::SYS_KEVENT | crate::syscall::SYS_KEVENT64),
        ) => {
            return syscall_bridge_p63::handle_preempt_kevent_syscall(num, frame);
        }
        XnuSyscall::UnixBsd(crate::syscall::SYS_IDENTITYSVC)
            if frame.arg0_rdi == 2 || frame.arg0_rdi == 1 =>
        {
            let proc_opt = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                g.as_mut().and_then(|sched| {
                    let cur = sched.active_idx();
                    let p = Arc::clone(&sched.tasks[cur].proc);
                    p.task.is_single_user_null_bootstrap().then(|| {
                        sched.stats.bsd_syscalls += 1;
                        sched.tasks[cur].syscalls_made += 1;
                        (p, sched.tasks[cur].tid)
                    })
                })
            };
            if let Some((proc, cur_tid)) = proc_opt {
                if proc.may_have_deliverable_signal_lockfree() && proc.signals.lock().has_deliverable_for_thread(proc.pid, cur_tid) {
                    return wait_sig::deliver_pending_signal_or_eintr(&proc, frame);
                }
                return suspend_or_short_spin_restart(frame, &proc, 30_000_000_000);
            }
        }
        XnuSyscall::UnixBsd(111 | 410) => return wait_sig::handle_preempt_sigsuspend_syscall(frame),
        XnuSyscall::UnixBsd(SYS_BSDTHREAD_CREATE) => return spawn_fork_bridge::handle_preempt_bsdthread_create(frame),
        XnuSyscall::UnixBsd(SYS_ULOCK_WAIT | SYS_ULOCK_WAIT2_BSD) => {
            return handle_ulock_wait(frame, matches!(decoded, XnuSyscall::UnixBsd(SYS_ULOCK_WAIT2_BSD)));
        }
        XnuSyscall::UnixBsd(SYS_ULOCK_WAKE) => return handle_ulock_wake(frame),
        XnuSyscall::UnixBsd(num @ (271 | 273 | 420)) => return crate::posix_sem::handle_posix_sem_trap(num, frame),
        XnuSyscall::UnixBsd(num @ (297..=309 | 312)) => return handle_psynch_trap(num, frame),
        XnuSyscall::MachTrap(num @ 33..=39) => return handle_mach_semaphore_trap(num, frame),
        _ => {}
    }

    // XNU `current_thread()` / `current_proc()` lock-free per-CPU syscall entry fast path:
    // completely avoids `GLOBAL_PREEMPT_SCHED.lock()` on all steady-state non-restarting syscalls!
    let (router, proc, cur_tid, existing_dl, exit_gen_before) =
        if !matches!(decoded, XnuSyscall::UnixBsd(SYS_EXECVE)) {
            if let Some((r, p, tid, eg)) = ap_preempt::lookup_current_cpu_syscall_fast() {
                (r, p, tid, None, eg)
            } else {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                let Some(sched) = g.as_mut() else {
                    return SyscallAction::ReturnBsdError(Errno::Esrch.code());
                };
                let cur = sched.active_idx();
                if cur < sched.tasks.len()
                    && matches!(sched.tasks[cur].state, SchedProcState::Exited(_))
                {
                    return sched.switch_to_next_ready_or_park_cpu(cur);
                }
                sched.tasks[cur].syscalls_made += 1;
                (
                    Arc::clone(&sched.router),
                    Arc::clone(&sched.tasks[cur].proc),
                    sched.tasks[cur].tid,
                    sched.tasks[cur].io_wait_deadline_ns,
                    task_exit_gen(),
                )
            }
        } else {
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ReturnBsdError(Errno::Esrch.code());
            };
            let cur = sched.active_idx();
            if cur < sched.tasks.len()
                && matches!(sched.tasks[cur].state, SchedProcState::Exited(_))
            {
                return sched.switch_to_next_ready_or_park_cpu(cur);
            }
            sched.tasks[cur].syscalls_made += 1;
            (
                Arc::clone(&sched.router),
                Arc::clone(&sched.tasks[cur].proc),
                sched.tasks[cur].tid,
                sched.tasks[cur].io_wait_deadline_ns,
                task_exit_gen(),
            )
        };

    if matches!(decoded, XnuSyscall::UnixBsd(SYS_EXECVE)) {
        ap_preempt::drain_sibling_threads_before_exec(proc.pid);
    }
    syscall_post_wake::dispatch_and_post_process_syscall(
        decoded,
        frame,
        router,
        proc,
        cur_tid,
        existing_dl,
        exit_gen_before,
    )
}
