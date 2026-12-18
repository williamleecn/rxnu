#![forbid(unsafe_code)]

//! Preemptive Scheduler Ring 3 Syscall Bridge (`fork`/`wait4`/`waitid`/`select`/`poll`/`kevent`/`pthread`/`workq`/`ulock`).

#[path = "spawn_fork_bridge.rs"]
mod spawn_fork_bridge;

#[path = "syscall_post_wake.rs"]
mod syscall_post_wake;

use super::*;

use super::ulock_turnstile::{handle_ulock_wait, handle_ulock_wake};
use super::{
    psynch_sched::handle_psynch_trap,
    wait_sig::{
        handle_mach_semaphore_trap, signal_bsdthread_terminate_sem, suspend_or_short_spin_restart,
    },
};

pub(super) fn preempt_syscall_bridge(frame: &SyscallFrame) -> SyscallAction {
    rxnu_hal::smp_tlb::record_cpu_preempt_syscall(current_cpu_slot());
    let decoded = decode_xnu_syscall(frame.raw_rax);
    if matches!(decoded, XnuSyscall::IokitUserClientTrap) {
        let (router, proc) = {
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ReturnToUser(rxnu_mach::KernReturn::Failure.code() as i64);
            };
            let cur = sched.active_idx();
            if cur < sched.tasks.len() && matches!(sched.tasks[cur].state, SchedProcState::Exited(_)) {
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

    {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        if let Some(sched) = g.as_mut() {
            let cur = sched.active_idx();
            if cur < sched.tasks.len() && matches!(sched.tasks[cur].state, SchedProcState::Exited(_)) {
                return sched.switch_to_next_ready_or_park_cpu(cur);
            }
        }
    }
    match decoded {
        XnuSyscall::UnixBsd(SYS_EXIT) => {
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ExitRing3Session(0);
            };
            sched.stats.bsd_syscalls += 1;
            let cur = sched.active_idx();
            sched.tasks[cur].syscalls_made += 1;
            sched.tasks[cur].ctx.rip = frame.user_rip;
            sched.tasks[cur].ctx.rsp = frame.user_rsp;
            return sched.terminate_current_entry((frame.arg0_rdi as i32) & 0xFF, true);
        }
        XnuSyscall::UnixBsd(crate::syscall::SYS_REBOOT) => {
            let howto = frame.arg0_rdi as u32;
            if (howto & 0x0800) != 0 {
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
                        let pid = sched.tasks[cur].proc.pid;
                        let comm_s = sched.tasks[cur].proc.comm.lock().clone();
                        rxnu_hal::kprintln!(
                            "[pid {}: {}] intercepted non-PID-1 daemon SYS_REBOOT(RB_PANIC howto=0x{:x}) -> terminating caller process",
                            pid,
                            comm_s,
                            howto
                        );
                        return sched.terminate_current_entry(134, true);
                    }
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
            proc.workq_kqueue.lock().clear_in_flight_oneshots_for_tid(cur_tid);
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
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ExitRing3Session(0);
            };
            sched.workq_pool.remove(&cur_tid);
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
            let is_native_opt = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                g.as_mut().and_then(|sched| {
                    let cur = sched.active_idx();
                    let proc = Arc::clone(&sched.tasks[cur].proc);
                    if proc.task.is_single_user_null_bootstrap() {
                        sched.stats.bsd_syscalls += 1;
                        sched.tasks[cur].syscalls_made += 1;
                        Some(sched.handle_native_workq_kernreturn(&proc, frame))
                    } else {
                        None
                    }
                })
            };
            if let Some(act) = is_native_opt {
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
            let is_waitid = num == SYS_WAITID || num == SYS_WAITID_NOCANCEL;
            let proc = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                let Some(sched) = g.as_mut() else {
                    return SyscallAction::ReturnBsdError(Errno::Esrch.code());
                };
                sched.stats.bsd_syscalls += 1;
                let cur = sched.active_idx();
                sched.tasks[cur].syscalls_made += 1;
                Arc::clone(&sched.tasks[cur].proc)
            };
            let (req_pid, status_uptr, rusage_uptr, siginfo_uptr, options, peek_only) = if is_waitid {
                let req = match translate_waitid_target(frame.arg0_rdi as u32, frame.arg1_rsi) {
                    Ok(r) => r,
                    Err(e) => return SyscallAction::ReturnBsdError(e.code()),
                };
                let opts = frame.arg3_r10 as i32;
                (req, 0, 0, frame.arg2_rdx, opts, (opts & 0x20) != 0)
            } else {
                (frame.arg0_rdi as i32, frame.arg1_rsi, frame.arg3_r10, 0, frame.arg2_rdx as i32, false)
            };
            let caller_pgid = proc.pgid.load(Ordering::Acquire);
            if let Some(reaped) =
                proc.vfs.reap_child_or_traced_stop(proc.pid, caller_pgid, req_pid, options, peek_only)
            {
                if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                    sched.prune_inactive_exited_tasks();
                }
                if is_waitid {
                    if siginfo_uptr != 0
                        && proc.task.vm.lock().write_user_bytes(siginfo_uptr, &encode_waitid_siginfo(&reaped)).is_err()
                    {
                        return SyscallAction::ReturnBsdError(Errno::Efault.code());
                    }
                    return SyscallAction::ReturnToUser(0);
                } else {
                    let mut vm = proc.task.vm.lock();
                    if status_uptr != 0 && vm.write_user_bytes(status_uptr, &reaped.wstatus.to_le_bytes()).is_err() {
                        return SyscallAction::ReturnBsdError(Errno::Efault.code());
                    }
                    if let Err(e) = crate::macos_cli_clang_git::write_darwin_wait4_rusage_if_present(&mut vm, rusage_uptr, 1_000, 500) {
                        return SyscallAction::ReturnBsdError(e.code());
                    }
                    return SyscallAction::ReturnToUser(reaped.pid as i64);
                }
            }

            let has_matching_live = proc.vfs.has_live_children_for_parent(proc.pid, caller_pgid, req_pid) || {
                let g = GLOBAL_PREEMPT_SCHED.lock();
                g.as_ref()
                    .map(|sched| {
                        sched.tasks.iter().any(|t| {
                            t.proc.pid != proc.pid
                                && !matches!(t.state, SchedProcState::Exited(_))
                                && (t.proc.ppid == proc.pid || t.proc.vfs.get_registered_ppid(t.proc.pid) == proc.pid)
                                && (req_pid < 0
                                    || (req_pid == 0 && t.proc.pgid.load(Ordering::Acquire) == caller_pgid)
                                    || t.proc.pid == (req_pid as u32))
                        })
                    })
                    .unwrap_or(false)
            };
            if !has_matching_live {
                if let Some(reaped) =
                    proc.vfs.reap_child_or_traced_stop(proc.pid, caller_pgid, req_pid, options, peek_only)
                {
                    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                        sched.prune_inactive_exited_tasks();
                    }
                    if is_waitid {
                        if siginfo_uptr != 0
                            && proc.task.vm.lock().write_user_bytes(siginfo_uptr, &encode_waitid_siginfo(&reaped)).is_err()
                        {
                            return SyscallAction::ReturnBsdError(Errno::Efault.code());
                        }
                        return SyscallAction::ReturnToUser(0);
                    }
                    let mut vm = proc.task.vm.lock();
                    if status_uptr != 0 && vm.write_user_bytes(status_uptr, &reaped.wstatus.to_le_bytes()).is_err() {
                        return SyscallAction::ReturnBsdError(Errno::Efault.code());
                    }
                    if let Err(e) = crate::macos_cli_clang_git::write_darwin_wait4_rusage_if_present(&mut vm, rusage_uptr, 1_000, 500) {
                        return SyscallAction::ReturnBsdError(e.code());
                    }
                    return SyscallAction::ReturnToUser(reaped.pid as i64);
                }
                return SyscallAction::ReturnBsdError(Errno::Echild.code());
            }
            if (options & 1) != 0 {
                if is_waitid && siginfo_uptr != 0 {
                    let _ = proc.task.vm.lock().write_user_bytes(siginfo_uptr, &[0u8; DARWIN_SIGINFO_SIZE]);
                }
                return SyscallAction::ReturnToUser(0);
            }
            let gs_now = current_syscall_user_gs_base();
            let saved = frame.to_saved_ring3_context(0, proc.cr3_phys(), gs_now);
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            if let Some(reaped) = proc.vfs.reap_child_for_parent(proc.pid, caller_pgid, req_pid, peek_only) {
                if let Some(sched) = g.as_mut() {
                    sched.prune_inactive_exited_tasks();
                }
                drop(g);
                if is_waitid {
                    if siginfo_uptr != 0
                        && proc.task.vm.lock().write_user_bytes(siginfo_uptr, &encode_waitid_siginfo(&reaped)).is_err()
                    {
                        return SyscallAction::ReturnBsdError(Errno::Efault.code());
                    }
                    return SyscallAction::ReturnToUser(0);
                }
                {
                    let mut vm = proc.task.vm.lock();
                    if status_uptr != 0 && vm.write_user_bytes(status_uptr, &reaped.wstatus.to_le_bytes()).is_err() {
                        return SyscallAction::ReturnBsdError(Errno::Efault.code());
                    }
                    if let Err(e) = crate::macos_cli_clang_git::write_darwin_wait4_rusage_if_present(&mut vm, rusage_uptr, 1_000, 500) {
                        return SyscallAction::ReturnBsdError(e.code());
                    }
                }
                return SyscallAction::ReturnToUser(reaped.pid as i64);
            }
            if let Some(sched) = g.as_mut() {
                let cur = sched.active_idx();
                if ap_preempt::is_ap_preempt_session_active() || sched.has_other_active_or_timed_peers(cur) {
                    sched.tasks[cur].ctx = saved;
                    sched.tasks[cur].state = SchedProcState::BlockedWait4 {
                        target_pid: req_pid, status_uptr, rusage_uptr, siginfo_uptr, is_waitid, peek_only,
                    };
                    return sched.switch_to_next_ready_or_park_cpu(cur);
                }
            }
            let _ = ExitedChildInfo { pid: 0, ppid: 0, pgid: 0, uid: 0, wstatus: 0 };
            return SyscallAction::ReturnBsdError(Errno::Echild.code());
        }
        XnuSyscall::UnixBsd(SYS_NANOSLEEP | SYS_SEMWAIT_SIGNAL | SYS_SEMWAIT_SIGNAL_NOCANCEL) => {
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
                    if proc.signals.lock().has_deliverable_for_thread(proc.pid, cur_tid) {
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
                    let slice = eff_dl.saturating_sub(now).min(15_000_000);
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
            let (router, proc, cur_tid, existing_dl) = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                let Some(sched) = g.as_mut() else {
                    return SyscallAction::ReturnBsdError(Errno::Esrch.code());
                };
                let cur = sched.active_idx();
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
            let is_64 = num == crate::syscall::SYS_KEVENT64;
            let is_workq_k64 = is_64 && ((frame.arg0_rdi as i32) == -1 || ((frame.arg5_r9 as u32) & 0x0020) != 0);
            let apply_changes = existing_dl.is_none();
            let now = monotonic_ns();
            let disp_cpu = current_cpu_slot();
            router.push_active_thread_on_cpu(disp_cpu, Arc::clone(&proc), cur_tid);
            let eval_res = if is_64 {
                router.evaluate_kevent64_once(&proc, frame, apply_changes)
            } else {
                router.evaluate_kevent_once(&proc, frame, apply_changes)
            };
            let _ = router.pop_active_thread_on_cpu(disp_cpu);
            match eval_res {
                Ok(out) => {
                    if apply_changes && (frame.arg2_rdx as i32) > 0 {
                        if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                            let mut woke_sib = false;
                            for t in &mut sched.tasks {
                                if t.proc.pid == proc.pid
                                    && t.tid != cur_tid
                                    && matches!(t.state, SchedProcState::SleepingUntilNs(_))
                                    && !t.sleep_is_post_syscall
                                    && t.io_wait_deadline_ns.is_some()
                                    && matches!(t.ctx.rax & 0xFFFF_FFFF, 0x0200_016B | 0x0200_0171)
                                {
                                    t.state = SchedProcState::Ready;
                                    qos_clutch::note_thread_interactive_wakeup(t.tid);
                                    woke_sib = true;
                                }
                            }
                            if woke_sib {
                                note_sched_async_wake();
                                sched.notify_idle_aps_if_ready();
                            }
                        }
                    }
                    let out_cnt = i64::try_from(out.out_count).unwrap_or(0);
                    let eff_dl = match existing_dl {
                        Some(dl) => dl,
                        None => match out.wait_ns {
                            Some(0) => now,
                            Some(w) => now.saturating_add(w),
                            None => now.saturating_add(3_600_000_000_000),
                        },
                    };
                    if is_workq_k64 || out_cnt > 0 || out.wait_ns == Some(0) || now >= eff_dl {
                        if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                            let cur = sched.active_idx();
                            sched.tasks[cur].io_wait_deadline_ns = None;
                        }
                        return SyscallAction::ReturnToUser(out_cnt);
                    }
                    if proc.signals.lock().has_deliverable_for_thread(proc.pid, cur_tid) {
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
                    let mut slice = eff_dl.saturating_sub(now).min(40_000_000);
                    if let Some(tdl) = out.earliest_timer_dl_ns {
                        slice = slice.min(tdl.saturating_sub(now).max(200_000));
                    }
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

    let (router, proc, cur_tid, existing_dl) = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return SyscallAction::ReturnBsdError(Errno::Esrch.code());
        };
        let cur = sched.active_idx();
        sched.tasks[cur].syscalls_made += 1;
        (
            Arc::clone(&sched.router),
            Arc::clone(&sched.tasks[cur].proc),
            sched.tasks[cur].tid,
            sched.tasks[cur].io_wait_deadline_ns,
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
    )
}
