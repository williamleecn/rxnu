//! Preemptive Scheduler Ring 3 Syscall Bridge (`fork`/`wait4`/`waitid`/`select`/`poll`/`kevent`/`pthread`/`workq`/`ulock`).

#[path = "spawn_fork_bridge.rs"]
mod spawn_fork_bridge;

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
    use crate::syscall::{
        SYS_CLOSE, SYS_CLOSE_NOCANCEL, SYS_CONNECT, SYS_CONNECTX, SYS_CONNECT_NOCANCEL,
        SYS_DISCONNECTX, SYS_GUARDED_CLOSE_NP, SYS_GUARDED_WRITEV_NP, SYS_GUARDED_WRITE_NP,
        SYS_KEVENT_ID, SYS_KEVENT_QOS, SYS_KILL, SYS_PROC_INFO,
        SYS_PTHREAD_KILL, SYS_PTRACE, SYS_SENDFILE, SYS_SENDMSG, SYS_SENDMSG_NOCANCEL,
        SYS_SENDMSG_X, SYS_SENDTO, SYS_SENDTO_NOCANCEL, SYS_SHUTDOWN, SYS_TERMINATE_WITH_PAYLOAD,
        SYS_WORKQ_OPEN, SYS_WRITE, SYS_WRITEV, SYS_WRITEV_NOCANCEL, SYS_WRITE_NOCANCEL,
    };
    let is_fd_close = matches!(
        decoded,
        XnuSyscall::UnixBsd(SYS_CLOSE | SYS_CLOSE_NOCANCEL | SYS_GUARDED_CLOSE_NP)
    );
    let is_fd_write = matches!(
        decoded,
        XnuSyscall::UnixBsd(
            SYS_WRITE | SYS_WRITE_NOCANCEL | SYS_WRITEV | SYS_WRITEV_NOCANCEL
            | SYS_GUARDED_WRITE_NP | SYS_GUARDED_WRITEV_NP
        )
    );
    let pre_close_targets = if is_fd_close {
        proc.fds.lock().resolve_fd_peer_wake_pids(frame.arg0_rdi as i32, true)
    } else {
        None
    };

    let is_mach2 = matches!(decoded, XnuSyscall::MachTrap(rxnu_hal::arch::MACH_TRAP_MACH_MSG2));
    let mut is_mach_send = (is_mach2 && !proc.task.is_single_user_null_bootstrap())
        || (matches!(
            decoded,
            XnuSyscall::MachTrap(rxnu_hal::arch::MACH_TRAP_MACH_MSG | rxnu_hal::arch::MACH_TRAP_MACH_MSG_OVERWRITE)
        ) && (frame.arg1_rsi & 0x1) != 0);
    let mut is_mach_complex = false;
    let mut is_kobj_mig = false;
    let mut mach_wake_targets: Option<[u32; 3]> = None;
    if is_mach_send && frame.arg0_rdi >= 0x1000 {
        let (bits_opt, ports_opt) = {
            let mut vm = proc.task.vm.lock();
            (
                vm.read_user_u64(frame.arg0_rdi).ok(),
                vm.read_user_u64(frame.arg0_rdi.wrapping_add(8)).ok(),
            )
        };
        if let (Some(bits_sz), Some(ports)) = (bits_opt, ports_opt) {
            let msgh_bits = bits_sz as u32;
            is_mach_complex = (msgh_bits & 0x8000_0000) != 0;
            let remote_pn = rxnu_mach::PortName(ports as u32);
            if let Ok(port) = proc.task.ipc.lock().lookup_any_port(remote_pn) {
                if !matches!(port.kobject(), rxnu_mach::KernelObject::None) {
                    is_kobj_mig = true;
                    if !is_mach2 && (frame.arg1_rsi & 0x2) != 0 {
                        is_mach_send = false;
                    } else {
                        mach_wake_targets = Some([proc.pid, 0, 0]);
                    }
                } else {
                    let rcv = port.receiver_pid();
                    let ns = if (msgh_bits & 0x1F) == 17 { port.no_senders_receiver_pid() } else { 0 };
                    if rcv > 0 {
                        mach_wake_targets = Some([proc.pid, rcv, ns]);
                    }
                }
            } else {
                mach_wake_targets = Some([proc.pid, 0, 0]);
            }
        }
    }

    let disp_cpu = current_cpu_slot();
    router.push_active_thread_on_cpu(disp_cpu, Arc::clone(&proc), cur_tid);
    let mut local = SyscallStats::default();
    let mut act = router.dispatch(&proc, frame, &mut local);
    let _ = router.pop_active_thread_on_cpu(disp_cpu);

    if matches!(
        decoded,
        XnuSyscall::MachTrap(
            rxnu_hal::arch::MACH_TRAP_MK_TIMER_ARM | rxnu_hal::arch::MACH_TRAP_MK_TIMER_ARM_LEEWAY
        )
    ) && matches!(act, SyscallAction::ReturnToUser(0))
    {
        note_sched_async_wake();
        let now = monotonic_ns();
        let next_mk_dl = proc.task.ipc.lock().next_mk_timer_deadline_ns();
        if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
            sched.on_mk_timer_armed(&proc, now, next_mk_dl);
        }
    }

    if is_kobj_mig {
        note_sched_async_wake();
    }
    if is_mach_send
        && is_mach_complex
        && !matches!(act, SyscallAction::ReturnToUser(0 | 0x1000_4003 | 0x1000_4004))
    {
        mach_wake_targets = None;
    }

    let is_local_wq =
        matches!(decoded, XnuSyscall::UnixBsd(SYS_KEVENT_QOS | SYS_KEVENT_ID | SYS_WORKQ_OPEN));
    let is_sig_or_kill = match decoded {
        XnuSyscall::UnixBsd(
            SYS_KILL | SYS_PTHREAD_KILL | SYS_PTRACE | SYS_TERMINATE_WITH_PAYLOAD,
        ) => true,
        XnuSyscall::UnixBsd(SYS_PROC_INFO) => (frame.arg0_rdi as u32) == 8,
        _ => false,
    };
    let is_stream_or_sig = is_sig_or_kill
        || is_fd_write
        || is_fd_close
        || matches!(
            decoded,
            XnuSyscall::UnixBsd(
                SYS_SENDTO
                    | SYS_SENDTO_NOCANCEL
                    | SYS_SENDMSG
                    | SYS_SENDMSG_NOCANCEL
                    | SYS_SENDMSG_X
                    | SYS_SENDFILE
                    | SYS_CONNECT
                    | SYS_CONNECT_NOCANCEL
                    | SYS_CONNECTX
                    | SYS_DISCONNECTX
                    | SYS_SHUTDOWN
            )
        );

    if is_sig_or_kill
        || (is_stream_or_sig
            && matches!(act, SyscallAction::ReturnBsdError(code) if code == Errno::Epipe.code()))
    {
        exit_reap::note_cross_proc_signal_posted();
    }

    if is_local_wq {
        note_sched_async_wake();
        if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
            for t in &mut sched.tasks {
                if t.proc.pid == proc.pid {
                    if let SchedProcState::BlockedWorkloopSync { wl_id, waiter_ident } = t.state {
                        let woke = t.proc.workloop_kqueues.lock().get(&wl_id)
                            .map_or(true, |kq| kq.try_consume_workloop_sync_wake(waiter_ident));
                        if woke {
                            t.ctx.rax = 0;
                            t.ctx.rflags &= !1u64;
                            t.state = SchedProcState::Ready;
                        }
                    } else if matches!(t.state, SchedProcState::SleepingUntilNs(_))
                        && !t.sleep_is_post_syscall
                        && t.io_wait_deadline_ns.is_some()
                    {
                        t.state = SchedProcState::Ready;
                    }
                }
            }
            let _ = sched.pump_process_workqueues(&proc);
            sched.notify_idle_aps_if_ready();
        }
    } else if is_stream_or_sig || is_mach_send {
        let fd_wake_targets = if is_fd_close {
            pre_close_targets
        } else if is_fd_write {
            proc.fds.lock().resolve_fd_peer_wake_pids(frame.arg0_rdi as i32, false)
        } else {
            None
        };
        let target_pids: Option<[u32; 5]> = if is_mach_send {
            mach_wake_targets.map(|m| [m[0], m[1], m[2], 0, 0])
        } else if !is_sig_or_kill && (is_fd_write || is_fd_close) {
            fd_wake_targets.map(|f| [proc.pid, f[0], f[1], f[2], f[3]])
        } else {
            None
        };
        if target_pids.is_none() {
            note_sched_async_wake();
        }

        if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
            if is_sig_or_kill {
                sched.wake_expired_sleepers(monotonic_ns());
            }
            if let Some(ref pids) = target_pids {
                let _ = sched.pump_targeted_workqueues_slice(pids);
            } else {
                let _ = sched.pump_all_workqueues();
            }
            let mut peer_sig_seen = false;
            for t in &mut sched.tasks {
                if let Some(ref pids) = target_pids {
                    if t.proc.pid == 0 || !pids.contains(&t.proc.pid) {
                        continue;
                    }
                }
                if is_fd_write
                    && !peer_sig_seen
                    && t.proc.pid != proc.pid
                    && t.proc.signals.lock().has_any_pending_raw()
                {
                    peer_sig_seen = true;
                }
                if !matches!(t.state, SchedProcState::SleepingUntilNs(_)) || t.sleep_is_post_syscall {
                    continue;
                }
                let raw_num = t.ctx.rax & 0xFFFF_FFFF;
                let is_mach_rcv = matches!(raw_num, 0x0100_001F | 0x0100_0020);
                let is_kevent_wait = matches!(raw_num, 0x0200_016B | 0x0200_0171);
                if is_mach_send && is_mach_rcv {
                    let rp = rxnu_mach::PortName(t.ctx.r8 as u32);
                    let ready = {
                        let ipc = t.proc.task.ipc.lock();
                        !ipc.is_active_receive_or_pset(rp)
                            || ipc.pending_messages_on_port_or_pset(rp).unwrap_or(0) > 0
                    };
                    if ready {
                        t.state = SchedProcState::Ready;
                    }
                } else if is_mach_send && is_kevent_wait {
                    if t.io_wait_deadline_ns.is_some() {
                        t.state = SchedProcState::Ready;
                    }
                } else if is_stream_or_sig
                    && (!is_mach_rcv || t.proc.signals.lock().has_deliverable_for_thread(t.proc.pid, t.tid))
                {
                    if t.io_wait_deadline_ns.is_some() {
                        t.state = SchedProcState::Ready;
                    }
                }
            }
            if peer_sig_seen {
                exit_reap::note_cross_proc_signal_posted();
                sched.reap_cross_proc_fatal_signals();
            }
            sched.notify_idle_aps_if_ready();
        }
    }

    if matches!(decoded, XnuSyscall::UnixBsd(crate::syscall::SYS_KEVENT))
        && matches!(act, SyscallAction::ReturnToUser(0))
        && frame.arg3_r10 != 0
        && (frame.arg4_r8 as i32) > 0
    {
        let yield_ns = if frame.arg5_r9 == 0 {
            10_000_000u64
        } else {
            proc.task.vm.lock().read_user_bytes(frame.arg5_r9, 16).ok().map_or(0, |tb| {
                let s = i64::from_le_bytes(tb[0..8].try_into().unwrap()).max(0) as u64;
                let ns = i64::from_le_bytes(tb[8..16].try_into().unwrap()).max(0) as u64;
                s.saturating_mul(1_000_000_000).saturating_add(ns).min(10_000_000)
            })
        };
        if yield_ns > 0 && !proc.signals.lock().has_deliverable_for_thread(proc.pid, cur_tid) {
            let gs_now = current_syscall_user_gs_base();
            let mut saved = frame.to_saved_ring3_context(0, proc.cr3_phys(), gs_now);
            saved.rflags = (saved.rflags & !1u64) | 0x200;
            let dl = monotonic_ns().saturating_add(yield_ns);
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            if let Some(sched) = g.as_mut() {
                sched.stats.bsd_syscalls += local.bsd_syscalls;
                let cur = sched.active_idx();
                if ap_preempt::is_ap_preempt_session_active() {
                    sched.tasks[cur].ctx = saved;
                    sched.tasks[cur].sleep_is_post_syscall = true;
                    sched.tasks[cur].state = SchedProcState::SleepingUntilNs(dl);
                    sched.note_sleep_deadline(dl);
                    return sched.switch_to_next_ready_or_park_cpu(cur);
                } else if let Some(next_idx) = sched.next_ready_or_wake_sleeper_after(cur) {
                    sched.tasks[cur].ctx = saved;
                    sched.tasks[cur].sleep_is_post_syscall = true;
                    sched.tasks[cur].state = SchedProcState::SleepingUntilNs(dl);
                    sched.note_sleep_deadline(dl);
                    sched.set_active_idx(next_idx);
                    sched.tasks[next_idx].state = SchedProcState::Running;
                    sched.context_switches += 1;
                    return SyscallAction::SwitchToRing3Context(sched.tasks[next_idx].ctx);
                }
            }
        }
    }

    if matches!(decoded, XnuSyscall::UnixBsd(crate::syscall::SYS_KEVENT_ID))
        && matches!(act, SyscallAction::ReturnToUser(0))
        && (1..=8).contains(&frame.arg2_rdx)
        && frame.arg1_rsi >= 0x1000
    {
        let wl_id = frame.arg0_rdi;
        let nch = frame.arg2_rdx as usize;
        let sync_wait_ident = proc.task.vm.lock()
            .read_user_bytes(frame.arg1_rsi, nch * crate::kqueue::KeventQosWire::SIZE)
            .ok()
            .and_then(|raw| {
                raw.chunks_exact(crate::kqueue::KeventQosWire::SIZE)
                    .rev()
                    .find_map(|chunk| {
                        let kev = crate::kqueue::KeventQosWire::decode(chunk).ok()?;
                        (kev.filter == crate::kqueue::EVFILT_WORKLOOP
                            && (kev.fflags & crate::kqueue::NOTE_WL_SYNC_WAIT) != 0
                            && (kev.flags & crate::kqueue::EV_DELETE) == 0)
                            .then_some(kev.ident)
                    })
            });
        if let Some(waiter_ident) = sync_wait_ident {
            let pending = proc.workloop_kqueues.lock().get(&wl_id)
                .map_or(false, |kq| !kq.try_consume_workloop_sync_wake(waiter_ident));
            if pending {
                let gs_now = current_syscall_user_gs_base();
                let saved = frame.to_saved_ring3_context(0, proc.cr3_phys(), gs_now);
                let switch_to = {
                    let mut g = GLOBAL_PREEMPT_SCHED.lock();
                    if let Some(sched) = g.as_mut() {
                        sched.stats.bsd_syscalls += local.bsd_syscalls;
                        let cur = sched.active_idx();
                        sched.tasks[cur].io_wait_deadline_ns = None;
                        sched.tasks[cur].ctx = saved;
                        let still_pend = proc.workloop_kqueues.lock().get(&wl_id)
                            .map_or(false, |kq| !kq.try_consume_workloop_sync_wake(waiter_ident));
                        if still_pend && (ap_preempt::is_ap_preempt_session_active() || sched.has_other_active_or_timed_peers(cur)) {
                            let st = SchedProcState::BlockedWorkloopSync { wl_id, waiter_ident };
                            sched.tasks[cur].state = st;
                            sched.note_blocked_state(st);
                            Some(sched.switch_to_next_ready_or_park_cpu(cur))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(next_act) = switch_to {
                    return next_act;
                }
            }
        }
    }

    if matches!(
        decoded,
        XnuSyscall::MachTrap(rxnu_hal::arch::MACH_TRAP_MACH_MSG | rxnu_hal::arch::MACH_TRAP_MACH_MSG_OVERWRITE)
    ) && (frame.arg1_rsi & 0x2) != 0
        && existing_dl.is_some()
        && matches!(act, SyscallAction::ReturnToUser(0x1000_4002))
    {
        act = SyscallAction::ReturnToUser(0x1000_4009);
    }

    if matches!(
        decoded,
        XnuSyscall::MachTrap(rxnu_hal::arch::MACH_TRAP_MACH_MSG | rxnu_hal::arch::MACH_TRAP_MACH_MSG_OVERWRITE)
    ) && (frame.arg1_rsi & 0x2) != 0
        && matches!(act, SyscallAction::ReturnToUser(0x1000_4003))
    {
        let rcv_port = rxnu_mach::PortName(frame.arg4_r8 as u32);
        let active_rcv = proc.task.ipc.lock().is_active_receive_or_pset(rcv_port);
        let fatal_sig = if active_rcv { proc.signals.lock().take_pending_default_terminate() } else { None };
        if !active_rcv {
            act = SyscallAction::ReturnToUser(0x1000_4009);
        } else if let Some(sig) = fatal_sig {
            if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                let cur = sched.active_idx();
                sched.tasks[cur].io_wait_deadline_ns = None;
                return sched.terminate_current_entry(-(sig as i32), true);
            }
            return SyscallAction::ExitRing3Session(-(sig as i64));
        } else if is_multi_task_preempt_active()
            || proc.psynch.is_workq_opened()
            || ap_preempt::is_ap_preempt_session_active()
        {
            let has_timeout = (frame.arg1_rsi & 0x0100) != 0;
            let timeout_ms = frame.arg5_r9;
            if !has_timeout || timeout_ms > 0 {
                let now = monotonic_ns();
                let eff_dl = if has_timeout {
                    existing_dl.unwrap_or_else(|| now.saturating_add(timeout_ms.saturating_mul(1_000_000)))
                } else {
                    now.saturating_add(3_600_000_000_000)
                };
                if now < eff_dl {
                    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                        sched.stats.mach_traps += local.mach_traps;
                        let cur = sched.active_idx();
                        sched.tasks[cur].io_wait_deadline_ns = Some(eff_dl);
                    }
                    let mut rcv_only_frame = *frame;
                    if (rcv_only_frame.arg1_rsi & 0x1) != 0 {
                        rcv_only_frame.arg1_rsi &= !1u64;
                        rcv_only_frame.arg2_rdx = 0;
                    }
                    let max_idle = proc.task.ipc.lock().next_mk_timer_deadline_ns().map_or(
                        qos_clutch_consts::MACH_RCV_DEFAULT_IDLE_SLICE_NS,
                        |dl| dl.saturating_sub(now).clamp(
                            qos_clutch_consts::MK_TIMER_SLEEP_SLICE_MIN_NS,
                            qos_clutch_consts::MK_TIMER_SLEEP_SLICE_MAX_NS,
                        ),
                    );
                    return suspend_or_short_spin_restart(&rcv_only_frame, &proc, (eff_dl - now).min(max_idle));
                }
            }
        }
    }

    if matches!(
        decoded,
        XnuSyscall::UnixBsd(crate::syscall::SYS_SIGWAIT | crate::syscall::SYS_SIGWAIT_NOCANCEL)
    ) && matches!(act, SyscallAction::ReturnBsdError(code) if code == Errno::Eagain.code())
    {
        let now = monotonic_ns();
        let eff_dl = existing_dl.unwrap_or_else(|| now.saturating_add(3_600_000_000_000));
        if now < eff_dl {
            if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                sched.stats.bsd_syscalls += local.bsd_syscalls;
                let cur = sched.active_idx();
                sched.tasks[cur].io_wait_deadline_ns = Some(eff_dl);
            }
            return suspend_or_short_spin_restart(frame, &proc, (eff_dl - now).min(50_000_000));
        }
    }

    if matches!(
        decoded,
        XnuSyscall::UnixBsd(
            SYS_READ | SYS_READ_NOCANCEL | SYS_READV | SYS_READV_NOCANCEL
            | SYS_RECVFROM | SYS_RECVFROM_NOCANCEL | SYS_RECVMSG | SYS_RECVMSG_NOCANCEL
            | SYS_ACCEPT | SYS_ACCEPT_NOCANCEL | crate::syscall::SYS_WRITE
            | crate::syscall::SYS_WRITE_NOCANCEL | crate::syscall::SYS_WRITEV
            | crate::syscall::SYS_WRITEV_NOCANCEL | crate::syscall::SYS_SENDTO
            | crate::syscall::SYS_SENDTO_NOCANCEL | crate::syscall::SYS_SENDMSG
            | crate::syscall::SYS_SENDMSG_NOCANCEL
        )
    ) && matches!(act, SyscallAction::ReturnBsdError(code) if code == Errno::Eagain.code())
        && proc.fds.lock().is_blocking_stream_fd(frame.arg0_rdi as i32)
    {
        if proc.signals.lock().has_deliverable_for_thread(proc.pid, cur_tid) {
            if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                let cur = sched.active_idx();
                sched.tasks[cur].io_wait_deadline_ns = None;
            }
            return wait_sig::deliver_pending_signal_or_eintr(&proc, frame);
        }
        let now = monotonic_ns();
        let eff_dl = existing_dl.unwrap_or_else(|| now.saturating_add(3_600_000_000_000));
        if now < eff_dl {
            if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                sched.stats.bsd_syscalls += local.bsd_syscalls;
                let cur = sched.active_idx();
                sched.tasks[cur].io_wait_deadline_ns = Some(eff_dl);
            }
            return suspend_or_short_spin_restart(frame, &proc, (eff_dl - now).min(100_000_000));
        }
    }

    if matches!(decoded, XnuSyscall::UnixBsd(SYS_PTHREAD_KILL | SYS_KILL))
        && matches!(act, SyscallAction::ReturnToUser(0))
    {
        if let Some(sig_act) = wait_sig::deliver_sync_self_signal_on_ok0(&proc, cur_tid, frame) {
            act = sig_act;
        }
    }

    let self_suspended_ctx = if let SyscallAction::ReturnToUser(ret_val) = act {
        if proc.task.is_task_or_thread_suspended(cur_tid) {
            let gs_now = current_syscall_user_gs_base();
            let mut saved = frame.to_saved_ring3_context(ret_val as u64, proc.cr3_phys(), gs_now);
            saved.rflags = (saved.rflags & !1u64) | 0x200;
            Some(saved)
        } else {
            None
        }
    } else {
        None
    };

    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
        sched.stats.mach_traps += local.mach_traps;
        sched.stats.bsd_syscalls += local.bsd_syscalls;
        sched.stats.mdep_traps += local.mdep_traps;
        sched.stats.spawned_children += local.spawned_children;
        let cur = sched.active_idx();
        sched.tasks[cur].io_wait_deadline_ns = None;
        if let Some(saved_ctx) = self_suspended_ctx {
            if proc.task.is_task_or_thread_suspended(cur_tid) {
                sched.tasks[cur].ctx = saved_ctx;
                sched.tasks[cur].state = SchedProcState::Ready;
                return sched.switch_to_next_ready_or_park_cpu(cur);
            }
        }
        if let SyscallAction::ExitRing3Session(code) = act {
            return sched.terminate_current_entry(code as i32, true);
        }
        if let SyscallAction::SwitchToRing3Context(ref mut new_ctx) = act {
            if matches!(decoded, XnuSyscall::UnixBsd(SYS_EXECVE)) {
                sched.cleanup_workq_for_pid(proc.pid);
                sched.smp_balancer.invalidate_pid_classification(proc.pid);
                for (i, t) in sched.tasks.iter_mut().enumerate() {
                    if i != cur && t.proc.pid == proc.pid {
                        t.state = SchedProcState::Exited(0);
                    }
                }
                sched.note_has_exited_tasks();
                sched.tasks[cur].is_main_thread = true;
            }
            if matches!(
                decoded,
                XnuSyscall::UnixBsd(SYS_EXECVE | crate::syscall::SYS_SIGRETURN | SYS_PTHREAD_KILL | SYS_KILL)
            ) {
                new_ctx.rflags |= 0x200;
                sched.tasks[cur].ctx = *new_ctx;
            }
        }
    }
    act
}
