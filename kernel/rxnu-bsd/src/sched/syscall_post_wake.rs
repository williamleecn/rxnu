#![forbid(unsafe_code)]

//! Post-Router Preemptive Syscall Wakeups (`EVFILT_WORKLOOP`, Mach IPC, Pipe/Socket Peers),
//! Signal-Scoped `sigsuspend` / `mach_msg_trap` Wake Filtering, and `execve` Finalization.

use super::*;

pub(super) fn dispatch_and_post_process_syscall(
    decoded: XnuSyscall,
    frame: &SyscallFrame,
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    cur_tid: u64,
    existing_dl: Option<u64>,
) -> SyscallAction {
    use crate::syscall::{
        SYS_CLOSE, SYS_CLOSE_NOCANCEL, SYS_CONNECT, SYS_CONNECTX, SYS_CONNECT_NOCANCEL,
        SYS_DISCONNECTX, SYS_GUARDED_CLOSE_NP, SYS_GUARDED_WRITEV_NP, SYS_GUARDED_WRITE_NP,
        SYS_KEVENT_ID, SYS_KEVENT_QOS, SYS_KILL, SYS_PROC_INFO, SYS_PTHREAD_KILL, SYS_PTRACE,
        SYS_SENDFILE, SYS_SENDMSG, SYS_SENDMSG_NOCANCEL, SYS_SENDMSG_X, SYS_SENDTO,
        SYS_SENDTO_NOCANCEL, SYS_SHUTDOWN, SYS_TERMINATE_WITH_PAYLOAD, SYS_WORKQ_OPEN, SYS_WRITE,
        SYS_WRITEV, SYS_WRITEV_NOCANCEL, SYS_WRITE_NOCANCEL,
    };
    let is_fd_close = matches!(decoded, XnuSyscall::UnixBsd(SYS_CLOSE | SYS_CLOSE_NOCANCEL | SYS_GUARDED_CLOSE_NP));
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
            (vm.read_user_u64(frame.arg0_rdi).ok(), vm.read_user_u64(frame.arg0_rdi.wrapping_add(8)).ok())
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
        XnuSyscall::MachTrap(rxnu_hal::arch::MACH_TRAP_MK_TIMER_ARM | rxnu_hal::arch::MACH_TRAP_MK_TIMER_ARM_LEEWAY)
    ) && matches!(act, SyscallAction::ReturnToUser(0))
    {
        note_sched_async_wake();
        let (now, next_mk_dl) = (monotonic_ns(), proc.task.ipc.lock().next_mk_timer_deadline_ns());
        if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
            sched.on_mk_timer_armed(&proc, now, next_mk_dl);
        }
    }
    if is_kobj_mig {
        note_sched_async_wake();
    }
    if is_mach_send && is_mach_complex && !matches!(act, SyscallAction::ReturnToUser(0 | 0x1000_4003 | 0x1000_4004)) {
        mach_wake_targets = None;
    }

    let is_local_wq = matches!(decoded, XnuSyscall::UnixBsd(SYS_KEVENT_QOS | SYS_KEVENT_ID | SYS_WORKQ_OPEN));
    let is_sig_or_kill = match decoded {
        XnuSyscall::UnixBsd(SYS_KILL | SYS_PTHREAD_KILL | SYS_PTRACE | SYS_TERMINATE_WITH_PAYLOAD) => true,
        XnuSyscall::UnixBsd(SYS_PROC_INFO) => (frame.arg0_rdi as u32) == 8,
        _ => false,
    };
    let is_stream_or_sig = is_sig_or_kill
        || is_fd_write
        || is_fd_close
        || matches!(
            decoded,
            XnuSyscall::UnixBsd(
                SYS_SENDTO | SYS_SENDTO_NOCANCEL | SYS_SENDMSG | SYS_SENDMSG_NOCANCEL
                | SYS_SENDMSG_X | SYS_SENDFILE | SYS_CONNECT | SYS_CONNECT_NOCANCEL
                | SYS_CONNECTX | SYS_DISCONNECTX | SYS_SHUTDOWN
            )
        );

    if is_sig_or_kill || (is_stream_or_sig && matches!(act, SyscallAction::ReturnBsdError(code) if code == Errno::Epipe.code())) {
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
                        let raw_num = t.ctx.rax & 0xFFFF_FFFF;
                        let should_wake = if wait_sig::is_sig_wait_restart_num(raw_num) {
                            wait_sig::task_has_sigsuspend_wake(&t.proc, t.tid, raw_num, t.ctx.rdi)
                        } else if wait_sig::is_mach_rcv_restart_num(raw_num) {
                            wait_sig::mach_rcv_port_ready(&t.proc, t.ctx.r8 as u32)
                                || t.proc.signals.lock().has_deliverable_for_thread(t.proc.pid, t.tid)
                        } else {
                            true
                        };
                        if should_wake {
                            t.state = SchedProcState::Ready;
                        }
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
                if is_fd_write && !peer_sig_seen && t.proc.pid != proc.pid && t.proc.signals.lock().has_any_pending_raw() {
                    peer_sig_seen = true;
                }
                if !matches!(t.state, SchedProcState::SleepingUntilNs(_)) || t.sleep_is_post_syscall {
                    continue;
                }
                let raw_num = t.ctx.rax & 0xFFFF_FFFF;
                let is_mach_rcv = wait_sig::is_mach_rcv_restart_num(raw_num);
                let is_sig_wait_only = wait_sig::is_sig_wait_restart_num(raw_num);
                let is_kevent_wait = matches!(raw_num, 0x0200_016B | 0x0200_0171);
                if is_mach_send && is_mach_rcv {
                    if wait_sig::mach_rcv_port_ready(&t.proc, t.ctx.r8 as u32) {
                        t.state = SchedProcState::Ready;
                    }
                } else if is_mach_send && is_kevent_wait {
                    if t.io_wait_deadline_ns.is_some() {
                        t.state = SchedProcState::Ready;
                    }
                } else if is_stream_or_sig && is_sig_wait_only {
                    let sig_ready = wait_sig::task_has_sigsuspend_wake(&t.proc, t.tid, raw_num, t.ctx.rdi);
                    let targeted_non_null_kill = is_sig_or_kill
                        && (t.proc.pid == (frame.arg0_rdi as u32) || t.proc.pid == (frame.arg1_rsi as u32))
                        && !matches!(decoded, XnuSyscall::UnixBsd(SYS_KILL) if frame.arg1_rsi == 0);
                    if t.io_wait_deadline_ns.is_some() && (sig_ready || targeted_non_null_kill) {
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
            let mut saved = frame.to_saved_ring3_context(0, proc.cr3_phys(), current_syscall_user_gs_base());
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
        let (wl_id, nch) = (frame.arg0_rdi, frame.arg2_rdx as usize);
        let sync_wait_ident = proc.task.vm.lock()
            .read_user_bytes(frame.arg1_rsi, nch * crate::kqueue::KeventQosWire::SIZE)
            .ok()
            .and_then(|raw| {
                raw.chunks_exact(crate::kqueue::KeventQosWire::SIZE).rev().find_map(|chunk| {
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
                let saved = frame.to_saved_ring3_context(0, proc.cr3_phys(), current_syscall_user_gs_base());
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

    if let Some(park_act) = wait_sig::try_park_post_syscall_retry(decoded, frame, &proc, cur_tid, existing_dl, &local, &mut act) {
        return park_act;
    }

    if matches!(decoded, XnuSyscall::UnixBsd(SYS_PTHREAD_KILL | SYS_KILL)) && matches!(act, SyscallAction::ReturnToUser(0)) {
        if let Some(sig_act) = wait_sig::deliver_sync_self_signal_on_ok0(&proc, cur_tid, frame) {
            act = sig_act;
        }
    }

    let self_suspended_ctx = if let SyscallAction::ReturnToUser(ret_val) = act {
        proc.task.is_task_or_thread_suspended(cur_tid).then(|| {
            let mut saved = frame.to_saved_ring3_context(ret_val as u64, proc.cr3_phys(), current_syscall_user_gs_base());
            saved.rflags = (saved.rflags & !1u64) | 0x200;
            saved
        })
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
            if matches!(decoded, XnuSyscall::UnixBsd(SYS_EXECVE | crate::syscall::SYS_SIGRETURN | SYS_PTHREAD_KILL | SYS_KILL)) {
                new_ctx.rflags |= 0x200;
                sched.tasks[cur].ctx = *new_ctx;
            }
        }
    }
    act
}
