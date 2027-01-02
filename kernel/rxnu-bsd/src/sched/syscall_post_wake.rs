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
    exit_gen_before: u64,
) -> SyscallAction {
    use crate::syscall::{
        SYS_CLOSE, SYS_CLOSE_NOCANCEL, SYS_CONNECT, SYS_CONNECTX, SYS_CONNECT_NOCANCEL,
        SYS_DISCONNECTX, SYS_GUARDED_CLOSE_NP, SYS_GUARDED_PWRITE_NP, SYS_GUARDED_WRITEV_NP,
        SYS_GUARDED_WRITE_NP, SYS_KEVENT_ID, SYS_KEVENT_QOS, SYS_KILL, SYS_PROC_INFO,
        SYS_PTHREAD_KILL, SYS_PTRACE, SYS_PWRITE, SYS_PWRITEV, SYS_PWRITEV_NOCANCEL,
        SYS_PWRITE_NOCANCEL, SYS_SENDFILE, SYS_SENDMSG, SYS_SENDMSG_NOCANCEL, SYS_SENDMSG_X,
        SYS_SENDTO, SYS_SENDTO_NOCANCEL, SYS_SHUTDOWN, SYS_TERMINATE_WITH_PAYLOAD, SYS_WORKQ_OPEN,
        SYS_WRITE, SYS_WRITEV, SYS_WRITEV_NOCANCEL, SYS_WRITE_NOCANCEL,
    };
    let is_fd_close = matches!(decoded, XnuSyscall::UnixBsd(SYS_CLOSE | SYS_CLOSE_NOCANCEL | SYS_GUARDED_CLOSE_NP));
    let is_fd_write = matches!(
        decoded,
        XnuSyscall::UnixBsd(
            SYS_WRITE
                | SYS_WRITE_NOCANCEL
                | SYS_WRITEV
                | SYS_WRITEV_NOCANCEL
                | SYS_PWRITE
                | SYS_PWRITE_NOCANCEL
                | SYS_PWRITEV
                | SYS_PWRITEV_NOCANCEL
                | SYS_GUARDED_WRITE_NP
                | SYS_GUARDED_PWRITE_NP
                | SYS_GUARDED_WRITEV_NP
        )
    );
    let pre_close_targets = if is_fd_close {
        proc.fds.read().resolve_fd_peer_wake_pids(frame.arg0_rdi as i32, true)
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
    let mut is_cross_proc_kobj_mig = false;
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
            if let Ok(port) = proc.task.ipc.read().lookup_any_port(remote_pn) {
                if !matches!(port.kobject(), rxnu_mach::KernelObject::None) {
                    is_cross_proc_kobj_mig = match port.kobject() {
                        rxnu_mach::KernelObject::Task { pid, .. }
                        | rxnu_mach::KernelObject::Thread { pid, .. } => *pid != proc.pid,
                        rxnu_mach::KernelObject::Semaphore(_) => true,
                        _ => false,
                    };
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

    let pre_vnode_gen = if is_fd_write || is_fd_close {
        crate::vfs::fsevents::vfs_vnode_wake_gen()
    } else {
        0
    };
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
        proc.invalidate_wq_clean_cache();
        let (now, next_mk_dl) = (monotonic_ns(), proc.task.ipc.read().next_mk_timer_deadline_ns());
        if next_mk_dl.is_some_and(|dl| dl <= now) {
            note_sched_async_wake();
        }
        if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
            sched.on_mk_timer_armed(&proc, now, next_mk_dl);
        }
    }
    if is_cross_proc_kobj_mig {
        note_sched_async_wake();
    }
    if is_mach_send && is_mach_complex && !matches!(act, SyscallAction::ReturnToUser(0 | 0x1000_4003 | 0x1000_4004)) {
        mach_wake_targets = None;
    }

    let is_local_wq = matches!(decoded, XnuSyscall::UnixBsd(SYS_KEVENT_QOS | SYS_KEVENT_ID | SYS_WORKQ_OPEN));
    let is_sig_or_kill = match decoded {
        XnuSyscall::UnixBsd(SYS_KILL | SYS_PTHREAD_KILL | SYS_PTRACE | SYS_TERMINATE_WITH_PAYLOAD) => true,
        XnuSyscall::UnixBsd(SYS_PROC_INFO) => matches!(
            frame.arg0_rdi as u32,
            7 | 8 | 0x11 | 0x12 | 0x13 | 0x14
        ),
        _ => false,
    };
    let is_stream_io = is_fd_write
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
    let is_stream_or_sig = is_sig_or_kill || is_stream_io;

    if is_stream_io {
        note_fd_io_wake();
    }
    if is_sig_or_kill || (is_stream_io && matches!(act, SyscallAction::ReturnBsdError(code) if code == Errno::Epipe.code())) {
        exit_reap::note_cross_proc_signal_posted();
    }

    if is_local_wq {
        proc.invalidate_wq_clean_cache();
        if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
            if let Some(idxs) = sched.smp_balancer.tasks_by_pid.get(&proc.pid).cloned() {
                for idx in idxs {
                    let Some(t) = sched.tasks.get_mut(idx) else {
                        continue;
                    };
                    if t.proc.pid == proc.pid {
                        if let SchedProcState::BlockedWorkloopSync { wl_id, waiter_ident } = t.state {
                            let woke = t.proc.workloop_kqueues.lock().get(&wl_id)
                                .map_or(true, |kq| kq.try_consume_workloop_sync_wake(waiter_ident));
                            if woke {
                                t.ctx.rax = 0;
                                t.ctx.rflags &= !1u64;
                                t.state = SchedProcState::Ready;
                                sched.smp_balancer.note_ready_idx(idx);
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
                                    || (t.proc.may_have_deliverable_signal_lockfree() && t.proc.signals.read().has_deliverable_for_thread(t.proc.pid, t.tid))
                            } else {
                                true
                            };
                            if should_wake {
                                t.state = SchedProcState::Ready;
                                sched.smp_balancer.note_ready_idx(idx);
                            }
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
            proc.fds.read().resolve_fd_peer_wake_pids(frame.arg0_rdi as i32, false)
        } else {
            None
        };
        let is_epipe = is_stream_io
            && matches!(act, SyscallAction::ReturnBsdError(code) if code == Errno::Epipe.code());
        let peerless_no_vnode_io = !is_sig_or_kill
            && !is_mach_send
            && !is_epipe
            && (is_fd_write || is_fd_close)
            && fd_wake_targets == Some([0; 4])
            && crate::vfs::fsevents::vfs_vnode_wake_gen() == pre_vnode_gen;
        let target_pids: Option<[u32; 5]> = if is_mach_send {
            mach_wake_targets.map(|m| [m[0], m[1], m[2], 0, 0])
        } else if !is_sig_or_kill && (is_fd_write || is_fd_close) {
            fd_wake_targets.map(|f| [proc.pid, f[0], f[1], f[2], f[3]])
        } else {
            None
        };
        if !peerless_no_vnode_io {
            if target_pids.is_none() {
                note_sched_async_wake();
            }
            // XNU synchronous `mach_msg(SEND|RCV)` combined wake + park + direct CPU handoff:
            // wakes the target server AND parks the caller waiting for its reply inside ONE
            // `GLOBAL_PREEMPT_SCHED.lock()`, avoiding a second lock roundtrip and IPI VMEXIT!
            let combined_sync_mach_park = if is_mach_send
                && !is_mach2
                && (frame.arg1_rsi & 0x2) != 0
                && matches!(act, SyscallAction::ReturnToUser(0x1000_4003))
                && ap_preempt::is_ap_preempt_session_active()
            {
                let has_timeout = (frame.arg1_rsi & 0x0100) != 0;
                let timeout_ms = frame.arg5_r9;
                if !has_timeout || timeout_ms > 0 {
                    let rcv_port = rxnu_mach::PortName(frame.arg4_r8 as u32);
                    let (active_rcv, next_mk_dl) = {
                        let ipc = proc.task.ipc.read();
                        let active = ipc.is_active_receive_or_pset(rcv_port);
                        let mk_dl = if active { ipc.next_mk_timer_deadline_ns() } else { None };
                        (active, mk_dl)
                    };
                    let has_fatal = active_rcv
                        && proc.may_have_deliverable_signal_lockfree()
                        && proc.signals.read().has_deliverable_for_thread(proc.pid, cur_tid);
                    if active_rcv && !has_fatal {
                        let now = monotonic_ns();
                        let eff_dl = if has_timeout {
                            existing_dl.unwrap_or_else(|| {
                                now.saturating_add(timeout_ms.saturating_mul(1_000_000))
                            })
                        } else {
                            now.saturating_add(3_600_000_000_000)
                        };
                        if now < eff_dl {
                            let mut rcv_only = *frame;
                            rcv_only.arg1_rsi &= !1u64;
                            rcv_only.arg2_rdx = 0;
                            let max_idle = next_mk_dl.map_or(
                                qos_clutch_consts::MACH_RCV_DEFAULT_IDLE_SLICE_NS,
                                |dl| {
                                    dl.saturating_sub(now).clamp(
                                        qos_clutch_consts::MK_TIMER_SLEEP_SLICE_MIN_NS,
                                        qos_clutch_consts::MK_TIMER_SLEEP_SLICE_MAX_NS,
                                    )
                                },
                            );
                            let wake_at = now.saturating_add((eff_dl - now).min(max_idle));
                            let restart_ctx = wait_sig::build_syscall_restart_context(
                                &rcv_only,
                                proc.cr3_phys(),
                                current_syscall_user_gs_base(),
                            );
                            Some((restart_ctx, eff_dl, wake_at))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let mut handoff_act: Option<SyscallAction> = None;
            if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                if is_sig_or_kill {
                    sched.wake_expired_sleepers(monotonic_ns());
                }
                if let Some(ref pids) = target_pids {
                    let _ = sched.pump_targeted_workqueues_slice(pids);
                } else {
                    let _ = sched.pump_all_workqueues();
                }
                let mut preferred_handoff_idx: Option<usize> = None;
                let primary_rcv_pid = mach_wake_targets.map_or(0, |m| m[1]);
                let (mut peer_sig_seen, mut woke_any) = (false, false);

                // Collect target indices in O(threads_of_target_pids) when `target_pids` is known!
                let mut targeted_idxs: Vec<usize> = Vec::new();
                if let Some(ref pids) = target_pids {
                    let mut seen_p = [0u32; 5];
                    let mut seen_n = 0usize;
                    for &pid in pids {
                        if pid == 0 || seen_p[..seen_n].contains(&pid) {
                            continue;
                        }
                        seen_p[seen_n] = pid;
                        seen_n += 1;
                        if let Some(idxs) = sched.smp_balancer.tasks_by_pid.get(&pid) {
                            targeted_idxs.extend_from_slice(idxs);
                        }
                    }
                }
                let scan_len = if target_pids.is_some() {
                    targeted_idxs.len()
                } else {
                    sched.tasks.len()
                };
                for pos in 0..scan_len {
                    let idx = if target_pids.is_some() {
                        targeted_idxs[pos]
                    } else {
                        pos
                    };
                    let Some(t) = sched.tasks.get_mut(idx) else {
                        continue;
                    };
                    if let Some(ref pids) = target_pids {
                        if t.proc.pid == 0 || !pids.contains(&t.proc.pid) { continue; }
                    }
                    if is_fd_write && !peer_sig_seen && t.proc.pid != proc.pid && t.proc.has_any_pending_signal_lockfree() {
                        peer_sig_seen = true;
                    }
                    if !matches!(t.state, SchedProcState::SleepingUntilNs(_)) || t.sleep_is_post_syscall { continue; }
                    let raw_num = t.ctx.rax & 0xFFFF_FFFF;
                    let (is_mach_rcv, is_sig_wait_only) = (wait_sig::is_mach_rcv_restart_num(raw_num), wait_sig::is_sig_wait_restart_num(raw_num));
                    let is_kevent_wait = matches!(raw_num, 0x0200_016B | 0x0200_0171);
                    if is_mach_send && is_mach_rcv {
                        if wait_sig::mach_rcv_port_ready(&t.proc, t.ctx.r8 as u32) {
                            t.state = SchedProcState::Ready;
                            sched.smp_balancer.note_ready_idx(idx);
                            qos_clutch::note_thread_interactive_wakeup(t.tid);
                            woke_any = true;
                            if preferred_handoff_idx.is_none()
                                && primary_rcv_pid != 0
                                && t.proc.pid == primary_rcv_pid
                            {
                                preferred_handoff_idx = Some(idx);
                            }
                        }
                    } else if is_mach_send && is_kevent_wait {
                        if t.io_wait_deadline_ns.is_some() {
                            t.state = SchedProcState::Ready;
                            sched.smp_balancer.note_ready_idx(idx);
                            qos_clutch::note_thread_interactive_wakeup(t.tid);
                            woke_any = true;
                            if preferred_handoff_idx.is_none()
                                && primary_rcv_pid != 0
                                && t.proc.pid == primary_rcv_pid
                            {
                                preferred_handoff_idx = Some(idx);
                            }
                        }
                    } else if is_stream_or_sig && is_sig_wait_only {
                        let sig_ready = wait_sig::task_has_sigsuspend_wake(&t.proc, t.tid, raw_num, t.ctx.rdi);
                        let raw_kill_pid = frame.arg0_rdi as i32;
                        let pgid_match = raw_kill_pid < -1
                            && ((-raw_kill_pid) as u32)
                                == t.proc.pgid.load(Ordering::Acquire);
                        let targeted_non_null_kill = is_sig_or_kill
                            && (t.proc.pid == (frame.arg0_rdi as u32)
                                || t.proc.pid == (frame.arg1_rsi as u32)
                                || pgid_match)
                            && !matches!(decoded, XnuSyscall::UnixBsd(SYS_KILL) if frame.arg1_rsi == 0);
                        if t.io_wait_deadline_ns.is_some() && (sig_ready || targeted_non_null_kill) {
                            t.state = SchedProcState::Ready;
                            sched.smp_balancer.note_ready_idx(idx);
                            qos_clutch::note_thread_interactive_wakeup(t.tid);
                            woke_any = true;
                        }
                    } else if (is_stream_io && !is_mach_rcv)
                        || (is_stream_or_sig && t.proc.may_have_deliverable_signal_lockfree() && t.proc.signals.read().has_deliverable_for_thread(t.proc.pid, t.tid))
                    {
                        if t.io_wait_deadline_ns.is_some() {
                            t.state = SchedProcState::Ready;
                            sched.smp_balancer.note_ready_idx(idx);
                            qos_clutch::note_thread_interactive_wakeup(t.tid);
                            woke_any = true;
                        }
                    }
                }
                if woke_any && target_pids.is_none() {
                    note_sched_async_wake();
                }
                if peer_sig_seen {
                    exit_reap::note_cross_proc_signal_posted();
                    sched.reap_cross_proc_fatal_signals();
                }
                if let Some((restart_ctx, eff_dl, wake_at)) = combined_sync_mach_park {
                    let cur = sched.active_idx();
                    record_fast_path_syscalls(local.mach_traps);
                    if matches!(sched.tasks[cur].state, SchedProcState::Exited(_))
                        || sched.tasks[cur].proc.is_exiting()
                    {
                        sched.tasks[cur].io_wait_deadline_ns = None;
                        if !matches!(sched.tasks[cur].state, SchedProcState::Exited(_)) {
                            sched.tasks[cur].state = SchedProcState::Exited(0);
                            sched.note_has_exited_tasks();
                        }
                        handoff_act = Some(sched.switch_to_next_ready_or_park_cpu(cur));
                    } else if wait_sig::mach_rcv_port_ready(&proc, frame.arg4_r8 as u32) {
                        // Reply already arrived concurrently on another CPU — retry RCV immediately!
                        sched.tasks[cur].io_wait_deadline_ns = Some(eff_dl);
                        ap_preempt::set_cpu_active_has_io_dl(current_cpu_slot(), true);
                        sched.notify_idle_aps_if_ready();
                        handoff_act = Some(SyscallAction::SwitchToRing3Context(restart_ctx));
                    } else {
                        sched.tasks[cur].ctx = restart_ctx;
                        sched.tasks[cur].io_wait_deadline_ns = Some(eff_dl);
                        sched.tasks[cur].sleep_is_post_syscall = false;
                        sched.tasks[cur].state = SchedProcState::SleepingUntilNs(wake_at);
                        sched.note_sleep_deadline(wake_at);
                        if let Some(tidx) = preferred_handoff_idx.filter(|&i| {
                            i != cur
                                && i < sched.tasks.len()
                                && sched.tasks[i].state == SchedProcState::Ready
                                && !sched.tasks[i]
                                    .proc
                                    .task
                                    .is_task_or_thread_suspended(sched.tasks[i].tid)
                        }) {
                            if let Some(next_ctx) = sched.activate_selected_task_for_switch(tidx) {
                                handoff_act = Some(SyscallAction::SwitchToRing3Context(next_ctx));
                            } else {
                                handoff_act = Some(sched.switch_to_next_ready_or_park_cpu(cur));
                            }
                        } else {
                            handoff_act = Some(sched.switch_to_next_ready_or_park_cpu(cur));
                        }
                    }
                } else {
                    sched.notify_idle_aps_if_ready();
                }
            }
            if let Some(next_act) = handoff_act {
                return next_act;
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
                        if matches!(sched.tasks[cur].state, SchedProcState::Exited(_)) || sched.tasks[cur].proc.is_exiting() {
                            if !matches!(sched.tasks[cur].state, SchedProcState::Exited(_)) {
                                sched.tasks[cur].state = SchedProcState::Exited(0);
                                sched.note_has_exited_tasks();
                            }
                            return sched.switch_to_next_ready_or_park_cpu(cur);
                        }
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

    if existing_dl.is_none()
        && self_suspended_ctx.is_none()
        && matches!(act, SyscallAction::ReturnToUser(_) | SyscallAction::ReturnBsdError(_))
        && task_exit_gen() == exit_gen_before
    {
        record_fast_path_syscalls(local.mach_traps + local.bsd_syscalls + local.mdep_traps);
        return act;
    }

    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
        sched.stats.mach_traps += local.mach_traps;
        sched.stats.bsd_syscalls += local.bsd_syscalls;
        sched.stats.mdep_traps += local.mdep_traps;
        sched.stats.spawned_children += local.spawned_children;
        let cur = sched.active_idx();
        sched.tasks[cur].io_wait_deadline_ns = None;
        ap_preempt::set_cpu_active_has_io_dl(current_cpu_slot(), false);
        if matches!(sched.tasks[cur].state, SchedProcState::Exited(_)) || sched.tasks[cur].proc.is_exiting() {
            if !matches!(sched.tasks[cur].state, SchedProcState::Exited(_)) {
                sched.tasks[cur].state = SchedProcState::Exited(0);
            }
            sched.note_has_exited_tasks();
            return sched.switch_to_next_ready_or_park_cpu(cur);
        }
        if let Some(saved_ctx) = self_suspended_ctx {
            if proc.task.is_task_or_thread_suspended(cur_tid) {
                sched.tasks[cur].ctx = saved_ctx;
                sched.tasks[cur].state = SchedProcState::Ready;
                sched.smp_balancer.note_ready_idx(cur);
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
            new_ctx.rflags |= 0x200;
            sched.tasks[cur].ctx = *new_ctx;
        }
    }
    act
}
