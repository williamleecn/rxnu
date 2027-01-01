#![forbid(unsafe_code)]

//! Preemptive `wait4`/`waitid` and `kevent`/`kevent64` blocking & wakeup syscall bridge handlers.

use super::*;

pub(super) fn handle_preempt_wait_syscall(num: u32, frame: &SyscallFrame) -> SyscallAction {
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
                    if let Err(e) = {
                        let (cu, cs) = proc_rusage::get_proc_cpu_accounting(reaped.pid)
                            .map(|(u, s, _, _)| ((u / 1_000).max(1), (s / 1_000).max(1)))
                            .unwrap_or((1_000, 500));
                        crate::macos_cli_clang_git::write_darwin_wait4_rusage_if_present(&mut vm, rusage_uptr, cu, cs)
                    } {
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
                    if let Err(e) = {
                        let (cu, cs) = proc_rusage::get_proc_cpu_accounting(reaped.pid)
                            .map(|(u, s, _, _)| ((u / 1_000).max(1), (s / 1_000).max(1)))
                            .unwrap_or((1_000, 500));
                        crate::macos_cli_clang_git::write_darwin_wait4_rusage_if_present(&mut vm, rusage_uptr, cu, cs)
                    } {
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
                    if let Err(e) = {
                        let (cu, cs) = proc_rusage::get_proc_cpu_accounting(reaped.pid)
                            .map(|(u, s, _, _)| ((u / 1_000).max(1), (s / 1_000).max(1)))
                            .unwrap_or((1_000, 500));
                        crate::macos_cli_clang_git::write_darwin_wait4_rusage_if_present(&mut vm, rusage_uptr, cu, cs)
                    } {
                        return SyscallAction::ReturnBsdError(e.code());
                    }
                }
                return SyscallAction::ReturnToUser(reaped.pid as i64);
            }
            if let Some(sched) = g.as_mut() {
                let cur = sched.active_idx();
                if matches!(sched.tasks[cur].state, SchedProcState::Exited(_)) || sched.tasks[cur].proc.is_exiting() {
                    if !matches!(sched.tasks[cur].state, SchedProcState::Exited(_)) {
                        sched.tasks[cur].state = SchedProcState::Exited(0);
                        sched.note_has_exited_tasks();
                    }
                    return sched.switch_to_next_ready_or_park_cpu(cur);
                }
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

pub(super) fn handle_preempt_kevent_syscall(num: u32, frame: &SyscallFrame) -> SyscallAction {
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
                        let target_kq_fd = frame.arg0_rdi as i32;
                        if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                            let mut woke_sib = false;
                            for (idx, t) in sched.tasks.iter_mut().enumerate() {
                                if t.proc.pid == proc.pid
                                    && t.tid != cur_tid
                                    && matches!(t.state, SchedProcState::SleepingUntilNs(_))
                                    && !t.sleep_is_post_syscall
                                    && t.io_wait_deadline_ns.is_some()
                                    && (t.ctx.rdi as i32) == target_kq_fd
                                    && matches!(t.ctx.rax & 0xFFFF_FFFF, 0x0200_016B | 0x0200_0171)
                                {
                                    t.state = SchedProcState::Ready;
                                    sched.smp_balancer.note_ready_idx(idx);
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
                        if existing_dl.is_some() {
                            if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                                let cur = sched.active_idx();
                                sched.tasks[cur].io_wait_deadline_ns = None;
                            }
                            ap_preempt::set_cpu_active_has_io_dl(current_cpu_slot(), false);
                        }
                        return SyscallAction::ReturnToUser(out_cnt);
                    }
                    if crate::signal::has_any_pending_signal_globally()
                        && proc.signals.lock().has_deliverable_for_thread(proc.pid, cur_tid)
                    {
                        if existing_dl.is_some() {
                            if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                                let cur = sched.active_idx();
                                sched.tasks[cur].io_wait_deadline_ns = None;
                            }
                            ap_preempt::set_cpu_active_has_io_dl(current_cpu_slot(), false);
                        }
                        return wait_sig::deliver_pending_signal_or_eintr(&proc, frame);
                    }
                    let mut slice = eff_dl.saturating_sub(now).min(40_000_000);
                    if let Some(tdl) = out.earliest_timer_dl_ns {
                        slice = slice.min(tdl.saturating_sub(now).max(200_000));
                    }
                    return wait_sig::suspend_or_short_spin_restart_with_dl(
                        frame,
                        &proc,
                        slice,
                        Some(eff_dl),
                    );
                }
                Err(e) => {
                    if existing_dl.is_some() {
                        if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                            let cur = sched.active_idx();
                            sched.tasks[cur].io_wait_deadline_ns = None;
                        }
                        ap_preempt::set_cpu_active_has_io_dl(current_cpu_slot(), false);
                    }
                    return SyscallAction::ReturnBsdError(e.code());
                }
            }
        }
