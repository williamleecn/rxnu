//! Preemptive Scheduler Ring 3 Syscall Bridge (`fork`/`wait4`/`waitid`/`select`/`poll`/`pthread`/`workq`/`ulock`).

use super::*;

use super::ulock_turnstile::{handle_ulock_wait, handle_ulock_wake};
use super::{psynch_sched::handle_psynch_trap, wait_sig::{handle_mach_semaphore_trap, signal_bsdthread_terminate_sem, suspend_or_short_spin_restart}};

pub(super) fn preempt_syscall_bridge(frame: &SyscallFrame) -> SyscallAction {
    rxnu_hal::smp_tlb::record_cpu_preempt_syscall(current_cpu_slot());
    {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        if let Some(sched) = g.as_mut() {
            let cur = sched.active_idx();
            if cur < sched.tasks.len() && matches!(sched.tasks[cur].state, SchedProcState::Exited(_)) {
                return sched.switch_to_next_ready_or_park_cpu(cur);
            }
        }
    }
    let decoded = decode_xnu_syscall(frame.raw_rax);
    match decoded {
        XnuSyscall::UnixBsd(SYS_EXIT) => {
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ExitRing3Session(0);
            };
            sched.stats.bsd_syscalls += 1;
            let cur = sched.active_idx();
            sched.tasks[cur].syscalls_made += 1;
            return sched.terminate_current_entry((frame.arg0_rdi as i32) & 0xFF, true);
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
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .unmap_range(freeaddr & !0xFFFu64, freesize);
                }
                signal_bsdthread_terminate_sem(&proc, frame.arg3_r10 as u32);
                if kport != 0 {
                    let _ = proc
                        .task
                        .ipc
                        .lock()
                        .deallocate_port(rxnu_mach::PortName(kport));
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
            let (router, proc) = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                let Some(sched) = g.as_mut() else {
                    return SyscallAction::ReturnBsdError(Errno::Esrch.code());
                };
                sched.stats.bsd_syscalls += 1;
                let cur = sched.active_idx();
                sched.tasks[cur].syscalls_made += 1;
                (
                    Arc::clone(&sched.router),
                    Arc::clone(&sched.tasks[cur].proc),
                )
            };
            let is_native = proc.task.is_single_user_null_bootstrap();
            let pid_out_uptr = frame.arg0_rdi;
            let path_uptr = frame.arg1_rsi;
            let raw_rdx = frame.arg2_rdx;
            let argv_uptr = frame.arg3_r10;
            let envp_uptr = frame.arg4_r8;

            let parsed = (|| -> crate::errno::BsdResult<_> {
                let mut vm = proc.task.vm.lock();
                let raw_ep = vm
                    .read_user_cstring(path_uptr, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let ep = crate::vfs::resolve_cwd_path(&cwd, &raw_ep)?;
                let mut budget = crate::macos_cli_clang_git_consts::DARWIN_ARG_MAX_BYTES;
                let mut args_vec = crate::macos_cli_clang_git::read_darwin_exec_string_array(
                    &mut vm, argv_uptr, crate::macos_cli_clang_git_consts::CLANG_MAX_EXEC_ARGV, &mut budget,
                )?;
                if args_vec.is_empty() { args_vec.push(ep.clone()); }
                let envs_vec = crate::macos_cli_clang_git::read_darwin_exec_string_array(
                    &mut vm, envp_uptr, crate::macos_cli_clang_git_consts::CLANG_MAX_EXEC_ENVP, &mut budget,
                )?;
                let desc = if raw_rdx >= 0x1000 || (is_native && raw_rdx != 0) {
                    Some(crate::macos_cli_clang_git::decode_darwin24_posix_spawn_args_desc(&mut vm, raw_rdx)?)
                } else if is_native {
                    Some(crate::macos_cli_clang_git::ParsedPosixSpawnArgsDesc::default())
                } else { None };
                Ok((
                    ep,
                    args_vec,
                    envs_vec,
                    desc,
                    vm.is_isolated_cr3(),
                    vm.uses_hardware_pmap(),
                ))
            })();
            let (exec_path, owned_argv, owned_envp, spawn_desc, is_iso_cr3, use_hw_pmap) =
                match parsed {
                    Ok(v) => v,
                    Err(e) => return SyscallAction::ReturnBsdError(e.code()),
                };

            let argv_refs: Vec<&str> = owned_argv.iter().map(|s| s.as_str()).collect();
            let envp_refs: Vec<&str> = if owned_envp.is_empty() {
                alloc::vec![
                    "LAUNCHED_BY=launchd",
                    "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
                    "HOME=/var/root",
                    "TERM=vt100"
                ]
            } else {
                owned_envp.iter().map(|s| s.as_str()).collect()
            };

            let spawn_flags = spawn_desc.as_ref().map(|d| d.attr.flags).unwrap_or(0);
            if (spawn_flags & crate::macos_cli_clang_git_consts::POSIX_SPAWN_SETEXEC) != 0 {
                ap_preempt::drain_sibling_threads_before_exec(proc.pid);
                if let Some(ref d24_desc) = spawn_desc {
                    if let Err(e) = crate::macos_cli_clang_git::apply_darwin24_posix_spawn_to_child(&proc, &proc, d24_desc, proc.current_umask()) {
                        return SyscallAction::ReturnBsdError(e.code());
                    }
                }
                match proc.execve_replace_image(&exec_path, &argv_refs, &envp_refs) {
                    Ok(launch) => {
                        let _ = rxnu_hal::arch::set_active_syscall_user_gs_base(0);
                        let mut new_ctx = SavedRing3Context::new_entry(
                            launch.entry_rip, launch.initial_user_rsp, launch.mh_execute_header_vaddr, proc.cr3_phys(),
                        );
                        new_ctx.rflags |= 0x200;
                        if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                            let cur = sched.active_idx();
                            sched.cleanup_workq_for_pid(proc.pid);
                            for (i, t) in sched.tasks.iter_mut().enumerate() {
                                if i != cur && t.proc.pid == proc.pid { t.state = SchedProcState::Exited(0); }
                            }
                            sched.tasks[cur].is_main_thread = true;
                            sched.tasks[cur].ctx = new_ctx;
                            let _ = sched.pump_all_workqueues();
                            sched.notify_idle_aps_if_ready();
                            if (spawn_flags & crate::macos_cli_clang_git_consts::POSIX_SPAWN_START_SUSPENDED) != 0 {
                                proc.task.set_suspended(true);
                                sched.tasks[cur].state = SchedProcState::Ready;
                                return sched.switch_to_next_ready_or_park_cpu(cur);
                            }
                        }
                        return SyscallAction::SwitchToRing3Context(new_ctx);
                    }
                    Err(e) => return SyscallAction::ReturnBsdError(e.code()),
                }
            }

            if let Err(e) = crate::sandbox::check_posix_spawn_allowed(&proc, &exec_path) {
                return SyscallAction::ReturnBsdError(e.code());
            }
            let cur_euid = proc.euid.load(Ordering::Acquire);
            if let Err(e) = proc.vfs.rlimit_ledger.check_nproc_limit(&proc.vfs, proc.pid, cur_euid) {
                return SyscallAction::ReturnBsdError(e.code());
            }
            let child_pid = proc.vfs.alloc_child_pid();
            proc.vfs.rlimit_ledger.inherit_on_fork(proc.pid, child_pid);
            let child = if is_iso_cr3 {
                match BsdProcess::spawn_isolated_cr3_with_ppid(
                    child_pid,
                    proc.pid,
                    cur_euid,
                    Arc::clone(&proc.vfs),
                ) {
                    Ok(c) => c,
                    Err(e) => return SyscallAction::ReturnBsdError(e.code()),
                }
            } else {
                BsdProcess::spawn_new_with_ppid(
                    child_pid,
                    proc.pid,
                    cur_euid,
                    Arc::clone(&proc.vfs),
                    use_hw_pmap,
                )
            };
            crate::sandbox::inherit_sandbox_to_child(&proc, &child);

            child.umask.store(proc.current_umask(), Ordering::Release);
            let fd_res: crate::errno::BsdResult<()> = (|| {
                if let Some(ref d24_desc) = spawn_desc {
                    *child.fds.lock() = proc.fds.lock().clone_all_for_posix_spawn();
                    child.fds.lock().set_owner_pid(child.pid);
                    *child.cwd.lock() = proc.cwd.lock().clone();
                    crate::macos_cli_clang_git::apply_darwin24_posix_spawn_to_child(&proc, &child, d24_desc, proc.current_umask())?;
                } else if raw_rdx > 0 && raw_rdx < 256 {
                    let inherited = proc.fds.lock().clone_fd_entry(raw_rdx as i32)?;
                    child.fds.lock().install_inherited_fd(1, inherited)?;
                } else {
                    child.fds.lock().close_cloexec_on_exec();
                }
                Ok(())
            })();
            if let Err(e) = fd_res { return SyscallAction::ReturnBsdError(e.code()); }
            let launch = match child.execve_from_vfs(&exec_path, &argv_refs, &envp_refs) {
                Ok(l) => l,
                Err(e) => return SyscallAction::ReturnBsdError(e.code()),
            };
            if (spawn_flags & crate::macos_cli_clang_git_consts::POSIX_SPAWN_START_SUSPENDED) != 0 {
                child.task.set_suspended(true);
            }
            router.mig_server_ref().register_task(&child.task);

            if pid_out_uptr != 0
                && proc
                    .task
                    .vm
                    .lock()
                    .write_user_bytes(pid_out_uptr, &(child_pid as i32).to_le_bytes())
                    .is_err()
            {
                return SyscallAction::ReturnBsdError(Errno::Efault.code());
            }

            let mut child_ctx = SavedRing3Context::new_entry(
                launch.entry_rip,
                launch.initial_user_rsp,
                launch.mh_execute_header_vaddr,
                child.cr3_phys(),
            );
            child_ctx.rflags |= 0x200;
            let child_tid = ((child_pid as u64) << 16) | 1;
            {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                if let Some(sched) = g.as_mut() {
                    sched.stats.spawned_children += 1;
                    sched.tasks.push(ScheduledProcess {
                        proc: child,
                        tid: child_tid,
                        is_main_thread: true,
                        ctx: child_ctx,
                        state: SchedProcState::Ready,
                        preemptions_taken: 0,
                        syscalls_made: 0,
                        io_wait_deadline_ns: None,
                        sleep_is_post_syscall: false,
                    });
                    sched.notify_idle_aps_if_ready();
                }
            }
            return SyscallAction::ReturnToUser(0);
        }
        XnuSyscall::UnixBsd(fk_num @ (SYS_FORK | SYS_VFORK)) => {
            let (router_fk, proc) = {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                let Some(sched) = g.as_mut() else {
                    return SyscallAction::ReturnBsdError(Errno::Esrch.code());
                };
                sched.stats.bsd_syscalls += 1;
                sched.stats.spawned_children += 1;
                let cur = sched.active_idx();
                sched.tasks[cur].syscalls_made += 1;
                (Arc::clone(&sched.router), Arc::clone(&sched.tasks[cur].proc))
            };
            let fk_euid = proc.euid.load(Ordering::Acquire);
            if let Err(e) = proc.vfs.rlimit_ledger.check_nproc_limit(&proc.vfs, proc.pid, fk_euid) {
                return SyscallAction::ReturnBsdError(e.code());
            }
            let child_pid = proc.vfs.alloc_child_pid();
            if fk_num == SYS_VFORK {
                proc.vfs.phase22.fh_mac_mount.record_vfork_event(proc.pid, child_pid);
            }
            let child = match proc.fork_cow_child(child_pid) {
                Ok(c) => c,
                Err(e) => return SyscallAction::ReturnBsdError(e.code()),
            };
            router_fk.mig_server_ref().register_task(&child.task);
            let gs_now = current_syscall_user_gs_base();
            let mut child_ctx =
                frame.to_saved_ring3_context(proc.pid as u64, child.cr3_phys(), gs_now);
            child_ctx.rdx = 1;
            child_ctx.rflags |= 0x200;
            let child_tid = ((child_pid as u64) << 16) | 1;
            {
                let mut g = GLOBAL_PREEMPT_SCHED.lock();
                if let Some(sched) = g.as_mut() {
                    sched.tasks.push(ScheduledProcess {
                        proc: child,
                        tid: child_tid,
                        is_main_thread: true,
                        ctx: child_ctx,
                        state: SchedProcState::Ready,
                        preemptions_taken: 0,
                        syscalls_made: 0,
                        io_wait_deadline_ns: None,
                        sleep_is_post_syscall: false,
                    });
                    sched.notify_idle_aps_if_ready();
                }
            }
            return SyscallAction::ReturnDualToUser(child_pid as i64, 0);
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
                proc.vfs
                    .reap_child_or_traced_stop(proc.pid, caller_pgid, req_pid, options, peek_only)
            {
                if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                    sched.prune_inactive_exited_tasks();
                }
                if is_waitid {
                    if siginfo_uptr != 0
                        && proc
                            .task
                            .vm
                            .lock()
                            .write_user_bytes(siginfo_uptr, &encode_waitid_siginfo(&reaped))
                            .is_err()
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

            let has_matching_live = proc
                .vfs
                .has_live_children_for_parent(proc.pid, caller_pgid, req_pid)
                || {
                    let g = GLOBAL_PREEMPT_SCHED.lock();
                    g.as_ref()
                        .map(|sched| {
                            let cur = sched.active_idx();
                            sched.tasks.iter().enumerate().any(|(i, t)| {
                                i != cur
                                    && !matches!(t.state, SchedProcState::Exited(_))
                                    && t.proc.vfs.get_registered_ppid(t.proc.pid) == proc.pid
                                    && (req_pid < 0
                                        || (req_pid == 0
                                            && t.proc.pgid.load(Ordering::Acquire) == caller_pgid)
                                        || t.proc.pid == (req_pid as u32))
                            })
                        })
                        .unwrap_or(false)
                };
            if !has_matching_live {
                return SyscallAction::ReturnBsdError(Errno::Echild.code());
            }
            if (options & 1) != 0 {
                if is_waitid && siginfo_uptr != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(siginfo_uptr, &[0u8; DARWIN_SIGINFO_SIZE]);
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
                        target_pid: req_pid, status_uptr, rusage_uptr, siginfo_uptr, is_waitid,
                    };
                    return sched.switch_to_next_ready_or_park_cpu(cur);
                }
            }
            let _ = ExitedChildInfo {
                pid: 0,
                ppid: 0,
                pgid: 0,
                uid: 0,
                wstatus: 0,
            };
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
                    let slice = (eff_dl - now).min(15_000_000);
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
        XnuSyscall::UnixBsd(111 | 410) => {
            return wait_sig::handle_preempt_sigsuspend_syscall(frame);
        }
        XnuSyscall::UnixBsd(SYS_BSDTHREAD_CREATE) => {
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
            let cr3 = proc.cr3_phys();
            let tid = proc.alloc_tid();
            let func_rip = frame.arg0_rdi;
            let func_arg = frame.arg1_rsi;
            let stack_top = frame.arg2_rdx & !0xFu64;
            let pthread_or_tls = frame.arg3_r10;

            let has_pthread_reg = proc.pthread_reg.lock().threadstart != 0;
            let (th_ctx, ret_val) = if proc.task.is_single_user_null_bootstrap() || has_pthread_reg {
                let kport = match proc.task.ipc.lock().insert_send_right(
                    rxnu_mach::IpcPort::new_kobject(rxnu_mach::KernelObject::Thread { tid, pid: proc.pid }),
                ) {
                    Ok(p) => p.raw(),
                    Err(_) => return SyscallAction::ReturnBsdError(Errno::Enomem.code()),
                };
                let reg = *proc.pthread_reg.lock();
                if crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.plan_bsdthread_create(
                    proc.pid, func_rip, func_arg, frame.arg2_rdx, pthread_or_tls, frame.arg4_r8 as u32, kport, cr3,
                ).is_err() && reg.threadstart != 0 {
                    let _ = crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.negotiate_bsdthread_register(
                        proc.pid, reg.threadstart, reg.wqthread, reg.pthsize, 0, 0, reg.dispatchqueue_offset, 0, None,
                    );
                }
                let mut planned = match crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.plan_bsdthread_create(
                    proc.pid, func_rip, func_arg, frame.arg2_rdx, pthread_or_tls, frame.arg4_r8 as u32, kport, cr3,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = proc.task.ipc.lock().deallocate_port(rxnu_mach::PortName(kport));
                        return SyscallAction::ReturnBsdError(e.code());
                    }
                };
                {
                    let mut vm = proc.task.vm.lock();
                    if let Some((guard_va, _usable_va, writable_len)) = planned.kernel_stack_vma {
                        let total_len = 4096usize.saturating_add(writable_len as usize);
                        let Ok(actual_guard_va) = vm.map_mach_vm_anonymous_lazy(
                            guard_va, true, false, total_len, 0xFFF, rxnu_mach::vm::VmProt::RW,
                        ) else {
                            drop(vm);
                            let _ = proc.task.ipc.lock().deallocate_port(rxnu_mach::PortName(kport));
                            return SyscallAction::ReturnBsdError(Errno::Enomem.code());
                        };
                        let _ = vm.mprotect_region(actual_guard_va, 4096, rxnu_mach::vm::VmProt::NONE);
                        let delta = actual_guard_va.wrapping_sub(guard_va);
                        if delta != 0 {
                            planned.pthread_va = planned.pthread_va.wrapping_add(delta);
                            planned.stack_top_va = planned.stack_top_va.wrapping_add(delta);
                            planned.tsd_self_slot_va = planned.tsd_self_slot_va.wrapping_add(delta);
                            planned.mach_port_slot_va = planned.mach_port_slot_va.wrapping_add(delta);
                            planned.entry_ctx.rsp = planned.entry_ctx.rsp.wrapping_add(delta);
                            planned.entry_ctx.rdi = planned.pthread_va;
                            planned.entry_ctx.user_gs_base = planned.tsd_self_slot_va;
                            planned.syscall_return_va = planned.pthread_va;
                        }
                    }
                    if vm.write_user_bytes(planned.tsd_self_slot_va, &planned.pthread_va.to_le_bytes()).is_err()
                        || vm.write_user_bytes(planned.mach_port_slot_va, &kport.to_le_bytes()).is_err()
                    {
                        drop(vm);
                        let _ = proc.task.ipc.lock().deallocate_port(rxnu_mach::PortName(kport));
                        return SyscallAction::ReturnBsdError(Errno::Efault.code());
                    }
                }
                proc.register_thread(tid, planned.entry_ctx.user_gs_base);
                (planned.entry_ctx, planned.syscall_return_va as i64)
            } else {
                let mut ctx = SavedRing3Context::new_entry(func_rip, stack_top, func_arg, cr3);
                ctx.user_gs_base = pthread_or_tls;
                proc.register_thread(tid, pthread_or_tls);
                (ctx, tid as i64)
            };
            proc.vfs.phase20.centennial.record_sched_thread_create();

            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ReturnBsdError(Errno::Esrch.code());
            };
            sched.tasks.push(ScheduledProcess {
                proc,
                tid,
                is_main_thread: false,
                ctx: th_ctx,
                state: SchedProcState::Ready,
                preemptions_taken: 0,
                syscalls_made: 0,
                io_wait_deadline_ns: None,
                sleep_is_post_syscall: false,
            });
            sched.notify_idle_aps_if_ready();
            return SyscallAction::ReturnToUser(ret_val);
        }
        XnuSyscall::UnixBsd(SYS_ULOCK_WAIT | SYS_ULOCK_WAIT2_BSD) => {
            return handle_ulock_wait(
                frame,
                matches!(decoded, XnuSyscall::UnixBsd(SYS_ULOCK_WAIT2_BSD)),
            );
        }
        XnuSyscall::UnixBsd(SYS_ULOCK_WAKE) => {
            return handle_ulock_wake(frame);
        }
        XnuSyscall::UnixBsd(num @ (271 | 273 | 420)) => return crate::posix_sem::handle_posix_sem_trap(num, frame),
        XnuSyscall::UnixBsd(num @ (297..=309 | 312)) => {
            return handle_psynch_trap(num, frame);
        }
        XnuSyscall::MachTrap(num @ 33..=39) => {
            return handle_mach_semaphore_trap(num, frame);
        }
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
    let disp_cpu = current_cpu_slot();
    router.push_active_thread_on_cpu(disp_cpu, Arc::clone(&proc), cur_tid);
    let mut local = SyscallStats::default();
    let mut act = router.dispatch(&proc, frame, &mut local);
    let _ = router.pop_active_thread_on_cpu(disp_cpu);
    use crate::syscall::{
        SYS_CLOSE, SYS_CLOSE_NOCANCEL, SYS_CONNECT, SYS_CONNECT_NOCANCEL, SYS_KEVENT64,
        SYS_KEVENT_ID, SYS_KEVENT_QOS, SYS_KILL, SYS_PTHREAD_KILL, SYS_PTRACE, SYS_SENDMSG,
        SYS_SENDMSG_NOCANCEL, SYS_SENDTO, SYS_SENDTO_NOCANCEL, SYS_WORKQ_OPEN, SYS_WRITE,
        SYS_WRITEV, SYS_WRITEV_NOCANCEL, SYS_WRITE_NOCANCEL,
    };
    let is_local_wq = matches!(decoded, XnuSyscall::UnixBsd(SYS_KEVENT_QOS | SYS_KEVENT_ID | SYS_KEVENT64 | SYS_WORKQ_OPEN));
    let is_stream_or_sig = matches!(
        decoded,
        XnuSyscall::UnixBsd(
            SYS_KILL | SYS_PTHREAD_KILL | SYS_PTRACE | crate::syscall::SYS_PROC_INFO | crate::syscall::SYS_TERMINATE_WITH_PAYLOAD | SYS_WRITE | SYS_WRITE_NOCANCEL | SYS_WRITEV | SYS_WRITEV_NOCANCEL
            | SYS_SENDTO | SYS_SENDTO_NOCANCEL | SYS_SENDMSG | SYS_SENDMSG_NOCANCEL | SYS_CONNECT
            | SYS_CONNECT_NOCANCEL | SYS_CLOSE | SYS_CLOSE_NOCANCEL
        )
    );
    let is_mach_send = matches!(decoded, XnuSyscall::MachTrap(rxnu_hal::arch::MACH_TRAP_MACH_MSG2))
        || (matches!(decoded, XnuSyscall::MachTrap(rxnu_hal::arch::MACH_TRAP_MACH_MSG | rxnu_hal::arch::MACH_TRAP_MACH_MSG_OVERWRITE)) && (frame.arg1_rsi & 0x1) != 0);

    if is_local_wq {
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
                    }
                }
            }
            let _ = sched.pump_process_workqueues(&proc);
            sched.notify_idle_aps_if_ready();
        }
    } else if is_stream_or_sig || is_mach_send {
        if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
            if matches!(decoded, XnuSyscall::UnixBsd(SYS_KILL | SYS_PTHREAD_KILL | crate::syscall::SYS_PROC_INFO | crate::syscall::SYS_TERMINATE_WITH_PAYLOAD)) {
                sched.wake_expired_sleepers(monotonic_ns());
            }
            let _ = sched.pump_all_workqueues();
            for t in &mut sched.tasks {
                if !matches!(t.state, SchedProcState::SleepingUntilNs(_)) || t.sleep_is_post_syscall {
                    continue;
                }
                let is_mach_rcv = matches!(t.ctx.rax & 0xFFFF_FFFF, 0x0100_001F | 0x0100_0020);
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
                } else if is_stream_or_sig && (!is_mach_rcv || t.proc.signals.lock().has_deliverable_for_thread(t.proc.pid, t.tid)) {
                    if t.io_wait_deadline_ns.is_some() {
                        t.state = SchedProcState::Ready;
                    }
                }
            }
            sched.notify_idle_aps_if_ready();
        }
    }

    if matches!(decoded, XnuSyscall::UnixBsd(crate::syscall::SYS_KEVENT_ID))
        && matches!(act, SyscallAction::ReturnToUser(0))
        && (1..=8).contains(&frame.arg2_rdx)
        && frame.arg1_rsi >= 0x1000
    {
        let wl_id = frame.arg0_rdi;
        let nch = frame.arg2_rdx as usize;
        let last_off = (nch - 1) * crate::kqueue::KeventQosWire::SIZE;
        let sync_wait_ident = proc.task.vm.lock()
            .read_user_bytes(frame.arg1_rsi.saturating_add(last_off as u64), crate::kqueue::KeventQosWire::SIZE)
            .ok().and_then(|raw| crate::kqueue::KeventQosWire::decode(&raw).ok())
            .and_then(|kev| {
                (kev.filter == crate::kqueue::EVFILT_WORKLOOP
                    && (kev.fflags & crate::kqueue::NOTE_WL_SYNC_WAIT) != 0
                    && (kev.flags & crate::kqueue::EV_DELETE) == 0).then_some(kev.ident)
            });
        if let Some(waiter_ident) = sync_wait_ident {
            let pending = proc
                .workloop_kqueues
                .lock()
                .get(&wl_id)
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
                            sched.tasks[cur].state = SchedProcState::BlockedWorkloopSync {
                                wl_id,
                                waiter_ident,
                            };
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
        XnuSyscall::MachTrap(
            rxnu_hal::arch::MACH_TRAP_MACH_MSG | rxnu_hal::arch::MACH_TRAP_MACH_MSG_OVERWRITE
        )
    ) && (frame.arg1_rsi & 0x2) != 0
        && existing_dl.is_some()
        && matches!(act, SyscallAction::ReturnToUser(0x1000_4002))
    {
        act = SyscallAction::ReturnToUser(0x1000_4009);
    }

    if matches!(
        decoded,
        XnuSyscall::MachTrap(
            rxnu_hal::arch::MACH_TRAP_MACH_MSG | rxnu_hal::arch::MACH_TRAP_MACH_MSG_OVERWRITE
        )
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
                    let max_idle = proc.task.ipc.lock().next_mk_timer_deadline_ns()
                        .map_or(250_000_000, |dl| dl.saturating_sub(now).clamp(5_000_000, 50_000_000));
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
            SYS_READ
                | SYS_READ_NOCANCEL
                | SYS_READV
                | SYS_READV_NOCANCEL
                | SYS_RECVFROM
                | SYS_RECVFROM_NOCANCEL
                | SYS_RECVMSG
                | SYS_RECVMSG_NOCANCEL
                | SYS_ACCEPT
                | SYS_ACCEPT_NOCANCEL
                | crate::syscall::SYS_WRITE
                | crate::syscall::SYS_WRITE_NOCANCEL
                | crate::syscall::SYS_WRITEV
                | crate::syscall::SYS_WRITEV_NOCANCEL
                | crate::syscall::SYS_SENDTO
                | crate::syscall::SYS_SENDTO_NOCANCEL
                | crate::syscall::SYS_SENDMSG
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

    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
        sched.stats.mach_traps += local.mach_traps;
        sched.stats.bsd_syscalls += local.bsd_syscalls;
        sched.stats.mdep_traps += local.mdep_traps;
        sched.stats.spawned_children += local.spawned_children;
        let cur = sched.active_idx();
        sched.tasks[cur].io_wait_deadline_ns = None;
        if let SyscallAction::ExitRing3Session(code) = act {
            return sched.terminate_current_entry(code as i32, true);
        }
        if let SyscallAction::SwitchToRing3Context(ref mut new_ctx) = act {
            if matches!(decoded, XnuSyscall::UnixBsd(SYS_EXECVE)) {
                sched.cleanup_workq_for_pid(proc.pid);
                for (i, t) in sched.tasks.iter_mut().enumerate() {
                    if i != cur && t.proc.pid == proc.pid { t.state = SchedProcState::Exited(0); }
                }
                sched.tasks[cur].is_main_thread = true;
            }
            if matches!(
                decoded,
                XnuSyscall::UnixBsd(
                    SYS_EXECVE | crate::syscall::SYS_SIGRETURN | SYS_PTHREAD_KILL | SYS_KILL
                )
            ) {
                new_ctx.rflags |= 0x200;
                sched.tasks[cur].ctx = *new_ctx;
            }
        }
    }
    act
}
