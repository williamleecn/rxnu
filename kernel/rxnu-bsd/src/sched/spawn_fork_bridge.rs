#![forbid(unsafe_code)]

//! Preemptive Scheduler `posix_spawn` (`#244`), `fork`/`vfork` (`#2`/`#66`), and `bsdthread_create` (`#360`) Bridge.

use crate::sched::*;

pub(super) fn handle_preempt_posix_spawn(frame: &SyscallFrame) -> SyscallAction {
    let (router, proc) = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return SyscallAction::ReturnBsdError(Errno::Esrch.code());
        };
        sched.stats.bsd_syscalls += 1;
        let cur = sched.active_idx();
        sched.tasks[cur].syscalls_made += 1;
        (Arc::clone(&sched.router), Arc::clone(&sched.tasks[cur].proc))
    };
    let is_native = proc.task.is_single_user_null_bootstrap();
    let pid_out_uptr = frame.arg0_rdi;
    let path_uptr = frame.arg1_rsi;
    let raw_rdx = frame.arg2_rdx;
    let argv_uptr = frame.arg3_r10;
    let envp_uptr = frame.arg4_r8;

    let parsed = (|| -> crate::errno::BsdResult<_> {
        let mut vm = proc.task.vm.lock();
        let raw_ep = vm.read_user_cstring(path_uptr, 1024).map_err(Errno::from_kern_return)?;
        let cwd = proc.cwd.read().clone();
        let ep = crate::vfs::resolve_cwd_path(&cwd, &raw_ep)?;
        let mut budget = crate::macos_cli_clang_git_consts::DARWIN_ARG_MAX_BYTES;
        let mut args_vec = crate::macos_cli_clang_git::read_darwin_exec_string_array(
            &mut vm, argv_uptr, crate::macos_cli_clang_git_consts::CLANG_MAX_EXEC_ARGV, &mut budget,
        )?;
        if args_vec.is_empty() {
            args_vec.push(ep.clone());
        }
        let envs_vec = crate::macos_cli_clang_git::read_darwin_exec_string_array(
            &mut vm, envp_uptr, crate::macos_cli_clang_git_consts::CLANG_MAX_EXEC_ENVP, &mut budget,
        )?;
        let desc = if raw_rdx >= 0x1000 || (is_native && raw_rdx != 0) {
            Some(crate::macos_cli_clang_git::decode_darwin24_posix_spawn_args_desc(&mut vm, raw_rdx)?)
        } else if is_native {
            Some(crate::macos_cli_clang_git::ParsedPosixSpawnArgsDesc::default())
        } else {
            None
        };
        Ok((ep, args_vec, envs_vec, desc, vm.is_isolated_cr3(), vm.uses_hardware_pmap()))
    })();
    let (exec_path, owned_argv, owned_envp, spawn_desc, is_iso_cr3, use_hw_pmap) = match parsed {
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
            if let Err(e) = crate::macos_cli_clang_git::apply_darwin24_posix_spawn_to_child(
                &proc, &proc, d24_desc, proc.current_umask(),
            ) {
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
                        if i != cur && t.proc.pid == proc.pid {
                            t.state = SchedProcState::Exited(0);
                        }
                    }
                    sched.note_has_exited_tasks();
                    sched.tasks[cur].is_main_thread = true;
                    sched.tasks[cur].ctx = new_ctx;
                    let _ = sched.pump_all_workqueues();
                    sched.notify_idle_aps_if_ready();
                    if (spawn_flags & crate::macos_cli_clang_git_consts::POSIX_SPAWN_START_SUSPENDED) != 0 {
                        proc.task.set_suspended(true);
                        sched.tasks[cur].state = SchedProcState::Ready;
                        sched.smp_balancer.note_ready_idx(cur);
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
    if cur_euid != 0 {
        if let Err(e) = proc.vfs.rlimit_ledger.check_nproc_limit(&proc.vfs, proc.pid, cur_euid) {
            return SyscallAction::ReturnBsdError(e.code());
        }
    }
    let child_pid = proc.vfs.alloc_child_pid();
    proc.vfs.rlimit_ledger.inherit_on_fork(proc.pid, child_pid);
    let child_proc = if is_iso_cr3 {
        match BsdProcess::spawn_isolated_cr3_with_ppid(child_pid, proc.pid, cur_euid, Arc::clone(&proc.vfs)) {
            Ok(c) => c,
            Err(e) => return SyscallAction::ReturnBsdError(e.code()),
        }
    } else {
        BsdProcess::spawn_new_with_ppid(child_pid, proc.pid, cur_euid, Arc::clone(&proc.vfs), use_hw_pmap)
    };
    proc.vfs.coalition_persona.inherit_on_fork(proc.pid, child_proc.pid);
    crate::sandbox::inherit_sandbox_to_child(&proc, &child_proc);

    child_proc.umask.store(proc.current_umask(), Ordering::Release);
    let fd_res: crate::errno::BsdResult<()> = (|| {
        if let Some(ref d24_desc) = spawn_desc {
            *child_proc.fds.lock() = proc.fds.lock().clone_all_for_posix_spawn();
            child_proc.fds.lock().set_owner_pid(child_proc.pid);
            let parent_cwd = proc.cwd.read().clone();
            *child_proc.cwd.lock() = parent_cwd;
            crate::macos_cli_clang_git::apply_darwin24_posix_spawn_to_child(
                &proc, &child_proc, d24_desc, proc.current_umask(),
            )?;
        } else if raw_rdx > 0 && raw_rdx < 256 {
            let inherited = proc.fds.lock().clone_fd_entry(raw_rdx as i32)?;
            child_proc.fds.lock().install_inherited_fd(1, inherited)?;
        } else {
            child_proc.fds.lock().close_cloexec_on_exec();
        }
        Ok(())
    })();
    if let Err(e) = fd_res {
        return SyscallAction::ReturnBsdError(e.code());
    }
    let launch = match child_proc.execve_from_vfs(&exec_path, &argv_refs, &envp_refs) {
        Ok(l) => l,
        Err(e) => return SyscallAction::ReturnBsdError(e.code()),
    };
    if (spawn_flags & crate::macos_cli_clang_git_consts::POSIX_SPAWN_START_SUSPENDED) != 0 {
        child_proc.task.set_suspended(true);
    }
    router.mig_server_ref().register_task(&child_proc.task);

    if pid_out_uptr != 0
        && proc.task.vm.lock().write_user_bytes(pid_out_uptr, &(child_pid as i32).to_le_bytes()).is_err()
    {
        return SyscallAction::ReturnBsdError(Errno::Efault.code());
    }

    let mut child_ctx = SavedRing3Context::new_entry(
        launch.entry_rip, launch.initial_user_rsp, launch.mh_execute_header_vaddr, child_proc.cr3_phys(),
    );
    child_ctx.rflags |= 0x200;
    let child_tid = ((child_pid as u64) << 16) | 1;
    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
        sched.stats.spawned_children += 1;
        let idx = sched.push_task(ScheduledProcess {
            proc: child_proc,
            tid: child_tid,
            is_main_thread: true,
            ctx: child_ctx,
            state: SchedProcState::Ready,
            preemptions_taken: 0,
            syscalls_made: 0,
            io_wait_deadline_ns: None,
            sleep_is_post_syscall: false,
        });
        sched.smp_balancer.note_ready_idx(idx);
        sched.notify_idle_aps_if_ready();
    }
    SyscallAction::ReturnToUser(0)
}

pub(super) fn handle_preempt_fork(fk_num: u32, frame: &SyscallFrame) -> SyscallAction {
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
    if fk_euid != 0 {
        if let Err(e) = proc.vfs.rlimit_ledger.check_nproc_limit(&proc.vfs, proc.pid, fk_euid) {
            return SyscallAction::ReturnBsdError(e.code());
        }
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
    let mut child_ctx = frame.to_saved_ring3_context(proc.pid as u64, child.cr3_phys(), gs_now);
    child_ctx.rdx = 1;
    child_ctx.rflags |= 0x200;
    let child_tid = ((child_pid as u64) << 16) | 1;
    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
        let idx = sched.push_task(ScheduledProcess {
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
        sched.smp_balancer.note_ready_idx(idx);
        sched.notify_idle_aps_if_ready();
    }
    SyscallAction::ReturnDualToUser(child_pid as i64, 0)
}

pub(super) fn handle_preempt_bsdthread_create(frame: &SyscallFrame) -> SyscallAction {
    let (proc, caller_tid) = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return SyscallAction::ReturnBsdError(Errno::Esrch.code());
        };
        sched.stats.bsd_syscalls += 1;
        let cur = sched.active_idx();
        sched.tasks[cur].syscalls_made += 1;
        (Arc::clone(&sched.tasks[cur].proc), sched.tasks[cur].tid)
    };
    let cr3 = proc.cr3_phys();
    let tid = proc.alloc_tid();
    let func_rip = frame.arg0_rdi;
    let func_arg = frame.arg1_rsi;
    let stack_top = frame.arg2_rdx & !0xFu64;
    let pthread_or_tls = frame.arg3_r10;

    let has_pthread_reg = proc.pthread_reg.threadstart_lockfree() != 0;
    let (th_ctx, ret_val) = if proc.task.is_single_user_null_bootstrap() || has_pthread_reg {
        let kport = match proc.task.ipc.lock().insert_send_right(
            rxnu_mach::IpcPort::new_kobject(rxnu_mach::KernelObject::Thread { tid, pid: proc.pid }),
        ) {
            Ok(p) => p.raw(),
            Err(_) => return SyscallAction::ReturnBsdError(Errno::Enomem.code()),
        };
        let reg = *proc.pthread_reg.read();
        if crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
            .plan_bsdthread_create(proc.pid, func_rip, func_arg, frame.arg2_rdx, pthread_or_tls, frame.arg4_r8 as u32, kport, cr3)
            .is_err()
            && reg.threadstart != 0
        {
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
    proc.signals.lock().inherit_thread_mask_on_create(caller_tid, tid);
    proc.vfs.phase20.centennial.record_sched_thread_create();

    let mut g = GLOBAL_PREEMPT_SCHED.lock();
    let Some(sched) = g.as_mut() else {
        proc.signals.lock().remove_thread_mask(tid);
        return SyscallAction::ReturnBsdError(Errno::Esrch.code());
    };
    let idx = sched.push_task(ScheduledProcess {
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
    sched.smp_balancer.note_ready_idx(idx);
    sched.notify_idle_aps_if_ready();
    SyscallAction::ReturnToUser(ret_val)
}
