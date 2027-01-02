#![forbid(unsafe_code)]

//! Extracted `SYS_FORK`/`SYS_VFORK`, `SYS_EXECVE`, and `SYS_SIGRETURN` Ring-3 Context Switchers
//! for `XnuSyscallRouter` (`Phase LXIII`).

use super::*;

impl XnuSyscallRouter {
    pub(super) fn dispatch_fork_or_vfork(
        &self,
        proc: &Arc<BsdProcess>,
        fk_num: u32,
        frame: &SyscallFrame,
        stats: &mut SyscallStats,
    ) -> SyscallAction {
        stats.bsd_syscalls += 1;
        let child_pid = proc.vfs.alloc_child_pid();
        if fk_num == SYS_VFORK {
            proc.vfs
                .phase22
                .fh_mac_mount
                .record_vfork_event(proc.pid, child_pid);
        }
        let child = match proc.fork_cow_child(child_pid) {
            Ok(c) => c,
            Err(e) => return SyscallAction::ReturnBsdError(e.code()),
        };
        proc.vfs.syscall_reject.inherit_on_fork(proc.pid, child_pid);
        proc.vfs.endpoint_sec.record_notify_fork(
            proc.pid,
            child_pid,
            proc.euid.load(Ordering::Acquire),
        );
        let active_tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
        let raw_gs = current_syscall_user_gs_base();
        let gs_now = if raw_gs != 0 {
            raw_gs
        } else {
            proc.thread_user_gs_base(active_tid).unwrap_or(0)
        };
        let mut child_ctx =
            frame.to_saved_ring3_context(proc.pid as u64, child.cr3_phys(), gs_now);
        child_ctx.rdx = 1;

        stats.spawned_children += 1;
        self.push_active_process(Arc::clone(&child));
        let child_exit = match run_forked_ring3_context(&child_ctx) {
            Ok(rc) => rc,
            Err(_) => {
                let _ = self.pop_active_process();
                return SyscallAction::ReturnBsdError(Errno::Eio.code());
            }
        };
        let _ = self.pop_active_process();
        child.fds.lock().close_all();
        child.task.ipc.lock().teardown_all_rights();
        proc.vfs.syscall_reject.remove_pid(child_pid);

        let encoded_wait_status = crate::signal::encode_exit_or_signal_wstatus(child_exit);
        proc.vfs.record_child_exit_for_proc(
            child_pid,
            proc.pid,
            child.pgid.load(Ordering::Acquire),
            child.euid.load(Ordering::Acquire),
            encoded_wait_status,
        );
        crate::sched::notify_proc_all_kqueues_exit(proc, child_pid, encoded_wait_status);
        *self.last_spawned_child.write() = Some(child);
        self.has_spawned_child.store(true, Ordering::Release);

        SyscallAction::ReturnDualToUser(child_pid as i64, 0)
    }

    pub(super) fn dispatch_execve(
        &self,
        proc: &Arc<BsdProcess>,
        frame: &SyscallFrame,
        stats: &mut SyscallStats,
    ) -> SyscallAction {
        stats.bsd_syscalls += 1;
        let (exec_path, args_vec, envs_vec) = {
            let mut vm = proc.task.vm.lock();
            let raw_ep = match vm.read_user_cstring(frame.arg0_rdi, 1024) {
                Ok(s) => s,
                Err(kr) => return SyscallAction::ReturnBsdError(Errno::from_kern_return(kr).code()),
            };
            let cwd = proc.cwd.lock().clone();
            let ep = match resolve_cwd_path(&cwd, &raw_ep) {
                Ok(p) => p,
                Err(e) => return SyscallAction::ReturnBsdError(e.code()),
            };
            let mut budget = crate::macos_cli_clang_git_consts::DARWIN_ARG_MAX_BYTES;
            let mut av = match crate::macos_cli_clang_git::read_darwin_exec_string_array(
                &mut vm,
                frame.arg1_rsi,
                crate::macos_cli_clang_git_consts::CLANG_MAX_EXEC_ARGV,
                &mut budget,
            ) {
                Ok(v) => v,
                Err(e) => return SyscallAction::ReturnBsdError(e.code()),
            };
            if av.is_empty() {
                av.push(ep.clone());
            }
            let ev = match crate::macos_cli_clang_git::read_darwin_exec_string_array(
                &mut vm,
                frame.arg2_rdx,
                crate::macos_cli_clang_git_consts::CLANG_MAX_EXEC_ENVP,
                &mut budget,
            ) {
                Ok(v) => v,
                Err(e) => return SyscallAction::ReturnBsdError(e.code()),
            };
            (ep, av, ev)
        };
        let argv_refs: Vec<&str> = args_vec.iter().map(|s| s.as_str()).collect();
        let envp_refs: Vec<&str> = if envs_vec.is_empty() {
            vec!["PATH=/bin:/sbin:/usr/bin", "HOME=/var/root", "TERM=vt100"]
        } else {
            envs_vec.iter().map(|s| s.as_str()).collect()
        };
        if let Err(e) = proc.vfs.endpoint_sec.evaluate_auth_event(
            crate::endpoint_sec_consts::ES_EVENT_TYPE_AUTH_EXEC,
            proc.pid,
            proc.ppid,
            proc.euid.load(Ordering::Acquire),
            &exec_path,
        ) {
            return SyscallAction::ReturnBsdError(e.code());
        }
        if let Err(e) = crate::syscall::spawn::spawn_wait_exec_p65::evaluate_exec_security_islands(proc, &exec_path) {
            return SyscallAction::ReturnBsdError(e.code());
        }
        match proc.execve_replace_image(&exec_path, &argv_refs, &envp_refs) {
            Ok(launch) => {
                let _ = set_active_syscall_user_gs_base(0);
                let new_ctx = rxnu_hal::arch::SavedRing3Context::new_entry(
                    launch.entry_rip,
                    launch.initial_user_rsp,
                    launch.mh_execute_header_vaddr,
                    proc.cr3_phys(),
                );
                SyscallAction::SwitchToRing3Context(new_ctx)
            }
            Err(e) => SyscallAction::ReturnBsdError(e.code()),
        }
    }

    pub(super) fn is_posix_spawn_setexec(&self, proc: &BsdProcess, frame: &SyscallFrame) -> bool {
        let raw_rdx = frame.arg2_rdx;
        if raw_rdx < 0x1000 {
            return false;
        }
        let mut vm = proc.task.vm.lock();
        crate::macos_cli_clang_git::decode_darwin24_posix_spawn_args_desc(&mut vm, raw_rdx)
            .is_ok_and(|d| d.attr.is_setexec())
    }

    pub(super) fn dispatch_posix_spawn_setexec(
        &self,
        proc: &Arc<BsdProcess>,
        frame: &SyscallFrame,
        stats: &mut SyscallStats,
    ) -> SyscallAction {
        stats.bsd_syscalls += 1;
        let res: BsdResult<rxnu_hal::arch::SavedRing3Context> = (|| {
            let (exec_path, owned_argv, owned_envp, d24_desc) = {
                let mut vm = proc.task.vm.lock();
                let raw_ep = vm
                    .read_user_cstring(frame.arg1_rsi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let ep = resolve_cwd_path(&cwd, &raw_ep)?;
                let mut budget = crate::macos_cli_clang_git_consts::DARWIN_ARG_MAX_BYTES;
                let mut args_vec = crate::macos_cli_clang_git::read_darwin_exec_string_array(
                    &mut vm,
                    frame.arg3_r10,
                    crate::macos_cli_clang_git_consts::CLANG_MAX_EXEC_ARGV,
                    &mut budget,
                )?;
                if args_vec.is_empty() {
                    args_vec.push(ep.clone());
                }
                let envs_vec = crate::macos_cli_clang_git::read_darwin_exec_string_array(
                    &mut vm,
                    frame.arg4_r8,
                    crate::macos_cli_clang_git_consts::CLANG_MAX_EXEC_ENVP,
                    &mut budget,
                )?;
                let desc = crate::macos_cli_clang_git::decode_darwin24_posix_spawn_args_desc(
                    &mut vm,
                    frame.arg2_rdx,
                )?;
                (ep, args_vec, envs_vec, desc)
            };
            crate::sandbox::check_posix_spawn_allowed(proc, &exec_path)?;
            proc.vfs.endpoint_sec.evaluate_auth_event(
                crate::endpoint_sec_consts::ES_EVENT_TYPE_AUTH_EXEC,
                proc.pid,
                proc.ppid,
                proc.euid.load(Ordering::Acquire),
                &exec_path,
            )?;
            crate::syscall::spawn::spawn_wait_exec_p65::evaluate_exec_security_islands(proc, &exec_path)?;
            let _ = proc.vfs.stat_path_ex(&exec_path, true)?;
            crate::macos_cli_clang_git::apply_darwin24_posix_spawn_to_child(
                proc,
                proc,
                &d24_desc,
                proc.current_umask(),
            )?;
            let argv_refs: Vec<&str> = owned_argv.iter().map(|s| s.as_str()).collect();
            let envp_refs: Vec<&str> = if owned_envp.is_empty() {
                vec!["PATH=/bin:/sbin:/usr/bin", "HOME=/var/root", "TERM=vt100"]
            } else {
                owned_envp.iter().map(|s| s.as_str()).collect()
            };
            let launch = proc.execve_replace_image(&exec_path, &argv_refs, &envp_refs)?;
            let _ = set_active_syscall_user_gs_base(0);
            Ok(rxnu_hal::arch::SavedRing3Context::new_entry(
                launch.entry_rip,
                launch.initial_user_rsp,
                launch.mh_execute_header_vaddr,
                proc.cr3_phys(),
            ))
        })();
        match res {
            Ok(ctx) => SyscallAction::SwitchToRing3Context(ctx),
            Err(e) => SyscallAction::ReturnBsdError(e.code()),
        }
    }

    pub(super) fn dispatch_sigreturn(
        &self,
        proc: &Arc<BsdProcess>,
        frame: &SyscallFrame,
        stats: &mut SyscallStats,
    ) -> SyscallAction {
        stats.bsd_syscalls += 1;
        let uctx_ptr = frame.arg0_rdi;
        let infostyle = frame.arg1_rsi as u32;
        let main_tid = proc.main_tid();
        let active_tid = self.current_active_tid().unwrap_or(main_tid);
        let raw_gs = current_syscall_user_gs_base();
        let gs_now = if raw_gs != 0 {
            raw_gs
        } else {
            proc.thread_user_gs_base(active_tid).unwrap_or(0)
        };
        let cr3 = proc.cr3_phys();
        let u56 = match proc.task.vm.lock().read_user_bytes(
            uctx_ptr,
            crate::macos_cli_go_py_consts::DARWIN_UCONTEXT64_WIRE_LEN,
        ) {
            Ok(b) => b,
            Err(kr) => return SyscallAction::ReturnBsdError(Errno::from_kern_return(kr).code()),
        };
        if let Some(du) = crate::macos_cli_go_py_consts::DarwinUContext64::decode(&u56) {
            if (du.uc_mcsize as usize) == crate::macos_cli_go_py_consts::DARWIN_MCONTEXT64_WIRE_LEN
                && du.uc_mcontext >= 0x1000
                && du.uc_mcontext < 0x0000_8000_0000_0000
            {
                let eff_style = if infostyle == 0 {
                    crate::macos_cli_go_py_consts::UC_TRAD
                } else {
                    infostyle
                };
                let mraw = match proc.task.vm.lock().read_user_bytes(
                    du.uc_mcontext,
                    crate::macos_cli_go_py_consts::DARWIN_MCONTEXT64_WIRE_LEN,
                ) {
                    Ok(b) => b,
                    Err(kr) => {
                        return SyscallAction::ReturnBsdError(Errno::from_kern_return(kr).code());
                    }
                };
                return match crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
                    .restore_from_sigreturn(&u56, &mraw, cr3, gs_now, eff_style)
                {
                    Ok((restored_ctx, restored_mask)) => {
                        let mut sigs = proc.signals.lock();
                        if active_tid != main_tid {
                            let m = sigs.blocked_mask_for_thread(main_tid);
                            sigs.set_blocked_mask_for_thread(main_tid, true, m);
                            proc.nonmain_sigmask_epoch
                                .fetch_add(1, core::sync::atomic::Ordering::Release);
                        }
                        sigs.set_blocked_mask_for_thread(
                            active_tid,
                            active_tid == main_tid,
                            restored_mask,
                        );
                        drop(sigs);
                        SyscallAction::SwitchToRing3Context(restored_ctx)
                    }
                    Err(e) => SyscallAction::ReturnBsdError(e.code()),
                };
            }
        }
        let raw = match proc.task.vm.lock().read_user_bytes(uctx_ptr, UContextWire::SIZE) {
            Ok(b) => b,
            Err(kr) => return SyscallAction::ReturnBsdError(Errno::from_kern_return(kr).code()),
        };
        match UContextWire::decode(&raw, cr3, gs_now) {
            Ok(uctx) => {
                let mut sigs = proc.signals.lock();
                if active_tid != main_tid {
                    let m = sigs.blocked_mask_for_thread(main_tid);
                    sigs.set_blocked_mask_for_thread(main_tid, true, m);
                }
                sigs.set_blocked_mask_for_thread(
                    active_tid,
                    active_tid == main_tid,
                    uctx.prev_blocked_mask,
                );
                drop(sigs);
                SyscallAction::SwitchToRing3Context(uctx.ctx)
            }
            Err(e) => SyscallAction::ReturnBsdError(e.code()),
        }
    }
}
