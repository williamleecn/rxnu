//! Multi-Class XNU Syscall Top-Level `dispatch` & Modular BSD Syscall Table Fan-Out (`XnuSyscallRouter`).

use super::*;

impl XnuSyscallRouter {
    pub fn dispatch(
        &self,
        proc: &Arc<BsdProcess>,
        frame: &SyscallFrame,
        stats: &mut SyscallStats,
    ) -> SyscallAction {
        let decoded = decode_xnu_syscall(frame.raw_rax);
        if proc.is_sandboxed() {
            if let XnuSyscall::UnixBsd(num) = decoded {
                if num != SYS_SYSCALL && num != SYS_EXIT {
                    if let Err(e) = crate::sandbox::enforce_bsd_syscall_mac_policy(proc, num, frame)
                    {
                        stats.bsd_syscalls += 1;
                        return SyscallAction::ReturnBsdError(e.code());
                    }
                }
            }
        }
        match decoded {
            XnuSyscall::UnixBsd(SYS_SYSCALL) => {
                let target_num = (frame.arg0_rdi as u32) & 0x00FF_FFFF;
                if target_num == SYS_SYSCALL {
                    return SyscallAction::ReturnBsdError(Errno::Einval.code());
                }
                let stack_arg6 = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(frame.user_rsp.wrapping_add(8), 8)
                    .ok()
                    .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                    .unwrap_or(0);
                let shifted = SyscallFrame {
                    raw_rax: ((SYSCALL_CLASS_UNIX as u64) << SYSCALL_CLASS_SHIFT)
                        | (target_num as u64),
                    arg0_rdi: frame.arg1_rsi,
                    arg1_rsi: frame.arg2_rdx,
                    arg2_rdx: frame.arg3_r10,
                    arg3_r10: frame.arg4_r8,
                    arg4_r8: frame.arg5_r9,
                    arg5_r9: stack_arg6,
                    ..*frame
                };
                self.dispatch(proc, &shifted, stats)
            }
            XnuSyscall::IokitUserClientTrap => {
                stats.mach_traps += 1;
                let conn = PortName(frame.arg0_rdi as u32);
                let index = frame.arg1_rsi as u32;
                match self.mig_server.handle_fast_trap_100(
                    &proc.task,
                    conn,
                    index,
                    frame.arg2_rdx,
                    frame.arg3_r10,
                    frame.arg4_r8,
                    frame.arg5_r9,
                    0,
                    0,
                ) {
                    Ok(v) => SyscallAction::ReturnToUser(v as i64),
                    Err(kr) => SyscallAction::ReturnToUser(kr.code() as i64),
                }
            }
            XnuSyscall::MachTrap(num) => {
                stats.mach_traps += 1;
                let kd_on = proc.vfs.kdebug.is_enabled();
                if kd_on {
                    let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                    let eid = crate::kdebug_consts::kdbg_eventid(
                        crate::kdebug_consts::DBG_MACH,
                        crate::kdebug_consts::DBG_MACH_EXCP_SC,
                        (num & 0x3FFF) as u16,
                    );
                    proc.vfs.kdebug.record_kernel_tracepoint(
                        tid,
                        eid | crate::kdebug_consts::DBG_FUNC_START,
                        frame.arg0_rdi,
                        frame.arg1_rsi,
                        frame.arg2_rdx,
                        frame.arg3_r10,
                    );
                }
                let rc = self.handle_mach_trap(proc, num, frame);
                if kd_on {
                    let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                    let eid = crate::kdebug_consts::kdbg_eventid(
                        crate::kdebug_consts::DBG_MACH,
                        crate::kdebug_consts::DBG_MACH_EXCP_SC,
                        (num & 0x3FFF) as u16,
                    );
                    proc.vfs.kdebug.record_kernel_tracepoint(
                        tid,
                        eid | crate::kdebug_consts::DBG_FUNC_END,
                        rc as u64,
                        0,
                        0,
                        0,
                    );
                }
                SyscallAction::ReturnToUser(rc)
            }
            XnuSyscall::UnixBsd(num) if num != SYS_EXIT && proc.pid != 1
                && proc.vfs.syscall_reject.check_bsd_syscall_allowed(proc, num).is_err() =>
            {
                stats.bsd_syscalls += 1;
                SyscallAction::ReturnBsdError(Errno::Eperm.code())
            }
            XnuSyscall::UnixBsd(SYS_EXIT) => {
                stats.bsd_syscalls += 1;
                SyscallAction::ExitRing3Session((frame.arg0_rdi as i32) as i64)
            }
            XnuSyscall::UnixBsd(SYS_TERMINATE_WITH_PAYLOAD) => {
                stats.bsd_syscalls += 1;
                self.log_abort_with_payload(proc, true, frame);
                match proc.vfs.os_reason.handle_sys_terminate_with_payload(proc, frame) {
                    Ok(v) => SyscallAction::ReturnToUser(v),
                    Err(e) => SyscallAction::ReturnBsdError(e.code()),
                }
            }
            XnuSyscall::UnixBsd(SYS_ABORT_WITH_PAYLOAD) => {
                stats.bsd_syscalls += 1;
                let _ = proc.vfs.os_reason.record_abort_with_payload(proc, frame);
                self.log_abort_with_payload(proc, false, frame);
                SyscallAction::ExitRing3Session(134)
            }
            XnuSyscall::UnixBsd(fk_num @ (SYS_FORK | SYS_VFORK)) => {
                stats.bsd_syscalls += 1;
                let child_pid = proc.vfs.alloc_child_pid();
                if fk_num == SYS_VFORK {
                    proc.vfs.phase22.fh_mac_mount.record_vfork_event(proc.pid, child_pid);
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

                let encoded_wait_status =
                    crate::signal::encode_exit_or_signal_wstatus(child_exit);
                proc.vfs.record_child_exit_for_proc(
                    child_pid,
                    proc.pid,
                    child.pgid.load(Ordering::Acquire),
                    child.euid.load(Ordering::Acquire),
                    encoded_wait_status,
                );
                crate::sched::notify_proc_all_kqueues_exit(proc, child_pid, encoded_wait_status);
                *self.last_spawned_child.lock() = Some(child);

                SyscallAction::ReturnDualToUser(child_pid as i64, 0)
            }
            XnuSyscall::UnixBsd(SYS_EXECVE) => {
                stats.bsd_syscalls += 1;
                let (exec_path, args_vec, envs_vec) = {
                    let mut vm = proc.task.vm.lock();
                    let raw_ep = match vm.read_user_cstring(frame.arg0_rdi, 1024) {
                        Ok(s) => s,
                        Err(kr) => {
                            return SyscallAction::ReturnBsdError(Errno::from_kern_return(kr).code())
                        }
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
            XnuSyscall::UnixBsd(SYS_PIPE) => {
                stats.bsd_syscalls += 1;
                match proc.fds.lock().alloc_pipe_pair() {
                    Ok((rfd, wfd)) => SyscallAction::ReturnDualToUser(rfd as i64, wfd as u64),
                    Err(e) => SyscallAction::ReturnBsdError(e.code()),
                }
            }
            XnuSyscall::UnixBsd(SYS_SIGRETURN) => {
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
                    Err(kr) => {
                        return SyscallAction::ReturnBsdError(Errno::from_kern_return(kr).code())
                    }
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
                                return SyscallAction::ReturnBsdError(
                                    Errno::from_kern_return(kr).code(),
                                )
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
                    Err(kr) => {
                        return SyscallAction::ReturnBsdError(Errno::from_kern_return(kr).code())
                    }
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
            XnuSyscall::UnixBsd(num) => {
                stats.bsd_syscalls += 1;
                let kd_on = proc.vfs.kdebug.is_enabled() && !(177..=180).contains(&num);
                if kd_on {
                    let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                    let eid = crate::kdebug_consts::kdbg_eventid(
                        crate::kdebug_consts::DBG_BSD,
                        crate::kdebug_consts::DBG_BSD_EXCP_SC,
                        (num & 0x3FFF) as u16,
                    );
                    proc.vfs.kdebug.record_kernel_tracepoint(
                        tid,
                        eid | crate::kdebug_consts::DBG_FUNC_START,
                        frame.arg0_rdi,
                        frame.arg1_rsi,
                        frame.arg2_rdx,
                        frame.arg3_r10,
                    );
                }
                let sys_res = self.handle_bsd_syscall(proc, num, frame, stats);
                if kd_on {
                    let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                    let eid = crate::kdebug_consts::kdbg_eventid(
                        crate::kdebug_consts::DBG_BSD,
                        crate::kdebug_consts::DBG_BSD_EXCP_SC,
                        (num & 0x3FFF) as u16,
                    );
                    let (err_c, ret_v) = match sys_res {
                        Ok(v) => (0u64, v as u64),
                        Err(e) => (e.code() as u64, 0),
                    };
                    proc.vfs.kdebug.record_kernel_tracepoint(
                        tid,
                        eid | crate::kdebug_consts::DBG_FUNC_END,
                        err_c,
                        ret_v,
                        0,
                        0,
                    );
                }
                let active_tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                let disp_opt = proc
                    .signals
                    .lock()
                    .take_next_disposition_for_thread(proc.pid, active_tid);
                if let Some(disp) = disp_opt {
                    match disp {
                        crate::signal::SignalDisposition::TerminateDefault { sig } => {
                            return SyscallAction::ExitRing3Session(-(sig as i64));
                        }
                        crate::signal::SignalDisposition::InvokeHandler { sig, action } => {
                            let gs_now = current_syscall_user_gs_base();
                            let eff_gs = if gs_now != 0 {
                                gs_now
                            } else {
                                proc.thread_user_gs_base(active_tid).unwrap_or(0)
                            };
                            let cr3 = proc.cr3_phys();
                            let (rax_ret, cf_flag) = match sys_res {
                                Ok(v) => (v as u64, false),
                                Err(e) => (e.code() as u64, true),
                            };
                            let mut saved_ctx =
                                frame.to_saved_ring3_context(rax_ret, cr3, eff_gs);
                            if cf_flag {
                                saved_ctx.rflags |= 1;
                            } else {
                                saved_ctx.rflags &= !1;
                            }
                            if let Some(sig_ctx) =
                                crate::sched::wait_sig::build_ring3_signal_handler_context_for_thread(
                                    proc, active_tid, sig, &action, 0, 0, 0, 0, saved_ctx,
                                )
                            {
                                return SyscallAction::SwitchToRing3Context(sig_ctx);
                            }
                        }
                    }
                }
                match sys_res {
                    Ok(ret) => SyscallAction::ReturnToUser(ret),
                    Err(errno) => SyscallAction::ReturnBsdError(errno.code()),
                }
            }
            XnuSyscall::MachineDep(MDEP_THREAD_FAST_SET_CTHREAD_SELF64) => {
                stats.mdep_traps += 1;
                match set_active_syscall_user_gs_base(frame.arg0_rdi) {
                    Ok(()) => {
                        let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                        proc.register_thread(tid, frame.arg0_rdi);
                        if tid == proc.main_tid() {
                            *proc.cthread_tls_base.lock() = frame.arg0_rdi;
                        }
                        SyscallAction::ReturnToUser(0)
                    }
                    Err(_) => SyscallAction::ReturnToUser(KernReturn::InvalidAddress.code() as i64),
                }
            }
            XnuSyscall::MachineDep(5) | XnuSyscall::MachineDep(6) => {
                stats.mdep_traps += 1;
                SyscallAction::ReturnToUser(0)
            }
            XnuSyscall::MachineDep(_)
            | XnuSyscall::Diagnostics(_)
            | XnuSyscall::MachIpc(_)
            | XnuSyscall::Invalid { .. } => SyscallAction::ReturnBsdError(Errno::Enosys.code()),
        }
    }

    pub(super) fn handle_bsd_syscall(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        stats: &mut SyscallStats,
    ) -> BsdResult<i64> {
        proc.vfs.fsevents.set_actor_pid_hint(proc.pid);
        let is_native = proc.task.is_single_user_null_bootstrap();
        if let Some(r) = self.try_handle_fs_syscall(proc, num, frame, stats, is_native) {
            return r;
        }
        if let Some(r) = self.try_handle_fs_rw_vm_syscall(proc, num, frame, stats, is_native) {
            return r;
        }
        if let Some(r) = self.try_handle_launchd_bsd_syscall(proc, num, frame, is_native) {
            return r;
        }
        if let Some(r) = self.try_handle_info_sync_syscall(proc, num, frame, stats, is_native) {
            return r;
        }
        if let Some(r) = self.try_handle_net_kq_syscall(proc, num, frame, stats, is_native) {
            return r;
        }
        if let Some(r) = self.try_handle_kq_sig_syscall(proc, num, frame, stats, is_native) {
            return r;
        }
        if let Some(r) = self.try_handle_spawn_syscall(proc, num, frame, stats, is_native) {
            return r;
        }
        if is_native {
            let c = ENOSYS_TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
            if c < 32 {
                kprintln!(
                    "  [rxnu-bsd-enosys] pid={} ({}) bsd=#{} rip=0x{:x} rdi=0x{:x} rsi=0x{:x}",
                    proc.pid,
                    proc.comm.lock().as_str(),
                    num,
                    frame.user_rip,
                    frame.arg0_rdi,
                    frame.arg1_rsi
                );
            }
        }
        Err(Errno::Enosys)
    }
}
