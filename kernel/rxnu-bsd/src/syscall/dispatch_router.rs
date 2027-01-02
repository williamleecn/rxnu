#![forbid(unsafe_code)]

//! Multi-Class XNU Syscall Top-Level `dispatch` & Modular BSD Syscall Table Fan-Out (`XnuSyscallRouter`).

#[path = "dispatch_router_p63.rs"]
mod dispatch_router_p63;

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
                    return SyscallAction::ReturnBsdError(Errno::Enosys.code());
                }
                let (stack_arg6, next_rsp) = if frame.user_rsp != 0 {
                    let Some(sp) = frame.user_rsp.checked_add(8) else {
                        return SyscallAction::ReturnBsdError(Errno::Efault.code());
                    };
                    let Ok(b) = proc.task.vm.lock().read_user_bytes(sp, 8) else {
                        return SyscallAction::ReturnBsdError(Errno::Efault.code());
                    };
                    (u64::from_le_bytes(b.try_into().unwrap()), sp)
                } else {
                    (0, 0)
                };
                let shifted = SyscallFrame {
                    raw_rax: ((SYSCALL_CLASS_UNIX as u64) << SYSCALL_CLASS_SHIFT)
                        | (target_num as u64),
                    arg0_rdi: frame.arg1_rsi,
                    arg1_rsi: frame.arg2_rdx,
                    arg2_rdx: frame.arg3_r10,
                    arg3_r10: frame.arg4_r8,
                    arg4_r8: frame.arg5_r9,
                    arg5_r9: stack_arg6,
                    user_rsp: next_rsp,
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
                self.dispatch_fork_or_vfork(proc, fk_num, frame, stats)
            }
            XnuSyscall::UnixBsd(SYS_EXECVE) => self.dispatch_execve(proc, frame, stats),
            XnuSyscall::UnixBsd(SYS_POSIX_SPAWN)
                if self.is_posix_spawn_setexec(proc, frame) =>
            {
                self.dispatch_posix_spawn_setexec(proc, frame, stats)
            }
            XnuSyscall::UnixBsd(SYS_PIPE) => {
                stats.bsd_syscalls += 1;
                match super::sockopt_pipe_p73::handle_sys_pipe_p73(proc) {
                    Ok((rfd, wfd)) => SyscallAction::ReturnDualToUser(rfd as i64, wfd as u64),
                    Err(e) => SyscallAction::ReturnBsdError(e.code()),
                }
            }
            XnuSyscall::UnixBsd(SYS_SIGRETURN) => self.dispatch_sigreturn(proc, frame, stats),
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
                let disp_opt = if proc.may_have_deliverable_signal_lockfree() {
                    proc.signals
                        .lock()
                        .take_next_disposition_for_thread(proc.pid, active_tid)
                } else {
                    None
                };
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
                            proc.cthread_tls_base.set(frame.arg0_rdi);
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
                    proc.comm.read().as_str(),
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
