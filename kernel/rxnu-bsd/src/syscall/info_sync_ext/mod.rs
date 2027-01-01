#![forbid(unsafe_code)]

//! Extended `info_sync` BSD Syscalls (`bsdthread`, `workq`, `psynch`, `ulock`, `pthread_kill`,
//! `sigaltstack`, `csops`, `kdebug`, POSIX `shm_*`/`sem_*`, `ledger`, `memorystatus`, `SFI`, `oslog`,
//! & Phase LV Darwin 25 `CTL_SYSCTL` / `vfs.generic.*` `lsvfs` Introspection).

mod mmap_sysctl_p64;
mod shm_sem_policy_p64;
mod sysctl_meta;
pub(crate) use sysctl_meta::{
    resolve_phase55_sysctl_name_to_mib,
    try_evaluate_phase65_vfs_sysctl, try_handle_phase55_ctl_sysctl_meta,
};

use super::*;

impl XnuSyscallRouter {
    pub(super) fn try_handle_info_sync_ext(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        is_native: bool,
    ) -> Option<BsdResult<i64>> {
        let mut handled = true;
        let res: BsdResult<i64> = (|| match num {
            SYS_BSDTHREAD_REGISTER => {
                if !is_native && frame.arg0_rdi == 0 {
                    return Ok(0);
                }
                let init_sz = frame.arg4_r8 as usize;
                let min_w = crate::macos_cli_go_py_consts::PTHREAD_INIT_DATA_MIN_WIRE_LEN;
                let (arg7_off, init_bytes_opt) = {
                    let mut vm = proc.task.vm.lock();
                    let a7 = vm
                        .read_user_bytes(frame.user_rsp.wrapping_add(8), 8)
                        .ok()
                        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                        .unwrap_or(0);
                    let ib = if frame.arg3_r10 != 0 && init_sz >= min_w {
                        Some(
                            vm.read_user_bytes(frame.arg3_r10, min_w)
                                .map_err(Errno::from_kern_return)?,
                        )
                    } else {
                        None
                    };
                    (a7, ib)
                };
                let cfg = crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
                    .negotiate_bsdthread_register(
                        proc.pid,
                        frame.arg0_rdi,
                        frame.arg1_rsi,
                        frame.arg2_rdx as u32,
                        frame.arg3_r10,
                        init_sz,
                        frame.arg5_r9 as u32,
                        arg7_off,
                        init_bytes_opt.as_deref(),
                    )?;
                *proc.pthread_reg.write() = PthreadRegistration {
                    threadstart: cfg.threadstart,
                    wqthread: cfg.wqthread,
                    pthsize: cfg.pthsize,
                    stack_addr_hint: cfg.stack_addr_hint,
                    targetconc_ptr: frame.arg3_r10,
                    dispatchqueue_offset: cfg.dispatchqueue_offset,
                };
                proc.wqthread_rip_cached.store(cfg.wqthread, Ordering::Release);
                if cfg.init_data_writeback.is_some() && frame.arg3_r10 != 0 && init_sz >= min_w {
                    let mut vm = proc.task.vm.lock();
                    vm.write_user_bytes(
                        frame.arg3_r10 + 0x24,
                        &cfg.stack_addr_hint.to_le_bytes(),
                    )
                    .map_err(Errno::from_kern_return)?;
                }
                Ok(if is_native || frame.arg3_r10 != 0 {
                    cfg.feature_bits as i64
                } else {
                    0
                })
            }
            SYS_WORKQ_OPEN => Ok(proc.psynch.workq_open()),
            SYS_WORKQ_KERNRETURN => proc.psynch.workq_kernreturn(
                frame.arg0_rdi as i32,
                frame.arg1_rsi,
                frame.arg2_rdx as i32,
                frame.arg3_r10 as i32,
            ),
            SYS_BSDTHREAD_CTL => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                crate::sched::ulock_turnstile::handle_sys_bsdthread_ctl(proc, tid, frame)
            }
            SYS_KQUEUE_WORKLOOP_CTL => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                proc.vfs
                    .work_interval
                    .handle_kqueue_workloop_ctl(proc, tid, frame)
            }
            SYS_WORK_INTERVAL_CTL => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                proc.vfs
                    .work_interval
                    .handle_work_interval_ctl(proc, tid, frame)
            }

            SYS_PSYNCH_MUTEXWAIT => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                let bits = proc.psynch.mutex_wait(
                    frame.arg0_rdi,
                    frame.arg1_rsi as u32,
                    frame.arg2_rdx as u32,
                    tid,
                );
                Ok(bits as i64)
            }
            SYS_PSYNCH_MUTEXDROP => {
                let (bits, _woken) = proc.psynch.mutex_drop(
                    frame.arg0_rdi,
                    frame.arg1_rsi as u32,
                    frame.arg2_rdx as u32,
                );
                Ok(bits as i64)
            }
            SYS_PSYNCH_CVBROAD => {
                let (ret, _) = proc.psynch.cv_wake(frame.arg0_rdi, true);
                Ok(ret as i64)
            }
            SYS_PSYNCH_CVSIGNAL => {
                let (ret, _) = proc.psynch.cv_wake(frame.arg0_rdi, false);
                Ok(ret as i64)
            }
            SYS_PSYNCH_CVWAIT => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                let ret = proc.psynch.cv_wait(frame.arg0_rdi, tid);
                Ok(ret as i64)
            }
            SYS_PSYNCH_CVCLRPREPOST => Ok(proc.psynch.cv_clear_prepost(frame.arg0_rdi) as i64),
            SYS_PSYNCH_RW_RDLOCK => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                Ok(proc
                    .psynch
                    .rw_lock(frame.arg0_rdi, frame.arg1_rsi as u32, false, tid)
                    as i64)
            }
            SYS_PSYNCH_RW_WRLOCK => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                Ok(proc
                    .psynch
                    .rw_lock(frame.arg0_rdi, frame.arg1_rsi as u32, true, tid)
                    as i64)
            }
            SYS_PSYNCH_RW_UNLOCK | SYS_PSYNCH_RW_UNLOCK2 => {
                Ok(proc.psynch.rw_unlock(frame.arg0_rdi, frame.arg1_rsi as u32) as i64)
            }
            SYS_PSYNCH_RW_LONGRDLOCK => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                Ok(proc
                    .psynch
                    .rw_lock(frame.arg0_rdi, frame.arg1_rsi as u32, false, tid)
                    as i64)
            }
            SYS_PSYNCH_RW_UPGRADE => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                Ok(proc
                    .psynch
                    .rw_lock(frame.arg0_rdi, frame.arg1_rsi as u32, true, tid)
                    as i64)
            }
            SYS_PSYNCH_RW_YIELDWRLOCK => {
                Ok(proc.psynch.rw_unlock(frame.arg0_rdi, frame.arg1_rsi as u32) as i64)
            }
            SYS_PSYNCH_RW_DOWNGRADE => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                Ok(proc
                    .psynch
                    .rw_downgrade(frame.arg0_rdi, frame.arg1_rsi as u32, tid)
                    as i64)
            }
            SYS_ULOCK_WAIT_BSD | SYS_ULOCK_WAIT2_BSD => {
                use crate::sched::ulock_consts::*;
                const UL_FLAGS_MASK: u64 = 0xFFFF_FF00;
                const ULF_WAIT_MASK: u64 = ULF_NO_ERRNO
                    | ULF_DEADLINE
                    | ULF_WAIT_WORKQ_DATA_CONTENTION
                    | ULF_WAIT_CANCEL_POINT
                    | ULF_WAIT_ADAPTIVE_SPIN
    | 0x0478_0000;
                let op_flags = frame.arg0_rdi;
                let uaddr = frame.arg1_rsi;
                let value = frame.arg2_rdx;
                let op = (op_flags & UL_OPCODE_MASK) as u32;
                let flags = op_flags & UL_FLAGS_MASK;
                let no_errno = (flags & ULF_NO_ERRNO) != 0;
                let ulock_err = |e: Errno| -> BsdResult<i64> {
                    if no_errno { Ok(-(e.code() as i64)) } else { Err(e) }
                };
                let valid_op = matches!(
                    op,
                    UL_COMPARE_AND_WAIT
                        | UL_UNFAIR_LOCK
                        | UL_COMPARE_AND_WAIT_SHARED
                        | UL_UNFAIR_LOCK64_SHARED
                        | UL_COMPARE_AND_WAIT64
                        | UL_COMPARE_AND_WAIT64_SHARED
                );
                let is_u64 = matches!(
                    op,
                    UL_COMPARE_AND_WAIT64 | UL_COMPARE_AND_WAIT64_SHARED | UL_UNFAIR_LOCK64_SHARED
                );
                let align_mask = if is_u64 { 7u64 } else { 3u64 };
                if !valid_op || (flags & ULF_WAIT_MASK) != flags || uaddr == 0 || (uaddr & align_mask) != 0 {
                    return ulock_err(Errno::Einval);
                }
                let cur = {
                    let mut vm = proc.task.vm.lock();
                    if is_u64 {
                        match vm.read_user_bytes(uaddr, 8) {
                            Ok(b) => u64::from_le_bytes(b[0..8].try_into().unwrap()),
                            Err(kr) => return ulock_err(Errno::from_kern_return(kr)),
                        }
                    } else {
                        match vm.read_user_bytes(uaddr, 4) {
                            Ok(b) => u32::from_le_bytes(b[0..4].try_into().unwrap()) as u64,
                            Err(kr) => return ulock_err(Errno::from_kern_return(kr)),
                        }
                    }
                };
                if (is_u64 && cur != value) || (!is_u64 && (cur as u32) != (value as u32)) {
                    return Ok(0);
                }
                let key = crate::sched::ulock_turnstile::resolve_ulock_key(proc, op_flags, uaddr);
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                crate::sched::ulock_turnstile::register_turnstile_waiter(key, tid, None);
                Ok(0)
            }
            SYS_ULOCK_WAKE_BSD => {
                use crate::sched::ulock_consts::*;
                const UL_FLAGS_MASK: u64 = 0xFFFF_FF00;
                const ULF_WAKE_MASK: u64 =
                    ULF_NO_ERRNO | ULF_WAKE_ALL | ULF_WAKE_THREAD | ULF_WAKE_ALLOW_NON_OWNER | 0x0000_0800;
                let op_flags = frame.arg0_rdi;
                let uaddr = frame.arg1_rsi;
                let op = (op_flags & UL_OPCODE_MASK) as u32;
                let flags = op_flags & UL_FLAGS_MASK;
                let no_errno = (flags & ULF_NO_ERRNO) != 0;
                let ulock_err = |e: Errno| -> BsdResult<i64> {
                    if no_errno { Ok(-(e.code() as i64)) } else { Err(e) }
                };
                let valid_op = matches!(
                    op,
                    UL_COMPARE_AND_WAIT
                        | UL_UNFAIR_LOCK
                        | UL_COMPARE_AND_WAIT_SHARED
                        | UL_UNFAIR_LOCK64_SHARED
                        | UL_COMPARE_AND_WAIT64
                        | UL_COMPARE_AND_WAIT64_SHARED
                );
                let set_owner = op == UL_UNFAIR_LOCK || op == UL_UNFAIR_LOCK64_SHARED;
                let is_u64 = matches!(
                    op,
                    UL_COMPARE_AND_WAIT64 | UL_COMPARE_AND_WAIT64_SHARED | UL_UNFAIR_LOCK64_SHARED
                );
                let align_mask = if is_u64 { 7u64 } else { 3u64 };
                let wake_all = (flags & ULF_WAKE_ALL) != 0;
                let wake_thread_flag = (flags & ULF_WAKE_THREAD) != 0;
                let allow_non_owner = (flags & ULF_WAKE_ALLOW_NON_OWNER) != 0;
                if !valid_op
                    || (flags & ULF_WAKE_MASK) != flags
                    || uaddr == 0
                    || (uaddr & align_mask) != 0
                    || (wake_thread_flag && (wake_all || set_owner))
                    || (allow_non_owner && !set_owner)
                {
                    return ulock_err(Errno::Einval);
                }
                let key = crate::sched::ulock_turnstile::resolve_ulock_key(proc, op_flags, uaddr);
                let woken = crate::sched::ulock_turnstile::pop_turnstile_waiters_priority_ordered(
                    key,
                    wake_all,
                    None,
                );
                if woken.is_empty() && !no_errno {
                    return Err(Errno::Enoent);
                }
                Ok(woken.len() as i64)
            }

            SYS_PTHREAD_KILL => {
                let sig = frame.arg1_rsi as u32;
                if sig > crate::macos_cli_go_py_consts::DARWIN_NSIG_MAX {
                    return Err(Errno::Einval);
                }
                let port_raw = frame.arg0_rdi as u32;
                if port_raw == 0 {
                    if sig != 0 {
                        proc.vfs.signal_pid(proc.pid, sig)?;
                    }
                    return Ok(0);
                }
                let target_tid = {
                    let ipc = proc.task.ipc.lock();
                    let p = ipc
                        .lookup_receive_or_send(PortName(port_raw))
                        .map_err(|_| Errno::Esrch)?;
                    match *p.kobject() {
                        KernelObject::Thread { tid, pid } if pid == proc.pid => tid,
                        _ => return Err(Errno::Esrch),
                    }
                };
                crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
                    .queue_pthread_kill(proc.pid, target_tid, sig)?;
                Ok(0)
            }
            SYS_DISABLE_THREADSIGNAL => {
                if let Some(tid) = self.current_active_tid() {
                    proc.vfs
                        .phase24
                        .pthread_cwd_cancel
                        .handle_sys_disable_threadsignal_for_tid(proc, tid, frame)
                } else {
                    proc.vfs
                        .phase24
                        .pthread_cwd_cancel
                        .handle_sys_disable_threadsignal(proc, frame)
                }
            }
            SYS_PTHREAD_MARKCANCEL => proc
                .vfs
                .phase24
                .pthread_cwd_cancel
                .handle_sys_pthread_markcancel(proc, frame),
            SYS_PTHREAD_CANCELED => proc
                .vfs
                .phase24
                .pthread_cwd_cancel
                .handle_sys_pthread_canceled(proc, frame),
            SYS_PTHREAD_SIGMASK => {
                let how = frame.arg0_rdi as i32;
                let set_uptr = frame.arg1_rsi;
                let oset_uptr = frame.arg2_rdx;
                let main_tid = proc.main_tid();
                let tid = self.current_active_tid().unwrap_or(main_tid);
                let prev = proc.signals.lock().blocked_mask_for_thread(tid);
                if set_uptr != 0 {
                    let b = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(set_uptr, 4)
                        .map_err(Errno::from_kern_return)?;
                    let mask = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                    let mut sigs = proc.signals.lock();
                    let cur = sigs.blocked_mask_for_thread(tid);
                    let next = match how {
                        1 => cur | mask,
                        2 => cur & !mask,
                        3 => mask,
                        _ => return Err(Errno::Einval),
                    };
                    if tid != main_tid {
                        let m = sigs.blocked_mask_for_thread(main_tid);
                        sigs.set_blocked_mask_for_thread(main_tid, true, m);
                        proc.nonmain_sigmask_epoch
                            .fetch_add(1, core::sync::atomic::Ordering::Release);
                    }
                    sigs.set_blocked_mask_for_thread(tid, tid == main_tid, next);
                }
                if oset_uptr != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(oset_uptr, &prev.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_SIGALTSTACK => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                let new_ss = sig_poll_iov_p70::precheck_sigaltstack(proc, frame.arg0_rdi, frame.arg1_rsi)?;
                let prev = crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.sys_sigaltstack(
                    proc.pid,
                    tid,
                    frame.user_rsp,
                    new_ss,
                )?;
                if frame.arg1_rsi != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg1_rsi, &prev.encode())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_SIGPENDING => {
                sig_poll_iov_p70::precheck_sigpending(frame.arg0_rdi)?;
                if frame.arg0_rdi != 0 {
                    let p = proc.signals.lock().pending_mask;
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg0_rdi, &p.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            _ => match self.try_handle_shm_sem_policy_p64(proc, num, frame, is_native) {
                Some(r) => r,
                None => {
                    handled = false;
                    Ok(0)
                }
            },
        })();
        if handled { Some(res) } else { None }
    }
}
