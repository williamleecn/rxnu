#![forbid(unsafe_code)]

//! Extended `info_sync` BSD Syscalls (`bsdthread`, `workq`, `psynch`, `ulock`, `pthread_kill`,
//! `sigaltstack`, `csops`, `kdebug`, POSIX `shm_*`/`sem_*`, `ledger`, `memorystatus`, `SFI`, `oslog`,
//! & Phase LV Darwin 25 `CTL_SYSCTL` / `vfs.generic.*` `lsvfs` Introspection).

mod sysctl_meta;
pub(crate) use sysctl_meta::{
    resolve_phase55_sysctl_name_to_mib, try_evaluate_phase55_vfs_sysctl,
    try_handle_phase55_ctl_sysctl_meta,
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
        let res: BsdResult<i64> = (|| {
            match num {
            SYS_BSDTHREAD_REGISTER => {
                if !is_native && frame.arg0_rdi == 0 {
                    return Ok(0);
                }
                let init_sz = frame.arg4_r8 as usize;
                let min_w = crate::macos_cli_go_py_consts::PTHREAD_INIT_DATA_MIN_WIRE_LEN;
                let (arg7_off, init_bytes_opt) = {
                    let mut vm = proc.task.vm.lock();
                    let a7 = vm.read_user_bytes(frame.user_rsp.wrapping_add(8), 8).ok()
                        .map(|b| u64::from_le_bytes(b.try_into().unwrap())).unwrap_or(0);
                    let ib = if frame.arg3_r10 != 0 && init_sz >= min_w {
                        Some(vm.read_user_bytes(frame.arg3_r10, min_w).map_err(Errno::from_kern_return)?)
                    } else { None };
                    (a7, ib)
                };
                let cfg = crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.negotiate_bsdthread_register(
                    proc.pid, frame.arg0_rdi, frame.arg1_rsi, frame.arg2_rdx as u32,
                    frame.arg3_r10, init_sz, frame.arg5_r9 as u32, arg7_off, init_bytes_opt.as_deref(),
                )?;
                *proc.pthread_reg.lock() = PthreadRegistration {
                    threadstart: cfg.threadstart, wqthread: cfg.wqthread, pthsize: cfg.pthsize,
                    stack_addr_hint: cfg.stack_addr_hint, targetconc_ptr: frame.arg3_r10,
                    dispatchqueue_offset: cfg.dispatchqueue_offset,
                };
                if cfg.init_data_writeback.is_some() && frame.arg3_r10 != 0 && init_sz >= min_w {
                    let mut vm = proc.task.vm.lock();
                    vm.write_user_bytes(frame.arg3_r10 + 0x24, &cfg.stack_addr_hint.to_le_bytes()).map_err(Errno::from_kern_return)?;
                }
                Ok(if is_native || frame.arg3_r10 != 0 { cfg.feature_bits as i64 } else { 0 })
            }
            SYS_WORKQ_OPEN => Ok(proc.psynch.workq_open()),
            SYS_WORKQ_KERNRETURN => {
                proc.psynch.workq_kernreturn(
                    frame.arg0_rdi as i32,
                    frame.arg1_rsi,
                    frame.arg2_rdx as i32,
                    frame.arg3_r10 as i32,
                )
            }
            SYS_BSDTHREAD_CTL => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                crate::sched::ulock_turnstile::handle_sys_bsdthread_ctl(proc, tid, frame)
            }
            SYS_KQUEUE_WORKLOOP_CTL => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                proc.vfs.work_interval.handle_kqueue_workloop_ctl(proc, tid, frame)
            }
            SYS_WORK_INTERVAL_CTL => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                proc.vfs.work_interval.handle_work_interval_ctl(proc, tid, frame)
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
                let _ = proc.psynch.cv_wait(frame.arg0_rdi, tid);
                Ok(0)
            }
            SYS_PSYNCH_CVCLRPREPOST => Ok(proc.psynch.cv_clear_prepost(frame.arg0_rdi) as i64),
            SYS_PSYNCH_RW_RDLOCK => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                Ok(proc.psynch.rw_lock(frame.arg0_rdi, frame.arg1_rsi as u32, false, tid) as i64)
            }
            SYS_PSYNCH_RW_WRLOCK => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                Ok(proc.psynch.rw_lock(frame.arg0_rdi, frame.arg1_rsi as u32, true, tid) as i64)
            }
            SYS_PSYNCH_RW_UNLOCK | SYS_PSYNCH_RW_UNLOCK2 => {
                Ok(proc.psynch.rw_unlock(frame.arg0_rdi, frame.arg1_rsi as u32) as i64)
            }
            SYS_PSYNCH_RW_LONGRDLOCK => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                Ok(proc.psynch.rw_lock(frame.arg0_rdi, frame.arg1_rsi as u32, false, tid) as i64)
            }
            SYS_PSYNCH_RW_UPGRADE => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                Ok(proc.psynch.rw_lock(frame.arg0_rdi, frame.arg1_rsi as u32, true, tid) as i64)
            }
            SYS_PSYNCH_RW_YIELDWRLOCK | SYS_PSYNCH_RW_DOWNGRADE => Ok(0),
            SYS_ULOCK_WAIT_BSD | SYS_ULOCK_WAKE_BSD | SYS_ULOCK_WAIT2_BSD => Ok(0),

            SYS_PTHREAD_KILL => {
                let sig = frame.arg1_rsi as u32;
                if sig > crate::macos_cli_go_py_consts::DARWIN_NSIG_MAX { return Err(Errno::Einval); }
                let port_raw = frame.arg0_rdi as u32;
                if port_raw == 0 {
                    if sig != 0 { proc.vfs.signal_pid(proc.pid, sig)?; }
                    return Ok(0);
                }
                let target_tid = {
                    let ipc = proc.task.ipc.lock();
                    let p = ipc.lookup_receive_or_send(PortName(port_raw)).map_err(|_| Errno::Esrch)?;
                    match *p.kobject() {
                        KernelObject::Thread { tid, pid } if pid == proc.pid => tid,
                        _ => return Err(Errno::Esrch),
                    }
                };
                crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.queue_pthread_kill(proc.pid, target_tid, sig)?;
                Ok(0)
            }
            SYS_DISABLE_THREADSIGNAL => {
                if let Some(tid) = self.current_active_tid() {
                    proc.vfs.phase24.pthread_cwd_cancel.handle_sys_disable_threadsignal_for_tid(proc, tid, frame)
                } else {
                    proc.vfs.phase24.pthread_cwd_cancel.handle_sys_disable_threadsignal(proc, frame)
                }
            }
            SYS_PTHREAD_MARKCANCEL => {
                proc.vfs.phase24.pthread_cwd_cancel.handle_sys_pthread_markcancel(proc, frame)
            }
            SYS_PTHREAD_CANCELED => {
                proc.vfs.phase24.pthread_cwd_cancel.handle_sys_pthread_canceled(proc, frame)
            }
            SYS_PTHREAD_SIGMASK => {
                let how = frame.arg0_rdi as i32;
                let set_uptr = frame.arg1_rsi;
                let oset_uptr = frame.arg2_rdx;
                let main_tid = proc.main_tid();
                let tid = self.current_active_tid().unwrap_or(main_tid);
                let prev = proc.signals.lock().blocked_mask_for_thread(tid);
                if set_uptr != 0 {
                    let b = proc.task.vm.lock().read_user_bytes(set_uptr, 4).map_err(Errno::from_kern_return)?;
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
                    }
                    sigs.set_blocked_mask_for_thread(tid, tid == main_tid, next);
                }
                if oset_uptr != 0 {
                    proc.task.vm.lock().write_user_bytes(oset_uptr, &prev.to_le_bytes()).map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_SIGALTSTACK => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                let new_ss = if frame.arg0_rdi != 0 {
                    let sz = crate::macos_cli_go_py_consts::DarwinStackT::SIZE;
                    let raw = proc.task.vm.lock().read_user_bytes(frame.arg0_rdi, sz).map_err(Errno::from_kern_return)?;
                    Some(crate::macos_cli_go_py_consts::DarwinStackT::decode(&raw).ok_or(Errno::Efault)?)
                } else { None };
                let prev = crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
                    .sys_sigaltstack(proc.pid, tid, frame.user_rsp, new_ss)?;
                if frame.arg1_rsi != 0 {
                    proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &prev.encode()).map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_SIGPENDING => {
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

            SYS_CSOPS | SYS_CSOPS_AUDITTOKEN => {
                let mut target_pid = frame.arg0_rdi as i32;
                if num == SYS_CSOPS_AUDITTOKEN && target_pid == 0 && frame.arg4_r8 != 0 {
                    let b = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(frame.arg4_r8 + 20, 4)
                        .map_err(Errno::from_kern_return)?;
                    target_pid = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                }
                crate::codesign::evaluate_csops_syscall(
                    proc,
                    target_pid,
                    frame.arg1_rsi as u32,
                    frame.arg2_rdx,
                    frame.arg3_r10 as usize,
                )
            }
            SYS_MAC_SYSCALL => crate::amfi::evaluate_mac_syscall(
                proc,
                frame.arg0_rdi,
                frame.arg1_rsi as i32,
                frame.arg2_rdx,
            ),
            SYS_TASK_INSPECT_FOR_PID => {
                proc.vfs.endpoint_sec.handle_sys_task_inspect_for_pid(proc, frame)
            }
            SYS_TASK_READ_FOR_PID => {
                proc.vfs.endpoint_sec.handle_sys_task_read_for_pid(proc, frame)
            }
            SYS_GETHOSTUUID => {
                let uuid: [u8; 16] = [
                    0x52, 0x58, 0x4E, 0x55, 0x15, 0x02, 0x40, 0x00, 0x80, 0x00, 0x00, 0x11, 0x22,
                    0x33, 0x44, 0x55,
                ];
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(frame.arg0_rdi, &uuid)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_KDEBUG_TYPEFILTER => {
                crate::kdebug::handle_sys_kdebug_typefilter(proc, frame.arg0_rdi, frame.arg1_rsi)
            }
            SYS_KDEBUG_TRACE_STRING => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                crate::kdebug::handle_sys_kdebug_trace_string(
                    proc,
                    tid,
                    frame.arg0_rdi as u32,
                    frame.arg1_rsi,
                    frame.arg2_rdx,
                )
            }
            SYS_KDEBUG_TRACE64 | SYS_KDEBUG_TRACE => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                crate::kdebug::handle_sys_kdebug_trace64(
                    proc,
                    tid,
                    frame.arg0_rdi as u32,
                    frame.arg1_rsi,
                    frame.arg2_rdx,
                    frame.arg3_r10,
                    frame.arg4_r8,
                )
            }
            SYS_SHM_OPEN => {
                let raw_name = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 256)
                    .map_err(Errno::from_kern_return)?;
                let oflags = frame.arg1_rsi as i32;
                let mode = (frame.arg2_rdx as u16) & 0o777;
                let use_hw = proc.task.vm.lock().uses_hardware_pmap();
                let shm = proc.vfs.shm_open(&raw_name, oflags, mode, use_hw)?;
                let fd = proc.fds.lock().alloc_posix_shm_fd(shm, oflags)?;
                Ok(fd as i64)
            }
            SYS_SHM_UNLINK => {
                let raw_name = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 256)
                    .map_err(Errno::from_kern_return)?;
                proc.vfs.shm_unlink(&raw_name)?;
                Ok(0)
            }
            SYS_SEM_OPEN => {
                let raw_name = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 256)
                    .map_err(Errno::from_kern_return)?;
                let h = proc.vfs.posix_sem.sem_open(
                    proc.pid,
                    &raw_name,
                    frame.arg1_rsi as i32,
                    frame.arg2_rdx as u16,
                    frame.arg3_r10 as i32,
                )?;
                Ok(h as i64)
            }
            SYS_SEM_CLOSE => {
                proc.vfs.posix_sem.sem_close(proc.pid, frame.arg0_rdi as i32)?;
                Ok(0)
            }
            SYS_SEM_UNLINK => {
                let raw_name = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 256)
                    .map_err(Errno::from_kern_return)?;
                proc.vfs.posix_sem.sem_unlink(&raw_name)?;
                Ok(0)
            }
            SYS_SEM_TRYWAIT => {
                proc.vfs.posix_sem.sem_trywait(proc.pid, frame.arg0_rdi as i32)?;
                Ok(0)
            }
            SYS_SEM_WAIT | SYS_SEM_WAIT_NOCANCEL => {
                let sem = proc.vfs.posix_sem.lookup_handle(proc.pid, frame.arg0_rdi as i32)?;
                proc.vfs.posix_sem.note_sem_wait();
                if sem.try_acquire() { Ok(0) } else { Err(Errno::Eagain) }
            }
            SYS_SEM_POST => {
                let sem = proc.vfs.posix_sem.lookup_handle(proc.pid, frame.arg0_rdi as i32)?;
                sem.try_increment()?;
                proc.vfs.posix_sem.note_sem_post(false);
                Ok(0)
            }
            SYS_LEDGER => crate::rlimit_ledger::evaluate_sys_ledger(
                proc,
                frame.arg0_rdi as i32,
                frame.arg1_rsi,
                frame.arg2_rdx,
                frame.arg3_r10,
            ),
            SYS_MEMORYSTATUS_CONTROL => crate::rlimit_ledger::evaluate_sys_memorystatus_control(
                proc,
                frame.arg0_rdi as u32,
                frame.arg1_rsi as i32,
                frame.arg2_rdx as u32,
                frame.arg3_r10,
                frame.arg4_r8 as usize,
            ),
            SYS_MEMORYSTATUS_GET_LEVEL => {
                crate::rlimit_ledger::evaluate_sys_memorystatus_get_level(proc, frame.arg0_rdi)
            }
            SYS_MEMORYSTATUS_AVAILABLE_MEMORY => {
                let base = crate::rlimit_ledger::available_physical_memory_bytes();
                let balloon = proc.vfs.vballoon.current_inflated_bytes();
                Ok(base.saturating_sub(balloon) as i64)
            }
            SYS_PROC_UUID_POLICY => {
                match proc.vfs.uuid_policy.handle_sys_proc_uuid_policy(proc, frame) {
                    Ok(v) => Ok(v),
                    Err(Errno::Einval) if is_native => Ok(0),
                    Err(e) => Err(e),
                }
            }
            SYS_SFI_CTL => match proc.vfs.sfi_policy.handle_sys_sfi_ctl(proc, frame) {
                Ok(v) => Ok(v),
                Err(Errno::Einval) if is_native => Ok(0),
                Err(e) => Err(e),
            },
            SYS_SFI_PIDCTL => match proc.vfs.sfi_policy.handle_sys_sfi_pidctl(proc, frame) {
                Ok(v) => Ok(v),
                Err(Errno::Einval) if is_native => Ok(0),
                Err(e) => Err(e),
            },
            SYS_KAS_INFO => proc.vfs.os_reason.handle_sys_kas_info(proc, frame),
            SYS_OS_FAULT_WITH_PAYLOAD => {
                match proc.vfs.os_reason.handle_sys_os_fault_with_payload(proc, frame) {
                    Ok(v) => Ok(v),
                    Err(Errno::Einval) if is_native => Ok(0),
                    Err(e) => Err(e),
                }
            }
            SYS_NET_QOS_GUIDELINE => {
                match proc.vfs.net_tracker_qos.handle_sys_net_qos_guideline(proc, frame) {
                    Ok(v) => Ok(v),
                    Err(Errno::Einval) if is_native && proc.pid == 1 => Ok(0),
                    Err(e) => Err(e),
                }
            }
            SYS_TRACKER_ACTION => proc.vfs.net_tracker_qos.handle_sys_tracker_action(proc, frame),
            SYS_DEBUG_SYSCALL_REJECT => {
                proc.vfs.syscall_reject.handle_sys_debug_syscall_reject(proc, frame)
            }
            SYS_DEBUG_SYSCALL_REJECT_CONFIG => {
                proc.vfs
                    .syscall_reject
                    .handle_sys_debug_syscall_reject_config(proc, frame)
            }
            SYS_RECORD_SYSTEM_EVENT => {
                match proc.vfs.endpoint_sec.handle_sys_record_system_event(proc, frame) {
                    Ok(v) => Ok(v),
                    Err(Errno::Einval) if is_native && proc.pid == 1 => Ok(0),
                    Err(e) => Err(e),
                }
            }
            SYS_IOPOLICYSYS => {
                match proc.vfs.phase23.iopolicysys.handle_sys_iopolicysys(proc, frame) {
                    Ok(v) => Ok(v),
                    Err(Errno::Einval) if is_native && proc.pid == 1 => Ok(0),
                    Err(e) => Err(e),
                }
            }
            SYS_PROCESS_POLICY => {
                match proc.vfs.phase23.iopolicysys.handle_sys_process_policy(proc, frame) {
                    Ok(v) => Ok(v),
                    Err(Errno::Einval) if is_native && proc.pid == 1 => Ok(0),
                    Err(e) => Err(e),
                }
            }
            SYS_TELEMETRY => {
                match proc.vfs.phase23.iopolicysys.handle_sys_telemetry(proc, frame) {
                    Ok(v) => Ok(v),
                    Err(Errno::Einval) if is_native && proc.pid == 1 => Ok(0),
                    Err(e) => Err(e),
                }
            }
            SYS_PROC_TRACE_LOG => {
                proc.vfs.phase23.iopolicysys.handle_sys_proc_trace_log(proc, frame)
            }
            SYS_OBJC_BP_ASSIST_CFG_NP => {
                match proc
                    .vfs
                    .phase23
                    .mount_privexec
                    .handle_sys_objc_bp_assist_cfg_np(proc, frame)
                {
                    Ok(v) => Ok(v),
                    Err(Errno::Einval | Errno::Efault) if is_native => Ok(0),
                    Err(e) => Err(e),
                }
            }
            SYS_THREAD_SELFCOUNTS => {
                proc.vfs.phase23.iopolicysys.handle_sys_thread_selfcounts(proc, frame)
            }

                SYS_LOG_DATA => {
                    let tag = frame.arg0_rdi as u32;
                    let flags = frame.arg1_rsi as u32;
                    let buf_uptr = frame.arg2_rdx;
                    let size = frame.arg3_r10 as usize;
                    if buf_uptr == 0 || size == 0 || size > crate::vfs::oslog_consts::MAX_SYS_LOG_DATA_BYTES {
                        return Err(Errno::Einval);
                    }
                    let payload = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(buf_uptr, size)
                        .map_err(Errno::from_kern_return)?;
                    let comm = proc.comm.lock().clone();
                    proc.vfs
                        .oslog
                        .append_log_data(proc.pid, &comm, tag, flags, &payload)?;
                    Ok(0)
                }

                _ => {
                    handled = false;
                    Ok(0)
                }
            }
        })();
        if handled { Some(res) } else { None }
    }
}
