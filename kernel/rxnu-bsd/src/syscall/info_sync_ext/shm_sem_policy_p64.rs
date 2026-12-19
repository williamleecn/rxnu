#![forbid(unsafe_code)]

//! Phase LXIV (`v63.0.0` GA) Modularity Split — `csops`, `kdebug`, POSIX `shm_*`/`sem_*`,
//! `ledger`, `memorystatus`, `SFI`, `kas_info`, `iopolicysys`, and `oslog` (`SYS_LOG_DATA`) Syscalls.

use super::*;

impl XnuSyscallRouter {
    pub(super) fn try_handle_shm_sem_policy_p64(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        is_native: bool,
    ) -> Option<BsdResult<i64>> {
        let mut handled = true;
        let res: BsdResult<i64> = (|| match num {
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
            SYS_DEBUG_SYSCALL_REJECT_CONFIG => proc
                .vfs
                .syscall_reject
                .handle_sys_debug_syscall_reject_config(proc, frame),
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
            SYS_PROC_TRACE_LOG => proc.vfs.phase23.iopolicysys.handle_sys_proc_trace_log(proc, frame),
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
        })();
        if handled { Some(res) } else { None }
    }
}
