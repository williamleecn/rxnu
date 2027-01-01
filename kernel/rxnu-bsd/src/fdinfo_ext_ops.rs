#![forbid(unsafe_code)]

//! Darwin `#545 proc_info_extended_id` 8-argument syscall dispatcher and cross-PID
//! descriptor / fileport target resolution helpers for `ProcFdInfoExtSubsystem`.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::{KernelObject, PortName};

use crate::errno::{BsdResult, Errno};
use crate::fdinfo_ext_consts::*;
use crate::proc::BsdProcess;
use crate::vfs::FdEntry;

use super::ProcFdInfoExtSubsystem;

#[path = "fdinfo_ext_fileport.rs"]
mod fdinfo_ext_fileport;

impl ProcFdInfoExtSubsystem {
    /// Translates `FdEntry.guard_flags` (`GUARD_*`) into Darwin `proc_fileinfo`
    /// `(fi_status_bits, fi_guardflags)` (`PROC_FP_GUARDED`, `PROC_FI_GUARD_*`).
    #[inline]
    pub const fn guard_flags_to_proc_fileinfo(guard_flags: u32) -> (u32, u32) {
        let fi_guard = crate::syscall::proc_info_consts::guard_attrs_to_proc_fi_guardflags(guard_flags);
        let fi_status = if fi_guard != 0 { PROC_FP_GUARDED } else { 0 };
        (fi_status, fi_guard)
    }

    fn resolve_target_fd_entry(
        proc: &BsdProcess,
        target_pid: u32,
        fd: i32,
    ) -> BsdResult<(FdEntry, Option<Arc<MachTaskContext>>)> {
        if target_pid == proc.pid {
            let ent = proc.fds.lock().clone_fd_entry(fd)?;
            return Ok((ent, None));
        }
        let (fds_arc, task_opt) = {
            let g = proc.vfs.proc_signals.read();
            let meta = g.get(&target_pid).ok_or(Errno::Esrch)?;
            (meta.fds.upgrade().ok_or(Errno::Ebadf)?, meta.task.upgrade())
        };
        let ent = fds_arc.lock().clone_fd_entry(fd)?;
        Ok((ent, task_opt))
    }

    fn resolve_target_fileport_entry(
        proc: &BsdProcess,
        target_pid: u32,
        port_raw: u32,
    ) -> BsdResult<(FdEntry, Option<Arc<MachTaskContext>>)> {
        let task_opt = if target_pid == proc.pid {
            None
        } else {
            let g = proc.vfs.proc_signals.read();
            let meta = g.get(&target_pid).ok_or(Errno::Esrch)?;
            Some(meta.task.upgrade().ok_or(Errno::Esrch)?)
        };
        let task_ref = task_opt.as_deref().unwrap_or(&proc.task);
        let port = task_ref
            .ipc
            .lock()
            .lookup_receive_or_send(PortName(port_raw))
            .map_err(|_| Errno::Ebadf)?;
        let KernelObject::IoService(ref kobj) = *port.kobject() else {
            return Err(Errno::Einval);
        };
        let fp = kobj
            .as_any()
            .downcast_ref::<crate::syscall::FileportKObject>()
            .ok_or(Errno::Einval)?;
        Ok((fp.desc.clone(), task_opt))
    }

    fn read_stack_buffer_args(proc: &BsdProcess, frame: &SyscallFrame) -> (u64, u64) {
        if frame.user_rsp < PROC_INFO_EXT_MIN_USER_STACK_VA {
            return (0, 0);
        }
        let Some(stack_va) = frame
            .user_rsp
            .checked_add(PROC_INFO_EXT_STACK_ARGS_RSP_OFFSET)
        else {
            return (0, 0);
        };
        match proc
            .task
            .vm
            .lock()
            .read_user_bytes(stack_va, PROC_INFO_EXT_STACK_ARGS_WIRE_BYTES)
        {
            Ok(sb) => (
                u64::from_le_bytes([sb[0], sb[1], sb[2], sb[3], sb[4], sb[5], sb[6], sb[7]]),
                u64::from_le_bytes([
                    sb[8], sb[9], sb[10], sb[11], sb[12], sb[13], sb[14], sb[15],
                ]),
            ),
            Err(_) => (0, 0),
        }
    }

    fn write_user_bytes(proc: &BsdProcess, uptr: u64, bytes: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, bytes)
            .map_err(Errno::from_kern_return)
    }

    /// Handles 8-argument Darwin BSD `#545 proc_info_extended_id(int32_t callnum, int32_t pid,
    /// uint32_t flavor, uint32_t flags, uint64_t ext_id, uint64_t arg, user_addr_t buffer, int32_t buffersize)`.
    pub fn handle_sys_proc_info_extended_id(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        self.extended_id_calls.fetch_add(1, Ordering::Relaxed);

        let callnum = frame.arg0_rdi as i32;
        let raw_pid = frame.arg1_rsi as i32;
        let flavor = frame.arg2_rdx as u32;
        let flags = frame.arg3_r10 as u32;
        let ext_id = frame.arg4_r8;
        let arg = frame.arg5_r9;
        let (buffer_va, raw_buffersize) = Self::read_stack_buffer_args(proc, frame);

        if (flags & !PIF_VALID_FLAGS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if buffer_va != 0 && (raw_buffersize as i32) < 0 {
            return Err(Errno::Einval);
        }
        let eff_bufsize = if buffer_va == 0 {
            0usize
        } else {
            (raw_buffersize as u32 as usize).min(PROC_FDINFO_MAX_BUFFER_BYTES)
        };

        if callnum == PROC_INFO_CALL_LISTPIDS {
            if flags != 0 {
                if raw_pid <= 0 {
                    return Err(Errno::Esrch);
                }
                self.validate_extended_id(proc, raw_pid as u32, flags, ext_id)?;
            }
            let (bytes, ret) =
                proc.vfs
                    .query_proc_info_with_arg(callnum, raw_pid, flavor as i32, arg, eff_bufsize)?;
            if buffer_va != 0 && !bytes.is_empty() {
                Self::write_user_bytes(proc, buffer_va, &bytes)?;
            }
            return Ok(ret);
        }

        if raw_pid <= 0 {
            return Err(Errno::Esrch);
        }
        let target_pid = raw_pid as u32;
        self.validate_extended_id(proc, target_pid, flags, ext_id)?;

        match callnum {
            PROC_INFO_CALL_PIDINFO => match flavor {
                PROC_PIDLISTFDS => {
                    let raw = if target_pid == proc.pid {
                        Self::encode_fdtable_fds_raw(&proc.fds.lock())
                    } else {
                        let fds_arc = {
                            let g = proc.vfs.proc_signals.read();
                            let meta = g.get(&target_pid).ok_or(Errno::Esrch)?;
                            meta.fds.upgrade()
                        };
                        match fds_arc {
                            Some(fa) => Self::encode_fdtable_fds_raw(&fa.lock()),
                            None => Vec::new(),
                        }
                    };
                    if buffer_va == 0 {
                        return Ok(raw.len() as i64);
                    }
                    let take = (eff_bufsize / SIZEOF_PROC_FDINFO) * SIZEOF_PROC_FDINFO;
                    let n = raw.len().min(take);
                    if n > 0 {
                        Self::write_user_bytes(proc, buffer_va, &raw[..n])?;
                    }
                    Ok(n as i64)
                }

                PROC_PIDLISTFILEPORTS => {
                    let raw = if target_pid == proc.pid {
                        self.list_process_fileports(proc)
                    } else {
                        self.fileport_list_calls.fetch_add(1, Ordering::Relaxed);
                        let task_arc = {
                            let g = proc.vfs.proc_signals.read();
                            let meta = g.get(&target_pid).ok_or(Errno::Esrch)?;
                            meta.task.upgrade()
                        };
                        match task_arc {
                            Some(ta) => Self::encode_task_fileports_raw(&ta),
                            None => Vec::new(),
                        }
                    };
                    if buffer_va == 0 {
                        return Ok(raw.len() as i64);
                    }
                    let take = (eff_bufsize / SIZEOF_PROC_FILEPORTINFO) * SIZEOF_PROC_FILEPORTINFO;
                    let n = raw.len().min(take);
                    if n > 0 {
                        Self::write_user_bytes(proc, buffer_va, &raw[..n])?;
                    }
                    Ok(n as i64)
                }

                PROC_PIDTASKALLINFO_FLAVOR
                | PROC_PIDTBSDINFO_FLAVOR
                | PROC_PIDTASKINFO_FLAVOR
                | PROC_PIDTHREADINFO_FLAVOR
                | PROC_PIDLISTTHREADS_FLAVOR
                | PROC_PIDREGIONINFO_FLAVOR
                | PROC_PIDREGIONPATHINFO_FLAVOR
                | PROC_PIDVNODEPATHINFO_FLAVOR
                | PROC_PIDPATHINFO_FLAVOR
                | PROC_PIDWORKQUEUEINFO_FLAVOR
                | PROC_PIDT_SHORTBSDINFO_FLAVOR
                | PROC_PIDARCHINFO_FLAVOR
                | PROC_PIDREGIONPATHINFO2_FLAVOR
                | PROC_PIDREGIONPATHINFO3_FLAVOR => {
                    let (bytes, ret) = proc.vfs.query_proc_info_with_arg(
                        callnum,
                        raw_pid,
                        flavor as i32,
                        arg,
                        eff_bufsize,
                    )?;
                    if buffer_va != 0 && !bytes.is_empty() {
                        Self::write_user_bytes(proc, buffer_va, &bytes)?;
                    }
                    Ok(ret)
                }

                _ => Err(Errno::Einval),
            },

            PROC_INFO_CALL_PIDFDINFO => {
                let fd = arg as i32;
                match flavor {
                    PROC_PIDFDCHANNELINFO => {
                        let wire = if target_pid == proc.pid {
                            self.query_fd_channel_info(proc, fd)?
                        } else {
                            self.fd_channel_queries.fetch_add(1, Ordering::Relaxed);
                            let (ent, task_opt) =
                                Self::resolve_target_fd_entry(proc, target_pid, fd)?;
                            Self::encode_channel_info_from_entry(proc, task_opt.as_deref(), &ent)?
                        };
                        if buffer_va == 0 {
                            return Ok(SIZEOF_PROC_FDCHANNELINFO as i64);
                        }
                        if eff_bufsize < SIZEOF_PROC_FDCHANNELINFO {
                            return Err(Errno::Einval);
                        }
                        Self::write_user_bytes(proc, buffer_va, &wire)?;
                        Ok(SIZEOF_PROC_FDCHANNELINFO as i64)
                    }

                    PROC_PIDFDGUARDINFO => {
                        let wire = if target_pid == proc.pid {
                            self.query_fd_guard_info(proc, fd)?
                        } else {
                            self.fd_guard_queries.fetch_add(1, Ordering::Relaxed);
                            let (ent, _) = Self::resolve_target_fd_entry(proc, target_pid, fd)?;
                            Self::encode_guard_info_from_entry(&ent)
                        };
                        if buffer_va == 0 {
                            return Ok(SIZEOF_PROC_FDGUARDINFO as i64);
                        }
                        if eff_bufsize < SIZEOF_PROC_FDGUARDINFO {
                            return Err(Errno::Einval);
                        }
                        Self::write_user_bytes(proc, buffer_va, &wire)?;
                        Ok(SIZEOF_PROC_FDGUARDINFO as i64)
                    }

                    PROC_PIDFDVNODEINFO_FLAVOR
                    | PROC_PIDFDVNODEPATHINFO_FLAVOR
                    | PROC_PIDFDSOCKETINFO_FLAVOR
                    | PROC_PIDFDPSEMINFO_FLAVOR
                    | PROC_PIDFDPSHMINFO_FLAVOR
                    | PROC_PIDFDPIPEINFO_FLAVOR
                    | PROC_PIDFDKQUEUEINFO_FLAVOR => {
                        let (bytes, ret) = proc.vfs.query_proc_info_with_arg(
                            callnum,
                            raw_pid,
                            flavor as i32,
                            arg,
                            eff_bufsize,
                        )?;
                        if buffer_va != 0 && !bytes.is_empty() {
                            Self::write_user_bytes(proc, buffer_va, &bytes)?;
                        }
                        Ok(ret)
                    }

                    _ => Err(Errno::Einval),
                }
            }

            PROC_INFO_CALL_PIDFILEPORTINFO => self.dispatch_pidfileportinfo(
                proc, target_pid, flavor, arg as u32, buffer_va, eff_bufsize,
            ),

            _ => Err(Errno::Einval),
        }
    }

    /// Handles 6-argument Darwin BSD `#336 proc_info(PROC_INFO_CALL_PIDFILEPORTINFO, pid, flavor, fileport, buffer, buffersize)`.
    pub fn handle_pidfileportinfo_bsd(
        &self,
        proc: &BsdProcess,
        raw_pid: i32,
        flavor: u32,
        arg: u64,
        buffer_va: u64,
        raw_buffersize: u64,
    ) -> BsdResult<i64> {
        if buffer_va == 0 && raw_buffersize != 0 {
            return Err(Errno::Efault);
        }
        if buffer_va != 0 && (raw_buffersize as i32) < 0 {
            return Err(Errno::Einval);
        }
        let target_pid = if raw_pid == 0 {
            proc.pid
        } else if raw_pid > 0 {
            raw_pid as u32
        } else {
            return Err(Errno::Esrch);
        };
        let eff_bufsize = if buffer_va == 0 {
            0usize
        } else {
            (raw_buffersize as u32 as usize).min(PROC_FDINFO_MAX_BUFFER_BYTES)
        };
        self.dispatch_pidfileportinfo(proc, target_pid, flavor, arg as u32, buffer_va, eff_bufsize)
    }

    fn dispatch_pidfileportinfo(
        &self,
        proc: &BsdProcess,
        target_pid: u32,
        flavor: u32,
        port_raw: u32,
        buffer_va: u64,
        eff_bufsize: usize,
    ) -> BsdResult<i64> {
        let (ent, task_opt) = Self::resolve_target_fileport_entry(proc, target_pid, port_raw)?;
        match flavor {
            PROC_PIDFILEPORTVNODEPATHINFO => {
                if buffer_va == 0 { return Ok(SIZEOF_PROC_FILEPORT_VNODEPATHINFO as i64); }
                if eff_bufsize < SIZEOF_PROC_FILEPORT_VNODEPATHINFO { return Err(Errno::Enomem); }
                let wire = fdinfo_ext_fileport::encode_fileport_vnodepathinfo(proc, target_pid, &ent)?;
                Self::write_user_bytes(proc, buffer_va, &wire)?;
                Ok(wire.len() as i64)
            }
            PROC_PIDFILEPORTSOCKETINFO => {
                if buffer_va == 0 { return Ok(SIZEOF_PROC_FILEPORT_SOCKETINFO as i64); }
                if eff_bufsize < SIZEOF_PROC_FILEPORT_SOCKETINFO { return Err(Errno::Enomem); }
                let wire = fdinfo_ext_fileport::encode_fileport_socketinfo(proc, target_pid, &ent)?;
                Self::write_user_bytes(proc, buffer_va, &wire)?;
                Ok(wire.len() as i64)
            }
            PROC_PIDFILEPORTPSHMINFO => {
                if buffer_va == 0 { return Ok(SIZEOF_PROC_FILEPORT_PSHMINFO as i64); }
                if eff_bufsize < SIZEOF_PROC_FILEPORT_PSHMINFO { return Err(Errno::Enomem); }
                let wire = fdinfo_ext_fileport::encode_fileport_pshminfo(proc, target_pid, &ent)?;
                Self::write_user_bytes(proc, buffer_va, &wire)?;
                Ok(wire.len() as i64)
            }
            PROC_PIDFILEPORTPIPEINFO => {
                if buffer_va == 0 { return Ok(SIZEOF_PROC_FILEPORT_PIPEINFO as i64); }
                if eff_bufsize < SIZEOF_PROC_FILEPORT_PIPEINFO { return Err(Errno::Enomem); }
                let wire = fdinfo_ext_fileport::encode_fileport_pipeinfo(proc, target_pid, &ent)?;
                Self::write_user_bytes(proc, buffer_va, &wire)?;
                Ok(wire.len() as i64)
            }
            PROC_PIDFDCHANNELINFO => {
                self.fd_channel_queries.fetch_add(1, Ordering::Relaxed);
                let wire = Self::encode_channel_info_from_entry(proc, task_opt.as_deref(), &ent)?;
                if buffer_va == 0 { return Ok(SIZEOF_PROC_FDCHANNELINFO as i64); }
                if eff_bufsize < SIZEOF_PROC_FDCHANNELINFO { return Err(Errno::Einval); }
                Self::write_user_bytes(proc, buffer_va, &wire)?;
                Ok(SIZEOF_PROC_FDCHANNELINFO as i64)
            }
            PROC_PIDFDGUARDINFO => {
                self.fd_guard_queries.fetch_add(1, Ordering::Relaxed);
                let wire = Self::encode_guard_info_from_entry(&ent);
                if buffer_va == 0 { return Ok(SIZEOF_PROC_FDGUARDINFO as i64); }
                if eff_bufsize < SIZEOF_PROC_FDGUARDINFO { return Err(Errno::Einval); }
                Self::write_user_bytes(proc, buffer_va, &wire)?;
                Ok(SIZEOF_PROC_FDGUARDINFO as i64)
            }
            _ => Err(Errno::Einval),
        }
    }
}
