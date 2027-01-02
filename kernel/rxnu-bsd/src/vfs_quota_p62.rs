#![forbid(unsafe_code)]

//! Stage M112 (`v21.2.0`) BSD Syscall Handlers (`#165 quotactl`, `#196 getdirentries`,
//! `#222 getdirentriesattr`, `#226 delete`, `#205 undelete`) & `sysctl [1, 193]` Telemetry Summary.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::attrlist::AttrListReq;
use crate::vfs::attrlist_consts::ATTR_CMN_RETURNED_ATTRS;
use crate::vfs::resolve_cwd_path;
use crate::vfs_quota_consts::*;

use super::{is_valid_quota_type, VfsQuotaSubsystem};

fn read_user_cstr(proc: &BsdProcess, va: u64, max_len: usize) -> BsdResult<String> {
    if va == 0 {
        return Err(Errno::Efault);
    }
    proc.task
        .vm
        .lock()
        .read_user_cstring(va, max_len)
        .map_err(Errno::from_kern_return)
}

fn read_resolved_user_path(proc: &BsdProcess, path_va: u64) -> BsdResult<String> {
    let raw = read_user_cstr(proc, path_va, VFS_QUOTA_PATH_MAX)?;
    if raw.is_empty() {
        return Err(Errno::Enoent);
    }
    let cwd = proc.cwd.read().clone();
    resolve_cwd_path(&cwd, &raw)
}

impl VfsQuotaSubsystem {
    /// Handles Darwin BSD syscall `#165 quotactl(const char *path, int cmd, int uid, caddr_t arg)`.
    pub fn handle_sys_quotactl(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let path_va = frame.arg0_rdi;
        let full_cmd = frame.arg1_rsi as i32;
        let id = frame.arg2_rdx as u32;
        let addr_va = frame.arg3_r10;

        let norm_path = read_resolved_user_path(proc, path_va)?;
        let resolved = proc.vfs.resolve_path_with_symlinks(&norm_path, true)?;
        let _ = proc.vfs.lookup_ex(&resolved, false)?;

        let (cmd, qtype) = split_qcmd(full_cmd);
        let caller_euid = proc.euid.load(Ordering::Acquire);
        let caller_egid = proc.egid.load(Ordering::Acquire);

        match cmd {
            Q_QUOTAON => {
                self.quota_on_raw(caller_euid, qtype)?;
                Ok(0)
            }
            Q_QUOTAOFF => {
                self.quota_off_raw(caller_euid, qtype)?;
                Ok(0)
            }
            Q_SETQUOTA => {
                if addr_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(addr_va, DQBLK64_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let dq = DqBlk64Wire::decode(&raw).ok_or(Errno::Einval)?;
                self.set_quota_raw(caller_euid, qtype, id, dq)?;
                Ok(0)
            }
            Q_SETUSE => {
                if addr_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(addr_va, DQBLK64_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let dq = DqBlk64Wire::decode(&raw).ok_or(Errno::Einval)?;
                self.set_use_raw(caller_euid, qtype, id, dq)?;
                Ok(0)
            }
            Q_GETQUOTA => {
                if addr_va == 0 {
                    return Err(Errno::Efault);
                }
                let dq = self.get_quota_raw(caller_euid, caller_egid, qtype, id)?;
                let wire = dq.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(addr_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            Q_SYNC => {
                if !is_valid_quota_type(qtype) {
                    return Err(Errno::Einval);
                }
                self.quotactl_calls.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            Q_QUOTASTAT => {
                if !is_valid_quota_type(qtype) {
                    return Err(Errno::Einval);
                }
                let status: i32 = if self.is_quota_enabled(qtype) { 1 } else { 0 };
                if addr_va != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(addr_va, &status.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                self.quotactl_calls.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Handles Darwin BSD syscall `#196 getdirentries(int fd, char *buf, u_int count, long *basep)`.
    pub fn handle_sys_getdirentries(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let fd = frame.arg0_rdi as i32;
        let buf_va = frame.arg1_rsi;
        let nbytes = frame.arg2_rdx as usize;
        let basep_va = frame.arg3_r10;

        if nbytes > 0 && buf_va == 0 {
            return Err(Errno::Efault);
        }
        let (d64, base_off) = proc.fds.lock().read_direntries64(fd, nbytes)?;
        let bytes = crate::syscall::fs_stat_legacy::transcode_direntries64_to_legacy(&d64);
        if !bytes.is_empty() {
            proc.task
                .vm
                .lock()
                .write_user_bytes(buf_va, &bytes)
                .map_err(Errno::from_kern_return)?;
        }
        if basep_va != 0 {
            proc.task
                .vm
                .lock()
                .write_user_bytes(basep_va, &base_off.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }
        self.direntries_calls.fetch_add(1, Ordering::Relaxed);
        Ok(bytes.len() as i64)
    }

    /// Handles Darwin BSD syscall `#222 getdirentriesattr(int fd, struct attrlist *alist, void *attrbuf, size_t attrbufsize, u_long *count, u_long *basep, ...)`.
    pub fn handle_sys_getdirentriesattr(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let fd = frame.arg0_rdi as i32;
        let alist_va = frame.arg1_rsi;
        let attrbuf_va = frame.arg2_rdx;
        let attrbuf_sz = frame.arg3_r10 as usize;
        let count_va = frame.arg4_r8;
        let basep_va = frame.arg5_r9;

        if alist_va == 0 || attrbuf_va == 0 || count_va == 0 {
            return Err(Errno::Efault);
        }
        if attrbuf_sz == 0 {
            return Err(Errno::Einval);
        }

        let (is_hw_pmap, stack_st) = {
            let mut vm = proc.task.vm.lock();
            let hw = vm.uses_hardware_pmap();
            let st = if frame.user_rsp != 0 {
                let sp = frame.user_rsp.checked_add(8).ok_or(Errno::Efault)?;
                match vm.read_user_bytes(sp, 16) {
                    Ok(b) => Some(b),
                    Err(_) if hw => return Err(Errno::Efault),
                    Err(_) => None,
                }
            } else {
                None
            };
            (hw, st)
        };
        let is_lp64_stack = is_hw_pmap || (proc.task.is_single_user_null_bootstrap() && stack_st.is_some());
        let newstate_va = stack_st.map_or(0, |st| u64::from_le_bytes(st[0..8].try_into().unwrap()));
        let count_width = if is_lp64_stack { 8 } else { 4 };
        let _count_raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(count_va, count_width)
            .map_err(Errno::from_kern_return)?;

        let alist_raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(alist_va, AttrListReq::SIZE)
            .map_err(Errno::from_kern_return)?;
        let mut alp = AttrListReq::decode(&alist_raw)?;
        if (alp.commonattr | alp.dirattr | alp.fileattr | alp.forkattr) != 0 && alp.volattr == 0 {
            alp.commonattr |= ATTR_CMN_RETURNED_ATTRS;
        }

        let (packed, actual_count) =
            proc.fds.lock().read_getattrlistbulk(fd, &alp, attrbuf_sz, 0)?;

        if !packed.is_empty() {
            proc.task
                .vm
                .lock()
                .write_user_bytes(attrbuf_va, &packed)
                .map_err(Errno::from_kern_return)?;
        }
        if is_lp64_stack {
            let actual_u64 = actual_count as u64;
            proc.task.vm.lock().write_user_bytes(count_va, &actual_u64.to_le_bytes()).map_err(Errno::from_kern_return)?;
            if basep_va != 0 {
                proc.task.vm.lock().write_user_bytes(basep_va, &0u64.to_le_bytes()).map_err(Errno::from_kern_return)?;
            }
            if newstate_va != 0 {
                proc.task.vm.lock().write_user_bytes(newstate_va, &0u64.to_le_bytes()).map_err(Errno::from_kern_return)?;
            }
        } else {
            let actual_u32 = actual_count as u32;
            proc.task.vm.lock().write_user_bytes(count_va, &actual_u32.to_le_bytes()).map_err(Errno::from_kern_return)?;
            if basep_va != 0 {
                proc.task.vm.lock().write_user_bytes(basep_va, &0u32.to_le_bytes()).map_err(Errno::from_kern_return)?;
            }
        }

        self.direntries_calls.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#226 delete(user_addr_t path)`.
    pub fn handle_sys_delete(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let norm = read_resolved_user_path(proc, frame.arg0_rdi)?;
        let _ = self.whiteout_delete_raw(&proc.vfs, &norm)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#205 undelete(user_addr_t path)`.
    pub fn handle_sys_undelete(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let norm = read_resolved_user_path(proc, frame.arg0_rdi)?;
        let _ = self.undelete_raw(&proc.vfs, &norm)?;
        Ok(0)
    }

    /// Formats `sysctl kern.vfs_quota_summary` (`[1, 193]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "usr_quota_on={} grp_quota_on={} active_quotas={} quotactl_calls={} quota_denials={} direntries_calls={} whiteouts={} undeletes={}",
            u8::from(self.is_quota_enabled(USRQUOTA)),
            u8::from(self.is_quota_enabled(GRPQUOTA)),
            self.active_quotas_count(),
            self.quotactl_calls_count(),
            self.quota_denials_count(),
            self.direntries_calls_count(),
            self.whiteout_deletes_count(),
            self.undeletes_count(),
        )
    }

    /// Alias returning the `sysctl kern.vfs_quota_summary` (`[1, 193]`) telemetry summary string.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
