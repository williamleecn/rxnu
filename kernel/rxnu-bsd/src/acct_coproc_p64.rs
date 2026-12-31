#![forbid(unsafe_code)]

//! Syscall (`#51 acct`, `#67 oslog_coproc_reg`, `#68 oslog_coproc`) and `sysctl` summary
//! handlers for `AcctCoprocSubsystem`.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;

use super::{
    AcctCoprocSubsystem, ACCT_PATH_MAX_LEN, COPROC_MAX_PAYLOAD_LEN, COPROC_UUID_LEN,
    OSLOG_COPROC_OP_WRITE, SUPERUSER_EUID,
};
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::{resolve_cwd_path, VfsEntry};

impl AcctCoprocSubsystem {
    /// Handles Darwin BSD syscall `#51 acct(const char *path)`.
    pub fn handle_sys_acct(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let path_va = frame.arg0_rdi;
        let euid = proc.euid.load(Ordering::Acquire);

        if path_va == 0 {
            let _ = self.enable_acct_raw(euid, None)?;
            return Ok(0);
        }
        if euid != SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }

        let raw_path = proc
            .task
            .vm
            .lock()
            .read_user_cstring(path_va, ACCT_PATH_MAX_LEN)
            .map_err(Errno::from_kern_return)?;
        if raw_path.is_empty() {
            return Err(Errno::Enoent);
        }
        let cwd = proc.cwd.lock().clone();
        let resolved = resolve_cwd_path(&cwd, &raw_path)?;

        match proc.vfs.lookup_ex(&resolved, true) {
            Ok(VfsEntry::RegularFile { .. }) => {}
            Ok(_) => return Err(Errno::Eacces),
            Err(e) => return Err(e),
        }

        let _ = self.enable_acct_raw(euid, Some(&resolved))?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#67 oslog_coproc_reg(const uuid_t uuid)`.
    pub fn handle_sys_oslog_coproc_reg(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let uuid_va = frame.arg0_rdi;
        if uuid_va == 0 {
            return Err(Errno::Efault);
        }

        let raw_uuid = proc
            .task
            .vm
            .lock()
            .read_user_bytes(uuid_va, COPROC_UUID_LEN)
            .map_err(Errno::from_kern_return)?;
        let mut uuid = [0u8; COPROC_UUID_LEN];
        uuid.copy_from_slice(&raw_uuid[..COPROC_UUID_LEN]);

        let euid = proc.euid.load(Ordering::Acquire);
        let handle_id = self.register_coproc_raw(euid, uuid)?;
        Ok(handle_id as i64)
    }

    /// Handles Darwin BSD syscall `#68 oslog_coproc(uint32_t handle, uint32_t op, uint8_t level, const void *buf, size_t len)`.
    pub fn handle_sys_oslog_coproc(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        if proc.task.is_single_user_null_bootstrap() {
            let (buff_va, buff_len) = (frame.arg0_rdi, frame.arg1_rsi as usize);
            if frame.user_rsp != 0 {
                let sp = frame.user_rsp.checked_add(8).ok_or(Errno::Efault)?;
                { let mut vm = proc.task.vm.lock(); if vm.read_user_bytes(sp, 8).is_err() && vm.uses_hardware_pmap() { return Err(Errno::Efault); } }
            }
            if buff_va == 0 {
                return Err(Errno::Efault);
            }
            if buff_len == 0 || buff_len > COPROC_MAX_PAYLOAD_LEN {
                return Err(Errno::Einval);
            }
            let _payload = proc.task.vm.lock().read_user_bytes(buff_va, buff_len).map_err(Errno::from_kern_return)?;
            return Ok(0);
        }
        let handle_id = frame.arg0_rdi as u32;
        let op = frame.arg1_rsi as u32;
        let level = frame.arg2_rdx as u8;
        let buf_va = frame.arg3_r10;
        let len = frame.arg4_r8 as usize;

        if op == OSLOG_COPROC_OP_WRITE {
            if buf_va == 0 {
                return Err(Errno::Efault);
            }
            if len == 0 || len > COPROC_MAX_PAYLOAD_LEN {
                return Err(Errno::Einval);
            }
            let payload = proc
                .task
                .vm
                .lock()
                .read_user_bytes(buf_va, len)
                .map_err(Errno::from_kern_return)?;
            let written = self.emit_coproc_log_raw(handle_id, op, level, &payload)?;
            return Ok(written as i64);
        }

        let written = self.emit_coproc_log_raw(handle_id, op, level, &[])?;
        Ok(written as i64)
    }

    /// Formats `sysctl kern.acct_coproc_summary` (`[1, 187]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "acct_active={} acct_records={} acct_bytes={} coproc_regs={} coproc_logs={} coproc_bytes={}",
            u8::from(self.is_acct_active()),
            self.acct_records_count(),
            self.acct_bytes_count(),
            self.coproc_regs_count(),
            self.coproc_logs_count(),
            self.coproc_bytes_count(),
        )
    }

    /// Alias for `format_summary()` matching RXNU phase hub `sysctl` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
