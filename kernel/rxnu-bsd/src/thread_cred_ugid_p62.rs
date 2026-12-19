#![forbid(unsafe_code)]

//! Stage M117 (`v22.2.0`) BSD Syscall Handlers (`#285..#290`, `#311`, `#327`) & `sysctl [1, 198]` Telemetry Summary.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::{current_syscall_user_gs_base, SyscallFrame};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::thread_cred_ugid_consts::{GUID_WIRE_BYTES, MAX_GUID_GROUPS_BUF_BYTES};

use super::ThreadCredUgidSubsystem;

impl ThreadCredUgidSubsystem {
    #[inline]
    fn resolve_active_tid(proc: &BsdProcess) -> u64 {
        let gs = current_syscall_user_gs_base();
        if gs != 0 {
            if let Some(t) = proc
                .threads
                .lock()
                .iter()
                .find(|t| t.active && t.user_gs_base == gs)
            {
                return t.tid;
            }
        }
        proc.main_tid()
    }

    /// Handles Darwin BSD syscall `#285 settid(uid_t uid, gid_t gid)`.
    pub fn handle_sys_settid(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let uid = frame.arg0_rdi as u32;
        let gid = frame.arg1_rsi as u32;
        let caller_euid = proc.euid.load(Ordering::Acquire);
        let tid = Self::resolve_active_tid(proc);
        self.settid_raw(caller_euid, proc.pid, tid, uid, gid)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#286 gettid(uid_t *uidp, gid_t *gidp)`.
    ///
    /// When an active per-thread override exists, writes `(uid, gid)` to `(arg0_rdi, arg1_rsi)`
    /// and returns `Ok(0)`. When no override exists and `is_native` is `true`, writes
    /// `(proc.euid, proc.egid)` and returns `Ok(0)` for native boot compatibility; otherwise
    /// returns `Err(Errno::Esrch)`.
    pub fn handle_sys_gettid(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
        is_native: bool,
    ) -> BsdResult<i64> {
        let uidp_va = frame.arg0_rdi;
        let gidp_va = frame.arg1_rsi;
        let tid = Self::resolve_active_tid(proc);

        let (uid, gid) = match self.gettid_raw(proc.pid, tid) {
            Ok(pair) => {
                if !is_native && (uidp_va == 0 || gidp_va == 0) {
                    return Err(Errno::Efault);
                }
                pair
            }
            Err(Errno::Esrch) if is_native => (
                proc.euid.load(Ordering::Acquire),
                proc.egid.load(Ordering::Acquire),
            ),
            Err(e) => return Err(e),
        };

        if uidp_va != 0 || gidp_va != 0 {
            let mut vm = proc.task.vm.lock();
            if uidp_va != 0 {
                vm.write_user_bytes(uidp_va, &uid.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            if gidp_va != 0 {
                vm.write_user_bytes(gidp_va, &gid.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
        }
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#311 settid_with_pid(pid_t pid, int assume)`.
    pub fn handle_sys_settid_with_pid(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let raw_pid = frame.arg0_rdi as i32;
        let assume = frame.arg1_rsi as i32;
        let caller_euid = proc.euid.load(Ordering::Acquire);
        let tid = Self::resolve_active_tid(proc);

        if assume == 0 {
            self.settid_with_pid_raw(caller_euid, proc.pid, tid, 0, None, 0)?;
            return Ok(0);
        }

        if raw_pid < 0 {
            if caller_euid != 0 {
                return Err(Errno::Eperm);
            }
            return Err(Errno::Einval);
        }

        let target_pid = raw_pid as u32;
        let target_creds = if target_pid == 0 {
            None
        } else if target_pid == proc.pid {
            Some((
                proc.euid.load(Ordering::Acquire),
                proc.egid.load(Ordering::Acquire),
            ))
        } else {
            let reg = proc.vfs.proc_signals.lock();
            if let Some(meta) = reg.get(&target_pid) {
                if meta.sigs.strong_count() > 0 {
                    Some((
                        meta.uid.load(Ordering::Acquire),
                        meta.gid.load(Ordering::Acquire),
                    ))
                } else {
                    None
                }
            } else if target_pid == 1 {
                Some((0, 0))
            } else {
                None
            }
        };

        self.settid_with_pid_raw(caller_euid, proc.pid, tid, target_pid, target_creds, assume)?;
        Ok(0)
    }

    fn handle_set_guid_groups_common(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
        is_workgroup: bool,
    ) -> BsdResult<i64> {
        let setlen_i32 = frame.arg0_rdi as i32;
        let guidset_va = frame.arg1_rsi;
        let caller_euid = proc.euid.load(Ordering::Acquire);
        let tid = Self::resolve_active_tid(proc);

        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if setlen_i32 < 0 {
            return Err(Errno::Einval);
        }
        let setlen = setlen_i32 as usize;
        if setlen > MAX_GUID_GROUPS_BUF_BYTES || setlen % GUID_WIRE_BYTES != 0 {
            return Err(Errno::Einval);
        }

        let raw = if setlen == 0 {
            Vec::new()
        } else {
            if guidset_va == 0 {
                return Err(Errno::Efault);
            }
            proc.task
                .vm
                .lock()
                .read_user_bytes(guidset_va, setlen)
                .map_err(Errno::from_kern_return)?
        };

        self.set_guid_groups_raw(caller_euid, proc.pid, tid, is_workgroup, &raw)?;
        Ok(0)
    }

    fn handle_get_guid_groups_common(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
        is_workgroup: bool,
    ) -> BsdResult<i64> {
        let setlen_va = frame.arg0_rdi;
        let guidset_va = frame.arg1_rsi;
        if setlen_va == 0 {
            return Err(Errno::Efault);
        }

        let _ = proc
            .task
            .vm
            .lock()
            .read_user_bytes(setlen_va, 4)
            .map_err(Errno::from_kern_return)?;

        let tid = Self::resolve_active_tid(proc);
        let stored = self.get_guid_groups_raw(proc.pid, tid, is_workgroup);
        let out_len_u32 = stored.len() as u32;

        let mut vm = proc.task.vm.lock();
        if !stored.is_empty() && guidset_va != 0 {
            vm.write_user_bytes(guidset_va, &stored)
                .map_err(Errno::from_kern_return)?;
        }
        vm.write_user_bytes(setlen_va, &out_len_u32.to_le_bytes())
            .map_err(Errno::from_kern_return)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#287 setsgroups(int setlen, user_addr_t guidset)`.
    pub fn handle_sys_setsgroups(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        self.handle_set_guid_groups_common(proc, frame, false)
    }

    /// Handles Darwin BSD syscall `#288 getsgroups(user_addr_t setlen, user_addr_t guidset)`.
    pub fn handle_sys_getsgroups(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        self.handle_get_guid_groups_common(proc, frame, false)
    }

    /// Handles Darwin BSD syscall `#289 setwgroups(int setlen, user_addr_t guidset)`.
    pub fn handle_sys_setwgroups(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        self.handle_set_guid_groups_common(proc, frame, true)
    }

    /// Handles Darwin BSD syscall `#290 getwgroups(user_addr_t setlen, user_addr_t guidset)`.
    pub fn handle_sys_getwgroups(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        self.handle_get_guid_groups_common(proc, frame, true)
    }

    /// Handles Darwin BSD syscall `#327 issetugid(void)`.
    pub fn handle_sys_issetugid(
        &self,
        proc: &BsdProcess,
        _frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        Ok(self.issetugid_raw(proc.pid) as i64)
    }

    /// Formats `sysctl kern.thread_cred_ugid_summary` (`[1, 198]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_overrides={} tainted_pids={} settid_calls={} gettid_calls={} group_ops={} issetugid_calls={}",
            self.active_overrides_count(),
            self.tainted_pids_count(),
            self.settid_calls_count(),
            self.gettid_calls_count(),
            self.group_ops_count(),
            self.issetugid_calls_count(),
        )
    }

    /// Alias for `format_summary()` matching RXNU phase hub `sysctl` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
