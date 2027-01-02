#![forbid(unsafe_code)]

//! Darwin `#322 iopolicysys`, `#323 process_policy`, `#186 thread_selfcounts`, `#451 telemetry`,
//! and `#477 proc_trace_log` Syscall Handlers & `sysctl [1, 194]` Telemetry
//! (extracted from `iopolicysys.rs`).

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::{current_syscall_user_gs_base, SyscallFrame};
use rxnu_hal::time::monotonic_ns;

use super::IoPolicySysSubsystem;
use crate::errno::{BsdResult, Errno};
use crate::iopolicysys_consts::*;
use crate::proc::BsdProcess;

impl IoPolicySysSubsystem {
    #[inline]
    fn resolve_active_tid(proc: &BsdProcess) -> u64 {
        let gs = current_syscall_user_gs_base();
        if gs != 0 {
            if let Some(t) = proc
                .threads
                .read()
                .iter()
                .find(|t| t.active && t.user_gs_base == gs)
            {
                return t.tid;
            }
        }
        proc.main_tid()
    }

    /// Handles Darwin BSD syscall `#322 iopolicysys(int cmd, struct _iopol_param_t *arg)`.
    pub fn handle_sys_iopolicysys(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let cmd = frame.arg0_rdi as i32;
        let arg_va = frame.arg1_rsi;
        if arg_va == 0 {
            return Err(Errno::Efault);
        }

        let raw = {
            let mut vm = proc.task.vm.lock();
            match vm.read_user_bytes(arg_va, IOPOL_PARAM_WIRE_LEN) {
                Ok(b) => b,
                Err(_) => vm
                    .read_user_bytes(arg_va, IOPOL_PARAM_MIN_DECODE_LEN)
                    .map_err(Errno::from_kern_return)?,
            }
        };

        let param = IoPolParamWire::decode(&raw).ok_or(Errno::Einval)?;
        let tid = Self::resolve_active_tid(proc);
        let policy = self.iopolicysys_raw(proc.pid, tid, cmd, param)?;

        if cmd == IOPOL_CMD_GET {
            let updated = IoPolParamWire::new(param.iop_scope, param.iop_iotype, policy).encode();
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_va, &updated[..IOPOL_PARAM_MIN_DECODE_LEN])
                .map_err(Errno::from_kern_return)?;
        }
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#323 process_policy(int scope, int action, int policy, int subtype, user_addr_t attrp, pid_t target_pid, ...)`.
    pub fn handle_sys_process_policy(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let scope = frame.arg0_rdi as i32;
        let action = frame.arg1_rsi as i32;
        let policy = frame.arg2_rdx as i32;
        let subtype = frame.arg3_r10 as i32;
        let attrp_va = frame.arg4_r8;
        let target_pid_i32 = frame.arg5_r9 as i32;
        if target_pid_i32 < 0 {
            return Err(Errno::Einval);
        }
        if frame.user_rsp != 0 {
            let sp = frame.user_rsp.checked_add(8).ok_or(Errno::Efault)?;
            let mut vm = proc.task.vm.lock();
            if vm.read_user_bytes(sp, 8).is_err() && vm.uses_hardware_pmap() {
                return Err(Errno::Efault);
            }
        }

        let caller_euid = proc.euid.load(Ordering::Acquire);
        let val = self.process_policy_raw(
            caller_euid,
            proc.pid,
            scope,
            action,
            policy,
            subtype,
            target_pid_i32 as u32,
        )?;

        if action == PROC_POLICY_ACTION_GET {
            if attrp_va != 0 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(attrp_va, &val.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            return Ok(val as i64);
        }
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#186 thread_selfcounts(int type, user_addr_t buf, user_size_t nbytes)`.
    pub fn handle_sys_thread_selfcounts(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let flavor = frame.arg0_rdi as i32;
        let buf_va = frame.arg1_rsi;
        let nbytes = frame.arg2_rdx as usize;

        let required_len = match flavor {
            THSC_CPI => THSC_CPI_WIRE_LEN,
            THSC_THC_CPI_PER_PERF_LEVEL => THSC_THC_CPI_PER_PERF_LEVEL_WIRE_LEN,
            THSC_ENERGY => THSC_ENERGY_WIRE_LEN,
            THSC_TIME_CPI_PER_PERF_LEVEL => THSC_TIME_CPI_PER_PERF_LEVEL_WIRE_LEN,
            THSC_TIME_ENERGY_CPI => THSC_TIME_ENERGY_CPI_WIRE_LEN,
            THSC_TIME_ENERGY_CPI_PER_PERF_LEVEL => THSC_TIME_ENERGY_CPI_PER_PERF_LEVEL_WIRE_LEN,
            _ => return Err(Errno::Enotsup),
        };
        if buf_va == 0 {
            return Err(Errno::Efault);
        }
        if nbytes < required_len {
            return Err(Errno::Einval);
        }

        let hint = self
            .selfcounts_calls_count()
            .saturating_add(self.iopol_calls_count())
            .saturating_add(1);
        let sample = self.sample_thread_selfcounts_raw(flavor, monotonic_ns(), hint)?;
        proc.task
            .vm
            .lock()
            .write_user_bytes(buf_va, &sample)
            .map_err(Errno::from_kern_return)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#451 telemetry(uint64_t cmd, uint64_t arg, ...)`.
    pub fn handle_sys_telemetry(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        if frame.arg0_rdi > (u32::MAX as u64) {
            return Err(Errno::Einval);
        }
        let cmd = frame.arg0_rdi as u32;
        let arg = frame.arg1_rsi;
        let caller_euid = proc.euid.load(Ordering::Acquire);
        self.record_telemetry_cmd_raw(caller_euid, cmd, arg)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#477 proc_trace_log(pid_t pid, uint64_t uniqueid)`.
    pub fn handle_sys_proc_trace_log(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let pid_arg = frame.arg0_rdi as i32;
        let trace_addr = frame.arg1_rsi;
        if pid_arg < 0 {
            return Err(Errno::Einval);
        }
        let eff_pid = if pid_arg == 0 {
            proc.pid
        } else {
            let target_pid = pid_arg as u32;
            if target_pid != proc.pid && proc.euid.load(Ordering::Acquire) != 0 {
                return Err(Errno::Eperm);
            }
            target_pid
        };
        self.record_proc_trace_log_raw(eff_pid, trace_addr)?;
        Ok(0)
    }

    /// Formats `sysctl kern.iopolicysys_summary` (`[1, 194]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "iopol_calls={} proc_policy_calls={} throttled_scopes={} selfcounts_calls={} telemetry_calls={} trace_logs={}",
            self.iopol_calls_count(),
            self.proc_policy_calls_count(),
            self.throttled_scopes_count(),
            self.selfcounts_calls_count(),
            self.telemetry_calls_count(),
            self.trace_logs_count(),
        )
    }

    /// Alias for `format_summary()` matching RXNU phase hub `sysctl` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
