#![forbid(unsafe_code)]

//! Phase LXIII (`v62.0.0` GA) Modularity Split — `#439 kas_info`, `#520 terminate_with_payload`,
//! `#521 abort_with_payload`, `#529 os_fault_with_payload`, and `os_reason` Ring Telemetry Handlers.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;

use super::{OsReasonKind, OsReasonRecord, OsReasonSubsystem};
use crate::errno::{BsdResult, Errno};
use crate::os_reason_consts::*;
use crate::proc::BsdProcess;
use crate::signal::SIGKILL;

/// Reads the 7th x86_64 BSD syscall argument (`uint64_t reason_flags`) from `[user_rsp + 8]`
/// when `user_rsp` is non-zero and mapped, falling back to `0` otherwise.
fn read_stack_arg6_flags(proc: &BsdProcess, frame: &SyscallFrame) -> u64 {
    if frame.user_rsp == 0 {
        return 0;
    }
    let Some(arg_va) = frame.user_rsp.checked_add(8) else {
        return 0;
    };
    let raw_opt = proc.task.vm.lock().read_user_bytes(arg_va, 8).ok();
    raw_opt
        .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
        .map(u64::from_le_bytes)
        .unwrap_or(0)
}

impl OsReasonSubsystem {
    /// `#439 kas_info(int selector, void *value, size_t *size)` (`xnu/bsd/kern/kas_info.c`).
    pub fn handle_sys_kas_info(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        if proc.euid.load(Ordering::Acquire) != 0 {
            self.kas_info_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        let selector = frame.arg0_rdi as i32;
        let value_va = frame.arg1_rsi;
        let size_va = frame.arg2_rdx;
        if value_va == 0 || size_va == 0 {
            return Err(Errno::Einval);
        }

        let sz_bytes = proc
            .task
            .vm
            .lock()
            .read_user_bytes(size_va, 8)
            .map_err(Errno::from_kern_return)?;
        let inout_sz = u64::from_le_bytes([
            sz_bytes[0], sz_bytes[1], sz_bytes[2], sz_bytes[3],
            sz_bytes[4], sz_bytes[5], sz_bytes[6], sz_bytes[7],
        ]);
        if inout_sz < 8 {
            proc.task
                .vm
                .lock()
                .write_user_bytes(size_va, &8u64.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            return Err(Errno::Einval);
        }

        let slide = self.kernel_text_slide.load(Ordering::Acquire);
        let val = match selector {
            KAS_INFO_KERNEL_TEXT_SLIDE_SELECTOR => slide,
            KAS_INFO_KERNEL_SEGMENT_VMADDR_SELECTOR => {
                RXNU_KERNEL_STATIC_HIGH_HALF_BASE.wrapping_add(slide)
            }
            KAS_INFO_SPTM_TEXT_SLIDE_SELECTOR | KAS_INFO_TXM_TEXT_SLIDE_SELECTOR => 0,
            _ => return Err(Errno::Einval),
        };

        {
            let mut vm = proc.task.vm.lock();
            vm.write_user_bytes(value_va, &val.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            vm.write_user_bytes(size_va, &8u64.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }

        self.kas_info_queries.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// `#529 os_fault_with_payload(namespace, code, payload_va, payload_sz, reason_str_va, flags)`:
    /// Non-fatal structured diagnostic fault capture into the 64-entry `os_reason` ring.
    pub fn handle_sys_os_fault_with_payload(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let namespace = frame.arg0_rdi as u32;
        if namespace == OS_REASON_INVALID || namespace > OS_REASON_MAX_VALID_NAMESPACE {
            return Err(Errno::Einval);
        }
        let code = frame.arg1_rsi;
        let payload_va = frame.arg2_rdx;
        let payload_sz = frame.arg3_r10 as u32;
        let reason_str_va = frame.arg4_r8;
        let user_flags = frame.arg5_r9;

        let _ = self.capture_and_push_record(
            proc,
            OsReasonKind::Fault,
            proc.pid,
            proc.pid,
            namespace,
            code,
            payload_va,
            payload_sz,
            reason_str_va,
            user_flags,
            0,
        );
        self.fault_records.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// `#521 abort_with_payload(namespace, code, payload_va, payload_sz, reason_str_va, flags)`:
    /// Records an `OsReasonKind::Abort` entry (`OS_REASON_FLAG_ABORT | OS_REASON_FLAG_FROM_USERSPACE`)
    /// before the syscall router terminates the calling process with `SIGABRT` (`134`).
    pub fn record_abort_with_payload(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> OsReasonRecord {
        let namespace = frame.arg0_rdi as u32;
        let code = frame.arg1_rsi;
        let payload_va = frame.arg2_rdx;
        let payload_sz = frame.arg3_r10 as u32;
        let reason_str_va = frame.arg4_r8;
        let user_flags = frame.arg5_r9;

        let rec = self.capture_and_push_record(
            proc,
            OsReasonKind::Abort,
            proc.pid,
            proc.pid,
            namespace,
            code,
            payload_va,
            payload_sz,
            reason_str_va,
            user_flags,
            OS_REASON_FLAG_ABORT,
        );
        self.abort_records.fetch_add(1, Ordering::Relaxed);
        rec
    }

    /// `#520 terminate_with_payload(target_pid, namespace, code, payload_va, payload_sz, reason_str_va, flags)`.
    pub fn handle_sys_terminate_with_payload(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let target_pid_i32 = frame.arg0_rdi as i32;
        if target_pid_i32 <= 0 {
            return Err(Errno::Einval);
        }
        let target_pid = target_pid_i32 as u32;
        if target_pid == proc.pid {
            return Err(Errno::Einval);
        }

        let namespace = frame.arg1_rsi as u32;
        if namespace == OS_REASON_INVALID || namespace > OS_REASON_MAX_VALID_NAMESPACE {
            return Err(Errno::Einval);
        }
        if target_pid == 1 {
            return Err(Errno::Eperm);
        }
        let code = frame.arg2_rdx;
        if proc.pid == 1 && namespace == OS_REASON_LIBXPC && code == 7 {
            self.mark_launchd_fast_logout();
        }

        let target_uid = {
            let g = proc.vfs.proc_signals.lock();
            let meta = g.get(&target_pid).ok_or(Errno::Esrch)?;
            if meta.sigs.strong_count() == 0 {
                return Err(Errno::Esrch);
            }
            meta.uid.load(Ordering::Acquire)
        };
        let caller_euid = proc.euid.load(Ordering::Acquire);
        let caller_ruid = proc.ruid.load(Ordering::Acquire);
        if caller_euid != 0 && caller_euid != target_uid && caller_ruid != target_uid {
            return Err(Errno::Eperm);
        }

        let payload_va = frame.arg3_r10;
        let payload_sz = frame.arg4_r8 as u32;
        let reason_str_va = frame.arg5_r9;
        let user_flags = read_stack_arg6_flags(proc, frame);

        let _ = self.capture_and_push_record(
            proc,
            OsReasonKind::Terminate,
            proc.pid,
            target_pid,
            namespace,
            code,
            payload_va,
            payload_sz,
            reason_str_va,
            user_flags,
            0,
        );

        proc.vfs.signal_pid(target_pid, SIGKILL)?;
        self.terminate_records.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Returns chronologically ordered (`oldest..=newest`) recorded `OsReasonRecord` events.
    pub fn recent_records(&self) -> Vec<OsReasonRecord> {
        if self.ring_count.load(Ordering::Acquire) == 0 {
            return Vec::new();
        }
        self.ring.read().iter().cloned().collect()
    }

    /// Returns the most recently recorded `OsReasonRecord`, if any.
    pub fn last_record(&self) -> Option<OsReasonRecord> {
        if self.ring_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.ring.read().back().cloned()
    }

    /// Formats `sysctl kern.os_reason_summary` (`[1, 161]`).
    pub fn telemetry_summary(&self) -> String {
        let ring_len = self.ring_count.load(Ordering::Acquire);
        format!(
            "kas_queries={} kas_denials={} slide=0x{:x} faults={} aborts={} terminates={} truncated={} ring_len={} last_exc=0x{:x}",
            self.kas_info_queries.load(Ordering::Acquire),
            self.kas_info_denials.load(Ordering::Acquire),
            self.kernel_text_slide.load(Ordering::Acquire),
            self.fault_records.load(Ordering::Acquire),
            self.abort_records.load(Ordering::Acquire),
            self.terminate_records.load(Ordering::Acquire),
            self.truncated_payloads.load(Ordering::Acquire),
            ring_len,
            self.last_exc_code.load(Ordering::Acquire),
        )
    }
}
