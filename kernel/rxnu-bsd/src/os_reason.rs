//! Stage M80 (`v15.0.0` GA) — Darwin `#439 kas_info` (`xnu/bsd/sys/kas_info.h`, `xnu/bsd/kern/kas_info.c`)
//! & Structured `os_reason` Crash/Fault/Termination Ring (`#520 terminate_with_payload`,
//! `#521 abort_with_payload`, `#529 os_fault_with_payload`, `xnu/bsd/sys/reason.h`, `xnu/bsd/kern/kern_reason.c`)
//! + `sysctl kern.os_reason_summary` (`[1, 161]`) Telemetry Subsystem.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::TaskVmSpace;

use crate::errno::{BsdResult, Errno};
use crate::os_reason_consts::*;
use crate::proc::BsdProcess;
use crate::signal::SIGKILL;

/// Classification of a recorded Darwin `os_reason` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsReasonKind {
    /// Non-fatal structured diagnostic fault (`#529 os_fault_with_payload`).
    Fault,
    /// Self-abort with structured crash reason (`#521 abort_with_payload`).
    Abort,
    /// Cross-process termination with structured reason (`#520 terminate_with_payload`).
    Terminate,
}

impl OsReasonKind {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fault => "fault",
            Self::Abort => "abort",
            Self::Terminate => "terminate",
        }
    }
}

/// Structured `os_reason` event retained in the 64-entry circular kernel ring buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsReasonRecord {
    pub kind: OsReasonKind,
    pub actor_pid: u32,
    pub target_pid: u32,
    pub namespace: u32,
    pub code: u64,
    pub effective_flags: u64,
    pub payload_len: usize,
    pub reason_string: String,
    pub mach_exc_code: u64,
}

/// Kernel-wide Darwin `#439 kas_info` KASLR slide oracle & `#520`/`#521`/`#529` `os_reason` ring subsystem.
pub struct OsReasonSubsystem {
    kernel_text_slide: AtomicU64,
    kas_info_queries: AtomicU64,
    kas_info_denials: AtomicU64,
    fault_records: AtomicU64,
    abort_records: AtomicU64,
    terminate_records: AtomicU64,
    truncated_payloads: AtomicU64,
    last_exc_code: AtomicU64,
    launchd_fast_logout: AtomicBool,
    ring: IrqSpinLock<VecDeque<OsReasonRecord>>,
}

impl Default for OsReasonSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

/// Copies an optional NUL-terminated reason string (clamped to `OS_REASON_STRING_MAX_LEN` bytes)
/// from user virtual memory without crossing unmapped page boundaries past a NUL terminator.
fn copyin_reason_string(vm: &mut TaskVmSpace, str_va: u64) -> (String, bool) {
    if str_va == 0 {
        return (String::new(), false);
    }
    let mut raw = Vec::new();
    let mut cur_va = str_va;
    while raw.len() < OS_REASON_STRING_MAX_LEN {
        let page_off = (cur_va & ((PAGE_SIZE as u64) - 1)) as usize;
        let rem_in_page = PAGE_SIZE - page_off;
        let take = (OS_REASON_STRING_MAX_LEN - raw.len()).min(rem_in_page);
        let chunk = match vm.read_user_bytes(cur_va, take) {
            Ok(c) => c,
            Err(_) => {
                return (String::from_utf8_lossy(&raw).into_owned(), true);
            }
        };
        if let Some(nul_pos) = chunk.iter().position(|&b| b == 0) {
            raw.extend_from_slice(&chunk[..nul_pos]);
            return (String::from_utf8_lossy(&raw).into_owned(), false);
        }
        raw.extend_from_slice(&chunk);
        let Some(next_va) = cur_va.checked_add(take as u64) else {
            return (String::from_utf8_lossy(&raw).into_owned(), true);
        };
        cur_va = next_va;
    }
    (String::from_utf8_lossy(&raw).into_owned(), false)
}

/// Reads the 7th x86_64 BSD syscall argument (`uint64_t reason_flags`) from `[user_rsp + 8]`
/// when `user_rsp` is non-zero and mapped, falling back to `0` otherwise.
fn read_stack_arg6_flags(proc: &BsdProcess, frame: &SyscallFrame) -> u64 {
    if frame.user_rsp == 0 {
        return 0;
    }
    let Some(arg_va) = frame.user_rsp.checked_add(8) else {
        return 0;
    };
    proc.task
        .vm
        .lock()
        .read_user_bytes(arg_va, 8)
        .ok()
        .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
        .map(u64::from_le_bytes)
        .unwrap_or(0)
}

impl OsReasonSubsystem {
    pub const fn new() -> Self {
        Self {
            kernel_text_slide: AtomicU64::new(0),
            kas_info_queries: AtomicU64::new(0),
            kas_info_denials: AtomicU64::new(0),
            fault_records: AtomicU64::new(0),
            abort_records: AtomicU64::new(0),
            terminate_records: AtomicU64::new(0),
            truncated_payloads: AtomicU64::new(0),
            last_exc_code: AtomicU64::new(0),
            launchd_fast_logout: AtomicBool::new(false),
            ring: IrqSpinLock::new(VecDeque::new()),
        }
    }

    #[inline]
    pub fn set_kernel_text_slide(&self, slide: u64) {
        self.kernel_text_slide.store(slide, Ordering::Release);
    }

    #[inline]
    pub fn kernel_text_slide(&self) -> u64 {
        self.kernel_text_slide.load(Ordering::Acquire)
    }

    #[inline]
    pub fn kernel_segment_vmaddr(&self) -> u64 {
        RXNU_KERNEL_STATIC_HIGH_HALF_BASE.wrapping_add(self.kernel_text_slide())
    }

    #[inline]
    pub fn kas_info_queries(&self) -> u64 {
        self.kas_info_queries.load(Ordering::Acquire)
    }

    #[inline]
    pub fn kas_info_denials(&self) -> u64 {
        self.kas_info_denials.load(Ordering::Acquire)
    }

    #[inline]
    pub fn fault_records(&self) -> u64 {
        self.fault_records.load(Ordering::Acquire)
    }

    #[inline]
    pub fn mark_launchd_fast_logout(&self) {
        self.launchd_fast_logout.store(true, Ordering::Release);
    }

    #[inline]
    pub fn is_launchd_fast_logout(&self) -> bool {
        self.launchd_fast_logout.load(Ordering::Acquire)
    }

    #[inline]
    pub fn abort_records(&self) -> u64 {
        self.abort_records.load(Ordering::Acquire)
    }

    #[inline]
    pub fn terminate_records(&self) -> u64 {
        self.terminate_records.load(Ordering::Acquire)
    }

    #[inline]
    pub fn truncated_payloads(&self) -> u64 {
        self.truncated_payloads.load(Ordering::Acquire)
    }

    #[inline]
    pub fn last_exc_code(&self) -> u64 {
        self.last_exc_code.load(Ordering::Acquire)
    }

    #[inline]
    pub fn ring_len(&self) -> usize {
        self.ring.lock().len()
    }

    #[allow(clippy::too_many_arguments)]
    fn capture_and_push_record(
        &self,
        proc: &BsdProcess,
        kind: OsReasonKind,
        actor_pid: u32,
        target_pid: u32,
        namespace: u32,
        code: u64,
        payload_va: u64,
        payload_sz: u32,
        reason_str_va: u64,
        user_flags: u64,
        extra_flags: u64,
    ) -> OsReasonRecord {
        let kernel_diag_mask = OS_REASON_FLAG_FAILED_DATA_COPYIN
            | OS_REASON_FLAG_PAYLOAD_TRUNCATED
            | OS_REASON_FLAG_BAD_PARAMS;
        let mut effective_flags =
            (user_flags & !kernel_diag_mask) | OS_REASON_FLAG_FROM_USERSPACE | extra_flags;

        if namespace == OS_REASON_INVALID || namespace > OS_REASON_MAX_VALID_NAMESPACE {
            effective_flags |= OS_REASON_FLAG_BAD_PARAMS;
        }

        let mut payload_len = 0usize;
        let mut vm = proc.task.vm.lock();
        if payload_va != 0 && payload_sz > 0 {
            let requested = payload_sz as usize;
            if requested > OS_REASON_BUFFER_MAX_SIZE {
                effective_flags |= OS_REASON_FLAG_PAYLOAD_TRUNCATED;
                self.truncated_payloads.fetch_add(1, Ordering::Relaxed);
            }
            let copy_len = requested.min(OS_REASON_BUFFER_MAX_SIZE);
            match vm.read_user_bytes(payload_va, copy_len) {
                Ok(buf) => {
                    payload_len = buf.len();
                }
                Err(_) => {
                    effective_flags |= OS_REASON_FLAG_FAILED_DATA_COPYIN;
                }
            }
        } else if payload_va == 0 && payload_sz > 0 {
            effective_flags |= OS_REASON_FLAG_BAD_PARAMS;
        }

        let (reason_string, str_failed) = copyin_reason_string(&mut vm, reason_str_va);
        drop(vm);
        if str_failed {
            effective_flags |= OS_REASON_FLAG_FAILED_DATA_COPYIN;
        }

        let mach_exc_code = encode_osr_mach_exception_code(namespace, code);
        let record = OsReasonRecord {
            kind,
            actor_pid,
            target_pid,
            namespace,
            code,
            effective_flags,
            payload_len,
            reason_string,
            mach_exc_code,
        };

        self.last_exc_code.store(mach_exc_code, Ordering::Release);
        let mut ring = self.ring.lock();
        if ring.len() >= OS_REASON_RING_CAP {
            let _ = ring.pop_front();
        }
        ring.push_back(record.clone());
        drop(ring);

        record
    }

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
            sz_bytes[0],
            sz_bytes[1],
            sz_bytes[2],
            sz_bytes[3],
            sz_bytes[4],
            sz_bytes[5],
            sz_bytes[6],
            sz_bytes[7],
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

    /// `#520 terminate_with_payload(target_pid, namespace, code, payload_va, payload_sz, reason_str_va, flags)`:
    /// Validates target PID (`!= self`, `!= 1`, `> 0`), namespace (`1..=47`), and UID authorization,
    /// delivers `SIGKILL` (`9`) via `proc.vfs.signal_pid(target_pid, 9)`, and records `OsReasonKind::Terminate`.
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

        proc.vfs.signal_pid(target_pid, SIGKILL)?;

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
        self.terminate_records.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Returns chronologically ordered (`oldest..=newest`) recorded `OsReasonRecord` events.
    pub fn recent_records(&self) -> Vec<OsReasonRecord> {
        self.ring.lock().iter().cloned().collect()
    }

    /// Returns the most recently recorded `OsReasonRecord`, if any.
    pub fn last_record(&self) -> Option<OsReasonRecord> {
        self.ring.lock().back().cloned()
    }

    /// Formats `sysctl kern.os_reason_summary` (`[1, 161]`).
    pub fn telemetry_summary(&self) -> String {
        let ring_len = self.ring.lock().len();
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
