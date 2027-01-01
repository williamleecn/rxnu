#![forbid(unsafe_code)]

//! Stage M80 (`v15.0.0` GA) — Darwin `#439 kas_info` (`xnu/bsd/sys/kas_info.h`, `xnu/bsd/kern/kas_info.c`)
//! & Structured `os_reason` Crash/Fault/Termination Ring (`#520 terminate_with_payload`,
//! `#521 abort_with_payload`, `#529 os_fault_with_payload`, `xnu/bsd/sys/reason.h`, `xnu/bsd/kern/kern_reason.c`)
//! + `sysctl kern.os_reason_summary` (`[1, 161]`) Telemetry Subsystem.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::vm::TaskVmSpace;

use crate::os_reason_consts::*;
use crate::proc::BsdProcess;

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
    system_shutdown_initiated: AtomicBool,
    ring_count: AtomicUsize,
    ring: IrqRwLock<VecDeque<OsReasonRecord>>,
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
            system_shutdown_initiated: AtomicBool::new(false),
            ring_count: AtomicUsize::new(0),
            ring: IrqRwLock::new(VecDeque::new()),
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
        self.system_shutdown_initiated.store(true, Ordering::Release);
        self.launchd_fast_logout.store(true, Ordering::Release);
    }

    #[inline]
    pub fn is_launchd_fast_logout(&self) -> bool {
        self.launchd_fast_logout.load(Ordering::Acquire)
    }

    #[inline]
    pub fn mark_system_shutdown_initiated(&self) {
        self.system_shutdown_initiated.store(true, Ordering::Release);
    }

    #[inline]
    pub fn is_system_shutdown_initiated(&self) -> bool {
        self.system_shutdown_initiated.load(Ordering::Acquire)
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
        self.ring_count.load(Ordering::Acquire)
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
        let mut ring = self.ring.write();
        if ring.len() >= OS_REASON_RING_CAP {
            let _ = ring.pop_front();
        }
        ring.push_back(record.clone());
        self.ring_count.store(ring.len(), Ordering::Release);
        drop(ring);

        record
    }
}

#[path = "os_reason_p63.rs"]
mod os_reason_p63;
