#![forbid(unsafe_code)]

//! Stage M145 (`v28.0.0` Major Architecture GA — 145th Milestone & 29 Intel VT-d IOMMU Domains!)
//! — Apple `NetworkExtension` `ContentFilter` & `DNSProxy` Kernel Socket Stream Verdict Engine
//! (`/dev/cfil`, `PF_SYSTEM` `com.apple.content-filter`):
//! - Privileged Filter Unit Attachment (`caller_euid == 0` -> `Eperm`, `necp_unit >= 1` -> `Einval`,
//!   monotonic `kcunit >= 1`, `<= 8` concurrent filters -> `Enomem`)
//! - Per-Socket Stream Verdict State Machine (`CFIL_VERDICT_ALLOW`, `CFIL_VERDICT_DROP`,
//!   `CFIL_VERDICT_PEEK_PASS`)
//! - Zero-Copy `remaining_pass_offset` Kernel Stream Fast-Pass (`Ok(true)` without user-space
//!   re-entry, `Ok(false)` when user-space peek is required, `Err(Errno::Eperm)` on `DROP`)
//! - Crash-Safe Process Exit Reaping (`on_process_exit`) and `sysctl [1, 226]`
//!   (`kern.content_filter_v28_summary`).

pub use crate::content_filter_cfil_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/cfil` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_CONTENT_FILTER_CFIL: ContentFilterCfilSubsystem =
    ContentFilterCfilSubsystem::new();

/// Read-only inspection snapshot of a tracked socket flow verdict under a `ContentFilter` unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CfilFlowSnapshot {
    pub sock_id: u64,
    pub verdict: u32,
    pub blocked: bool,
    pub remaining_pass_offset: u64,
}

/// Read-only inspection snapshot of an active `com.apple.content-filter` unit (`kcunit`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CfilFilterSnapshot {
    pub kcunit: u32,
    pub owner_pid: u32,
    pub necp_control_unit: u32,
    pub flags: u32,
    pub tracked_flows: usize,
}

struct CfilFlowState {
    sock_id: u64,
    verdict: u32,
    blocked: bool,
    remaining_pass_offset: u64,
}

impl CfilFlowState {
    fn snapshot(&self) -> CfilFlowSnapshot {
        CfilFlowSnapshot {
            sock_id: self.sock_id,
            verdict: self.verdict,
            blocked: self.blocked,
            remaining_pass_offset: self.remaining_pass_offset,
        }
    }
}

struct CfilFilterInstance {
    kcunit: u32,
    owner_pid: u32,
    necp_control_unit: u32,
    flags: u32,
    flows: BTreeMap<u64, CfilFlowState>,
}

impl CfilFilterInstance {
    fn new(kcunit: u32, owner_pid: u32, necp_control_unit: u32, flags: u32) -> Self {
        Self {
            kcunit,
            owner_pid,
            necp_control_unit,
            flags,
            flows: BTreeMap::new(),
        }
    }

    fn snapshot(&self) -> CfilFilterSnapshot {
        CfilFilterSnapshot {
            kcunit: self.kcunit,
            owner_pid: self.owner_pid,
            necp_control_unit: self.necp_control_unit,
            flags: self.flags,
            tracked_flows: self.flows.len(),
        }
    }
}

struct CfilFilterTable {
    filters: BTreeMap<u32, CfilFilterInstance>,
    next_kcunit: u32,
}

impl CfilFilterTable {
    const fn new() -> Self {
        Self {
            filters: BTreeMap::new(),
            next_kcunit: 1,
        }
    }
}

/// Kernel-wide Stage M145 (`v28.0.0` GA) Apple `NetworkExtension` `ContentFilter` & `DNSProxy`
/// socket stream verdict engine (`/dev/cfil`).
pub struct ContentFilterCfilSubsystem {
    table: IrqRwLock<CfilFilterTable>,
    filters_attached: AtomicU64,
    verdicts_applied: AtomicU64,
    verdict_drops: AtomicU64,
    fast_passed_bytes: AtomicU64,
    dropped_bytes: AtomicU64,
}

impl Default for ContentFilterCfilSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl ContentFilterCfilSubsystem {
    /// Const-constructible `ContentFilterCfilSubsystem` with empty filter table and zeroed counters.
    pub const fn new() -> Self {
        Self {
            table: IrqRwLock::new(CfilFilterTable::new()),
            filters_attached: AtomicU64::new(0),
            verdicts_applied: AtomicU64::new(0),
            verdict_drops: AtomicU64::new(0),
            fast_passed_bytes: AtomicU64::new(0),
            dropped_bytes: AtomicU64::new(0),
        }
    }

    /// Attaches a privileged `com.apple.content-filter` unit (`caller_euid == 0` -> `Eperm`,
    /// `necp_unit != 0` -> `Einval`, capacity `< CFIL_MAX_FILTERS` -> `Enomem`), allocates a
    /// monotonic `kcunit >= 1`, increments `filters_attached`, and returns `Ok(kcunit)`.
    pub fn attach_filter_raw(
        &self,
        caller_euid: u32,
        pid: u32,
        necp_unit: u32,
        flags: u32,
    ) -> BsdResult<u32> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if necp_unit == 0 {
            return Err(Errno::Einval);
        }
        let kcunit = {
            let mut tbl = self.table.write();
            if tbl.filters.len() >= CFIL_MAX_FILTERS || tbl.next_kcunit == 0 {
                return Err(Errno::Enomem);
            }
            let assigned = tbl.next_kcunit;
            tbl.next_kcunit = tbl.next_kcunit.checked_add(1).unwrap_or(0);
            tbl.filters.insert(
                assigned,
                CfilFilterInstance::new(assigned, pid, necp_unit, flags),
            );
            assigned
        };
        self.filters_attached.fetch_add(1, Ordering::Relaxed);
        Ok(kcunit)
    }

    /// Detaches an active `kcunit` owned by `pid` (`Enoent` if missing or owned by another PID)
    /// and reaps its tracked flow states.
    pub fn detach_filter_raw(&self, pid: u32, kcunit: u32) -> BsdResult<()> {
        let mut tbl = self.table.write();
        let Some(existing) = tbl.filters.get(&kcunit) else {
            return Err(Errno::Enoent);
        };
        if existing.owner_pid != pid {
            return Err(Errno::Enoent);
        }
        tbl.filters.remove(&kcunit);
        Ok(())
    }

    /// Applies a per-socket `ContentFilter` verdict (`ALLOW = 1`, `DROP = 2`, `PEEK_PASS = 3`) on
    /// `(kcunit, sock_id)` owned by `pid`:
    /// - Validates `kcunit` exists and is owned by `pid` (`Enoent`).
    /// - Validates `sock_id != 0` and `matches!(verdict, 1..=3)` (`Einval`).
    /// - Stores per-socket state (`ALLOW` sets `CFIL_PASS_OFFSET_UNLIMITED`, `DROP` marks flow
    ///   blocked and increments `verdict_drops`, `PEEK_PASS` sets zero-copy `pass_offset`),
    ///   increments `verdicts_applied`, and returns `Ok(())`.
    pub fn apply_flow_verdict_raw(
        &self,
        pid: u32,
        kcunit: u32,
        sock_id: u64,
        verdict: u32,
        pass_offset: u64,
    ) -> BsdResult<()> {
        let is_drop = {
            let mut tbl = self.table.write();
            let filter = tbl.filters.get_mut(&kcunit).ok_or(Errno::Enoent)?;
            if filter.owner_pid != pid {
                return Err(Errno::Enoent);
            }
            if sock_id == 0 || !matches!(verdict, 1..=3) {
                return Err(Errno::Einval);
            }
            let (blocked, remaining_pass_offset) = match verdict {
                CFIL_VERDICT_ALLOW => (false, CFIL_PASS_OFFSET_UNLIMITED),
                CFIL_VERDICT_DROP => (true, 0),
                CFIL_VERDICT_PEEK_PASS => (false, pass_offset),
                _ => return Err(Errno::Einval),
            };
            filter.flows.insert(
                sock_id,
                CfilFlowState {
                    sock_id,
                    verdict,
                    blocked,
                    remaining_pass_offset,
                },
            );
            blocked
        };
        if is_drop {
            self.verdict_drops.fetch_add(1, Ordering::Relaxed);
        }
        self.verdicts_applied.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Evaluates an outbound/inbound socket stream chunk of `chunk_bytes` against `(kcunit, sock_id)`:
    /// - Looks up `(kcunit, sock_id)` (`Enoent` if missing, `Einval` if `chunk_bytes == 0`).
    /// - If the flow is `DROP`, adds `chunk_bytes` to `dropped_bytes` and returns `Err(Errno::Eperm)`.
    /// - If `remaining_pass_offset == CFIL_PASS_OFFSET_UNLIMITED` or `>= chunk_bytes`, subtracts
    ///   `chunk_bytes` (when finite), adds `chunk_bytes` to `fast_passed_bytes`, and returns
    ///   `Ok(true)` (zero-copy fast-pass without user-space re-entry); otherwise returns `Ok(false)`.
    pub fn inspect_stream_chunk_raw(
        &self,
        kcunit: u32,
        sock_id: u64,
        chunk_bytes: u64,
    ) -> BsdResult<bool> {
        enum ChunkOutcome {
            Dropped,
            FastPassed,
            NeedsUserPeek,
        }

        let outcome = {
            let mut tbl = self.table.write();
            let filter = tbl.filters.get_mut(&kcunit).ok_or(Errno::Enoent)?;
            let flow = filter.flows.get_mut(&sock_id).ok_or(Errno::Enoent)?;
            if chunk_bytes == 0 {
                return Err(Errno::Einval);
            }
            if flow.blocked {
                ChunkOutcome::Dropped
            } else if flow.remaining_pass_offset == CFIL_PASS_OFFSET_UNLIMITED {
                ChunkOutcome::FastPassed
            } else if flow.remaining_pass_offset >= chunk_bytes {
                flow.remaining_pass_offset -= chunk_bytes;
                ChunkOutcome::FastPassed
            } else {
                ChunkOutcome::NeedsUserPeek
            }
        };

        match outcome {
            ChunkOutcome::Dropped => {
                self.dropped_bytes.fetch_add(chunk_bytes, Ordering::Relaxed);
                Err(Errno::Eperm)
            }
            ChunkOutcome::FastPassed => {
                self.fast_passed_bytes
                    .fetch_add(chunk_bytes, Ordering::Relaxed);
                Ok(true)
            }
            ChunkOutcome::NeedsUserPeek => Ok(false),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/cfil` telemetry snapshot for VFS `read`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let line = format!("{}\n", self.format_summary());
        let bytes = line.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/cfil`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
    }

    /// Services Apple `NetworkExtension` `/dev/cfil` character device `ioctl` commands:
    /// - `CFIL_IOC_ATTACH_FILTER` (`0xC010_4601`)
    /// - `CFIL_IOC_EVAL_FLOW` (`0xC020_4602`)
    /// - `CFIL_IOC_DETACH_FILTER` (`0x8004_4603`)
    pub fn ioctl_dev_cfil(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            CFIL_IOC_ATTACH_FILTER => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, CFIL_ATTACH_WIRE_LEN)?;
                let mut req = CfilAttachWire::decode(&raw).ok_or(Errno::Einval)?;
                let caller_euid = proc.euid.load(Ordering::Relaxed);
                req.out_kcunit = self.attach_filter_raw(
                    caller_euid,
                    proc.pid,
                    req.necp_control_unit,
                    req.flags,
                )?;
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            CFIL_IOC_EVAL_FLOW => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, CFIL_FLOW_VERDICT_WIRE_LEN)?;
                let req = CfilFlowVerdictWire::decode(&raw).ok_or(Errno::Einval)?;
                self.apply_flow_verdict_raw(
                    proc.pid,
                    req.kcunit,
                    req.sock_id,
                    req.verdict,
                    req.pass_offset,
                )?;
                if req.payload_bytes > 0 {
                    let _ = self.inspect_stream_chunk_raw(
                        req.kcunit,
                        req.sock_id,
                        req.payload_bytes,
                    )?;
                }
                Ok(0)
            }
            CFIL_IOC_DETACH_FILTER => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, CFIL_DETACH_WIRE_LEN)?;
                let kcunit = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                self.detach_filter_raw(proc.pid, kcunit)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Crash-safe process exit recovery: detaches every `ContentFilter` unit (`kcunit`) owned by `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        let mut tbl = self.table.write();
        let owned_units: Vec<u32> = tbl
            .filters
            .iter()
            .filter_map(|(&kcunit, flt)| (flt.owner_pid == pid).then_some(kcunit))
            .collect();
        for kcunit in owned_units {
            tbl.filters.remove(&kcunit);
        }
    }

    /// Returns an immutable snapshot of `kcunit` if currently attached.
    pub fn inspect_filter(&self, kcunit: u32) -> Option<CfilFilterSnapshot> {
        self.table
            .read()
            .filters
            .get(&kcunit)
            .map(CfilFilterInstance::snapshot)
    }

    /// Returns an immutable snapshot of `(kcunit, sock_id)` if currently tracked.
    pub fn inspect_flow(&self, kcunit: u32, sock_id: u64) -> Option<CfilFlowSnapshot> {
        self.table
            .read()
            .filters
            .get(&kcunit)
            .and_then(|flt| flt.flows.get(&sock_id))
            .map(CfilFlowState::snapshot)
    }

    #[inline]
    pub fn active_filters_count(&self) -> usize {
        self.table.read().filters.len()
    }

    #[inline]
    pub fn tracked_flows_count(&self) -> usize {
        self.table
            .read()
            .filters
            .values()
            .map(|flt| flt.flows.len())
            .sum()
    }

    #[inline]
    pub fn filters_attached_count(&self) -> u64 {
        self.filters_attached.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn verdicts_applied_count(&self) -> u64 {
        self.verdicts_applied.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn verdict_drops_count(&self) -> u64 {
        self.verdict_drops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn fast_passed_bytes_count(&self) -> u64 {
        self.fast_passed_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn dropped_bytes_count(&self) -> u64 {
        self.dropped_bytes.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.content_filter_v28_summary` (`[1, 226]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} active_filters={} tracked_flows={} filters_attached={} verdicts={} drops={} fast_pass_bytes={} dropped_bytes={}",
            RXNU_V28_RELEASE_TAG,
            RXNU_V28_MILESTONE_COUNT,
            RXNU_V28_VTD_DOMAINS,
            RXNU_V28_BSD_SYSCALL_PARITY,
            RXNU_V28_BSD_SYSCALL_PARITY,
            self.active_filters_count(),
            self.tracked_flows_count(),
            self.filters_attached_count(),
            self.verdicts_applied_count(),
            self.verdict_drops_count(),
            self.fast_passed_bytes_count(),
            self.dropped_bytes_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase29Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }

    #[inline]
    const fn require_uptr(arg_va: u64) -> BsdResult<u64> {
        if arg_va == 0 {
            Err(Errno::Efault)
        } else {
            Ok(arg_va)
        }
    }

    #[inline]
    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task
            .vm
            .lock()
            .read_user_bytes(uptr, len)
            .map_err(Errno::from_kern_return)
    }

    #[inline]
    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, data)
            .map_err(Errno::from_kern_return)
    }
}
