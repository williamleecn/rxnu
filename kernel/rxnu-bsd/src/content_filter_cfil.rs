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

#[path = "content_filter_cfil_p64.rs"]
mod content_filter_cfil_p64;

pub use crate::content_filter_cfil_consts::*;

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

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
struct CfilFilterTableLock {
    lock: IrqRwLock<CfilFilterTable>,
    active_pid_items: AtomicUsize,
}

impl CfilFilterTableLock {
    const fn new(inner: CfilFilterTable) -> Self {
        Self {
            lock: IrqRwLock::new(inner),
            active_pid_items: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, CfilFilterTable> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> CfilFilterTableWriteGuard<'_> {
        CfilFilterTableWriteGuard {
            guard: Some(self.lock.write()),
            active_pid_items: &self.active_pid_items,
        }
    }
}

struct CfilFilterTableWriteGuard<'a> {
    guard: Option<rxnu_hal::sync::IrqRwWriteGuard<'a, CfilFilterTable>>,
    active_pid_items: &'a AtomicUsize,
}

impl core::ops::Deref for CfilFilterTableWriteGuard<'_> {
    type Target = CfilFilterTable;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("write guard active")
    }
}

impl core::ops::DerefMut for CfilFilterTableWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("write guard active")
    }
}

impl Drop for CfilFilterTableWriteGuard<'_> {
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            let inner: &CfilFilterTable = &guard;
            self.active_pid_items
                .store(inner.filters.len(), Ordering::Release);
            drop(guard);
        }
    }
}

pub struct ContentFilterCfilSubsystem {
    table: CfilFilterTableLock,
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
            table: CfilFilterTableLock::new(CfilFilterTable::new()),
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
}
