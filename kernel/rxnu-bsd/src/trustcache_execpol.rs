#![forbid(unsafe_code)]

//! Stage M150 (`v29.0.0` Sesquicentennial 150-Milestone & 30-VT-d-Domain Major Architecture GA!)
//! — Apple Darwin `TrustCache` (Sorted Static Base & Loadable `20B` `CDHash` `O(log N)`
//! Binary-Search Engine) & `ExecutionPolicy` (`/dev/trustcache` Kernel Launch Constraint Verdict
//! Plane):
//! - Privileged `20B` `CDHash` Module Ingestion (`caller_euid == 0` -> `Eperm`, non-zero `cdhash`,
//!   `category in {1, 2}`, `module_id != 0` -> `Einval`, duplicate detection -> `Eexist`, sorted
//!   lexicographical `20B` `CDHash` insertion)
//! - `O(log N)` `binary_search_by_key` `CDHash` Lookup (`Some((module_id, category, flags))`)
//! - Kernel `ExecutionPolicy` Launch Constraint Verdict Plane (`CS_VALID_DARWIN` & `TrustCache`
//!   presence check -> `Ok((module_id, category))` or `Err(Errno::Eperm)`)
//! - Character Device `/dev/trustcache` (`read_at`, `TC_IOC_LOAD_MODULE`, `TC_IOC_EVAL_EXEC`) and
//!   `sysctl [1, 231]` (`kern.trustcache_v29_summary`).

pub use crate::trustcache_execpol_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/trustcache` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_TRUSTCACHE_EXECPOL: TrustCacheExecPolSubsystem =
    TrustCacheExecPolSubsystem::new();

/// Read-only inspection snapshot of a cached `20B` `CDHash` entry in the sorted `TrustCache`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustCacheEntrySnapshot {
    pub cdhash: [u8; CDHASH_LEN],
    pub module_id: u32,
    pub category: u8,
    pub flags: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TrustCacheEntry {
    cdhash: [u8; CDHASH_LEN],
    module_id: u32,
    category: u8,
    flags: u8,
}

impl TrustCacheEntry {
    #[inline]
    const fn snapshot(&self) -> TrustCacheEntrySnapshot {
        TrustCacheEntrySnapshot {
            cdhash: self.cdhash,
            module_id: self.module_id,
            category: self.category,
            flags: self.flags,
        }
    }
}

struct TrustCacheTable {
    /// Lexicographically sorted by `20B` `cdhash` for `O(log N)` binary search.
    entries: Vec<TrustCacheEntry>,
}

impl TrustCacheTable {
    const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}

/// Kernel-wide Stage M150 (`v29.0.0` Sesquicentennial GA) Apple Darwin `TrustCache` &
/// `ExecutionPolicy` launch constraint verdict engine (`/dev/trustcache`).
struct TrustCacheTrackedRwLock {
    inner: IrqRwLock<TrustCacheTable>,
    active_items: AtomicUsize,
}

struct TrustCacheTrackedRwLockWriteGuard<'a> {
    guard: IrqRwWriteGuard<'a, TrustCacheTable>,
    active_items: &'a AtomicUsize,
}

impl core::ops::Deref for TrustCacheTrackedRwLockWriteGuard<'_> {
    type Target = TrustCacheTable;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl core::ops::DerefMut for TrustCacheTrackedRwLockWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for TrustCacheTrackedRwLockWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        let s = &*self.guard;
        self.active_items.store(s.entries.len(), Ordering::Release);
    }
}

impl TrustCacheTrackedRwLock {
    const fn new(inner: TrustCacheTable) -> Self {
        Self {
            inner: IrqRwLock::new(inner),
            active_items: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_count(&self) -> usize {
        self.active_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, TrustCacheTable> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> TrustCacheTrackedRwLockWriteGuard<'_> {
        TrustCacheTrackedRwLockWriteGuard {
            guard: self.inner.write(),
            active_items: &self.active_items,
        }
    }
}

pub struct TrustCacheExecPolSubsystem {
    table: TrustCacheTrackedRwLock,
    entries_loaded: AtomicU64,
    lookups_performed: AtomicU64,
    policy_allows: AtomicU64,
    policy_denials: AtomicU64,
}

impl Default for TrustCacheExecPolSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl TrustCacheExecPolSubsystem {
    /// Const-constructible `TrustCacheExecPolSubsystem` with empty sorted table and zeroed counters.
    pub const fn new() -> Self {
        Self {
            table: TrustCacheTrackedRwLock::new(TrustCacheTable::new()),
            entries_loaded: AtomicU64::new(0),
            lookups_performed: AtomicU64::new(0),
            policy_allows: AtomicU64::new(0),
            policy_denials: AtomicU64::new(0),
        }
    }

    /// Loads a `20B` `CDHash` entry into the sorted `TrustCache`:
    /// - Requires root privilege (`caller_euid == 0`, otherwise `Err(Errno::Eperm)`).
    /// - Validates `cdhash != [0; 20]`, `matches!(category, 1 | 2)`, and `module_id != 0`
    ///   (otherwise `Err(Errno::Einval)`).
    /// - Performs `binary_search_by_key(&cdhash, |e| e.cdhash)`: returns `Err(Errno::Eexist)` if
    ///   already present, otherwise inserts at the sorted index preserving lexicographical `20B`
    ///   `CDHash` order, increments `entries_loaded`, and returns total cached entry count.
    pub fn load_cdhash_entry_raw(
        &self,
        caller_euid: u32,
        module_id: u32,
        category: u8,
        flags: u8,
        cdhash: [u8; CDHASH_LEN],
    ) -> BsdResult<usize> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if cdhash == [0u8; CDHASH_LEN]
            || !matches!(
                category,
                TC_CATEGORY_STATIC_BASE | TC_CATEGORY_ENGINEERING_LOADABLE
            )
            || module_id == 0
        {
            return Err(Errno::Einval);
        }

        let total = {
            let mut tbl = self.table.write();
            match tbl.entries.binary_search_by_key(&cdhash, |e| e.cdhash) {
                Ok(_) => return Err(Errno::Eexist),
                Err(insert_idx) => {
                    tbl.entries.insert(
                        insert_idx,
                        TrustCacheEntry {
                            cdhash,
                            module_id,
                            category,
                            flags,
                        },
                    );
                    tbl.entries.len()
                }
            }
        };

        self.entries_loaded.fetch_add(1, Ordering::Relaxed);
        Ok(total)
    }

    /// Performs an `O(log N)` binary search over the lexicographically sorted `20B` `CDHash` table,
    /// increments `lookups_performed`, and returns `Some((module_id, category, flags))` if matched.
    pub fn lookup_cdhash_binary_search_raw(
        &self,
        cdhash: &[u8; CDHASH_LEN],
    ) -> Option<(u32, u8, u8)> {
        if self.table.active_count() == 0 {
            self.lookups_performed.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let found = {
            let tbl = self.table.read();
            tbl.entries
                .binary_search_by_key(cdhash, |e| e.cdhash)
                .ok()
                .map(|idx| {
                    let entry = &tbl.entries[idx];
                    (entry.module_id, entry.category, entry.flags)
                })
        };
        self.lookups_performed.fetch_add(1, Ordering::Relaxed);
        found
    }

    /// Evaluates an Apple Darwin `ExecutionPolicy` launch constraint for `(cdhash, cs_flags)`:
    /// - Rejects an all-zero `cdhash` with `Err(Errno::Einval)`.
    /// - Runs `lookup_cdhash_binary_search_raw(cdhash)`; if absent OR
    ///   `(cs_flags & CS_VALID_DARWIN) == 0`, increments `policy_denials` and returns
    ///   `Err(Errno::Eperm)`.
    /// - Otherwise increments `policy_allows` and returns `Ok((module_id, category))`.
    pub fn evaluate_launch_constraint_raw(
        &self,
        cdhash: &[u8; CDHASH_LEN],
        cs_flags: u32,
    ) -> BsdResult<(u32, u8)> {
        if *cdhash == [0u8; CDHASH_LEN] {
            return Err(Errno::Einval);
        }
        let lookup = self.lookup_cdhash_binary_search_raw(cdhash);
        match lookup {
            Some((module_id, category, _flags)) if (cs_flags & CS_VALID_DARWIN) != 0 => {
                self.policy_allows.fetch_add(1, Ordering::Relaxed);
                Ok((module_id, category))
            }
            _ => {
                self.policy_denials.fetch_add(1, Ordering::Relaxed);
                Err(Errno::Eperm)
            }
        }
    }

    /// Serves a newline-terminated human-readable `/dev/trustcache` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/trustcache`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
    }

    /// Services Apple Darwin `/dev/trustcache` character device `ioctl` commands:
    /// - `TC_IOC_LOAD_MODULE` (`0xC020_5401`)
    /// - `TC_IOC_EVAL_EXEC` (`0xC01C_5402`)
    pub fn ioctl_dev_trustcache(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        match cmd {
            TC_IOC_LOAD_MODULE => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, TC_LOAD_WIRE_LEN)?;
                let mut req = TrustCacheLoadWire::decode(&raw).ok_or(Errno::Einval)?;
                let caller_euid = proc.euid.load(Ordering::Relaxed);
                let total = self.load_cdhash_entry_raw(
                    caller_euid,
                    req.module_id,
                    req.category,
                    req.flags,
                    req.cdhash,
                )?;
                req.out_total_entries = total as u32;
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            TC_IOC_EVAL_EXEC => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, TC_EVAL_WIRE_LEN)?;
                let mut req = TrustCacheEvalWire::decode(&raw).ok_or(Errno::Einval)?;
                let _ = self.evaluate_launch_constraint_raw(&req.cdhash, req.cs_flags)?;
                req.out_verdict = TC_VERDICT_ALLOW;
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process exit hook (`TrustCache` entries are system-wide persistent kernel policy records).
    #[inline]
    pub fn on_process_exit(&self, _pid: u32) {}

    /// Returns a sorted snapshot of all currently cached `20B` `CDHash` entries.
    pub fn snapshot_entries(&self) -> Vec<TrustCacheEntrySnapshot> {
        self.table
            .read()
            .entries
            .iter()
            .map(TrustCacheEntry::snapshot)
            .collect()
    }

    #[inline]
    pub fn cached_cdhashes_count(&self) -> usize {
        self.table.read().entries.len()
    }

    #[inline]
    pub fn entries_loaded_count(&self) -> u64 {
        self.entries_loaded.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn lookups_performed_count(&self) -> u64 {
        self.lookups_performed.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn policy_allows_count(&self) -> u64 {
        self.policy_allows.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn policy_denials_count(&self) -> u64 {
        self.policy_denials.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.trustcache_v29_summary` (`[1, 231]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} cached_cdhashes={} loaded={} lookups={} allows={} denials={}",
            RXNU_V29_RELEASE_TAG,
            RXNU_V29_MILESTONE_COUNT,
            RXNU_V29_VTD_DOMAINS,
            RXNU_V29_BSD_SYSCALL_PARITY,
            RXNU_V29_BSD_SYSCALL_PARITY,
            self.cached_cdhashes_count(),
            self.entries_loaded_count(),
            self.lookups_performed_count(),
            self.policy_allows_count(),
            self.policy_denials_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase30Hub` telemetry conventions.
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
