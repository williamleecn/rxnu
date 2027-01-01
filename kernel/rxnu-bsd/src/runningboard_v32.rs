#![forbid(unsafe_code)]

//! Stage M165 (`v32.0.0` 165-Milestone & 33-VT-d-Domain Major Architecture GA!)
//! — Darwin 24.2 `RunningBoard` Process Lifecycle Assertion Domain (`RBSAssertion`
//! Jetsam / QoS / GPU Arbitration) & Dynamic Entitlement Domain Irreversible Seal
//! (`/dev/runningboard`):
//! - Originator-Owned Per-Target-PID `RBSAssertion` Lifecycle Arbitration
//!   (`acquire_rbs_assertion_raw`, `invalidate_rbs_assertion_raw`, effective role
//!   arbitration across active assertions with `RBS_ROLE_BACKGROUND` baseline fallback)
//! - Dynamic Per-PID Entitlement Accumulation & Irreversible Domain Sealing
//!   (`grant_dynamic_entitlement_raw`, `seal_entitlement_domain_raw`, post-seal
//!   `Eperm` enforcement with `seal_violations` accounting)
//! - Character Device `/dev/runningboard` (`read_at`, `RBS_IOC_ASSERTION`,
//!   `RBS_IOC_ENTITLEMENT_SEAL`), `on_process_exit`, and `sysctl [1, 246]`
//!   (`kern.runningboard_v32_summary`).

#[path = "runningboard_v32_ext.rs"]
mod runningboard_v32_ext;

pub use crate::runningboard_v32_consts::*;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};

/// Global static `/dev/runningboard` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_RUNNINGBOARD_V32: RunningBoardV32Subsystem = RunningBoardV32Subsystem::new();

/// Read-only snapshot of an active `RunningBoard` lifecycle assertion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RbsAssertionSnapshot {
    pub assertion_id: u32,
    pub originator_pid: u32,
    pub target_pid: u32,
    pub role: u8,
    pub grant_mask: u32,
}

/// Read-only snapshot of a per-PID dynamic entitlement domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntitlementDomainSnapshot {
    pub pid: u32,
    pub entitlement_mask: u32,
    pub sealed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RbsAssertionEntry {
    assertion_id: u32,
    originator_pid: u32,
    target_pid: u32,
    role: u8,
    grant_mask: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EntitlementDomainEntry {
    pid: u32,
    entitlement_mask: u32,
    sealed: bool,
}

struct RunningBoardTable {
    next_assertion_id: u32,
    assertions: Vec<RbsAssertionEntry>,
    entitlements: Vec<EntitlementDomainEntry>,
}

impl RunningBoardTable {
    const fn new() -> Self {
        Self {
            next_assertion_id: 1,
            assertions: Vec::new(),
            entitlements: Vec::new(),
        }
    }

    fn alloc_assertion_id(&mut self) -> BsdResult<u32> {
        let start = if self.next_assertion_id == 0 {
            1
        } else {
            self.next_assertion_id
        };
        let mut candidate = start;
        loop {
            if candidate != 0 && !self.assertions.iter().any(|a| a.assertion_id == candidate) {
                self.next_assertion_id = if candidate == u32::MAX {
                    1
                } else {
                    candidate + 1
                };
                return Ok(candidate);
            }
            candidate = if candidate == u32::MAX {
                1
            } else {
                candidate + 1
            };
            if candidate == start {
                return Err(Errno::Enomem);
            }
        }
    }

    fn effective_role_locked(&self, target_pid: u32) -> u8 {
        self.assertions
            .iter()
            .filter(|a| a.target_pid == target_pid)
            .map(|a| a.role)
            .max()
            .unwrap_or(RBS_ROLE_BACKGROUND)
    }
}

/// Kernel-wide Stage M165 (`v32.0.0` Major GA) Darwin 24.2 `RunningBoard` Process Lifecycle
/// Assertion & Dynamic Entitlement Domain Irreversible Seal subsystem (`/dev/runningboard`).

struct ActiveTrackedRwLock<T> {
    inner: IrqRwLock<T>,
    active_pid_items: AtomicUsize,
    count_fn: fn(&T) -> usize,
}

struct ActiveTrackedWriteGuard<'a, T> {
    guard: Option<IrqRwWriteGuard<'a, T>>,
    active: &'a AtomicUsize,
    count_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for ActiveTrackedWriteGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("write guard dropped")
    }
}

impl<T> core::ops::DerefMut for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("write guard dropped")
    }
}

impl<T> Drop for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            let count = (self.count_fn)(&*guard);
            self.active.store(count, Ordering::Release);
            drop(guard);
        }
    }
}

impl<T> ActiveTrackedRwLock<T> {
    #[inline]
    const fn new(data: T, count_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(data),
            active_pid_items: AtomicUsize::new(0),
            count_fn,
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, T> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> ActiveTrackedWriteGuard<'_, T> {
        ActiveTrackedWriteGuard {
            guard: Some(self.inner.write()),
            active: &self.active_pid_items,
            count_fn: self.count_fn,
        }
    }
}

pub struct RunningBoardV32Subsystem {
    table: ActiveTrackedRwLock<RunningBoardTable>,
    assertions_acquired: AtomicU64,
    assertions_invalidated: AtomicU64,
    dynamic_grants: AtomicU64,
    domains_sealed: AtomicU64,
    seal_violations: AtomicU64,
}

impl Default for RunningBoardV32Subsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl RunningBoardV32Subsystem {
    /// Const-constructible `RunningBoardV32Subsystem` with empty assertion/entitlement tables.
    pub const fn new() -> Self {
        Self {
            table: ActiveTrackedRwLock::new(RunningBoardTable::new(), |tbl| tbl.assertions.len() + tbl.entitlements.len()),
            assertions_acquired: AtomicU64::new(0),
            assertions_invalidated: AtomicU64::new(0),
            dynamic_grants: AtomicU64::new(0),
            domains_sealed: AtomicU64::new(0),
            seal_violations: AtomicU64::new(0),
        }
    }

    /// Acquires a Darwin `RunningBoard` lifecycle assertion on `target_pid` on behalf of `originator_pid`:
    /// - Rejects `originator_pid == 0 || target_pid == 0 || role == 0 || grant_mask == 0` with `Err(Errno::Einval)`.
    /// - Allocates a monotonically increasing `assertion_id >= 1`.
    /// - Computes `effective_role = max(active roles on target_pid)`.
    /// - Increments `assertions_acquired` and returns `Ok((assertion_id, effective_role))`.
    pub fn acquire_rbs_assertion_raw(
        &self,
        originator_pid: u32,
        target_pid: u32,
        role: u8,
        grant_mask: u32,
    ) -> BsdResult<(u32, u8)> {
        if originator_pid == 0 || target_pid == 0 || role == 0 || grant_mask == 0 {
            return Err(Errno::Einval);
        }

        let (assertion_id, effective_role) = {
            let mut tbl = self.table.write();
            let id = tbl.alloc_assertion_id()?;
            tbl.assertions.push(RbsAssertionEntry {
                assertion_id: id,
                originator_pid,
                target_pid,
                role,
                grant_mask,
            });
            let eff = tbl.effective_role_locked(target_pid);
            (id, eff)
        };

        self.assertions_acquired.fetch_add(1, Ordering::Relaxed);
        Ok((assertion_id, effective_role))
    }

    /// Invalidates an active `RBSAssertion` identified by `assertion_id`:
    /// - Returns `Err(Errno::Enoent)` if `assertion_id` is unknown.
    /// - Returns `Err(Errno::Eperm)` if `slot.originator_pid != originator_pid`.
    /// - Removes the assertion, increments `assertions_invalidated`, and returns the remaining
    ///   `effective_role` on `target_pid` (`RBS_ROLE_BACKGROUND` if no assertions remain).
    pub fn invalidate_rbs_assertion_raw(
        &self,
        originator_pid: u32,
        assertion_id: u32,
    ) -> BsdResult<u8> {
        let effective_role = {
            let mut tbl = self.table.write();
            let idx = tbl
                .assertions
                .iter()
                .position(|a| a.assertion_id == assertion_id)
                .ok_or(Errno::Enoent)?;
            if tbl.assertions[idx].originator_pid != originator_pid {
                return Err(Errno::Eperm);
            }
            let target_pid = tbl.assertions[idx].target_pid;
            tbl.assertions.remove(idx);
            tbl.effective_role_locked(target_pid)
        };

        self.assertions_invalidated.fetch_add(1, Ordering::Relaxed);
        Ok(effective_role)
    }

    /// Dynamically grants `entitlement_mask` bits into `pid`'s entitlement domain:
    /// - Rejects `pid == 0 || entitlement_mask == 0` with `Err(Errno::Einval)`.
    /// - If `pid`'s entitlement domain is already irreversibly sealed, increments
    ///   `seal_violations` and returns `Err(Errno::Eperm)`.
    /// - Otherwise ORs `entitlement_mask` into `pid`'s cumulative mask, increments
    ///   `dynamic_grants`, and returns `Ok(cumulative_mask)`.
    pub fn grant_dynamic_entitlement_raw(
        &self,
        pid: u32,
        entitlement_mask: u32,
    ) -> BsdResult<u32> {
        if pid == 0 || entitlement_mask == 0 {
            return Err(Errno::Einval);
        }

        let new_mask = {
            let mut tbl = self.table.write();
            if let Some(entry) = tbl.entitlements.iter_mut().find(|e| e.pid == pid) {
                if entry.sealed {
                    drop(tbl);
                    self.seal_violations.fetch_add(1, Ordering::Relaxed);
                    return Err(Errno::Eperm);
                }
                entry.entitlement_mask |= entitlement_mask;
                entry.entitlement_mask
            } else {
                tbl.entitlements.push(EntitlementDomainEntry {
                    pid,
                    entitlement_mask,
                    sealed: false,
                });
                entitlement_mask
            }
        };

        self.dynamic_grants.fetch_add(1, Ordering::Relaxed);
        Ok(new_mask)
    }

    /// Irreversibly seals `pid`'s dynamic entitlement domain against any future grants:
    /// - Rejects `pid == 0` with `Err(Errno::Einval)`.
    /// - Marks `pid`'s entitlement domain irreversibly sealed, increments `domains_sealed`
    ///   when transitioning an unsealed domain to sealed, and is idempotent (`Ok(())`).
    pub fn seal_entitlement_domain_raw(&self, pid: u32) -> BsdResult<()> {
        if pid == 0 {
            return Err(Errno::Einval);
        }

        let newly_sealed = {
            let mut tbl = self.table.write();
            if let Some(entry) = tbl.entitlements.iter_mut().find(|e| e.pid == pid) {
                if entry.sealed {
                    false
                } else {
                    entry.sealed = true;
                    true
                }
            } else {
                tbl.entitlements.push(EntitlementDomainEntry {
                    pid,
                    entitlement_mask: 0,
                    sealed: true,
                });
                true
            }
        };

        if newly_sealed {
            self.domains_sealed.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Returns the effective `RunningBoard` role for `target_pid` (`RBS_ROLE_BACKGROUND` if none).
    #[inline]
    pub fn effective_role_for_pid(&self, target_pid: u32) -> u8 {
        if target_pid == 0 {
            return RBS_ROLE_BACKGROUND;
        }
        self.table.read().effective_role_locked(target_pid)
    }

    /// Returns the union of active `RBSAssertion` grant masks currently targeting `target_pid`.
    #[inline]
    pub fn effective_grants_for_pid(&self, target_pid: u32) -> u32 {
        if target_pid == 0 {
            return 0;
        }
        self.table
            .read()
            .assertions
            .iter()
            .filter(|a| a.target_pid == target_pid)
            .fold(0u32, |acc, a| acc | a.grant_mask)
    }

    /// Returns `pid`'s cumulative granted dynamic entitlement mask (`0` if none).
    #[inline]
    pub fn entitlement_mask_for_pid(&self, pid: u32) -> u32 {
        if pid == 0 {
            return 0;
        }
        self.table
            .read()
            .entitlements
            .iter()
            .find(|e| e.pid == pid)
            .map_or(0, |e| e.entitlement_mask)
    }

    /// Returns `true` if `pid`'s dynamic entitlement domain is irreversibly sealed.
    #[inline]
    pub fn is_entitlement_domain_sealed(&self, pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        self.table
            .read()
            .entitlements
            .iter()
            .find(|e| e.pid == pid)
            .is_some_and(|e| e.sealed)
    }
}
