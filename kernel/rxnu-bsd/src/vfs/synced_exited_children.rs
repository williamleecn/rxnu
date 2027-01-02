#![forbid(unsafe_code)]

//! Wave 31 Track 9 (Phase 197) — `SyncedExitedChildren` for `RamFs`.
//!
//! Replaces `RwLockCompat<BTreeMap<u32, ExitedChildInfo>>` with an `IrqRwLock`-guarded map
//! paired with a `Drop`-synced `AtomicUsize` count tracker.  This enables:
//! - 0-lock empty fast-paths across `wait4`/`reap`, `RUSAGE_CHILDREN`, zombie probes, and
//!   `proc_pidinfo` / `exitreason` / advisory-lock liveness checks.
//! - 100% shared `.read()` locking on non-empty zombie queries (eliminating all write-lock
//!   acquisitions from read-only paths).

use super::*;
use rxnu_hal::sync::{IrqRwReadGuard, IrqRwWriteGuard};

/// `IrqRwLock`-guarded zombie table with a `Drop`-synced `AtomicUsize` length tracker.
///
/// `count` is updated strictly inside `SyncedExitedChildrenWriteGuard::drop` *before*
/// releasing the underlying `IrqRwWriteGuard`, so any observer seeing `count == 0` with
/// `Ordering::Acquire` is guaranteed the map is empty without touching the lock.
pub(crate) struct SyncedExitedChildren {
    inner: IrqRwLock<BTreeMap<u32, ExitedChildInfo>>,
    count: AtomicUsize,
}

impl SyncedExitedChildren {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(BTreeMap::new()),
            count: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub(crate) fn len_lockfree(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn is_empty_lockfree(&self) -> bool {
        self.len_lockfree() == 0
    }

    #[inline]
    pub(crate) fn contains_pid(&self, pid: u32) -> bool {
        if self.is_empty_lockfree() {
            return false;
        }
        self.inner.read().contains_key(&pid)
    }

    #[inline]
    pub(crate) fn get_copied(&self, pid: u32) -> Option<ExitedChildInfo> {
        if self.is_empty_lockfree() {
            return None;
        }
        self.inner.read().get(&pid).copied()
    }

    #[inline]
    pub(crate) fn read(&self) -> IrqRwReadGuard<'_, BTreeMap<u32, ExitedChildInfo>> {
        self.inner.read()
    }

    #[inline]
    pub(crate) fn write(&self) -> SyncedExitedChildrenWriteGuard<'_> {
        SyncedExitedChildrenWriteGuard {
            guard: Some(self.inner.write()),
            count: &self.count,
        }
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn lock(&self) -> SyncedExitedChildrenWriteGuard<'_> {
        self.write()
    }
}

pub(crate) struct SyncedExitedChildrenWriteGuard<'a> {
    guard: Option<IrqRwWriteGuard<'a, BTreeMap<u32, ExitedChildInfo>>>,
    count: &'a AtomicUsize,
}

impl core::ops::Deref for SyncedExitedChildrenWriteGuard<'_> {
    type Target = BTreeMap<u32, ExitedChildInfo>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().unwrap()
    }
}

impl core::ops::DerefMut for SyncedExitedChildrenWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().unwrap()
    }
}

impl Drop for SyncedExitedChildrenWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if let Some(g) = self.guard.take() {
            self.count.store(g.len(), Ordering::Release);
            drop(g);
        }
    }
}

impl RamFs {
    /// Returns the number of currently un-reaped zombie entries in `exited_children`
    /// without acquiring any lock.
    #[inline]
    pub fn exited_children_count_lockfree(&self) -> usize {
        self.exited_children.len_lockfree()
    }

    /// Returns `true` if there is at least one un-reaped zombie entry in `exited_children`
    /// without acquiring any lock.
    #[inline]
    pub fn has_exited_children_lockfree(&self) -> bool {
        !self.exited_children.is_empty_lockfree()
    }
}
