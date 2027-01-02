#![forbid(unsafe_code)]

//! Wave 32 Track 9 (Phase 207) — `SyncedProcSignals` & `SyncedExitedDirty` for `RamFs`.
//!
//! Eliminates `RwLockCompat` completely from `RamFs`.  Neither wrapper exposes `.lock()`,
//! guaranteeing at compile time that every read-only caller uses `.read()` or a lock-free
//! empty fast-path, and only true mutations acquire `.write()`.

use super::*;
use rxnu_hal::sync::{IrqRwReadGuard, IrqRwWriteGuard};

/// `IrqRwLock`-guarded live-process metadata map with a `Drop`-synced `AtomicUsize` count.
/// Intentionally omits `.lock()` so accidental exclusive locking cannot compile.
pub(crate) struct SyncedProcSignals {
    inner: IrqRwLock<BTreeMap<u32, RegisteredProcMeta>>,
    count: AtomicUsize,
}

impl SyncedProcSignals {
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
    pub(crate) fn read(&self) -> IrqRwReadGuard<'_, BTreeMap<u32, RegisteredProcMeta>> {
        self.inner.read()
    }

    #[inline]
    pub(crate) fn write(&self) -> SyncedProcSignalsWriteGuard<'_> {
        SyncedProcSignalsWriteGuard {
            guard: Some(self.inner.write()),
            count: &self.count,
        }
    }
}

pub(crate) struct SyncedProcSignalsWriteGuard<'a> {
    guard: Option<IrqRwWriteGuard<'a, BTreeMap<u32, RegisteredProcMeta>>>,
    count: &'a AtomicUsize,
}

impl core::ops::Deref for SyncedProcSignalsWriteGuard<'_> {
    type Target = BTreeMap<u32, RegisteredProcMeta>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().unwrap()
    }
}

impl core::ops::DerefMut for SyncedProcSignalsWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().unwrap()
    }
}

impl Drop for SyncedProcSignalsWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if let Some(g) = self.guard.take() {
            self.count.store(g.len(), Ordering::Release);
            drop(g);
        }
    }
}

/// `IrqRwLock`-guarded exited-process dirty/gid/comm map with a `Drop`-synced `AtomicUsize` count.
/// Intentionally omits `.lock()` so accidental exclusive locking cannot compile.
pub(crate) struct SyncedExitedDirty {
    inner: IrqRwLock<BTreeMap<u32, (u32, u32, String)>>,
    count: AtomicUsize,
}

impl SyncedExitedDirty {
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
    pub(crate) fn get_cloned(&self, pid: u32) -> Option<(u32, u32, String)> {
        if self.is_empty_lockfree() {
            return None;
        }
        self.inner.read().get(&pid).cloned()
    }

    #[inline]
    pub(crate) fn remove_if_nonempty(&self, pid: u32) -> Option<(u32, u32, String)> {
        if self.is_empty_lockfree() {
            return None;
        }
        self.write().remove(&pid)
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn read(&self) -> IrqRwReadGuard<'_, BTreeMap<u32, (u32, u32, String)>> {
        self.inner.read()
    }

    #[inline]
    pub(crate) fn write(&self) -> SyncedExitedDirtyWriteGuard<'_> {
        SyncedExitedDirtyWriteGuard {
            guard: Some(self.inner.write()),
            count: &self.count,
        }
    }
}

pub(crate) struct SyncedExitedDirtyWriteGuard<'a> {
    guard: Option<IrqRwWriteGuard<'a, BTreeMap<u32, (u32, u32, String)>>>,
    count: &'a AtomicUsize,
}

impl core::ops::Deref for SyncedExitedDirtyWriteGuard<'_> {
    type Target = BTreeMap<u32, (u32, u32, String)>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().unwrap()
    }
}

impl core::ops::DerefMut for SyncedExitedDirtyWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().unwrap()
    }
}

impl Drop for SyncedExitedDirtyWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if let Some(g) = self.guard.take() {
            self.count.store(g.len(), Ordering::Release);
            drop(g);
        }
    }
}

impl RamFs {
    /// Returns the number of registered live processes in `proc_signals` without locking.
    #[inline]
    pub fn proc_signals_count_lockfree(&self) -> usize {
        self.proc_signals.len_lockfree()
    }

    /// Returns `true` if `proc_signals` is non-empty without locking.
    #[inline]
    pub fn has_proc_signals_lockfree(&self) -> bool {
        !self.proc_signals.is_empty_lockfree()
    }

    /// Returns the number of entries in `exited_dirty` without locking.
    #[inline]
    pub fn exited_dirty_count_lockfree(&self) -> usize {
        self.exited_dirty.len_lockfree()
    }

    /// Returns `true` if `exited_dirty` is non-empty without locking.
    #[inline]
    pub fn has_exited_dirty_lockfree(&self) -> bool {
        !self.exited_dirty.is_empty_lockfree()
    }
}
