#![forbid(unsafe_code)]

//! Wave 33 Track 9 (Phase 217) — `SyncedWorkqFast` for `BsdProcess::workq_fast`.
//!
//! Upgrades `BsdProcess::workq_fast` from `IrqSpinLock<ProcFastWorkq>` to an
//! `IrqRwLock<ProcFastWorkq>` paired with `Drop`-synced `AtomicUsize` length trackers for
//! `slots` and `pending_plain`.  This enables:
//! - 0-lock empty fast-paths across `has_pending_plain_lockfree()` / `has_slots_lockfree()`.
//! - Shared `.read()` slot lookups with 0 write-lock acquisitions under multi-core load.

use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use super::ProcFastWorkq;

/// `IrqRwLock`-guarded `ProcFastWorkq` with `Drop`-synced `AtomicUsize` length trackers.
pub struct SyncedWorkqFast {
    inner: IrqRwLock<ProcFastWorkq>,
    slots_len: AtomicUsize,
    pending_plain_len: AtomicUsize,
}

impl SyncedWorkqFast {
    #[inline]
    pub fn new() -> Self {
        Self {
            inner: IrqRwLock::new(ProcFastWorkq::default()),
            slots_len: AtomicUsize::new(0),
            pending_plain_len: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub fn slots_len_lockfree(&self) -> usize {
        self.slots_len.load(Ordering::Acquire)
    }

    #[inline]
    pub fn has_slots_lockfree(&self) -> bool {
        self.slots_len_lockfree() != 0
    }

    #[inline]
    pub fn pending_plain_len_lockfree(&self) -> usize {
        self.pending_plain_len.load(Ordering::Acquire)
    }

    #[inline]
    pub fn has_pending_plain_lockfree(&self) -> bool {
        self.pending_plain_len_lockfree() != 0
    }

    /// Acquires a shared read guard for concurrent multi-core slot/queue inspection.
    #[inline]
    pub fn read(&self) -> IrqRwReadGuard<'_, ProcFastWorkq> {
        self.inner.read()
    }

    /// Acquires an exclusive write guard whose `Drop` publishes updated `slots_len` and
    /// `pending_plain_len` with `Ordering::Release` before releasing the lock.
    #[inline]
    pub fn lock(&self) -> SyncedWorkqFastWriteGuard<'_> {
        SyncedWorkqFastWriteGuard {
            guard: Some(self.inner.write()),
            slots_len: &self.slots_len,
            pending_plain_len: &self.pending_plain_len,
        }
    }
}

impl Default for SyncedWorkqFast {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

pub struct SyncedWorkqFastWriteGuard<'a> {
    guard: Option<IrqRwWriteGuard<'a, ProcFastWorkq>>,
    slots_len: &'a AtomicUsize,
    pending_plain_len: &'a AtomicUsize,
}

impl Deref for SyncedWorkqFastWriteGuard<'_> {
    type Target = ProcFastWorkq;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().unwrap()
    }
}

impl DerefMut for SyncedWorkqFastWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().unwrap()
    }
}

impl Drop for SyncedWorkqFastWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if let Some(g) = self.guard.take() {
            self.slots_len.store(g.slots.len(), Ordering::Release);
            self.pending_plain_len
                .store(g.pending_plain.len(), Ordering::Release);
            drop(g);
        }
    }
}
