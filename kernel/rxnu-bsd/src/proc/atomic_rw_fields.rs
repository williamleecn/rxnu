#![forbid(unsafe_code)]

//! Lock-free & `IrqRwLock`-backed wrappers for hot read-mostly `BsdProcess` fields:
//! - [`AtomicTlsBase`]: lock-free `AtomicU64` wrapper for `cthread_tls_base` with a legacy
//!   `.lock()` compatibility guard that only writes back if mutably dereferenced.
//! - [`ProcRwField`]: `IrqRwLock<T>` wrapper exposing `.read()`, `.write()`, and legacy `.lock()`.
//! - [`ProcPthreadReg`]: `IrqRwLock<PthreadRegistration>` paired with `AtomicU64` mirrors for
//!   `wqthread` and `threadstart`, kept synchronized on write-guard drop before lock release.

use super::PthreadRegistration;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

/// Lock-free 64-bit TLS base (`thread_fast_set_cthread_self` `#0x3`) with legacy `.lock()` shim.
pub struct AtomicTlsBase(AtomicU64);

impl AtomicTlsBase {
    #[inline]
    pub const fn new(val: u64) -> Self {
        Self(AtomicU64::new(val))
    }

    #[inline]
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set(&self, val: u64) {
        self.0.store(val, Ordering::Release);
    }

    /// Backwards-compatible guard for callers writing `*proc.cthread_tls_base.lock() = val`.
    /// Read-only borrows do not store on drop, avoiding lost updates under concurrent `.set()`.
    #[inline]
    pub fn lock(&self) -> AtomicTlsBaseGuard<'_> {
        AtomicTlsBaseGuard {
            owner: self,
            val: self.get(),
            dirty: false,
        }
    }
}

/// Compatibility guard returned by [`AtomicTlsBase::lock`].
pub struct AtomicTlsBaseGuard<'a> {
    owner: &'a AtomicTlsBase,
    val: u64,
    dirty: bool,
}

impl Deref for AtomicTlsBaseGuard<'_> {
    type Target = u64;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.val
    }
}

impl DerefMut for AtomicTlsBaseGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.dirty = true;
        &mut self.val
    }
}

impl Drop for AtomicTlsBaseGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if self.dirty {
            self.owner.set(self.val);
        }
    }
}

/// `IrqRwLock<T>` wrapper exposing `.read()`, `.write()`, and a legacy `.lock()` write-guard shim.
pub struct ProcRwField<T>(IrqRwLock<T>);

impl<T> ProcRwField<T> {
    #[inline]
    pub const fn new(val: T) -> Self {
        Self(IrqRwLock::new(val))
    }

    #[inline]
    pub fn read(&self) -> IrqRwReadGuard<'_, T> {
        self.0.read()
    }

    #[inline]
    pub fn write(&self) -> IrqRwWriteGuard<'_, T> {
        self.0.write()
    }

    #[inline]
    pub fn try_read(&self) -> Option<IrqRwReadGuard<'_, T>> {
        self.0.try_read()
    }

    #[inline]
    pub fn try_write(&self) -> Option<IrqRwWriteGuard<'_, T>> {
        self.0.try_write()
    }

    #[inline]
    pub fn try_lock(&self) -> Option<IrqRwWriteGuard<'_, T>> {
        self.0.try_write()
    }

    /// Backwards-compatible alias for [`Self::write`].
    #[inline]
    pub fn lock(&self) -> IrqRwWriteGuard<'_, T> {
        self.0.write()
    }
}

/// `IrqRwLock<PthreadRegistration>` with lock-free `AtomicU64` mirrors for `wqthread` and
/// `threadstart`, synchronized in [`ProcPthreadRegWriteGuard::drop`] while the write lock is held.
pub struct ProcPthreadReg {
    inner: IrqRwLock<PthreadRegistration>,
    wqthread_va: AtomicU64,
    threadstart_va: AtomicU64,
}

impl ProcPthreadReg {
    #[inline]
    pub const fn new(val: PthreadRegistration) -> Self {
        Self {
            inner: IrqRwLock::new(val),
            wqthread_va: AtomicU64::new(val.wqthread),
            threadstart_va: AtomicU64::new(val.threadstart),
        }
    }

    #[inline]
    pub fn wqthread_lockfree(&self) -> u64 {
        self.wqthread_va.load(Ordering::Acquire)
    }

    #[inline]
    pub fn threadstart_lockfree(&self) -> u64 {
        self.threadstart_va.load(Ordering::Acquire)
    }

    #[inline]
    pub fn read(&self) -> IrqRwReadGuard<'_, PthreadRegistration> {
        self.inner.read()
    }

    #[inline]
    pub fn write(&self) -> ProcPthreadRegWriteGuard<'_> {
        ProcPthreadRegWriteGuard {
            owner: self,
            guard: self.inner.write(),
        }
    }

    /// Backwards-compatible alias for [`Self::write`], keeping lock-free mirrors in sync on drop.
    #[inline]
    pub fn lock(&self) -> ProcPthreadRegWriteGuard<'_> {
        self.write()
    }
}

/// Exclusive write guard for [`ProcPthreadReg`] that publishes `wqthread` and `threadstart`
/// to the lock-free `AtomicU64` mirrors before releasing the underlying `IrqRwWriteGuard`.
pub struct ProcPthreadRegWriteGuard<'a> {
    owner: &'a ProcPthreadReg,
    guard: IrqRwWriteGuard<'a, PthreadRegistration>,
}

impl Deref for ProcPthreadRegWriteGuard<'_> {
    type Target = PthreadRegistration;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl DerefMut for ProcPthreadRegWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for ProcPthreadRegWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.owner
            .wqthread_va
            .store(self.guard.wqthread, Ordering::Release);
        self.owner
            .threadstart_va
            .store(self.guard.threadstart, Ordering::Release);
    }
}
