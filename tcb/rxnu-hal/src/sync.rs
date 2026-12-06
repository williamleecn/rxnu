//! IRQ-safe spinlocks and RCU/refcount-backed `Revocable<T>` hotplug resource container.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[inline]
fn save_and_disable_irq() -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        let rflags: u64;
        core::arch::asm!("pushfq; pop {}; cli", out(reg) rflags, options(nomem, preserves_flags));
        (rflags & (1 << 9)) != 0
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        false
    }
}

#[inline]
fn restore_irq(was_enabled: bool) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    if was_enabled {
        unsafe {
            core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    let _ = was_enabled;
}

/// Ticket/TTAS spinlock that masks local CPU interrupts while held to prevent IRQ deadlocks.
pub struct IrqSpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: `IrqSpinLock` serializes mutable access across CPUs and local IRQs when `T: Send`.
unsafe impl<T: Send> Sync for IrqSpinLock<T> {}
unsafe impl<T: Send> Send for IrqSpinLock<T> {}

impl<T> IrqSpinLock<T> {
    pub const fn new(val: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(val),
        }
    }

    pub fn lock(&self) -> IrqSpinGuard<'_, T> {
        let irq_was_enabled = save_and_disable_irq();
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
        IrqSpinGuard {
            lock: self,
            irq_was_enabled,
        }
    }
}

pub struct IrqSpinGuard<'a, T> {
    lock: &'a IrqSpinLock<T>,
    irq_was_enabled: bool,
}

impl<T> Deref for IrqSpinGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: Exclusive lock is held by this guard.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for IrqSpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: Exclusive lock is held by this guard.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for IrqSpinGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        restore_irq(self.irq_was_enabled);
    }
}

// Bit 63 marks revocation; bits 0..62 count active `RevocableGuard` readers.
const REVOKED_BIT: usize = 1usize << (usize::BITS - 1);

/// Inspired by Linux Rust `kernel::revocable::Revocable<T>`.
///
/// Wraps hardware-bound resources (`IoMem`, PCIe BARs, queues) so surprise hot-unplug
/// atomically blocks new readers and waits for in-flight fast-path guards to drain
/// before releasing backing MMIO mappings.
pub struct Revocable<T> {
    state: AtomicUsize,
    data: UnsafeCell<Option<T>>,
}

// SAFETY: Concurrent shared access via `RevocableGuard` requires `T: Send + Sync`.
unsafe impl<T: Send + Sync> Sync for Revocable<T> {}
unsafe impl<T: Send> Send for Revocable<T> {}

impl<T> Revocable<T> {
    pub const fn new(val: T) -> Self {
        Self {
            state: AtomicUsize::new(0),
            data: UnsafeCell::new(Some(val)),
        }
    }

    /// Fast-path lock-free acquisition of a read guard if the resource has not been revoked.
    #[inline]
    pub fn try_access(&self) -> Option<RevocableGuard<'_, T>> {
        let mut cur = self.state.load(Ordering::Relaxed);
        loop {
            if (cur & REVOKED_BIT) != 0 {
                return None;
            }
            match self.state.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    // SAFETY: `REVOKED_BIT` is clear and active reader count >= 1, so `data`
                    // cannot be mutated or dropped until this guard decrements `state`.
                    let inner_ref = unsafe { (*self.data.get()).as_ref().unwrap_unchecked() };
                    return Some(RevocableGuard {
                        parent: self,
                        inner: inner_ref,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    pub fn is_revoked(&self) -> bool {
        (self.state.load(Ordering::Acquire) & REVOKED_BIT) != 0
    }

    /// Atomically marks the resource revoked, waits for all active `RevocableGuard`s to finish,
    /// and drops the inner `T` exactly once. Returns `true` if this call performed the revocation.
    pub fn revoke(&self) -> bool {
        let prev = self.state.fetch_or(REVOKED_BIT, Ordering::AcqRel);
        if (prev & REVOKED_BIT) != 0 {
            return false;
        }
        // Drain any concurrent fast-path readers holding `RevocableGuard`.
        while (self.state.load(Ordering::Acquire) & !REVOKED_BIT) != 0 {
            core::hint::spin_loop();
        }
        // SAFETY: `REVOKED_BIT` was just set by us (single winner), and active reader count is 0.
        unsafe {
            let _ = (*self.data.get()).take();
        }
        true
    }
}

pub struct RevocableGuard<'a, T> {
    parent: &'a Revocable<T>,
    inner: &'a T,
}

impl<T> Deref for RevocableGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        self.inner
    }
}

impl<T> Drop for RevocableGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.parent.state.fetch_sub(1, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU32;

    struct DropCounter<'a>(&'a AtomicU32, u64);
    impl Drop for DropCounter<'_> {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn test_revocable_lifecycle() {
        let drops = AtomicU32::new(0);
        let rev = Revocable::new(DropCounter(&drops, 0xCAFE_BABE));
        {
            let g1 = rev.try_access().expect("should access before revoke");
            let g2 = rev.try_access().expect("concurrent reader allowed");
            assert_eq!(g1.1, 0xCAFE_BABE);
            assert_eq!(g2.1, 0xCAFE_BABE);
        }
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert!(rev.revoke());
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(!rev.revoke());
        assert!(rev.try_access().is_none());
    }
}
