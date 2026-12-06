//! IRQ-safe spinlocks and RCU/refcount-backed `Revocable<T>` hotplug resource container.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use alloc::collections::VecDeque;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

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


/// IRQ-safe wait queue waking suspended async `Future` tasks upon hardware MSI/timer or lock events.
pub struct WaitQueue {
    seq: AtomicU64,
    wakers: IrqSpinLock<VecDeque<Waker>>,
}

impl WaitQueue {
    pub const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            wakers: IrqSpinLock::new(VecDeque::new()),
        }
    }

    #[inline]
    pub fn sequence(&self) -> u64 {
        self.seq.load(Ordering::Acquire)
    }

    pub fn register(&self, waker: &Waker) {
        let mut q = self.wakers.lock();
        if !q.iter().any(|w| w.will_wake(waker)) {
            q.push_back(waker.clone());
        }
    }

    pub fn wake_one(&self) -> bool {
        self.seq.fetch_add(1, Ordering::AcqRel);
        let w_opt = self.wakers.lock().pop_front();
        if let Some(w) = w_opt {
            w.wake();
            true
        } else {
            false
        }
    }

    pub fn wake_all(&self) -> usize {
        self.seq.fetch_add(1, Ordering::AcqRel);
        let drained: alloc::vec::Vec<Waker> = self.wakers.lock().drain(..).collect();
        let n = drained.len();
        for w in drained {
            w.wake();
        }
        n
    }
}

impl Default for WaitQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// Non-IRQ-masking sleepable mutex yielding contended callers onto a `WaitQueue`.
pub struct SleepMutex<T> {
    locked: AtomicBool,
    waiters: WaitQueue,
    contentions: AtomicU64,
    data: UnsafeCell<T>,
}

// SAFETY: `SleepMutex` enforces exclusive mutable access to `T` when `T: Send`.
unsafe impl<T: Send> Sync for SleepMutex<T> {}
unsafe impl<T: Send> Send for SleepMutex<T> {}

impl<T> SleepMutex<T> {
    pub const fn new(val: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            waiters: WaitQueue::new(),
            contentions: AtomicU64::new(0),
            data: UnsafeCell::new(val),
        }
    }

    pub fn try_lock(&self) -> Option<SleepMutexGuard<'_, T>> {
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(SleepMutexGuard { mutex: self })
        } else {
            None
        }
    }

    pub fn lock_async(&self) -> SleepMutexLockFuture<'_, T> {
        SleepMutexLockFuture {
            mutex: self,
            counted_contention: false,
        }
    }

    #[inline]
    pub fn contention_count(&self) -> u64 {
        self.contentions.load(Ordering::Acquire)
    }
}

pub struct SleepMutexGuard<'a, T> {
    mutex: &'a SleepMutex<T>,
}

impl<T> Deref for SleepMutexGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.mutex.data.get() }
    }
}

impl<T> DerefMut for SleepMutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.mutex.data.get() }
    }
}

impl<T> Drop for SleepMutexGuard<'_, T> {
    fn drop(&mut self) {
        self.mutex.locked.store(false, Ordering::Release);
        let _ = self.mutex.waiters.wake_one();
    }
}

pub struct SleepMutexLockFuture<'a, T> {
    mutex: &'a SleepMutex<T>,
    counted_contention: bool,
}

impl<'a, T> Future for SleepMutexLockFuture<'a, T> {
    type Output = SleepMutexGuard<'a, T>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(g) = self.mutex.try_lock() {
            return Poll::Ready(g);
        }
        if !self.counted_contention {
            self.counted_contention = true;
            self.mutex.contentions.fetch_add(1, Ordering::Relaxed);
        }
        self.mutex.waiters.register(cx.waker());
        if let Some(g) = self.mutex.try_lock() {
            Poll::Ready(g)
        } else {
            Poll::Pending
        }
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

    #[test]
    fn test_sleep_mutex_contention_and_waitqueue_wakeup() {
        use crate::executor::KernelExecutor;
        use alloc::sync::Arc;

        let mtx = Arc::new(SleepMutex::new(10u64));
        let held = mtx.try_lock().expect("initial lock succeeds");
        assert!(mtx.try_lock().is_none(), "second try_lock must contend");

        let exec = KernelExecutor::new();
        let m2 = Arc::clone(&mtx);
        exec.spawn(async move {
            let mut g = m2.lock_async().await;
            *g += 32;
        });

        // First poll while `held` is still alive -> records contention and suspends on WaitQueue!
        exec.run_until_idle();
        assert_eq!(mtx.contention_count(), 1);

        // Dropping `held` wakes the waiter on `WaitQueue`!
        drop(held);
        exec.run_until_idle();
        assert_eq!(*mtx.try_lock().unwrap(), 42);
    }
}
