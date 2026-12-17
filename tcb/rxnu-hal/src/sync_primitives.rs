//! Lock-Free `SeqLock<T>`, RCU/Refcount `Revocable<T>`, `WaitQueue`, Async `SleepMutex<T>`,
//! and In-Kernel Lock Determinism Self-Test.

use alloc::collections::VecDeque;
use core::cell::UnsafeCell;
use core::future::Future;
use core::ops::{Deref, DerefMut};
use core::pin::Pin;
use core::sync::atomic::{fence, AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

use super::*;

/// Lock-Free Optimistic Sequence Lock (`SeqLock<T: Copy>`) for zero-RMW high-frequency read snapshots.
///
/// Readers never disable IRQs and never execute atomic RMWs; writers serialize via an internal
/// ticket `IrqSpinLock` and bracket `write_volatile` updates between odd and even sequence numbers.
pub struct SeqLock<T: Copy> {
    seq: AtomicU64,
    writer_lock: IrqSpinLock<()>,
    data: UnsafeCell<T>,
}

// SAFETY: `T: Copy + Send` is copied out via `read_volatile` and validated by `seq` parity & equality.
unsafe impl<T: Copy + Send> Sync for SeqLock<T> {}
unsafe impl<T: Copy + Send> Send for SeqLock<T> {}

impl<T: Copy> SeqLock<T> {
    pub const fn new(val: T) -> Self {
        Self {
            seq: AtomicU64::new(0),
            writer_lock: IrqSpinLock::new(()),
            data: UnsafeCell::new(val),
        }
    }

    #[inline]
    pub fn sequence(&self) -> u64 {
        self.seq.load(Ordering::Acquire)
    }

    pub fn read(&self) -> T {
        let mut retries = 0u64;
        loop {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & SEQLOCK_WRITER_ODD_BIT) != 0 {
                retries += 1;
                core::hint::spin_loop();
                continue;
            }
            // SAFETY: `read_volatile` avoids creating a Rust `&T` reference during a concurrent writer,
            // and the result is discarded unless `s1 == s2` after the `Acquire` fence.
            let snap = unsafe { core::ptr::read_volatile(self.data.get()) };
            fence(Ordering::Acquire);
            let s2 = self.seq.load(Ordering::Relaxed);
            if s1 == s2 {
                with_local_stats(|s| {
                    s.seqlock_reads.fetch_add(1, Ordering::Relaxed);
                    if retries > 0 {
                        s.seqlock_retries.fetch_add(retries, Ordering::Relaxed);
                    }
                });
                return snap;
            }
            retries += 1;
            core::hint::spin_loop();
        }
    }

    pub fn write(&self, val: T) {
        let _guard = self.writer_lock.lock();
        let s0 = self.seq.load(Ordering::Relaxed);
        self.seq.store(s0.wrapping_add(1), Ordering::Release);
        fence(Ordering::AcqRel);
        // SAFETY: Serialized by `writer_lock`; readers detect odd `seq` and retry.
        unsafe {
            core::ptr::write_volatile(self.data.get(), val);
        }
        self.seq.store(s0.wrapping_add(2), Ordering::Release);
        with_local_stats(|s| {
            s.seqlock_writes.fetch_add(1, Ordering::Relaxed);
        });
    }
}

// Bit 63 marks revocation; bits 0..62 count active `RevocableGuard` readers.
const REVOKED_BIT: usize = 1usize << (usize::BITS - 1);

/// Wraps hardware-bound resources (`IoMem`, PCIe BARs, queues) so surprise hot-unplug
/// atomically blocks new readers and waits for in-flight fast-path guards to drain.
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

    pub fn revoke(&self) -> bool {
        let prev = self.state.fetch_or(REVOKED_BIT, Ordering::AcqRel);
        if (prev & REVOKED_BIT) != 0 {
            return false;
        }
        while (self.state.load(Ordering::Acquire) & !REVOKED_BIT) != 0 {
            core::hint::spin_loop();
        }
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
            with_local_stats(|s| {
                s.sleep_mutex_contentions.fetch_add(1, Ordering::Relaxed);
            });
        }
        self.mutex.waiters.register(cx.waker());
        if let Some(g) = self.mutex.try_lock() {
            Poll::Ready(g)
        } else {
            Poll::Pending
        }
    }
}

/// Deterministic in-kernel verification of Ticket `IrqSpinLock` 32-bit wraparound,
/// Writer-Preferring `IrqRwLock` reader-blocking semantics, and `SeqLock` snapshot invariants.
#[cfg(not(feature = "rkext-guest"))]
pub fn run_kernel_lock_selftest() -> bool {
    // 1. Ticket 32-bit wraparound (`0xFFFF_FFFE -> 0xFFFF_FFFF -> 0x0000_0000 -> 0x0000_0001`)
    let tl = IrqSpinLock::with_initial_ticket_for_test(10u64, u32::MAX - 1);
    for expected in [10u64, 11, 12, 13] {
        let mut g = tl.lock();
        if *g != expected || tl.try_lock().is_some() {
            return false;
        }
        *g += 1;
    }
    if tl.is_locked() || tl.queue_depth() != 0 {
        return false;
    }

    // 2. Writer-Preferring `IrqRwLock`: concurrent shared readers + writer-waiter blocks new readers
    let rw = IrqRwLock::new(100u64);
    {
        let r1 = rw.read();
        let r2 = rw.read();
        let r3 = match rw.try_read() {
            Some(g) => g,
            None => return false,
        };
        if rw.active_readers() != 3 || *r1 != 100 || *r2 != 100 || *r3 != 100 || rw.try_write().is_some() {
            return false;
        }
        // Simulate a queued writer bit to verify strict writer-preference blocks new `try_read()`!
        rw.state.fetch_add(RWLOCK_WRITER_WAIT_UNIT, Ordering::AcqRel);
        let blocked_new_reader = rw.try_read().is_none();
        rw.state.fetch_sub(RWLOCK_WRITER_WAIT_UNIT, Ordering::AcqRel);
        if !blocked_new_reader {
            return false;
        }
    }
    {
        let mut w = rw.write();
        if !rw.is_write_locked() || rw.try_read().is_some() {
            return false;
        }
        *w = 2026;
    }
    if *rw.read() != 2026 {
        return false;
    }

    // 3. `SeqLock` even/odd epoch parity & torn-free `[u64; 4]` snapshot
    let sl = SeqLock::new([1u64, 2, 3, 4]);
    sl.write([0xAA, 0xBB, 0xCC, 0xDD]);
    if sl.sequence() != 2 || sl.read() != [0xAA, 0xBB, 0xCC, 0xDD] {
        return false;
    }

    LOCK_SELFTEST_PASSED.store(true, Ordering::Release);
    true
}
