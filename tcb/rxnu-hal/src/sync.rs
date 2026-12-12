//! Stage M62 (`v11.2.0`) — TCB Fair FIFO Ticket `IrqSpinLock<T>`, Writer-Preferring `IrqRwLock<T>`,
//! Lock-Free `SeqLock<T>`, RCU/Refcount `Revocable<T>`, Async `SleepMutex<T>`, and Per-CPU
//! Cache-Line-Aligned (`64B`) Kernel Lock Contention Telemetry (`xnu/osfmk/x86_64/locks_i386.c`).

use alloc::collections::VecDeque;
use core::cell::UnsafeCell;
use core::future::Future;
use core::ops::{Deref, DerefMut};
use core::pin::Pin;
use core::sync::atomic::{fence, AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

use crate::smp_tlb::{current_cpu_slot, service_local_tlb_shootdown_if_pending};
#[cfg(not(feature = "rkext-guest"))]
use crate::smp_tlb::MAX_SMP_CPUS;
use crate::sync_consts::*;

#[repr(C, align(64))]
pub struct PerCpuLockStats {
    pub spin_fast: AtomicU64,
    pub spin_contended: AtomicU64,
    pub spin_wait_loops: AtomicU64,
    pub spin_try_fails: AtomicU64,
    pub rw_read_fast: AtomicU64,
    pub rw_read_contended: AtomicU64,
    pub rw_write_fast: AtomicU64,
    pub rw_write_contended: AtomicU64,
    pub seqlock_reads: AtomicU64,
    pub seqlock_writes: AtomicU64,
    pub seqlock_retries: AtomicU64,
    pub sleep_mutex_contentions: AtomicU64,
}

#[cfg(not(feature = "rkext-guest"))]
impl PerCpuLockStats {
    const fn new() -> Self {
        Self {
            spin_fast: AtomicU64::new(0),
            spin_contended: AtomicU64::new(0),
            spin_wait_loops: AtomicU64::new(0),
            spin_try_fails: AtomicU64::new(0),
            rw_read_fast: AtomicU64::new(0),
            rw_read_contended: AtomicU64::new(0),
            rw_write_fast: AtomicU64::new(0),
            rw_write_contended: AtomicU64::new(0),
            seqlock_reads: AtomicU64::new(0),
            seqlock_writes: AtomicU64::new(0),
            seqlock_retries: AtomicU64::new(0),
            sleep_mutex_contentions: AtomicU64::new(0),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LockStatSnapshot {
    pub spin_fast: u64,
    pub spin_contended: u64,
    pub spin_wait_loops: u64,
    pub spin_try_fails: u64,
    pub rw_read_fast: u64,
    pub rw_read_contended: u64,
    pub rw_write_fast: u64,
    pub rw_write_contended: u64,
    pub seqlock_reads: u64,
    pub seqlock_writes: u64,
    pub seqlock_retries: u64,
    pub sleep_mutex_contentions: u64,
    pub active_lock_cpus: u32,
    pub selftest_passed: bool,
}

#[cfg(not(feature = "rkext-guest"))]
static PER_CPU_LOCK_STATS: [PerCpuLockStats; MAX_SMP_CPUS] =
    [const { PerCpuLockStats::new() }; MAX_SMP_CPUS];

#[cfg(not(feature = "rkext-guest"))]
static LOCK_SELFTEST_PASSED: AtomicBool = AtomicBool::new(false);

#[inline(always)]
fn with_local_stats(_f: impl FnOnce(&PerCpuLockStats)) {
    #[cfg(not(feature = "rkext-guest"))]
    {
        let slot = current_cpu_slot().min(MAX_SMP_CPUS - 1);
        _f(&PER_CPU_LOCK_STATS[slot]);
    }
}

#[cfg(not(feature = "rkext-guest"))]
pub fn snapshot_lock_stats() -> LockStatSnapshot {
    let mut out = LockStatSnapshot {
        selftest_passed: LOCK_SELFTEST_PASSED.load(Ordering::Acquire),
        ..LockStatSnapshot::default()
    };
    for cpu in &PER_CPU_LOCK_STATS {
        let sf = cpu.spin_fast.load(Ordering::Relaxed);
        let sc = cpu.spin_contended.load(Ordering::Relaxed);
        let rrf = cpu.rw_read_fast.load(Ordering::Relaxed);
        let rwf = cpu.rw_write_fast.load(Ordering::Relaxed);
        let sqr = cpu.seqlock_reads.load(Ordering::Relaxed);
        if (sf | sc | rrf | rwf | sqr) != 0 {
            out.active_lock_cpus += 1;
        }
        out.spin_fast = out.spin_fast.saturating_add(sf);
        out.spin_contended = out.spin_contended.saturating_add(sc);
        out.spin_wait_loops = out
            .spin_wait_loops
            .saturating_add(cpu.spin_wait_loops.load(Ordering::Relaxed));
        out.spin_try_fails = out
            .spin_try_fails
            .saturating_add(cpu.spin_try_fails.load(Ordering::Relaxed));
        out.rw_read_fast = out.rw_read_fast.saturating_add(rrf);
        out.rw_read_contended = out
            .rw_read_contended
            .saturating_add(cpu.rw_read_contended.load(Ordering::Relaxed));
        out.rw_write_fast = out.rw_write_fast.saturating_add(rwf);
        out.rw_write_contended = out
            .rw_write_contended
            .saturating_add(cpu.rw_write_contended.load(Ordering::Relaxed));
        out.seqlock_reads = out.seqlock_reads.saturating_add(sqr);
        out.seqlock_writes = out
            .seqlock_writes
            .saturating_add(cpu.seqlock_writes.load(Ordering::Relaxed));
        out.seqlock_retries = out
            .seqlock_retries
            .saturating_add(cpu.seqlock_retries.load(Ordering::Relaxed));
        out.sleep_mutex_contentions = out
            .sleep_mutex_contentions
            .saturating_add(cpu.sleep_mutex_contentions.load(Ordering::Relaxed));
    }
    out
}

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

#[inline]
fn spin_service_tlb() {
    let _ = service_local_tlb_shootdown_if_pending(current_cpu_slot());
    core::hint::spin_loop();
}

/// Strict FIFO Ticket Spinlock (`hw_lock_ticket_t`) that masks local CPU interrupts while held.
///
/// Packs `(next_ticket << 32) | now_serving` into a single 64-bit atomic word:
/// - `lock()` atomically dispenses a unique ticket via `fetch_add(1 << 32)` (`O(1)` fast path).
/// - `Drop` advances `now_serving` mod `2^32` without carrying into bit 32, waking the exact next FIFO waiter.
pub struct IrqSpinLock<T> {
    tickets: AtomicU64,
    data: UnsafeCell<T>,
}

// SAFETY: `IrqSpinLock` serializes mutable access across CPUs and local IRQs when `T: Send`.
unsafe impl<T: Send> Sync for IrqSpinLock<T> {}
unsafe impl<T: Send> Send for IrqSpinLock<T> {}

impl<T> IrqSpinLock<T> {
    pub const fn new(val: T) -> Self {
        Self {
            tickets: AtomicU64::new(0),
            data: UnsafeCell::new(val),
        }
    }

    /// Testing/selftest constructor seeded near `u32::MAX` to verify 32-bit ticket wraparound without carry.
    pub const fn with_initial_ticket_for_test(val: T, seed: u32) -> Self {
        let packed = ((seed as u64) << TICKET_NEXT_SHIFT) | (seed as u64);
        Self {
            tickets: AtomicU64::new(packed),
            data: UnsafeCell::new(val),
        }
    }

    #[inline]
    pub fn is_locked(&self) -> bool {
        let cur = self.tickets.load(Ordering::Relaxed);
        ((cur >> TICKET_NEXT_SHIFT) as u32) != (cur as u32)
    }

    #[inline]
    pub fn queue_depth(&self) -> u32 {
        let cur = self.tickets.load(Ordering::Relaxed);
        let next = (cur >> TICKET_NEXT_SHIFT) as u32;
        let serving = cur as u32;
        next.wrapping_sub(serving)
    }

    pub fn lock(&self) -> IrqSpinGuard<'_, T> {
        let irq_was_enabled = save_and_disable_irq();
        let prev = self.tickets.fetch_add(TICKET_NEXT_UNIT, Ordering::Acquire);
        let my_ticket = (prev >> TICKET_NEXT_SHIFT) as u32;
        let mut serving = (prev & TICKET_SERVING_MASK) as u32;
        if my_ticket == serving {
            with_local_stats(|s| {
                s.spin_fast.fetch_add(1, Ordering::Relaxed);
            });
            return IrqSpinGuard {
                lock: self,
                irq_was_enabled,
            };
        }

        let mut loops = 0u64;
        while serving != my_ticket {
            let dist = my_ticket.wrapping_sub(serving).min(TICKET_MAX_BACKOFF_SPINS);
            for _ in 0..dist.max(1) {
                spin_service_tlb();
            }
            loops += 1;
            serving = (self.tickets.load(Ordering::Acquire) & TICKET_SERVING_MASK) as u32;
        }
        with_local_stats(|s| {
            s.spin_contended.fetch_add(1, Ordering::Relaxed);
            s.spin_wait_loops.fetch_add(loops, Ordering::Relaxed);
        });
        IrqSpinGuard {
            lock: self,
            irq_was_enabled,
        }
    }

    pub fn try_lock(&self) -> Option<IrqSpinGuard<'_, T>> {
        let irq_was_enabled = save_and_disable_irq();
        let cur = self.tickets.load(Ordering::Relaxed);
        let next = (cur >> TICKET_NEXT_SHIFT) as u32;
        let serving = (cur & TICKET_SERVING_MASK) as u32;
        if next != serving {
            restore_irq(irq_was_enabled);
            with_local_stats(|s| {
                s.spin_try_fails.fetch_add(1, Ordering::Relaxed);
            });
            return None;
        }
        let desired = ((next.wrapping_add(1) as u64) << TICKET_NEXT_SHIFT) | (serving as u64);
        if self
            .tickets
            .compare_exchange(cur, desired, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            with_local_stats(|s| {
                s.spin_fast.fetch_add(1, Ordering::Relaxed);
            });
            Some(IrqSpinGuard {
                lock: self,
                irq_was_enabled,
            })
        } else {
            restore_irq(irq_was_enabled);
            with_local_stats(|s| {
                s.spin_try_fails.fetch_add(1, Ordering::Relaxed);
            });
            None
        }
    }
}

pub struct IrqSpinGuard<'a, T> {
    lock: &'a IrqSpinLock<T>,
    irq_was_enabled: bool,
}

impl<T> Deref for IrqSpinGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: Exclusive ticket is held by this guard.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for IrqSpinGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: Exclusive ticket is held by this guard.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for IrqSpinGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        // Only the active lock holder ever modifies the low 32 bits (`now_serving`).
        // Wrap `0xFFFF_FFFF -> 0` via `fetch_sub(0xFFFF_FFFF)` so bit 32 (`next_ticket`) is never carried into!
        let serving = (self.lock.tickets.load(Ordering::Relaxed) & TICKET_SERVING_MASK) as u32;
        if serving == u32::MAX {
            self.lock
                .tickets
                .fetch_sub(TICKET_SERVING_MASK, Ordering::Release);
        } else {
            self.lock.tickets.fetch_add(1, Ordering::Release);
        }
        restore_irq(self.irq_was_enabled);
    }
}

/// Writer-Preferring IRQ-safe Read-Write Spinlock (`lck_rw_t`).
///
/// Multiple CPUs may hold concurrent `IrqRwReadGuard`s simultaneously, while pending writers set
/// `RWLOCK_WRITER_WAIT_UNIT` in bits `32..62` to block new readers and guarantee zero writer starvation.
pub struct IrqRwLock<T> {
    state: AtomicU64,
    data: UnsafeCell<T>,
}

// SAFETY: Concurrent shared readers require `T: Send + Sync`; exclusive writer requires `T: Send`.
unsafe impl<T: Send + Sync> Sync for IrqRwLock<T> {}
unsafe impl<T: Send> Send for IrqRwLock<T> {}

impl<T> IrqRwLock<T> {
    pub const fn new(val: T) -> Self {
        Self {
            state: AtomicU64::new(0),
            data: UnsafeCell::new(val),
        }
    }

    #[inline]
    pub fn active_readers(&self) -> u32 {
        (self.state.load(Ordering::Relaxed) & RWLOCK_READER_MASK) as u32
    }

    #[inline]
    pub fn waiting_writers(&self) -> u32 {
        (self.state.load(Ordering::Relaxed) >> RWLOCK_WRITER_WAIT_SHIFT) as u32
    }

    #[inline]
    pub fn is_write_locked(&self) -> bool {
        (self.state.load(Ordering::Relaxed) & RWLOCK_WRITER_ACTIVE) != 0
    }

    pub fn try_read(&self) -> Option<IrqRwReadGuard<'_, T>> {
        let irq_was_enabled = save_and_disable_irq();
        let mut cur = self.state.load(Ordering::Relaxed);
        loop {
            if (cur & RWLOCK_WRITER_BLOCK_READERS_MASK) != 0
                || (cur & RWLOCK_READER_MASK) == RWLOCK_READER_MASK
            {
                restore_irq(irq_was_enabled);
                return None;
            }
            match self.state.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    with_local_stats(|s| {
                        s.rw_read_fast.fetch_add(1, Ordering::Relaxed);
                    });
                    return Some(IrqRwReadGuard {
                        lock: self,
                        irq_was_enabled,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn read(&self) -> IrqRwReadGuard<'_, T> {
        let irq_was_enabled = save_and_disable_irq();
        let mut cur = self.state.load(Ordering::Relaxed);
        let mut contended = false;
        loop {
            if (cur & RWLOCK_WRITER_BLOCK_READERS_MASK) == 0
                && (cur & RWLOCK_READER_MASK) < RWLOCK_READER_MASK
            {
                match self.state.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        with_local_stats(|s| {
                            if contended {
                                s.rw_read_contended.fetch_add(1, Ordering::Relaxed);
                            } else {
                                s.rw_read_fast.fetch_add(1, Ordering::Relaxed);
                            }
                        });
                        return IrqRwReadGuard {
                            lock: self,
                            irq_was_enabled,
                        };
                    }
                    Err(actual) => {
                        cur = actual;
                        continue;
                    }
                }
            }
            contended = true;
            spin_service_tlb();
            cur = self.state.load(Ordering::Relaxed);
        }
    }

    pub fn try_write(&self) -> Option<IrqRwWriteGuard<'_, T>> {
        let irq_was_enabled = save_and_disable_irq();
        let cur = self.state.load(Ordering::Relaxed);
        if (cur & RWLOCK_ACTIVE_MASK) != 0 {
            restore_irq(irq_was_enabled);
            return None;
        }
        if self
            .state
            .compare_exchange(
                cur,
                cur | RWLOCK_WRITER_ACTIVE,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            with_local_stats(|s| {
                s.rw_write_fast.fetch_add(1, Ordering::Relaxed);
            });
            Some(IrqRwWriteGuard {
                lock: self,
                irq_was_enabled,
            })
        } else {
            restore_irq(irq_was_enabled);
            None
        }
    }

    pub fn write(&self) -> IrqRwWriteGuard<'_, T> {
        let irq_was_enabled = save_and_disable_irq();
        if self
            .state
            .compare_exchange(0, RWLOCK_WRITER_ACTIVE, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            with_local_stats(|s| {
                s.rw_write_fast.fetch_add(1, Ordering::Relaxed);
            });
            return IrqRwWriteGuard {
                lock: self,
                irq_was_enabled,
            };
        }

        // Announce waiting writer to immediately block new shared readers (`Writer-Preference`).
        self.state
            .fetch_add(RWLOCK_WRITER_WAIT_UNIT, Ordering::AcqRel);
        let mut cur = self.state.load(Ordering::Relaxed);
        loop {
            if (cur & RWLOCK_ACTIVE_MASK) == 0 {
                let desired = (cur - RWLOCK_WRITER_WAIT_UNIT) | RWLOCK_WRITER_ACTIVE;
                match self.state.compare_exchange_weak(
                    cur,
                    desired,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        with_local_stats(|s| {
                            s.rw_write_contended.fetch_add(1, Ordering::Relaxed);
                        });
                        return IrqRwWriteGuard {
                            lock: self,
                            irq_was_enabled,
                        };
                    }
                    Err(actual) => {
                        cur = actual;
                        continue;
                    }
                }
            }
            spin_service_tlb();
            cur = self.state.load(Ordering::Relaxed);
        }
    }
}

pub struct IrqRwReadGuard<'a, T> {
    lock: &'a IrqRwLock<T>,
    irq_was_enabled: bool,
}

impl<T> Deref for IrqRwReadGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: Reader count >= 1 and `RWLOCK_WRITER_ACTIVE == 0`.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> Drop for IrqRwReadGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.lock.state.fetch_sub(1, Ordering::Release);
        restore_irq(self.irq_was_enabled);
    }
}

pub struct IrqRwWriteGuard<'a, T> {
    lock: &'a IrqRwLock<T>,
    irq_was_enabled: bool,
}

impl<T> Deref for IrqRwWriteGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for IrqRwWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for IrqRwWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.lock
            .state
            .fetch_and(!RWLOCK_WRITER_ACTIVE, Ordering::Release);
        restore_irq(self.irq_was_enabled);
    }
}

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
