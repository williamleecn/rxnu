//! Stage M62 (`v11.2.0`) — TCB Fair FIFO Ticket `IrqSpinLock<T>`, Writer-Preferring `IrqRwLock<T>`,
//! Lock-Free `SeqLock<T>`, RCU/Refcount `Revocable<T>`, Async `SleepMutex<T>`, and Per-CPU
//! Cache-Line-Aligned (`64B`) Kernel Lock Contention Telemetry (`xnu/osfmk/x86_64/locks_i386.c`).

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
#[cfg(not(feature = "rkext-guest"))]
use core::sync::atomic::AtomicBool;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::smp_tlb::{
    any_tlb_shootdown_pending, current_cpu_slot, service_local_tlb_shootdown_if_pending,
};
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

/// Updates a per-CPU lock statistic while local CPU interrupts are already disabled (`CLI`).
/// Avoids a second hardware `LOCK` bus/cache-line RMW on every uncontended `IrqSpinLock::lock()`.
#[inline(always)]
fn bump_local_stat_irq_disabled(counter: &AtomicU64, delta: u64) {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    {
        let prev = counter.load(Ordering::Relaxed);
        counter.store(prev.wrapping_add(delta), Ordering::Relaxed);
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    {
        counter.fetch_add(delta, Ordering::Relaxed);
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
pub(crate) fn save_and_disable_irq() -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        let rflags: u64;
        core::arch::asm!("pushfq; pop {}; cli", out(reg) rflags, options(nomem));
        (rflags & (1 << 9)) != 0
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        false
    }
}

#[inline]
pub(crate) fn restore_irq(was_enabled: bool) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    if was_enabled {
        unsafe {
            core::arch::asm!("sti", options(nomem, nostack));
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    let _ = was_enabled;
}

#[inline(always)]
fn spin_service_tlb() {
    if any_tlb_shootdown_pending() {
        let _ = service_local_tlb_shootdown_if_pending(current_cpu_slot());
    }
    core::hint::spin_loop();
}

/// XNU-authentic FIFO Ticket Spinlock (`xnu/osfmk/kern/lock_ticket.c` `hw_lck_ticket_t`)
/// that masks local CPU interrupts while held:
/// - `lock()` reserves a unique ticket via a single 32-bit `fetch_add(1)` on `next_ticket`
///   (`hw_lck_ticket_reserve_orig`), branching out-of-line (`#[cold]`) on contention.
/// - `Drop` advances `now_serving` with a plain `Release` store (`hw_lck_ticket_unlock_inner`),
///   requiring **zero** `LOCK` prefix bus/cache-line RMW on unlock!
#[repr(C)]
pub struct IrqSpinLock<T> {
    now_serving: AtomicU32,
    next_ticket: AtomicU32,
    data: UnsafeCell<T>,
}

// SAFETY: `IrqSpinLock` serializes mutable access across CPUs and local IRQs when `T: Send`.
unsafe impl<T: Send> Sync for IrqSpinLock<T> {}
unsafe impl<T: Send> Send for IrqSpinLock<T> {}

impl<T> IrqSpinLock<T> {
    #[inline]
    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }

    pub const fn new(val: T) -> Self {
        Self {
            now_serving: AtomicU32::new(0),
            next_ticket: AtomicU32::new(0),
            data: UnsafeCell::new(val),
        }
    }

    /// Testing/selftest constructor seeded near `u32::MAX` to verify 32-bit ticket wraparound.
    pub const fn with_initial_ticket_for_test(val: T, seed: u32) -> Self {
        Self {
            now_serving: AtomicU32::new(seed),
            next_ticket: AtomicU32::new(seed),
            data: UnsafeCell::new(val),
        }
    }

    #[inline]
    pub fn is_locked(&self) -> bool {
        self.next_ticket.load(Ordering::Relaxed) != self.now_serving.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn queue_depth(&self) -> u32 {
        self.next_ticket
            .load(Ordering::Relaxed)
            .wrapping_sub(self.now_serving.load(Ordering::Relaxed))
    }

    #[cold]
    #[inline(never)]
    fn wait_contended(&self, my_ticket: u32, mut serving: u32) {
        let mut loops = 0u64;
        while serving != my_ticket {
            let dist = my_ticket.wrapping_sub(serving);
            if dist > 1 {
                let spins = (dist - 1).min(TICKET_MAX_BACKOFF_SPINS) * 4;
                for _ in 0..spins {
                    core::hint::spin_loop();
                }
            } else {
                core::hint::spin_loop();
            }
            loops += 1;
            if (loops & 15) == 0 && any_tlb_shootdown_pending() {
                let _ = service_local_tlb_shootdown_if_pending(current_cpu_slot());
            }
            serving = self.now_serving.load(Ordering::Acquire);
        }
        with_local_stats(|s| {
            bump_local_stat_irq_disabled(&s.spin_contended, 1);
            bump_local_stat_irq_disabled(&s.spin_wait_loops, loops);
        });
    }

    #[inline]
    pub fn lock(&self) -> IrqSpinGuard<'_, T> {
        let irq_was_enabled = save_and_disable_irq();
        let my_ticket = self.next_ticket.fetch_add(1, Ordering::Acquire);
        let serving = self.now_serving.load(Ordering::Acquire);
        if my_ticket == serving {
            with_local_stats(|s| {
                bump_local_stat_irq_disabled(&s.spin_fast, 1);
            });
            return IrqSpinGuard {
                lock: self,
                irq_was_enabled,
            };
        }
        self.wait_contended(my_ticket, serving);
        IrqSpinGuard {
            lock: self,
            irq_was_enabled,
        }
    }

    #[inline]
    pub fn try_lock(&self) -> Option<IrqSpinGuard<'_, T>> {
        let irq_was_enabled = save_and_disable_irq();
        let serving = self.now_serving.load(Ordering::Acquire);
        if self.next_ticket.load(Ordering::Relaxed) != serving {
            with_local_stats(|s| {
                bump_local_stat_irq_disabled(&s.spin_try_fails, 1);
            });
            restore_irq(irq_was_enabled);
            return None;
        }
        if self
            .next_ticket
            .compare_exchange(
                serving,
                serving.wrapping_add(1),
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            with_local_stats(|s| {
                bump_local_stat_irq_disabled(&s.spin_fast, 1);
            });
            Some(IrqSpinGuard {
                lock: self,
                irq_was_enabled,
            })
        } else {
            with_local_stats(|s| {
                bump_local_stat_irq_disabled(&s.spin_try_fails, 1);
            });
            restore_irq(irq_was_enabled);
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
        // XNU `hw_lck_ticket_unlock_inner`: only the active lock holder ever modifies `now_serving`,
        // so advancing it needs only a plain `Release` store (zero `LOCK` bus/cache-line RMW!).
        let next = self.lock.now_serving.load(Ordering::Relaxed).wrapping_add(1);
        self.lock.now_serving.store(next, Ordering::Release);
        restore_irq(self.irq_was_enabled);
    }
}

#[path = "sync_rwlock.rs"]
mod sync_rwlock;
pub use sync_rwlock::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

#[path = "sync_primitives.rs"]
mod sync_primitives;
pub use sync_primitives::*;
