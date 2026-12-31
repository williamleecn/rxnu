//! Writer-Preferring IRQ-safe Read-Write Spinlock (`IrqRwLock<T>`, `lck_rw_t`).

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, Ordering};

use super::{
    bump_local_stat_irq_disabled, restore_irq, save_and_disable_irq, spin_service_tlb,
    with_local_stats,
};
use crate::sync_consts::*;

/// Writer-Preferring IRQ-safe Read-Write Spinlock (`lck_rw_t`).
///
/// Multiple CPUs may hold concurrent `IrqRwReadGuard`s simultaneously, while pending writers set
/// `RWLOCK_WRITER_WAIT_UNIT` in bits `32..62` to block new readers and guarantee zero writer starvation.
pub struct IrqRwLock<T> {
    pub(in crate::sync) state: AtomicU64,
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
                        bump_local_stat_irq_disabled(&s.rw_read_fast, 1);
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
                                bump_local_stat_irq_disabled(&s.rw_read_contended, 1);
                            } else {
                                bump_local_stat_irq_disabled(&s.rw_read_fast, 1);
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
                bump_local_stat_irq_disabled(&s.rw_write_fast, 1);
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
                bump_local_stat_irq_disabled(&s.rw_write_fast, 1);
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
                            bump_local_stat_irq_disabled(&s.rw_write_contended, 1);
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
