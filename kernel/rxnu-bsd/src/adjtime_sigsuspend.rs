#![forbid(unsafe_code)]

//! Stage M111 (`v21.1.0`) — BSD `#122 settimeofday`, `#140 adjtime` Monotonic Clock Slew Engine,
//! `#111 sigsuspend` / `#410 sigsuspend_nocancel` Atomic Signal Mask Suspension, and
//! `sysctl kern.adjtime_sigsuspend_summary` (`[1, 192]`) Subsystem.

#[path = "adjtime_sigsuspend_p65.rs"]
mod adjtime_sigsuspend_p65;

pub use crate::adjtime_sigsuspend_consts::*;
use alloc::collections::BTreeMap;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};
use crate::errno::{BsdResult, Errno};

#[derive(Debug, Clone, Copy)]
struct ClockSlewState {
    wall_offset_us: i64,
    pending_slew_us: i64,
    slew_anchor_mono_us: u64,
    timezone: User64TimezoneWire,
}

impl ClockSlewState {
    const fn new() -> Self {
        Self {
            wall_offset_us: 0,
            pending_slew_us: 0,
            slew_anchor_mono_us: 0,
            timezone: User64TimezoneWire::new(0, 0),
        }
    }

    /// Folds completed monotonic clock slew (`500 us/s`) up to `mono_now_us` into `wall_offset_us`
    /// without losing sub-quantum monotonic progress across fine-grained read-only polls.
    fn advance_slew(&mut self, mono_now_us: u64) {
        if self.pending_slew_us == 0 {
            self.slew_anchor_mono_us = mono_now_us;
            return;
        }
        let elapsed_us = mono_now_us.saturating_sub(self.slew_anchor_mono_us);
        if elapsed_us == 0 {
            return;
        }

        let pending_mag = self.pending_slew_us.unsigned_abs();
        let max_slew_mag = ((elapsed_us as u128) * (ADJTIME_SLEW_RATE_US_PER_SEC as u128))
            / (USEC_PER_SEC as u128);
        let applied_mag = max_slew_mag.min(pending_mag as u128) as i64;
        if applied_mag == 0 {
            return;
        }

        let signed_applied = if self.pending_slew_us >= 0 {
            applied_mag
        } else {
            -applied_mag
        };
        self.wall_offset_us = self.wall_offset_us.saturating_add(signed_applied);
        self.pending_slew_us -= signed_applied;

        if self.pending_slew_us == 0 {
            self.slew_anchor_mono_us = mono_now_us;
        } else {
            let consumed_mono_us = (((applied_mag as u128) * (USEC_PER_SEC as u128))
                / (ADJTIME_SLEW_RATE_US_PER_SEC as u128)) as u64;
            self.slew_anchor_mono_us = self.slew_anchor_mono_us.saturating_add(consumed_mono_us);
        }
    }
}

/// Kernel-wide Stage M111 (`v21.1.0`) subsystem governing `#122 settimeofday` wall-clock offset &
/// timezone state, `#140 adjtime` `500 ppm` monotonic clock slew, and `#111 sigsuspend` /
/// `#410 sigsuspend_nocancel` atomic signal mask suspension.
struct TrackedSigsuspendMap {
    lock: IrqRwLock<BTreeMap<u32, SigsuspendInspectionRecord>>,
    active_pids: AtomicUsize,
}

struct TrackedSigsuspendWriteGuard<'a> {
    guard: IrqRwWriteGuard<'a, BTreeMap<u32, SigsuspendInspectionRecord>>,
    active_pids: &'a AtomicUsize,
}

impl Deref for TrackedSigsuspendWriteGuard<'_> {
    type Target = BTreeMap<u32, SigsuspendInspectionRecord>;
    #[inline]
    fn deref(&self) -> &BTreeMap<u32, SigsuspendInspectionRecord> {
        &self.guard
    }
}

impl DerefMut for TrackedSigsuspendWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut BTreeMap<u32, SigsuspendInspectionRecord> {
        &mut self.guard
    }
}

impl Drop for TrackedSigsuspendWriteGuard<'_> {
    fn drop(&mut self) {
        self.active_pids.store(self.guard.len(), Ordering::Release);
    }
}

impl TrackedSigsuspendMap {
    const fn new() -> Self {
        Self {
            lock: IrqRwLock::new(BTreeMap::new()),
            active_pids: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_count(&self) -> usize {
        self.active_pids.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, BTreeMap<u32, SigsuspendInspectionRecord>> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> TrackedSigsuspendWriteGuard<'_> {
        TrackedSigsuspendWriteGuard {
            guard: self.lock.write(),
            active_pids: &self.active_pids,
        }
    }
}

/// Kernel-wide Stage M111 (`v21.1.0`) subsystem governing `#122 settimeofday` wall-clock offset &
/// timezone state, `#140 adjtime` `500 ppm` monotonic clock slew, and `#111 sigsuspend` /
/// `#410 sigsuspend_nocancel` atomic signal mask suspension.
pub struct AdjtimeSigsuspendSubsystem {
    clock: IrqRwLock<ClockSlewState>,
    sigsuspend_records: TrackedSigsuspendMap,
    settimeofday_calls: AtomicU64,
    adjtime_calls: AtomicU64,
    sigsuspend_calls: AtomicU64,
    sigsuspend_wakeups: AtomicU64,
}

impl Default for AdjtimeSigsuspendSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl AdjtimeSigsuspendSubsystem {
    /// Constructs a new `AdjtimeSigsuspendSubsystem` with zeroed offsets, slews, and telemetry counters.
    pub const fn new() -> Self {
        Self {
            clock: IrqRwLock::new(ClockSlewState::new()),
            sigsuspend_records: TrackedSigsuspendMap::new(),
            settimeofday_calls: AtomicU64::new(0),
            adjtime_calls: AtomicU64::new(0),
            sigsuspend_calls: AtomicU64::new(0),
            sigsuspend_wakeups: AtomicU64::new(0),
        }
    }

    #[inline]
    fn current_mono_us() -> u64 {
        rxnu_hal::time::monotonic_ns() / NSEC_PER_USEC
    }

    #[inline]
    fn current_hal_wall_us() -> i64 {
        let (sec, usec) = rxnu_hal::time::wall_clock_unix_us();
        sec.saturating_mul(USEC_PER_SEC).saturating_add(usec as i64)
    }

    /// Core `#122 settimeofday` implementation validating root privilege (`caller_euid == 0`),
    /// epoch `timeval`, and `timezone` (`[-1440, 1440]` minuteswest), updating `wall_offset_us`,
    /// cancelling active `adjtime` slew, and returning the resulting `wall_offset_us`.
    pub fn settimeofday_raw(
        &self,
        caller_euid: u32,
        tv_opt: Option<User64TimevalWire>,
        tz_opt: Option<User64TimezoneWire>,
        current_wall_us: i64,
    ) -> BsdResult<i64> {
        if caller_euid != SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        let target_epoch_opt = match tv_opt {
            Some(tv) => Some(tv.to_epoch_usec().ok_or(Errno::Einval)?),
            None => None,
        };
        if let Some(tz) = tz_opt {
            if !tz.is_valid_minuteswest() {
                return Err(Errno::Einval);
            }
        }

        let resulting_offset = {
            let mut state = self.clock.write();
            if let Some(target_epoch_us) = target_epoch_opt {
                state.wall_offset_us = target_epoch_us.saturating_sub(current_wall_us);
                state.pending_slew_us = 0;
                state.slew_anchor_mono_us = 0;
            }
            if let Some(tz) = tz_opt {
                state.timezone = tz;
            }
            state.wall_offset_us
        };

        self.settimeofday_calls.fetch_add(1, Ordering::Relaxed);
        Ok(resulting_offset)
    }

    /// Core `#140 adjtime` monotonic slew engine decaying unfinished slew linearly toward `0`
    /// at `ADJTIME_SLEW_RATE_US_PER_SEC` (`500 us/s`), folding completed slew into `wall_offset_us`,
    /// optionally installing a new privileged delta (`+-24h`), and returning the previous residual slew.
    pub fn adjtime_raw(
        &self,
        caller_euid: u32,
        new_delta_us: Option<i64>,
        mono_now_us: u64,
    ) -> BsdResult<i64> {
        if let Some(req_delta) = new_delta_us {
            if caller_euid != SUPERUSER_EUID {
                return Err(Errno::Eperm);
            }
            if !(-MAX_ADJTIME_DELTA_US..=MAX_ADJTIME_DELTA_US).contains(&req_delta) {
                return Err(Errno::Einval);
            }
        }

        let previous_residual = {
            let mut state = self.clock.write();
            state.advance_slew(mono_now_us);
            let prev = state.pending_slew_us;
            if let Some(req_delta) = new_delta_us {
                state.pending_slew_us = req_delta;
                state.slew_anchor_mono_us = mono_now_us;
            }
            prev
        };

        self.adjtime_calls.fetch_add(1, Ordering::Relaxed);
        Ok(previous_residual)
    }

    /// Advances monotonic slew up to `mono_now_us` and returns the remaining unfinished slew in microseconds.
    #[inline]
    pub fn pending_slew_us(&self, mono_now_us: u64) -> i64 {
        if self.clock.read().pending_slew_us == 0 {
            return 0;
        }
        let mut state = self.clock.write();
        state.advance_slew(mono_now_us);
        state.pending_slew_us
    }

    /// Returns the cumulative wall-clock offset in microseconds (`settimeofday` jump + completed `adjtime` slew).
    #[inline]
    pub fn wall_offset_us(&self) -> i64 {
        self.clock.read().wall_offset_us
    }

    /// Returns a snapshot of the kernel `struct timezone` configured via `#122 settimeofday`.
    #[inline]
    pub fn timezone_snapshot(&self) -> User64TimezoneWire {
        self.clock.read().timezone
    }

    /// Evaluates `#111 sigsuspend` / `#410 sigsuspend_nocancel` mask replacement, stripping
    /// `SIGKILL` (`9`) and `SIGSTOP` (`17`), recording the per-PID suspension state, and identifying
    /// the lowest deliverable pending signal (`1..=32`) if one wakes the suspension immediately.
    pub fn evaluate_sigsuspend_raw(
        &self,
        pid: u32,
        saved_mask: u32,
        temp_mask: u32,
        pending_sig_bits: u32,
    ) -> (u32, Option<u32>) {
        let effective_temp = temp_mask & !UNMASKABLE_SIG_BITS;
        self.sigsuspend_records.write().insert(
            pid,
            SigsuspendInspectionRecord {
                pid,
                saved_mask,
                effective_temp_mask: effective_temp,
            },
        );
        self.sigsuspend_calls.fetch_add(1, Ordering::Relaxed);

        let deliverable = pending_sig_bits & !effective_temp;
        if deliverable != 0 {
            let signo = deliverable.trailing_zeros() + 1;
            self.sigsuspend_wakeups.fetch_add(1, Ordering::Relaxed);
            (effective_temp, Some(signo))
        } else {
            (effective_temp, None)
        }
    }

    /// Returns the most recent `SigsuspendInspectionRecord` recorded for `pid`, if any.
    #[inline]
    pub fn last_sigsuspend_record(&self, pid: u32) -> Option<SigsuspendInspectionRecord> {
        if self.sigsuspend_records.active_count() == 0 {
            return None;
        }
        self.sigsuspend_records.read().get(&pid).copied()
    }

    /// Reclaims per-PID `sigsuspend` inspection metadata upon process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if self.sigsuspend_records.active_count() == 0 {
            return;
        }
        if !self.sigsuspend_records.read().contains_key(&pid) {
            return;
        }
        self.sigsuspend_records.write().remove(&pid);
    }

    #[inline]
    pub fn settimeofday_calls_count(&self) -> u64 {
        self.settimeofday_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn adjtime_calls_count(&self) -> u64 {
        self.adjtime_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn sigsuspend_calls_count(&self) -> u64 {
        self.sigsuspend_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn sigsuspend_wakeups_count(&self) -> u64 {
        self.sigsuspend_wakeups.load(Ordering::Relaxed)
    }
}
