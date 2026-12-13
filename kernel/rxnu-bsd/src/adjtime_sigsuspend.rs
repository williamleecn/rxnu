#![forbid(unsafe_code)]

//! Stage M111 (`v21.1.0`) — BSD `#122 settimeofday`, `#140 adjtime` Monotonic Clock Slew Engine,
//! `#111 sigsuspend` / `#410 sigsuspend_nocancel` Atomic Signal Mask Suspension, and
//! `sysctl kern.adjtime_sigsuspend_summary` (`[1, 192]`) Subsystem.

pub use crate::adjtime_sigsuspend_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqSpinLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::signal::sig_bit;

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
pub struct AdjtimeSigsuspendSubsystem {
    clock: IrqSpinLock<ClockSlewState>,
    sigsuspend_records: IrqSpinLock<BTreeMap<u32, SigsuspendInspectionRecord>>,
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
            clock: IrqSpinLock::new(ClockSlewState::new()),
            sigsuspend_records: IrqSpinLock::new(BTreeMap::new()),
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
            let mut state = self.clock.lock();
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
            let mut state = self.clock.lock();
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
        let mut state = self.clock.lock();
        state.advance_slew(mono_now_us);
        state.pending_slew_us
    }

    /// Returns the cumulative wall-clock offset in microseconds (`settimeofday` jump + completed `adjtime` slew).
    #[inline]
    pub fn wall_offset_us(&self) -> i64 {
        self.clock.lock().wall_offset_us
    }

    /// Returns a snapshot of the kernel `struct timezone` configured via `#122 settimeofday`.
    #[inline]
    pub fn timezone_snapshot(&self) -> User64TimezoneWire {
        self.clock.lock().timezone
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
        self.sigsuspend_records.lock().insert(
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
        self.sigsuspend_records.lock().get(&pid).copied()
    }

    /// Reclaims per-PID `sigsuspend` inspection metadata upon process exit.
    pub fn on_process_exit(&self, pid: u32) {
        self.sigsuspend_records.lock().remove(&pid);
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

    /// Handles Darwin BSD syscall `#122 settimeofday(struct timeval *tp, struct timezone *tzp)`.
    pub fn handle_sys_settimeofday(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Acquire);
        if caller_euid != SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }

        let tv_va = frame.arg0_rdi;
        let tz_va = frame.arg1_rsi;

        let tv_opt = if tv_va != 0 {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(tv_va, USER64_TIMEVAL_WIRE_LEN)
                .map_err(Errno::from_kern_return)?;
            Some(User64TimevalWire::decode(&raw).ok_or(Errno::Einval)?)
        } else {
            None
        };

        let tz_opt = if tz_va != 0 {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(tz_va, USER64_TIMEZONE_WIRE_LEN)
                .map_err(Errno::from_kern_return)?;
            Some(User64TimezoneWire::decode(&raw).ok_or(Errno::Einval)?)
        } else {
            None
        };

        let _ = self.settimeofday_raw(caller_euid, tv_opt, tz_opt, Self::current_hal_wall_us())?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#140 adjtime(const struct timeval *delta, struct timeval *olddelta)`.
    pub fn handle_sys_adjtime(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let delta_va = frame.arg0_rdi;
        let olddelta_va = frame.arg1_rsi;
        let caller_euid = proc.euid.load(Ordering::Acquire);

        let new_delta_opt = if delta_va != 0 {
            if caller_euid != SUPERUSER_EUID {
                return Err(Errno::Eperm);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(delta_va, USER64_TIMEVAL_WIRE_LEN)
                .map_err(Errno::from_kern_return)?;
            let wire = User64TimevalWire::decode(&raw).ok_or(Errno::Einval)?;
            Some(wire.to_signed_delta_usec().ok_or(Errno::Einval)?)
        } else {
            None
        };

        let old_us = self.adjtime_raw(caller_euid, new_delta_opt, Self::current_mono_us())?;

        if olddelta_va != 0 {
            let out_wire = User64TimevalWire::from_signed_delta_usec(old_us);
            proc.task
                .vm
                .lock()
                .write_user_bytes(olddelta_va, &out_wire.encode())
                .map_err(Errno::from_kern_return)?;
        }

        Ok(0)
    }

    /// Handles Darwin BSD syscalls `#111 sigsuspend(sigset_t mask)` and
    /// `#410 sigsuspend_nocancel(sigset_t mask)`, atomically evaluating pending signal wakeup,
    /// restoring the caller's original signal mask, and returning `Err(Errno::Eintr)`.
    pub fn handle_sys_sigsuspend(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let mask_val = frame.arg0_rdi as u32;
        let mut sigs = proc.signals.lock();
        let saved_mask = sigs.blocked_mask;
        let pending_bits = sigs.pending_mask;

        let (effective_temp, woke_sig) =
            self.evaluate_sigsuspend_raw(proc.pid, saved_mask, mask_val, pending_bits);
        sigs.set_blocked_mask(effective_temp);
        if let Some(signo) = woke_sig {
            sigs.pending_mask &= !sig_bit(signo);
        }
        sigs.set_blocked_mask(saved_mask);
        drop(sigs);

        Err(Errno::Eintr)
    }

    /// Handles Darwin BSD syscall `#410 sigsuspend_nocancel(sigset_t mask)`.
    #[inline]
    pub fn handle_sys_sigsuspend_nocancel(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        self.handle_sys_sigsuspend(proc, frame)
    }

    /// Formats `sysctl kern.adjtime_sigsuspend_summary` (`[1, 192]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        let (pending_slew, wall_offset) = {
            let mut state = self.clock.lock();
            state.advance_slew(Self::current_mono_us());
            (state.pending_slew_us, state.wall_offset_us)
        };
        format!(
            "settime_calls={} adjtime_calls={} pending_slew_us={} wall_offset_us={} sigsuspend_calls={} sigsuspend_wakeups={}",
            self.settimeofday_calls_count(),
            self.adjtime_calls_count(),
            pending_slew,
            wall_offset,
            self.sigsuspend_calls_count(),
            self.sigsuspend_wakeups_count(),
        )
    }

    /// Alias for `format_summary` returning `sysctl kern.adjtime_sigsuspend_summary` (`[1, 192]`).
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
