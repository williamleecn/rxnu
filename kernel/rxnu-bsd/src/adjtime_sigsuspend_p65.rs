#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `adjtime_sigsuspend.rs`.

use super::*;
use alloc::format;
use alloc::string::String;
use rxnu_hal::arch::SyscallFrame;
use crate::proc::BsdProcess;
use crate::signal::sig_bit;

impl AdjtimeSigsuspendSubsystem {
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
            let next_mask = sigs.pending_mask & !sig_bit(signo);
            sigs.set_pending_mask_tracked(next_mask);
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
            let r = self.clock.read();
            if r.pending_slew_us == 0 {
                (0, r.wall_offset_us)
            } else {
                drop(r);
                let mut state = self.clock.write();
                state.advance_slew(Self::current_mono_us());
                (state.pending_slew_us, state.wall_offset_us)
            }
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
