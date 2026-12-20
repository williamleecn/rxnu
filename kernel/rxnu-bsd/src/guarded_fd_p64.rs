#![forbid(unsafe_code)]

//! `GUARD_WRITE` write checks, `change_fdguard_np` transition engine, fork inheritance,
//! violation ring inspection, and `sysctl` telemetry counters for `GuardedFdSubsystem`.

use super::*;
use alloc::format;
use alloc::string::String;

impl GuardedFdSubsystem {
    /// Checks unguarded `write`, `pwrite`, `writev`, and `pwritev` against `GUARD_WRITE`.
    #[inline]
    pub fn check_unguarded_write(&self, pid: u32, fd: i32, entry: &FdEntry) -> BsdResult<()> {
        if (entry.guard_flags & GUARD_WRITE) != 0 {
            self.record_violation(pid, fd, KGUARD_EXC_WRITE, entry.guard_id, 0);
            return Err(Errno::Eperm);
        }
        Ok(())
    }

    /// Checks `#485 guarded_write_np`, `#486 guarded_pwrite_np`, and `#487 guarded_writev_np`:
    /// - Unguarded descriptor (`entry.guard_id == 0`) -> `Err(Errno::Einval)`.
    /// - `entry.guard_id != supplied_guard` -> records `KGUARD_EXC_MISMATCH`, returns `Err(Errno::Eperm)`.
    /// - Matching guard -> increments `guarded_writes` and returns `Ok(())`.
    #[inline]
    pub fn check_guarded_write(
        &self,
        pid: u32,
        fd: i32,
        entry: &FdEntry,
        supplied_guard: u64,
    ) -> BsdResult<()> {
        if entry.guard_id == 0 {
            return Err(Errno::Einval);
        }
        if entry.guard_id != supplied_guard {
            self.record_violation(pid, fd, KGUARD_EXC_MISMATCH, entry.guard_id, supplied_guard);
            return Err(Errno::Eperm);
        }
        self.guarded_writes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Executes `#444 change_fdguard_np` guard creation, rotation, or removal (`new_guard == 0 && new_flags == 0`)
    /// and optional atomic `FD_CLOEXEC` update via `fdflags_inout`.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_change_fdguard(
        &self,
        pid: u32,
        fd: i32,
        entry: &mut FdEntry,
        cur_guard: u64,
        cur_flags: u32,
        new_guard: u64,
        new_flags: u32,
        fdflags_inout: Option<&mut i32>,
    ) -> BsdResult<()> {
        if (cur_flags & !GUARD_ALL_VALID_MASK) != 0 || (new_flags & !GUARD_ALL_VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if (cur_guard == 0 && cur_flags != 0) || (new_guard == 0 && new_flags != 0) {
            return Err(Errno::Einval);
        }
        if entry.guard_id != cur_guard {
            self.record_violation(pid, fd, KGUARD_EXC_MISMATCH, entry.guard_id, cur_guard);
            return Err(Errno::Eperm);
        }
        if entry.guard_flags != cur_flags {
            self.record_violation(pid, fd, KGUARD_EXC_MISMATCH, entry.guard_flags as u64, cur_flags as u64);
            return Err(Errno::Eperm);
        }

        let _ = (pid, fd);
        let prev_fd_flags = entry.fd_flags;
        if new_guard != 0 {
            // Per XNU `kern_guarded.c::change_fdguard_np`: guarding an FD forces `FD_CLOEXEC` ON
            // unconditionally and copies out `prev_fd_flags` into `*fdflagsp` regardless of input!
            if let Some(inout) = fdflags_inout {
                *inout = prev_fd_flags as i32;
            }
            entry.fd_flags |= FD_CLOEXEC;
        } else if let Some(inout) = fdflags_inout {
            // Removing the guard restores `FD_CLOEXEC` from caller-supplied `*fdflagsp`
            // and returns `prev_fd_flags` in `*fdflagsp`.
            let requested = (*inout as u32) & FD_CLOEXEC;
            entry.fd_flags = requested;
            *inout = prev_fd_flags as i32;
        } else {
            entry.fd_flags &= !FD_CLOEXEC;
        }

        entry.guard_id = new_guard;
        entry.guard_flags = new_flags;
        self.guard_changes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Immutable close-on-fork predicate: `GUARD_CLOSE` descriptors are omitted from `fork()` children.
    #[inline]
    pub const fn should_inherit_on_fork(entry: &FdEntry) -> bool {
        (entry.guard_flags & GUARD_CLOSE) == 0
    }

    /// Returns chronologically ordered (`oldest..=newest`) recorded `EXC_GUARD` events from the ring.
    pub fn recent_violations(&self) -> Vec<GuardViolationEvent> {
        self.ring.lock().snapshot()
    }

    /// Returns the most recently recorded `GuardViolationEvent`, if any.
    pub fn last_violation(&self) -> Option<GuardViolationEvent> {
        self.ring.lock().last()
    }

    /// Returns the number of events currently retained in the 32-entry ring buffer (`0..=32`).
    pub fn violation_ring_len(&self) -> usize {
        self.ring.lock().len()
    }

    #[inline]
    pub fn guarded_opens(&self) -> u64 {
        self.guarded_opens.load(Ordering::Acquire)
    }

    #[inline]
    pub fn guarded_closes(&self) -> u64 {
        self.guarded_closes.load(Ordering::Acquire)
    }

    #[inline]
    pub fn guarded_writes(&self) -> u64 {
        self.guarded_writes.load(Ordering::Acquire)
    }

    #[inline]
    pub fn guard_changes(&self) -> u64 {
        self.guard_changes.load(Ordering::Acquire)
    }

    #[inline]
    pub fn total_violations(&self) -> u64 {
        self.total_violations.load(Ordering::Acquire)
    }

    #[inline]
    pub fn exc_nocloexec_count(&self) -> u64 {
        self.exc_nocloexec.load(Ordering::Acquire)
    }

    #[inline]
    pub fn last_exc_code(&self) -> u64 {
        self.last_exc_code.load(Ordering::Acquire)
    }

    /// Formats `sysctl kern.guarded_fd_summary` (`[1, 156]`).
    pub fn telemetry_summary(&self) -> String {
        format!(
            "opens={} closes={} writes={} changes={} violations={} exc_close={} exc_dup={} exc_write={} exc_fileport={} exc_ipc={} exc_mismatch={} last_exc_code=0x{:x}",
            self.guarded_opens.load(Ordering::Acquire),
            self.guarded_closes.load(Ordering::Acquire),
            self.guarded_writes.load(Ordering::Acquire),
            self.guard_changes.load(Ordering::Acquire),
            self.total_violations.load(Ordering::Acquire),
            self.exc_close.load(Ordering::Acquire),
            self.exc_dup.load(Ordering::Acquire),
            self.exc_write.load(Ordering::Acquire),
            self.exc_fileport.load(Ordering::Acquire),
            self.exc_socket_ipc.load(Ordering::Acquire),
            self.exc_mismatch.load(Ordering::Acquire),
            self.last_exc_code.load(Ordering::Acquire),
        )
    }
}
