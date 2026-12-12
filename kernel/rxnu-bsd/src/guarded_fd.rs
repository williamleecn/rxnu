//! Stage M75 (`v14.0.0` GA) — Darwin `guarded_fd` Fine-Grained Descriptor Protection
//! (`xnu/bsd/sys/guarded.h`, `xnu/bsd/kern/kern_guarded.c`, `#441..#444`, `#484..#487`)
//! & Non-Fatal `EPERM` + `EXC_GUARD` (`GUARD_TYPE_FD = 0x2`) Violation Trap Engine.
//!
//! Per `xnu/bsd/sys/guarded.h` (`"Violating a guard results in an error (EPERM), and potentially
//! an exception"`), guard violations atomically update per-flavor telemetry counters, record a
//! `GuardViolationEvent` with 64-bit `EXC_GUARD` `code[0]` (`encode_exc_guard_fd_code`) and
//! `subcode` (`expected_guard`) in a 32-slot `IrqSpinLock` ring buffer, and return `Err(Errno::Eperm)`
//! without crashing PID 1 `/sbin/launchd` or system daemons.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqSpinLock;

use crate::errno::{BsdResult, Errno};
use crate::guarded_fd_consts::*;
use crate::vfs::{FdEntry, FD_CLOEXEC};

/// Single recorded Darwin `EXC_GUARD` (`GUARD_TYPE_FD = 0x2`) descriptor guard violation event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardViolationEvent {
    pub pid: u32,
    pub fd: i32,
    pub flavor: u32,
    pub expected_guard: u64,
    pub supplied_guard: u64,
    pub exc_code: u64,
}

impl GuardViolationEvent {
    const EMPTY: Self = Self {
        pid: 0,
        fd: -1,
        flavor: 0,
        expected_guard: 0,
        supplied_guard: 0,
        exc_code: 0,
    };

    /// Returns the XNU `EXC_GUARD` `subcode` (`code[1] = expected_guard`).
    #[inline]
    pub const fn exc_subcode(&self) -> u64 {
        encode_exc_guard_fd_subcode(self.expected_guard)
    }
}

struct GuardViolationRing {
    entries: [GuardViolationEvent; GUARD_EXC_RING_CAP],
    next_idx: usize,
    count: usize,
}

impl GuardViolationRing {
    const fn new() -> Self {
        Self {
            entries: [GuardViolationEvent::EMPTY; GUARD_EXC_RING_CAP],
            next_idx: 0,
            count: 0,
        }
    }

    #[inline]
    fn push(&mut self, ev: GuardViolationEvent) {
        self.entries[self.next_idx] = ev;
        self.next_idx = (self.next_idx + 1) % GUARD_EXC_RING_CAP;
        if self.count < GUARD_EXC_RING_CAP {
            self.count += 1;
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.count
    }

    #[inline]
    fn last(&self) -> Option<GuardViolationEvent> {
        if self.count == 0 {
            return None;
        }
        let idx = if self.next_idx == 0 {
            GUARD_EXC_RING_CAP - 1
        } else {
            self.next_idx - 1
        };
        Some(self.entries[idx])
    }

    fn snapshot(&self) -> Vec<GuardViolationEvent> {
        let mut out = Vec::with_capacity(self.count);
        let start = if self.count < GUARD_EXC_RING_CAP {
            0
        } else {
            self.next_idx
        };
        let mut i = 0;
        while i < self.count {
            out.push(self.entries[(start + i) % GUARD_EXC_RING_CAP]);
            i += 1;
        }
        out
    }
}

/// Kernel-wide Darwin `guarded_fd` validation, `EXC_GUARD` (`GUARD_TYPE_FD`) violation ring,
/// and `sysctl kern.guarded_fd_summary` (`[1, 156]`) telemetry subsystem.
pub struct GuardedFdSubsystem {
    ring: IrqSpinLock<GuardViolationRing>,
    guarded_opens: AtomicU64,
    guarded_closes: AtomicU64,
    guarded_writes: AtomicU64,
    guard_changes: AtomicU64,
    total_violations: AtomicU64,
    exc_close: AtomicU64,
    exc_dup: AtomicU64,
    exc_nocloexec: AtomicU64,
    exc_socket_ipc: AtomicU64,
    exc_fileport: AtomicU64,
    exc_mismatch: AtomicU64,
    exc_write: AtomicU64,
    last_exc_code: AtomicU64,
}

impl Default for GuardedFdSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl GuardedFdSubsystem {
    pub const fn new() -> Self {
        Self {
            ring: IrqSpinLock::new(GuardViolationRing::new()),
            guarded_opens: AtomicU64::new(0),
            guarded_closes: AtomicU64::new(0),
            guarded_writes: AtomicU64::new(0),
            guard_changes: AtomicU64::new(0),
            total_violations: AtomicU64::new(0),
            exc_close: AtomicU64::new(0),
            exc_dup: AtomicU64::new(0),
            exc_nocloexec: AtomicU64::new(0),
            exc_socket_ipc: AtomicU64::new(0),
            exc_fileport: AtomicU64::new(0),
            exc_mismatch: AtomicU64::new(0),
            exc_write: AtomicU64::new(0),
            last_exc_code: AtomicU64::new(0),
        }
    }

    /// Atomically increments violation counters and records a `GuardViolationEvent` in the 32-entry ring.
    pub fn record_violation(
        &self,
        pid: u32,
        fd: i32,
        flavor: u32,
        expected_guard: u64,
        supplied_guard: u64,
    ) -> GuardViolationEvent {
        let exc_code = encode_exc_guard_fd_code(fd, flavor);
        self.total_violations.fetch_add(1, Ordering::Relaxed);
        if (flavor & KGUARD_EXC_CLOSE) != 0 {
            self.exc_close.fetch_add(1, Ordering::Relaxed);
        }
        if (flavor & KGUARD_EXC_DUP) != 0 {
            self.exc_dup.fetch_add(1, Ordering::Relaxed);
        }
        if (flavor & KGUARD_EXC_NOCLOEXEC) != 0 {
            self.exc_nocloexec.fetch_add(1, Ordering::Relaxed);
        }
        if (flavor & KGUARD_EXC_SOCKET_IPC) != 0 {
            self.exc_socket_ipc.fetch_add(1, Ordering::Relaxed);
        }
        if (flavor & KGUARD_EXC_FILEPORT) != 0 {
            self.exc_fileport.fetch_add(1, Ordering::Relaxed);
        }
        if (flavor & KGUARD_EXC_MISMATCH) != 0 {
            self.exc_mismatch.fetch_add(1, Ordering::Relaxed);
        }
        if (flavor & KGUARD_EXC_WRITE) != 0 {
            self.exc_write.fetch_add(1, Ordering::Relaxed);
        }
        self.last_exc_code.store(exc_code, Ordering::Release);
        let ev = GuardViolationEvent {
            pid,
            fd,
            flavor,
            expected_guard,
            supplied_guard,
            exc_code,
        };
        self.ring.lock().push(ev);
        ev
    }

    /// Validates `(guard_id, guard_flags)` for a newly created descriptor (`#441 guarded_open_np`,
    /// `#443 guarded_kqueue_np`, `#484 guarded_open_dprotected_np`, or `FdTable::open_guarded`):
    /// - Rejects `(guard_flags & !GUARD_ALL_VALID_MASK) != 0` with `Errno::Einval`.
    /// - Rejects `guard_id == 0` whenever `guard_flags != 0` with `Errno::Einval`.
    /// - Increments `guarded_opens` when creating a guarded descriptor (`guard_id != 0`).
    #[inline]
    pub fn validate_new_guard(&self, guard_id: u64, guard_flags: u32) -> BsdResult<()> {
        if (guard_flags & !GUARD_ALL_VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if guard_id == 0 {
            if guard_flags != 0 {
                return Err(Errno::Einval);
            }
            return Ok(());
        }
        self.guarded_opens.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Checks `#6 close` / `#399 close_nocancel` against `GUARD_CLOSE`.
    #[inline]
    pub fn check_unguarded_close(&self, pid: u32, fd: i32, entry: &FdEntry) -> BsdResult<()> {
        if (entry.guard_flags & GUARD_CLOSE) != 0 {
            self.record_violation(pid, fd, KGUARD_EXC_CLOSE, entry.guard_id, 0);
            return Err(Errno::Eperm);
        }
        Ok(())
    }

    /// Checks `#442 guarded_close_np(fd, &guard)`:
    /// - Unguarded descriptor (`entry.guard_id == 0`) -> `Err(Errno::Einval)`.
    /// - `supplied_guard != entry.guard_id` -> records `KGUARD_EXC_MISMATCH`, returns `Err(Errno::Eperm)`.
    /// - Matching guard -> increments `guarded_closes` and returns `Ok(())`.
    #[inline]
    pub fn check_guarded_close(
        &self,
        pid: u32,
        fd: i32,
        entry: &FdEntry,
        supplied_guard: u64,
    ) -> BsdResult<()> {
        if entry.guard_id == 0 {
            return Err(Errno::Einval);
        }
        if supplied_guard != entry.guard_id {
            self.record_violation(pid, fd, KGUARD_EXC_MISMATCH, entry.guard_id, supplied_guard);
            return Err(Errno::Eperm);
        }
        self.guarded_closes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Checks `dup`, `dup2` source FD, `fcntl(F_DUPFD)`, and `fcntl(F_DUPFD_CLOEXEC)` against `GUARD_DUP`.
    #[inline]
    pub fn check_dup_source(&self, pid: u32, fd: i32, entry: &FdEntry) -> BsdResult<()> {
        if (entry.guard_flags & GUARD_DUP) != 0 {
            self.record_violation(pid, fd, KGUARD_EXC_DUP, entry.guard_id, 0);
            return Err(Errno::Eperm);
        }
        Ok(())
    }

    /// Checks `dup2(old_fd, target_fd)` implicit close of an already-open guarded `target_fd`.
    #[inline]
    pub fn check_dup2_target(
        &self,
        pid: u32,
        target_fd: i32,
        target_entry: &FdEntry,
    ) -> BsdResult<()> {
        if (target_entry.guard_flags & GUARD_CLOSE) != 0 || target_entry.guard_id != 0 {
            self.record_violation(pid, target_fd, KGUARD_EXC_CLOSE, target_entry.guard_id, 0);
            return Err(Errno::Eperm);
        }
        Ok(())
    }

    /// Checks `fcntl(fd, F_SETFD, new_fd_flags)`: forbids clearing `FD_CLOEXEC` while guarded.
    #[inline]
    pub fn check_fcntl_setfd(
        &self,
        pid: u32,
        fd: i32,
        entry: &FdEntry,
        new_fd_flags: u32,
    ) -> BsdResult<()> {
        if entry.guard_id != 0
            && (entry.fd_flags & FD_CLOEXEC) != 0
            && (new_fd_flags & FD_CLOEXEC) == 0
        {
            self.record_violation(pid, fd, KGUARD_EXC_NOCLOEXEC, entry.guard_id, 0);
            return Err(Errno::Eperm);
        }
        Ok(())
    }

    /// Checks `sendmsg` `SCM_RIGHTS` descriptor passing against `GUARD_SOCKET_IPC`.
    #[inline]
    pub fn check_socket_ipc(&self, pid: u32, fd: i32, entry: &FdEntry) -> BsdResult<()> {
        if (entry.guard_flags & GUARD_SOCKET_IPC) != 0 {
            self.record_violation(pid, fd, KGUARD_EXC_SOCKET_IPC, entry.guard_id, 0);
            return Err(Errno::Eperm);
        }
        Ok(())
    }

    /// Checks `#430 fileport_makeport` against `GUARD_FILEPORT`.
    #[inline]
    pub fn check_fileport(&self, pid: u32, fd: i32, entry: &FdEntry) -> BsdResult<()> {
        if (entry.guard_flags & GUARD_FILEPORT) != 0 {
            self.record_violation(pid, fd, KGUARD_EXC_FILEPORT, entry.guard_id, 0);
            return Err(Errno::Eperm);
        }
        Ok(())
    }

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
        if entry.guard_id != 0 && cur_flags != 0 && cur_flags != entry.guard_flags {
            return Err(Errno::Einval);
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
