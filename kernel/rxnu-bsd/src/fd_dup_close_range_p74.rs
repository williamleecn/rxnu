#![forbid(unsafe_code)]

//! Phase LXXIV (`M366`, `v73.0.0` GA) — Darwin 25 XNU File-Descriptor
//! Duplication (`F_DUP2FD`, `F_DUP2FD_CLOEXEC`) & Descriptor-Table Hardening.
//!
//! Mirrors XNU `bsd/kern/kern_descrip.c` semantics using `rxnu-bsd`'s existing
//! `FdTable` (`dup_from`, `dup2`, `get_cloexec_flags`, `set_cloexec_flags`) and
//! `RlimitLedger::effective_nofile_limit`.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::consts::FD_CLOEXEC;

/// Darwin `fcntl(2)` command: duplicate `fd` onto `arg`, clearing `FD_CLOEXEC`.
pub const F_DUP2FD: i32 = 135;

/// Darwin `fcntl(2)` command: duplicate `fd` onto `arg`, setting `FD_CLOEXEC`.
pub const F_DUP2FD_CLOEXEC: i32 = 136;

/// Darwin `SYS_GETDTABLESIZE` syscall number (`#89`).
pub const SYS_GETDTABLESIZE_P74: u32 = 89;

/// Kernel `kern.maxfilesperproc` hard ceiling matching `RlimitLedger`.
pub const DARWIN_MAXFILESPERPROC_P74: usize = 1024;

/// Maximum positive Darwin `i32` return value for `getdtablesize(2)`.
pub const DARWIN_DTABLESIZE_MAX_I32: i32 = i32::MAX;

/// Minimum positive Darwin `i32` return value for `getdtablesize(2)`.
pub const DARWIN_DTABLESIZE_MIN_I32: i32 = 1;

/// Lock-free counter of `dup` / `dup2` invocations routed through Phase LXXIV.
pub static P74_DUP_CALLS: AtomicU64 = AtomicU64::new(0);

/// Lock-free counter of `fcntl(F_DUP2FD)` invocations.
pub static P74_DUP2FD_CALLS: AtomicU64 = AtomicU64::new(0);

/// Lock-free counter of `fcntl(F_DUP2FD_CLOEXEC)` invocations.
pub static P74_DUP2FD_CLOEXEC_CALLS: AtomicU64 = AtomicU64::new(0);

/// Lock-free counter of `getdtablesize(2)` invocations.
pub static P74_GETDTABLESIZE_CALLS: AtomicU64 = AtomicU64::new(0);

/// Snapshot of Phase LXXIV descriptor-table telemetry counters:
/// `(dup_calls, dup2fd_calls, dup2fd_cloexec_calls, getdtablesize_calls)`.
#[inline]
pub fn p74_fd_dup_metrics() -> (u64, u64, u64, u64) {
    (
        P74_DUP_CALLS.load(Ordering::Relaxed),
        P74_DUP2FD_CALLS.load(Ordering::Relaxed),
        P74_DUP2FD_CLOEXEC_CALLS.load(Ordering::Relaxed),
        P74_GETDTABLESIZE_CALLS.load(Ordering::Relaxed),
    )
}

/// Validates a descriptor index against `[0, limit)`, returning `Errno::Ebadf`
/// when negative or at/above the live `RLIMIT_NOFILE` / `maxfilesperproc` bound.
#[inline]
pub fn validate_fd_range_p74(fd: i32, limit: usize) -> BsdResult<()> {
    if fd < 0 || (fd as usize) >= limit {
        return Err(Errno::Ebadf);
    }
    Ok(())
}

/// Computes `min(RLIMIT_NOFILE.rlim_cur, maxfilesperproc)` clamped to a
/// positive Darwin `i32` in `[1, i32::MAX]`.
#[inline]
pub fn clamp_dtablesize_p74(effective_nofile: usize, maxfilesperproc: usize) -> i32 {
    let capped = effective_nofile.min(maxfilesperproc);
    let as_i32 = if capped > DARWIN_DTABLESIZE_MAX_I32 as usize {
        DARWIN_DTABLESIZE_MAX_I32
    } else {
        capped as i32
    };
    as_i32.max(DARWIN_DTABLESIZE_MIN_I32)
}

/// Core Darwin 25 XNU `dup2` / `F_DUP2FD` / `F_DUP2FD_CLOEXEC` bridge.
///
/// Semantics matching XNU `bsd/kern/kern_descrip.c`:
/// - Negative or out-of-range `old_fd` / `new_fd` returns `Errno::Ebadf`.
/// - When `old_fd == new_fd`: verifies `old_fd` is open (`Errno::Ebadf` if not);
///   leaves `FD_CLOEXEC` unchanged when `cloexec` is `false` (POSIX/XNU `dup2`),
///   or sets `FD_CLOEXEC` when `cloexec` is `true` (`F_DUP2FD_CLOEXEC`).
/// - When `old_fd != new_fd`: duplicates `old_fd` onto `new_fd` via
///   `FdTable::dup2` (which clears `FD_CLOEXEC`), and sets `FD_CLOEXEC` if
///   `cloexec` is `true`.
pub fn bsd_dup2_cloexec_bridge(
    proc: &BsdProcess,
    old_fd: i32,
    new_fd: i32,
    cloexec: bool,
) -> BsdResult<i32> {
    if cloexec {
        P74_DUP2FD_CLOEXEC_CALLS.fetch_add(1, Ordering::Relaxed);
    } else {
        P74_DUP2FD_CALLS.fetch_add(1, Ordering::Relaxed);
    }

    let limit = proc
        .vfs
        .rlimit_ledger
        .effective_nofile_limit(proc.pid)
        .min(DARWIN_MAXFILESPERPROC_P74);
    validate_fd_range_p74(old_fd, limit)?;
    validate_fd_range_p74(new_fd, limit)?;

    let mut fds = proc.fds.lock();
    if old_fd == new_fd {
        let cur_flags = fds.get_cloexec_flags(old_fd)?;
        if fds.is_fd_dup_guarded(old_fd) {
            return Err(Errno::Eperm);
        }
        if cloexec && (cur_flags & FD_CLOEXEC) == 0 {
            fds.set_cloexec_flags(new_fd, cur_flags | FD_CLOEXEC)?;
        }
        return Ok(new_fd);
    }

    let installed = fds.dup2(old_fd, new_fd)?;
    if cloexec {
        fds.set_cloexec_flags(installed, FD_CLOEXEC)?;
    } else {
        fds.set_cloexec_flags(installed, 0)?;
    }
    Ok(installed)
}

/// Phase LXXIV `SYS_DUP` wrapper with lock-free telemetry tracking.
#[inline]
pub fn bsd_dup_p74(proc: &BsdProcess, old_fd: i32) -> BsdResult<i64> {
    P74_DUP_CALLS.fetch_add(1, Ordering::Relaxed);
    let limit = proc
        .vfs
        .rlimit_ledger
        .effective_nofile_limit(proc.pid)
        .min(DARWIN_MAXFILESPERPROC_P74);
    validate_fd_range_p74(old_fd, limit)?;
    Ok(proc.fds.lock().dup_from(old_fd, 0)? as i64)
}

/// Handles Darwin `fcntl(fd, cmd, arg)` for `F_DUP2FD` (`135`) and
/// `F_DUP2FD_CLOEXEC` (`136`). Returns `Err(Errno::Einval)` for other commands.
#[inline]
pub fn bsd_fcntl_dup2fd_p74(
    proc: &BsdProcess,
    fd: i32,
    cmd: i32,
    arg: u64,
) -> BsdResult<i64> {
    let target_fd = arg as i32;
    match cmd {
        F_DUP2FD => Ok(bsd_dup2_cloexec_bridge(proc, fd, target_fd, false)? as i64),
        F_DUP2FD_CLOEXEC => Ok(bsd_dup2_cloexec_bridge(proc, fd, target_fd, true)? as i64),
        _ => Err(Errno::Einval),
    }
}

/// Handles Darwin `#89 SYS_GETDTABLESIZE`: returns live
/// `min(RLIMIT_NOFILE.rlim_cur, maxfilesperproc)` clamped to positive `i32`.
#[inline]
pub fn bsd_getdtablesize_p74(proc: &BsdProcess) -> BsdResult<i64> {
    P74_GETDTABLESIZE_CALLS.fetch_add(1, Ordering::Relaxed);
    let effective = proc.vfs.rlimit_ledger.effective_nofile_limit(proc.pid);
    Ok(clamp_dtablesize_p74(effective, DARWIN_MAXFILESPERPROC_P74) as i64)
}
