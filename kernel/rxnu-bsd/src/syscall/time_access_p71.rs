#![forbid(unsafe_code)]

//! Phase LXXI (`M351`, `v70.0.0` GA — Historic 70th Major Septuagesimal Release):
//! Darwin 25 BSD File-Time, Clock, Host-UUID & Access Boundary Hardening
//! (`#116 gettimeofday`, `#122 settimeofday`, `#138 utimes`, `#139 futimes`,
//! `#140 adjtime`, `#142 gethostuuid`).
//!
//! Enforces strict `EFAULT` pointer bounds, `EINVAL` timeval/timespec ranges,
//! `EPERM` privilege checks, `EBADF` descriptor checks, and delegates valid
//! updates to the existing `rxnu-bsd` clock/VFS subsystems.

use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::time::{monotonic_ns, wall_clock_unix_us};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::resolve_cwd_path;

/// Exclusive canonical x86_64 user-space virtual address upper bound.
pub const P71_USER_VA_LIMIT: u64 = 0x0000_8000_0000_0000;

/// Darwin `struct timeval` wire size (64-bit: `tv_sec: i64`, `tv_usec: i32`, pad).
pub const DARWIN_TIMEVAL_SIZE: usize = 16;

/// Darwin `struct timeval[2]` wire size for `utimes(2)` / `futimes(2)`.
pub const DARWIN_UTIMES_PAIR_SIZE: usize = 32;

/// Darwin `struct timezone` wire size (`tz_minuteswest: i32`, `tz_dsttime: i32`).
pub const DARWIN_TIMEZONE_SIZE: usize = 8;

/// Darwin `struct timespec` wire size (`tv_sec: i64`, `tv_nsec: i64`).
pub const DARWIN_TIMESPEC_SIZE: usize = 16;

/// Darwin `uuid_t` size for `gethostuuid(2)`.
pub const DARWIN_HOST_UUID_SIZE: usize = 16;

/// Strict upper bound (exclusive) for `tv_usec`.
pub const USEC_PER_SEC: i32 = 1_000_000;

/// Strict upper bound (exclusive) for `tv_nsec`.
pub const NSEC_PER_SEC: i64 = 1_000_000_000;

/// Deterministic non-zero RFC-4122 v4 host UUID matching `shm_sem_policy_p64.rs`
/// (`RXNU` magic prefix, version nibble `4` at byte 6, variant `0b10` at byte 8).
pub const DARWIN_HOST_UUID_V4: [u8; DARWIN_HOST_UUID_SIZE] = [
    0x52, 0x58, 0x4E, 0x55, 0x15, 0x02, 0x40, 0x00,
    0x80, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
];

/// Validates a non-null canonical user-space pointer and byte span.
#[inline]
pub fn validate_user_ptr(ptr: u64, len: usize) -> BsdResult<()> {
    if ptr == 0 || ptr >= P71_USER_VA_LIMIT { return Err(Errno::Efault); }
    if len > 0 {
        let end = ptr.checked_add(len as u64).ok_or(Errno::Efault)?;
        if end > P71_USER_VA_LIMIT { return Err(Errno::Efault); }
    }
    Ok(())
}

/// Validates an optional canonical user-space pointer (`0` is allowed as NULL).
#[inline]
pub fn validate_opt_user_ptr(ptr: u64, len: usize) -> BsdResult<()> {
    if ptr == 0 { Ok(()) } else { validate_user_ptr(ptr, len) }
}

/// Decodes and validates a non-negative 64-bit Darwin `struct timeval` (16 bytes).
#[inline]
pub fn decode_valid_timeval(raw: &[u8]) -> BsdResult<(i64, i32)> {
    if raw.len() < DARWIN_TIMEVAL_SIZE { return Err(Errno::Einval); }
    let tv_sec = i64::from_le_bytes(raw[0..8].try_into().unwrap());
    let tv_usec = i32::from_le_bytes(raw[8..12].try_into().unwrap());
    if tv_sec < 0 || !(0..USEC_PER_SEC).contains(&tv_usec) { return Err(Errno::Einval); }
    Ok((tv_sec, tv_usec))
}

/// Decodes and validates a non-negative 64-bit Darwin `struct timespec` (16 bytes).
#[inline]
pub fn decode_valid_timespec(raw: &[u8]) -> BsdResult<(i64, i64)> {
    if raw.len() < DARWIN_TIMESPEC_SIZE { return Err(Errno::Einval); }
    let tv_sec = i64::from_le_bytes(raw[0..8].try_into().unwrap());
    let tv_nsec = i64::from_le_bytes(raw[8..16].try_into().unwrap());
    if tv_sec < 0 || !(0..NSEC_PER_SEC).contains(&tv_nsec) { return Err(Errno::Einval); }
    Ok((tv_sec, tv_nsec))
}

/// Reads and validates an optional `struct timeval[2]` (`atime`, `mtime`) pair.
/// Returns `(mtime_sec, mtime_nsec)` defaulting to `proc.vfs.current_vfs_mtime_ns()`.
fn read_utimes_mtime_ns(proc: &BsdProcess, times_va: u64) -> BsdResult<(i64, i64)> {
    validate_opt_user_ptr(times_va, DARWIN_UTIMES_PAIR_SIZE)?;
    if times_va == 0 {
        return Ok(proc.vfs.current_vfs_mtime_ns());
    }
    let mut raw = [0u8; DARWIN_UTIMES_PAIR_SIZE];
    proc.task
        .vm
        .lock()
        .read_user_into(times_va, &mut raw)
        .map_err(Errno::from_kern_return)?;
    let _atime = decode_valid_timeval(&raw[0..16])?;
    let (mtime_sec, mtime_usec) = decode_valid_timeval(&raw[16..32])?;
    Ok((mtime_sec, (mtime_usec as i64) * 1_000))
}

/// Handles Darwin `#116 SYS_GETTIMEOFDAY(tp, tzp, mach_absolute_time_ptr)`.
pub fn handle_sys_gettimeofday_p71(
    proc: &BsdProcess,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    let tv_va = frame.arg0_rdi;
    let tz_va = frame.arg1_rsi;
    let mach_time_va = frame.arg2_rdx;

    validate_opt_user_ptr(tv_va, DARWIN_TIMEVAL_SIZE)?;
    validate_opt_user_ptr(tz_va, DARWIN_TIMEZONE_SIZE)?;
    validate_opt_user_ptr(mach_time_va, 8)?;

    let (sec, usec) = wall_clock_unix_us();
    let mach_abs = monotonic_ns().max(1);

    if tv_va != 0 {
        let mut out = [0u8; DARWIN_TIMEVAL_SIZE];
        out[0..8].copy_from_slice(&sec.to_le_bytes());
        out[8..12].copy_from_slice(&usec.to_le_bytes());
        proc.task
            .vm
            .lock()
            .write_user_bytes(tv_va, &out)
            .map_err(Errno::from_kern_return)?;
    }
    if tz_va != 0 {
        proc.task
            .vm
            .lock()
            .write_user_bytes(tz_va, &[0u8; DARWIN_TIMEZONE_SIZE])
            .map_err(Errno::from_kern_return)?;
    }
    if mach_time_va != 0 {
        proc.task
            .vm
            .lock()
            .write_user_bytes(mach_time_va, &mach_abs.to_le_bytes())
            .map_err(Errno::from_kern_return)?;
    }
    Ok(0)
}

/// Handles Darwin `#122 SYS_SETTIMEOFDAY(tp, tzp)` with `EPERM`, `EFAULT`, and `EINVAL` guards.
pub fn handle_sys_settimeofday_p71(
    proc: &BsdProcess,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    if proc.euid.load(Ordering::Acquire) != 0 {
        return Err(Errno::Eperm);
    }
    let tv_va = frame.arg0_rdi;
    let tz_va = frame.arg1_rsi;
    validate_opt_user_ptr(tv_va, DARWIN_TIMEVAL_SIZE)?;
    validate_opt_user_ptr(tz_va, DARWIN_TIMEZONE_SIZE)?;
    if tv_va != 0 {
        let raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(tv_va, DARWIN_TIMEVAL_SIZE)
            .map_err(Errno::from_kern_return)?;
        let _ = decode_valid_timeval(&raw)?;
    }
    proc.vfs
        .phase23
        .adjtime_sigsuspend
        .handle_sys_settimeofday(proc, frame)
}

/// Handles Darwin `#138 SYS_UTIMES(path, times)` with strict pointer and `timeval` checks.
pub fn handle_sys_utimes_p71(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    validate_user_ptr(frame.arg0_rdi, 1)?;
    let raw_path = proc
        .task
        .vm
        .lock()
        .read_user_cstring(frame.arg0_rdi, 1024)
        .map_err(Errno::from_kern_return)?;
    let cwd = proc.cwd.lock().clone();
    let norm = resolve_cwd_path(&cwd, &raw_path)?;
    let (mtime_sec, mtime_nsec) = read_utimes_mtime_ns(proc, frame.arg1_rsi)?;
    proc.vfs
        .set_path_mtime_ns(&norm, mtime_sec, mtime_nsec, true)?;
    Ok(0)
}

/// Handles Darwin `#139 SYS_FUTIMES(fd, times)` with `EBADF` and `timeval` range checks.
pub fn handle_sys_futimes_p71(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let fd = frame.arg0_rdi as i32;
    if fd < 0 {
        return Err(Errno::Ebadf);
    }
    let _ = proc.fds.lock().get_fd_flags(fd)?;
    let path = proc.fds.lock().get_fd_path(fd)?;
    let (mtime_sec, mtime_nsec) = read_utimes_mtime_ns(proc, frame.arg1_rsi)?;
    proc.vfs
        .set_path_mtime_ns(&path, mtime_sec, mtime_nsec, false)?;
    Ok(0)
}

/// Handles Darwin `#140 SYS_ADJTIME(delta, olddelta)` with `EPERM`, `EFAULT`, and `EINVAL` checks.
pub fn handle_sys_adjtime_p71(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let delta_va = frame.arg0_rdi;
    let olddelta_va = frame.arg1_rsi;
    validate_opt_user_ptr(delta_va, DARWIN_TIMEVAL_SIZE)?;
    validate_opt_user_ptr(olddelta_va, DARWIN_TIMEVAL_SIZE)?;
    if delta_va != 0 {
        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        let raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(delta_va, DARWIN_TIMEVAL_SIZE)
            .map_err(Errno::from_kern_return)?;
        let _ = decode_valid_timeval(&raw)?;
    }
    proc.vfs
        .phase23
        .adjtime_sigsuspend
        .handle_sys_adjtime(proc, frame)
}

/// Handles Darwin `#142 SYS_GETHOSTUUID(uuid_buf, timeoutp)` returning a deterministic RFC-4122 v4 UUID.
pub fn handle_sys_gethostuuid_p71(
    proc: &BsdProcess,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    let uuid_va = frame.arg0_rdi;
    let timeout_va = frame.arg1_rsi;
    validate_user_ptr(uuid_va, DARWIN_HOST_UUID_SIZE)?;
    validate_opt_user_ptr(timeout_va, DARWIN_TIMESPEC_SIZE)?;
    if timeout_va != 0 {
        let raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(timeout_va, DARWIN_TIMESPEC_SIZE)
            .map_err(Errno::from_kern_return)?;
        let _ = decode_valid_timespec(&raw)?;
    }
    proc.task
        .vm
        .lock()
        .write_user_bytes(uuid_va, &DARWIN_HOST_UUID_V4)
        .map_err(Errno::from_kern_return)?;
    Ok(0)
}
