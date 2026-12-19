#![forbid(unsafe_code)]

//! Phase LXX (`M346`, `v69.0.0` GA — 70th Phase & 350th Milestone Platinum Era):
//! Darwin 25 BSD Scatter-Gather `readv`/`writev`, Positional `pread`/`pwrite`,
//! Signal Mask/Altstack & Working-Directory Hardening.
//!
//! Validates boundary conditions before delegating to the existing `rxnu-bsd`
//! handlers so 100% of prior test expectations remain preserved.

use crate::errno::{BsdResult, Errno};
use crate::macos_cli_go_py_consts::{DarwinStackT, DARWIN_MINSIGSTKSZ, SS_DISABLE};
use crate::proc::BsdProcess;
use alloc::vec::Vec;

/// Darwin `<sys/uio.h>` `IOV_MAX` maximum scatter-gather vector count.
pub const DARWIN_IOV_MAX: i32 = 1024;

/// Size in bytes of 64-bit Darwin `struct iovec` (`iov_base: u64`, `iov_len: u64`).
pub const DARWIN_IOVEC_SIZE: usize = 16;

/// Canonical x86_64 user-space exclusive upper virtual address bound.
pub const P70_USER_VA_LIMIT: u64 = 0x0000_8000_0000_0000;

/// Darwin `sigprocmask(2)` `how` constants (`xnu/bsd/sys/signal.h`).
pub const SIG_BLOCK: i32 = 1;
pub const SIG_UNBLOCK: i32 = 2;
pub const SIG_SETMASK: i32 = 3;

/// POSIX/Darwin `SS_ONSTACK` flag (invalid as input to `sigaltstack(2)`).
pub const DARWIN_SS_ONSTACK: i32 = 0x0001;

/// Re-exported Darwin `<sys/signal.h>` minimum alternate signal stack size (`32 KiB`).
pub const P70_MINSIGSTKSZ: u64 = DARWIN_MINSIGSTKSZ;

/// Re-exported Darwin `<sys/signal.h>` `SS_DISABLE` flag (`0x0004`).
pub const P70_SS_DISABLE: i32 = SS_DISABLE;

/// Validates a non-null canonical user-space pointer and optional byte span.
#[inline]
pub fn validate_user_ptr(ptr: u64, len: usize) -> BsdResult<()> {
    if ptr == 0 || ptr >= P70_USER_VA_LIMIT {
        return Err(Errno::Efault);
    }
    if len > 0 {
        let end = ptr.checked_add(len as u64).ok_or(Errno::Efault)?;
        if end > P70_USER_VA_LIMIT {
            return Err(Errno::Efault);
        }
    }
    Ok(())
}

/// Validates an optional canonical user-space pointer (`0` is allowed as NULL).
#[inline]
pub fn validate_opt_user_ptr(ptr: u64, len: usize) -> BsdResult<()> {
    if ptr == 0 {
        return Ok(());
    }
    validate_user_ptr(ptr, len)
}

/// Validates a Darwin `iovcnt` against `1..=IOV_MAX` (`1024`).
#[inline]
pub fn validate_iovcnt(raw_iovcnt: i32) -> BsdResult<usize> {
    if raw_iovcnt <= 0 || raw_iovcnt > DARWIN_IOV_MAX {
        return Err(Errno::Einval);
    }
    Ok(raw_iovcnt as usize)
}

/// Validates `fd >= 0` and confirms the descriptor is open in `proc.fds`.
#[inline]
pub fn validate_open_fd(proc: &BsdProcess, fd: i32) -> BsdResult<()> {
    if fd < 0 {
        return Err(Errno::Ebadf);
    }
    let _ = proc.fds.lock().get_fd_flags(fd)?;
    Ok(())
}

/// Validates `readv`/`writev` `iovec` descriptors, checking `iovcnt`, user VA bounds,
/// and total byte length `ssize_t`/`usize` overflow before delegating.
pub fn validate_iov_request(
    proc: &BsdProcess,
    iovp: u64,
    raw_iovcnt: i32,
) -> BsdResult<(usize, usize)> {
    let iovcnt = validate_iovcnt(raw_iovcnt)?;
    let table_bytes = iovcnt
        .checked_mul(DARWIN_IOVEC_SIZE)
        .ok_or(Errno::Einval)?;
    validate_user_ptr(iovp, table_bytes)?;

    let raw_iov: Vec<u8> = proc
        .task
        .vm
        .lock()
        .read_user_bytes(iovp, table_bytes)
        .map_err(Errno::from_kern_return)?;
    let total = check_iov_total_len_overflow(&raw_iov)?;
    Ok((iovcnt, total))
}

/// Pure helper that sums `iov_len` entries from raw 16-byte Darwin `iovec` records
/// and returns `EINVAL` on integer overflow or `isize::MAX` overflow.
pub fn check_iov_total_len_overflow(raw_iov: &[u8]) -> BsdResult<usize> {
    if raw_iov.len() % DARWIN_IOVEC_SIZE != 0 {
        return Err(Errno::Einval);
    }
    let mut total: u64 = 0;
    for chunk in raw_iov.chunks_exact(DARWIN_IOVEC_SIZE) {
        let len = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
        total = total.checked_add(len).ok_or(Errno::Einval)?;
        if total > (isize::MAX as u64) {
            return Err(Errno::Einval);
        }
    }
    Ok(total as usize)
}

/// Validates `#120 SYS_READV` / `#121 SYS_WRITEV` arguments before delegating.
/// Returns the validated `iovcnt` (capped only inside the legacy streaming loop).
#[inline]
pub fn precheck_readv_writev(
    proc: &BsdProcess,
    fd: i32,
    iovp: u64,
    raw_iovcnt: i32,
) -> BsdResult<usize> {
    validate_open_fd(proc, fd)?;
    let (iovcnt, _total) = validate_iov_request(proc, iovp, raw_iovcnt)?;
    Ok(iovcnt)
}

/// Validates `#153 SYS_PREAD` / `#154 SYS_PWRITE` arguments (`fd`, `offset`, `buf`).
#[inline]
pub fn precheck_pread_pwrite(
    proc: &BsdProcess,
    fd: i32,
    ubuf: u64,
    len: usize,
    raw_offset: i64,
) -> BsdResult<usize> {
    if raw_offset < 0 {
        return Err(Errno::Einval);
    }
    validate_open_fd(proc, fd)?;
    if len > 0 {
        validate_user_ptr(ubuf, len)?;
    }
    Ok(raw_offset as usize)
}

/// Validates `#48 SYS_SIGPROCMASK(how, set, oset)` arguments before delegating.
/// Per POSIX/Darwin semantics, `how` is only checked when `set_uptr != 0`.
#[inline]
pub fn precheck_sigprocmask(how: i32, set_uptr: u64, oset_uptr: u64) -> BsdResult<()> {
    validate_opt_user_ptr(set_uptr, 4)?;
    validate_opt_user_ptr(oset_uptr, 4)?;
    if set_uptr != 0 && !matches!(how, SIG_BLOCK | SIG_UNBLOCK | SIG_SETMASK) {
        return Err(Errno::Einval);
    }
    Ok(())
}

/// Validates `#52 SYS_SIGPENDING(set)` user output pointer.
#[inline]
pub fn precheck_sigpending(set_uptr: u64) -> BsdResult<()> {
    validate_opt_user_ptr(set_uptr, 4)
}

/// Pure validator for a decoded Darwin `stack_t` passed to `#53 SYS_SIGALTSTACK`.
pub fn validate_sigaltstack_entry(ss: &DarwinStackT) -> BsdResult<()> {
    if (ss.ss_flags & !SS_DISABLE) != 0 {
        return Err(Errno::Einval);
    }
    if (ss.ss_flags & SS_DISABLE) != 0 {
        return Ok(());
    }
    if ss.ss_sp == 0 || ss.ss_sp.checked_add(ss.ss_size).is_none() {
        return Err(Errno::Einval);
    }
    if ss.ss_sp >= P70_USER_VA_LIMIT
        || ss.ss_sp.saturating_add(ss.ss_size) > P70_USER_VA_LIMIT
    {
        return Err(Errno::Efault);
    }
    if ss.ss_size < DARWIN_MINSIGSTKSZ {
        return Err(Errno::Enomem);
    }
    Ok(())
}

/// Validates `#53 SYS_SIGALTSTACK(ss, oss)` pointers and `ss` invariants before delegating.
pub fn precheck_sigaltstack(
    proc: &BsdProcess,
    ss_uptr: u64,
    oss_uptr: u64,
) -> BsdResult<Option<DarwinStackT>> {
    validate_opt_user_ptr(ss_uptr, DarwinStackT::SIZE)?;
    validate_opt_user_ptr(oss_uptr, DarwinStackT::SIZE)?;
    if ss_uptr == 0 {
        return Ok(None);
    }
    let raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(ss_uptr, DarwinStackT::SIZE)
        .map_err(Errno::from_kern_return)?;
    let decoded = DarwinStackT::decode(&raw).ok_or(Errno::Efault)?;
    validate_sigaltstack_entry(&decoded)?;
    Ok(Some(decoded))
}

/// Validates `#12 SYS_CHDIR(path)` user pointer before delegating.
#[inline]
pub fn precheck_chdir(path_uptr: u64) -> BsdResult<()> {
    validate_user_ptr(path_uptr, 1)
}

/// Validates `#13 SYS_FCHDIR(fd)` file descriptor before delegating.
#[inline]
pub fn precheck_fchdir(proc: &BsdProcess, fd: i32) -> BsdResult<()> {
    validate_open_fd(proc, fd)
}
