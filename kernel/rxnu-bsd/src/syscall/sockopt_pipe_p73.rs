#![forbid(unsafe_code)]

//! Phase LXXIII (`M361`, `v72.0.0` GA — 54-Stage Tahoe Aqua Desktop & 132/132 CLIs):
//! Darwin 25 BSD Socket-Option, Shutdown, `getsockname` & Pipe Boundary Hardening
//! (`#32 getsockname`, `#42 pipe`, `#105 setsockopt`, `#118 getsockopt`, `#134 shutdown`).
//!
//! 100% conflict-free with `p68..p72`: does NOT re-wire `dup`/`dup2` (`p69`),
//! `socketpair`/`listen`/`getpeername` (`p68`), `readv`/`writev`/`pread`/`pwrite` (`p70`),
//! `gettimeofday`/`settimeofday`/`utimes`/`futimes`/`adjtime`/`gethostuuid` (`p71`),
//! or `sync`/`fdatasync`/`chmod`/`fchmod`/`kill`/`sigsuspend`/`sigwait` (`p72`).

use alloc::sync::Arc;

use rxnu_hal::arch::SyscallFrame;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::syscall::consts::SYS_GETSOCKNAME;
use crate::syscall::net_kq::net_shutdown::{
    handle_sys_getsock_or_peer_name, handle_sys_getsockopt, handle_sys_setsockopt,
    handle_sys_shutdown,
};

/// Exclusive canonical x86_64 user-space virtual address upper bound.
pub const P73_USER_VA_LIMIT: u64 = 0x0000_8000_0000_0000;

/// Maximum permitted `setsockopt(2)` `optlen` in bytes (`64 KiB`).
pub const DARWIN_MAX_SOCKOPT_LEN: usize = 65_536;

/// Darwin `<sys/socket.h>` `shutdown(2)` `how` constants.
pub const DARWIN_SHUT_RD: i32 = 0;
pub const DARWIN_SHUT_WR: i32 = 1;
pub const DARWIN_SHUT_RDWR: i32 = 2;

/// Validates a non-null canonical user-space pointer and byte span.
#[inline]
pub fn validate_user_ptr(ptr: u64, len: usize) -> BsdResult<()> {
    if ptr == 0 || ptr >= P73_USER_VA_LIMIT {
        return Err(Errno::Efault);
    }
    if len > 0 {
        let end = ptr.checked_add(len as u64).ok_or(Errno::Efault)?;
        if end > P73_USER_VA_LIMIT {
            return Err(Errno::Efault);
        }
    }
    Ok(())
}

/// Validates an optional canonical user-space pointer (`0` is allowed as NULL).
#[inline]
pub fn validate_opt_user_ptr(ptr: u64, len: usize) -> BsdResult<()> {
    if ptr == 0 {
        Ok(())
    } else {
        validate_user_ptr(ptr, len)
    }
}

/// Validates `fd >= 0` and checks that `fd` is open in `proc.fds`.
#[inline]
pub fn validate_open_fd(proc: &BsdProcess, fd: i32) -> BsdResult<()> {
    if fd < 0 {
        return Err(Errno::Ebadf);
    }
    let _ = proc.fds.lock().get_fd_flags(fd)?;
    Ok(())
}

/// Validates Darwin `shutdown(2)` `how` argument (`SHUT_RD=0`, `SHUT_WR=1`, `SHUT_RDWR=2`).
#[inline]
pub fn validate_shutdown_how(how: i32) -> BsdResult<i32> {
    if matches!(how, DARWIN_SHUT_RD | DARWIN_SHUT_WR | DARWIN_SHUT_RDWR) {
        Ok(how)
    } else {
        Err(Errno::Einval)
    }
}

/// Validates Darwin `setsockopt(2)` `optlen` (`0..=64 KiB`) and non-null user buffer when non-empty.
#[inline]
pub fn validate_setsockopt_buf(optval_va: u64, raw_optlen: i32) -> BsdResult<usize> {
    if raw_optlen < 0 {
        return Err(Errno::Einval);
    }
    let len = raw_optlen as usize;
    if len > DARWIN_MAX_SOCKOPT_LEN {
        return Err(Errno::Einval);
    }
    if len > 0 {
        validate_user_ptr(optval_va, len)?;
    } else {
        validate_opt_user_ptr(optval_va, 0)?;
    }
    Ok(len)
}

/// Hardened `#105 SYS_SETSOCKOPT(fd, level, optname, optval, optlen)`.
pub fn handle_sys_setsockopt_p73(
    proc: &Arc<BsdProcess>,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    let fd = frame.arg0_rdi as i32;
    let optval_va = frame.arg3_r10;
    let raw_optlen = frame.arg4_r8 as i32;
    validate_open_fd(proc, fd)?;
    let _ = validate_setsockopt_buf(optval_va, raw_optlen)?;
    handle_sys_setsockopt(proc, frame)
}

/// Hardened `#118 SYS_GETSOCKOPT(fd, level, optname, optval, optlenp)`.
pub fn handle_sys_getsockopt_p73(
    proc: &Arc<BsdProcess>,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    let fd = frame.arg0_rdi as i32;
    let optval_va = frame.arg3_r10;
    let optlen_va = frame.arg4_r8;
    validate_open_fd(proc, fd)?;
    validate_opt_user_ptr(optval_va, 1)?;
    validate_opt_user_ptr(optlen_va, 4)?;
    handle_sys_getsockopt(proc, frame)
}

/// Hardened `#134 SYS_SHUTDOWN(fd, how)`.
pub fn handle_sys_shutdown_p73(
    proc: &Arc<BsdProcess>,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    let fd = frame.arg0_rdi as i32;
    let how = frame.arg1_rsi as i32;
    validate_open_fd(proc, fd)?;
    let _ = validate_shutdown_how(how)?;
    handle_sys_shutdown(proc, frame)
}

/// Hardened `#32 SYS_GETSOCKNAME(fd, addr, addrlenp)`.
pub fn handle_sys_getsockname_p73(
    proc: &Arc<BsdProcess>,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    let fd = frame.arg0_rdi as i32;
    let addr_va = frame.arg1_rsi;
    let len_va = frame.arg2_rdx;
    validate_open_fd(proc, fd)?;
    validate_user_ptr(addr_va, 1)?;
    validate_user_ptr(len_va, 4)?;
    handle_sys_getsock_or_peer_name(proc, SYS_GETSOCKNAME, frame)
}

/// Hardened `#42 SYS_PIPE()` allocator returning `(rfd, wfd)` with open-fd sanity check.
#[inline]
pub fn handle_sys_pipe_p73(proc: &BsdProcess) -> BsdResult<(i32, i32)> {
    let (rfd, wfd) = proc.fds.lock().alloc_pipe_pair()?;
    if rfd < 0 || wfd < 0 || rfd == wfd {
        return Err(Errno::Eio);
    }
    Ok((rfd, wfd))
}
