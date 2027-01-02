#![forbid(unsafe_code)]

//! Phase LXXII (`M356`, `v71.0.0` GA — 52-Stage Tahoe Aqua Desktop & 126/126 CLIs):
//! Darwin 25 BSD Sync, File-Mode & Signal Boundary Hardening
//! (`#36 sync`, `#187 fdatasync`, `#15 chmod`, `#124 fchmod`, `#37 kill`,
//! `#111 sigsuspend`, `#330/#422 sigwait`).
//!
//! Conflict-free wrt Phases LXVIII..LXXI (`p68`: umask/gettimeofday/mprotect/madvise/
//! mincore/ftruncate/truncate/listen/getpeername; `p69`: dup/dup2/flock/fsync/symlink/
//! readlink/link/unlink/mkfifo; `p70`: readv/writev/pread/pwrite/sigprocmask/sigpending/
//! sigaltstack/chdir/fchdir; `p71`: gettimeofday/settimeofday/utimes/futimes/adjtime/
//! gethostuuid).

use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::signal::SIGKILL;
use crate::vfs::resolve_cwd_path;

/// Exclusive canonical x86_64 user-space virtual address upper bound.
pub const P72_USER_VA_LIMIT: u64 = 0x0000_8000_0000_0000;

/// Maximum valid Darwin POSIX signal number (`NSIG - 1`, 1..=31).
pub const DARWIN_MAX_SIG: u32 = 31;

/// POSIX file-mode permission & special-bit mask (`0o7777`).
pub const DARWIN_MODE_MASK: u16 = 0o7777;

/// POSIX directory file-type bit mask (`S_IFMT` / `S_IFDIR`).
pub const DARWIN_S_IFMT: u16 = 0o170000;
pub const DARWIN_S_IFDIR: u16 = 0o040000;

/// Validates a non-null canonical user-space pointer and byte span.
#[inline]
pub fn validate_user_ptr(ptr: u64, len: usize) -> BsdResult<()> {
    if ptr == 0 || ptr >= P72_USER_VA_LIMIT {
        return Err(Errno::Efault);
    }
    if len > 0 {
        let end = ptr.checked_add(len as u64).ok_or(Errno::Efault)?;
        if end > P72_USER_VA_LIMIT {
            return Err(Errno::Efault);
        }
    }
    Ok(())
}

/// Validates an optional canonical user-space pointer (`0` is allowed as NULL).
#[inline]
pub fn validate_opt_user_ptr(ptr: u64, len: usize) -> BsdResult<()> {
    if ptr == 0 { Ok(()) } else { validate_user_ptr(ptr, len) }
}

/// Validates a Darwin signal number (`0` permitted for `kill(2)` existence probe).
#[inline]
pub fn validate_signal_number(sig: u32) -> BsdResult<u32> {
    if sig > DARWIN_MAX_SIG {
        return Err(Errno::Einval);
    }
    Ok(sig)
}

/// Validates `fd >= 0` and checks that `fd` is open in `proc.fds`.
#[inline]
pub fn validate_open_fd(proc: &BsdProcess, fd: i32) -> BsdResult<()> {
    if fd < 0 {
        return Err(Errno::Ebadf);
    }
    let _ = proc.fds.read().get_fd_flags(fd)?;
    Ok(())
}

/// Handles Darwin `#36 SYS_SYNC()` by flushing all mounted volumes.
#[inline]
pub fn handle_sys_sync_p72(proc: &BsdProcess) -> BsdResult<i64> {
    proc.vfs.flush_mounted_volumes()?;
    Ok(0)
}

/// Handles Darwin `#187 SYS_FDATASYNC(fd)` with explicit `EBADF` guard.
#[inline]
pub fn handle_sys_fdatasync_p72(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let fd = frame.arg0_rdi as i32;
    validate_open_fd(proc, fd)?;
    let disk_opt = proc.fds.read().fsync_target(fd)?;
    match disk_opt {
        Some(disk) => disk.flush_backing()?,
        None => proc.vfs.flush_mounted_volumes()?,
    }
    Ok(0)
}

/// Handles Darwin `#15 SYS_CHMOD(path, mode)` with `EFAULT` and `0o7777` masking.
pub fn handle_sys_chmod_p72(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    validate_user_ptr(frame.arg0_rdi, 1)?;
    let raw_path = proc
        .task
        .vm
        .lock()
        .read_user_cstring(frame.arg0_rdi, 1024)
        .map_err(Errno::from_kern_return)?;
    let cwd = proc.cwd.read().clone();
    let norm = resolve_cwd_path(&cwd, &raw_path)?;
    let st = proc.vfs.stat_path_ex(&norm, true)?;
    let mode = (frame.arg1_rsi as u16) & DARWIN_MODE_MASK;
    proc.vfs.chmod_path(&norm, mode, true)?;
    if (st.mode & DARWIN_S_IFMT) == DARWIN_S_IFDIR {
        let _ = proc.vfs.set_dir_mode_override(&norm, mode, true);
    }
    Ok(0)
}

/// Handles Darwin `#124 SYS_FCHMOD(fd, mode)` with `EBADF` guard and `mode == -1` no-op.
pub fn handle_sys_fchmod_p72(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let fd = frame.arg0_rdi as i32;
    validate_open_fd(proc, fd)?;
    let st_opt = proc.fds.read().stat_fd_ex(fd).ok();
    let raw_mode = frame.arg1_rsi as i32;
    if raw_mode == -1 {
        return Ok(0);
    }
    if let Ok(path) = proc.fds.read().get_fd_path(fd) {
        let mode = (raw_mode as u16) & DARWIN_MODE_MASK;
        proc.vfs.chmod_path(&path, mode, false)?;
        if st_opt.map_or(false, |s| (s.mode & DARWIN_S_IFMT) == DARWIN_S_IFDIR) {
            let _ = proc.vfs.set_dir_mode_override(&path, mode, false);
        }
    }
    Ok(0)
}

/// Handles Darwin `#37 SYS_KILL(pid, sig)` with strict `sig <= 31` validation.
pub fn handle_sys_kill_p72(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let raw_pid = frame.arg0_rdi as i32;
    let sig = validate_signal_number(frame.arg1_rsi as u32)?;
    if raw_pid == (proc.pid as i32) {
        if sig != 0 {
            proc.vfs.signal_pid(proc.pid, sig)?;
        }
        Ok(0)
    } else if raw_pid == 0 {
        let pg = proc.pgid.load(Ordering::Acquire);
        proc.vfs.signal_process_group(pg, sig)?;
        Ok(0)
    } else if raw_pid == i32::MIN {
        Err(Errno::Esrch)
    } else if raw_pid == -1 {
        let all_pids: alloc::vec::Vec<u32> = proc
            .vfs
            .proc_signals
            .read()
            .keys()
            .copied()
            .filter(|&p| p > 1 && p != proc.pid)
            .collect();
        if all_pids.is_empty() {
            return Err(Errno::Esrch);
        }
        if sig != 0 {
            for tpid in all_pids {
                let _ = proc.vfs.signal_pid(tpid, sig);
            }
        }
        Ok(0)
    } else if raw_pid < -1 {
        proc.vfs.signal_process_group((-raw_pid) as u32, sig)?;
        Ok(0)
    } else if raw_pid > 0 {
        if sig == SIGKILL {
            let c = proc.comm.read().clone();
            rxnu_hal::kprintln!(
                "  [sys_kill_9] pid={} ({}) -> target_pid={}",
                proc.pid,
                c,
                raw_pid
            );
        }
        proc.vfs.signal_pid(raw_pid as u32, sig)?;
        Ok(0)
    } else {
        Err(Errno::Einval)
    }
}

/// Handles Darwin `#111 SYS_SIGSUSPEND(mask)` via `adjtime_sigsuspend`.
#[inline]
pub fn handle_sys_sigsuspend_p72(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    proc.vfs
        .phase23
        .adjtime_sigsuspend
        .handle_sys_sigsuspend(proc, frame)
}

/// Handles Darwin `#330 SYS_SIGWAIT` / `#422 SYS_SIGWAIT_NOCANCEL` with `EFAULT` guards.
pub fn handle_sys_sigwait_p72(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let set_uptr = frame.arg0_rdi;
    let sig_uptr = frame.arg1_rsi;
    validate_user_ptr(set_uptr, 4)?;
    validate_opt_user_ptr(sig_uptr, 4)?;
    let raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(set_uptr, 4)
        .map_err(Errno::from_kern_return)?;
    let wait_mask = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if let Some(sig) = proc.signals.lock().pop_sigwait_pending(wait_mask) {
        if sig_uptr != 0 {
            proc.task
                .vm
                .lock()
                .write_user_bytes(sig_uptr, &(sig as i32).to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }
        Ok(0)
    } else {
        Err(Errno::Eagain)
    }
}
