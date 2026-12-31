#![forbid(unsafe_code)]

//! Phase LXIX (`M341`, `v68.0.0` GA) — Darwin 25 BSD Advisory Locking,
//! FIFO/Pipe, Symlink/Hardlink, Dup & Fsync Hardening (`#9`, `#10`, `#41`,
//! `#42`, `#57`, `#58`, `#90`, `#95`, `#131`, `#132`).
//! Composes cleanly on top of Phase LXVII (`M331`) and Phase LXVIII (`M336`).

use core::sync::atomic::Ordering;
use rxnu_hal::arch::SyscallFrame;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::fsevents_consts::{LOCK_EX_DARWIN, LOCK_NB_DARWIN, LOCK_SH_DARWIN, LOCK_UN_DARWIN};
use crate::vfs::resolve_cwd_path;

pub const USER_VA_LIMIT: u64 = 0x0000_8000_0000_0000;
pub const MAX_PATH_LEN: usize = 1024;
pub const MAX_READLINK_BUF: usize = 4096;
pub const LOCK_OP_MASK: i32 = LOCK_SH_DARWIN | LOCK_EX_DARWIN | LOCK_NB_DARWIN | LOCK_UN_DARWIN;

/// Validates that a user-space pointer is non-null and below the canonical kernel boundary.
#[inline]
pub fn validate_user_ptr(va: u64) -> BsdResult<u64> {
    if va == 0 || va >= USER_VA_LIMIT {
        return Err(Errno::Efault);
    }
    Ok(va)
}

/// Validates that `fd` is non-negative and strictly below the effective `RLIMIT_NOFILE` limit.
#[inline]
pub fn validate_fd_bounds(fd: i32, nofile_limit: usize) -> BsdResult<i32> {
    if fd < 0 || (fd as usize) >= nofile_limit {
        return Err(Errno::Ebadf);
    }
    Ok(fd)
}

/// Validates Darwin `flock(2)` operation bits:
/// - Rejects unknown bits outside `LOCK_SH | LOCK_EX | LOCK_NB | LOCK_UN` (`EINVAL`).
/// - Rejects empty lock mode (e.g. `0` or `LOCK_NB` alone) (`EINVAL`).
/// - Rejects conflicting `LOCK_SH | LOCK_EX` (`EINVAL`).
/// - Rejects `LOCK_UN` combined with `LOCK_SH` or `LOCK_EX` (`EINVAL`).
#[inline]
pub fn validate_flock_operation(operation: i32) -> BsdResult<i32> {
    if (operation & !LOCK_OP_MASK) != 0 {
        return Err(Errno::Einval);
    }
    let mode = operation & !LOCK_NB_DARWIN;
    let has_sh = (mode & LOCK_SH_DARWIN) != 0;
    let has_ex = (mode & LOCK_EX_DARWIN) != 0;
    let has_un = (mode & LOCK_UN_DARWIN) != 0;
    if mode == 0 || (has_sh && has_ex) || (has_un && (has_sh || has_ex)) {
        return Err(Errno::Einval);
    }
    Ok(operation)
}

/// Validates and clamps Darwin `readlink(2)` buffer size (`ssize_t` negative -> `EINVAL`).
#[inline]
pub fn clamp_readlink_bufsize(raw_bufsize: i64) -> BsdResult<usize> {
    if raw_bufsize < 0 {
        return Err(Errno::Einval);
    }
    Ok((raw_bufsize as usize).min(MAX_READLINK_BUF))
}

#[inline]
fn copyin_cwd_path_checked(proc: &BsdProcess, va: u64) -> BsdResult<alloc::string::String> {
    let checked = validate_user_ptr(va)?;
    let raw = proc
        .task
        .vm
        .lock()
        .read_user_cstring(checked, MAX_PATH_LEN)
        .map_err(Errno::from_kern_return)?;
    let cwd = proc.cwd.lock().clone();
    resolve_cwd_path(&cwd, &raw)
}

#[inline]
fn record_symlink_owner_if_nonroot(proc: &BsdProcess, path: &str) {
    if path == "/private/var/folders"
        || path.starts_with("/private/var/folders/")
        || path == "/var/folders"
        || path.starts_with("/var/folders/")
    {
        return;
    }
    let euid = proc.euid.load(Ordering::Acquire);
    let egid = proc.egid.load(Ordering::Acquire);
    if euid != 0 || egid != 0 {
        let _ = proc.vfs.set_path_owner(path, Some(euid), Some(egid), false);
    }
}

/// Hardened Darwin `#41 SYS_DUP(old_fd)`:
/// rejects negative or `>= RLIMIT_NOFILE` descriptors with `EBADF` before delegating.
pub fn handle_sys_dup_p69(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let limit = proc.vfs.rlimit_ledger.effective_nofile_limit(proc.pid);
    let old_fd = validate_fd_bounds(frame.arg0_rdi as i32, limit)?;
    Ok(proc.fds.lock().dup_from(old_fd, 0)? as i64)
}

/// Hardened Darwin `#90 SYS_DUP2(old_fd, new_fd)`:
/// rejects negative or `>= RLIMIT_NOFILE` descriptors with `EBADF`, and preserves
/// `dup2(fd, fd)` identity semantics (including `GUARD_DUP` enforcement in `FdTable::dup2`).
pub fn handle_sys_dup2_p69(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let limit = proc.vfs.rlimit_ledger.effective_nofile_limit(proc.pid);
    let old_fd = validate_fd_bounds(frame.arg0_rdi as i32, limit)?;
    let new_fd = validate_fd_bounds(frame.arg1_rsi as i32, limit)?;
    Ok(proc.fds.lock().dup2(old_fd, new_fd)? as i64)
}

/// Hardened Darwin `#131 SYS_FLOCK(fd, operation)`:
/// validates descriptor bounds (`EBADF`) and `LOCK_SH|LOCK_EX|LOCK_UN|LOCK_NB` mask (`EINVAL`).
pub fn handle_sys_flock_p69(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let limit = proc.vfs.rlimit_ledger.effective_nofile_limit(proc.pid);
    let fd = validate_fd_bounds(frame.arg0_rdi as i32, limit)?;
    let op = validate_flock_operation(frame.arg1_rsi as i32)?;
    proc.fds.lock().apply_flock_on_fd(fd, op)?;
    Ok(0)
}

/// Hardened Darwin `#95 SYS_FSYNC(fd)` (also `#408` / `#187`):
/// validates descriptor bounds (`EBADF`) before delegating to `FdTable::fsync_fd`.
pub fn handle_sys_fsync_p69(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let limit = proc.vfs.rlimit_ledger.effective_nofile_limit(proc.pid);
    let fd = validate_fd_bounds(frame.arg0_rdi as i32, limit)?;
    let disk_opt = proc.fds.lock().fsync_target(fd)?;
    match disk_opt {
        Some(disk) => disk.flush_backing()?,
        None => proc.vfs.flush_mounted_volumes()?,
    }
    Ok(0)
}

/// Hardened Darwin `#42 SYS_PIPE()` delegator preserving dual-register `(rfd, wfd)` return.
#[inline]
pub fn alloc_pipe_pair_p69(proc: &BsdProcess) -> BsdResult<(i32, i32)> {
    proc.fds.lock().alloc_pipe_pair()
}

/// Hardened Darwin `#57 SYS_SYMLINK(target, linkpath)`:
/// rejects null or kernel-space pointers with `EFAULT` before inserting symlink.
pub fn handle_sys_symlink_p69(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let target_va = validate_user_ptr(frame.arg0_rdi)?;
    let link_va = validate_user_ptr(frame.arg1_rsi)?;
    let (target, raw_link) = {
        let mut vm = proc.task.vm.lock();
        let t = vm
            .read_user_cstring(target_va, MAX_PATH_LEN)
            .map_err(Errno::from_kern_return)?;
        let l = vm
            .read_user_cstring(link_va, MAX_PATH_LEN)
            .map_err(Errno::from_kern_return)?;
        (t, l)
    };
    let cwd = proc.cwd.lock().clone();
    let link_path = resolve_cwd_path(&cwd, &raw_link)?;
    proc.vfs.insert_symlink(&link_path, &target)?;
    record_symlink_owner_if_nonroot(proc, &link_path);
    Ok(0)
}

/// Hardened Darwin `#58 SYS_READLINK(path, buf, bufsize)`:
/// rejects negative `bufsize` (`EINVAL`), null/kernel pointers (`EFAULT`), and
/// returns `0` cleanly when `bufsize == 0` for an existing symlink.
pub fn handle_sys_readlink_p69(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let max_len = clamp_readlink_bufsize(frame.arg2_rdx as i64)?;
    let path = copyin_cwd_path_checked(proc, frame.arg0_rdi)?;
    let target = proc.vfs.readlink(&path)?;
    let tb = target.as_bytes();
    let copy_len = tb.len().min(max_len);
    if copy_len > 0 {
        let buf_va = validate_user_ptr(frame.arg1_rsi)?;
        proc.task
            .vm
            .lock()
            .write_user_bytes(buf_va, &tb[..copy_len])
            .map_err(Errno::from_kern_return)?;
    }
    Ok(copy_len as i64)
}

/// Hardened Darwin `#9 SYS_LINK(path1, path2)`:
/// rejects null or kernel-space pointers with `EFAULT` before creating hard link.
pub fn handle_sys_link_p69(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let src_va = validate_user_ptr(frame.arg0_rdi)?;
    let dst_va = validate_user_ptr(frame.arg1_rsi)?;
    let (src_raw, dst_raw) = {
        let mut vm = proc.task.vm.lock();
        let s = vm
            .read_user_cstring(src_va, MAX_PATH_LEN)
            .map_err(Errno::from_kern_return)?;
        let d = vm
            .read_user_cstring(dst_va, MAX_PATH_LEN)
            .map_err(Errno::from_kern_return)?;
        (s, d)
    };
    let cwd = proc.cwd.lock().clone();
    let src_p = resolve_cwd_path(&cwd, &src_raw)?;
    let dst_p = resolve_cwd_path(&cwd, &dst_raw)?;
    proc.vfs.hard_link(&src_p, &dst_p)?;
    Ok(0)
}

/// Hardened Darwin `#10 SYS_UNLINK(path)`:
/// rejects null or kernel-space pointers with `EFAULT` and clears metadata overrides.
pub fn handle_sys_unlink_p69(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let path = copyin_cwd_path_checked(proc, frame.arg0_rdi)?;
    let resolved_opt = proc.vfs.resolve_path_with_symlinks(&path, false).ok();
    proc.vfs.unlink(&path)?;
    if let Some(ref rp) = resolved_opt {
        proc.vfs.remove_path_metadata_overrides(rp);
    }
    Ok(0)
}

/// Hardened Darwin `#132 SYS_MKFIFO(path, mode)`:
/// rejects null or kernel-space path pointers with `EFAULT` before delegating.
pub fn handle_sys_mkfifo_p69(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let _ = validate_user_ptr(frame.arg0_rdi)?;
    proc.vfs
        .phase24
        .fileport_mknod
        .handle_sys_mkfifo(proc, frame)
}
