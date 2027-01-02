#![forbid(unsafe_code)]

//! Phase LXVIII (`M336`, `v67.0.0` GA) — Darwin 25 BSD Memory Protection,
//! File Truncation, Umask, Wall-Clock & Socket-Pair Hardening (`#31`, `#60`,
//! `#74`, `#75`, `#78`, `#104`, `#106`, `#116`, `#135`, `#200`, `#201`).
//! Composes cleanly on top of Phase LXVII (`M331`) with zero overlap.

use alloc::sync::Arc;
use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::time::{monotonic_ns, wall_clock_unix_us};

use crate::connectx::ConnectxSubsystem;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::resolve_cwd_path;

pub const DARWIN_TIMEVAL_SIZE: usize = 16;
pub const DARWIN_TIMEZONE_SIZE: usize = 8;
pub const TIMEVAL_USEC_LIMIT: i64 = 1_000_000;
pub const UMASK_CANON_MASK: u16 = 0o0777;
pub const VM_PROT_MASK: i32 = 0x07;
pub const VM_PAGE_SIZE: u64 = 0x1000;
pub const VM_PAGE_MASK: u64 = VM_PAGE_SIZE - 1;
pub const USER_VA_LIMIT: u64 = 0x0000_8000_0000_0000;
pub const AF_UNIX_DARWIN: u8 = 1;
pub const SOCK_STREAM_DARWIN: i32 = 1;
pub const SOCK_DGRAM_DARWIN: i32 = 2;
pub const SOMAXCONN_DARWIN: i32 = 128;

/// Normalizes `(sec, usec)` so `0 <= usec < 1_000_000` (carrying overflow into `sec`).
#[inline]
pub fn normalize_timeval(sec: i64, usec: i64) -> (i64, i32) {
    let carry = usec.div_euclid(TIMEVAL_USEC_LIMIT);
    let rem = usec.rem_euclid(TIMEVAL_USEC_LIMIT);
    (sec.saturating_add(carry), rem as i32)
}

/// Encodes a Darwin 64-bit `struct timeval` (16 bytes, zero-padded tail).
#[inline]
pub fn encode_darwin_timeval(sec: i64, usec: i32) -> [u8; DARWIN_TIMEVAL_SIZE] {
    let mut out = [0u8; DARWIN_TIMEVAL_SIZE];
    out[0..8].copy_from_slice(&sec.to_le_bytes());
    out[8..12].copy_from_slice(&usec.to_le_bytes());
    out
}

/// Clamps Darwin `listen(2)` backlog into `[0, SOMAXCONN_DARWIN]`.
#[inline]
pub fn clamp_listen_backlog(raw_backlog: i32) -> i32 {
    raw_backlog.clamp(0, SOMAXCONN_DARWIN)
}

/// Validates a page-aligned user-space `[addr, addr + len)` VM range.
#[inline]
pub fn validate_vm_page_range(addr: u64, len: u64, err_overflow: Errno) -> BsdResult<(u64, u64)> {
    if (addr & VM_PAGE_MASK) != 0 {
        return Err(Errno::Einval);
    }
    if addr >= USER_VA_LIMIT {
        return Err(err_overflow);
    }
    if len == 0 {
        return Ok((addr, addr));
    }
    let end = addr
        .checked_add(len)
        .and_then(|e| e.checked_add(VM_PAGE_MASK))
        .map(|e| e & !VM_PAGE_MASK)
        .ok_or(err_overflow)?;
    if end > USER_VA_LIMIT {
        return Err(err_overflow);
    }
    Ok((addr, end))
}

/// Handles Darwin `#60 SYS_UMASK(mode_t cmask)` canonicalizing to `0o0777`.
#[inline]
pub fn handle_sys_umask_p68(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let masked = (frame.arg0_rdi as u16) & UMASK_CANON_MASK;
    Ok((proc.swap_umask(masked) & UMASK_CANON_MASK) as i64)
}

/// Handles Darwin `#116 SYS_GETTIMEOFDAY(tv, tz, mach_abs_out)` with strict
/// `EFAULT` propagation for non-null unmapped `tv`, `tz`, and `mach_abs_out`
/// pointers and guaranteed `0 <= tv_usec < 1_000_000`.
pub fn handle_sys_gettimeofday_p68(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let tv_va = frame.arg0_rdi;
    let tz_va = frame.arg1_rsi;
    let mach_time_va = frame.arg2_rdx;

    let (raw_sec, raw_usec) = wall_clock_unix_us();
    let (sec, usec) = normalize_timeval(raw_sec, raw_usec as i64);
    let mach_abs = monotonic_ns().max(1);

    if tv_va != 0 {
        let out = encode_darwin_timeval(sec, usec);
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

/// Handles Darwin `#74 SYS_MPROTECT(addr, len, prot)` enforcing page alignment,
/// valid `PROT_READ | PROT_WRITE | PROT_EXEC` bits (`EINVAL`), and user VA bounds (`ENOMEM`).
pub fn handle_sys_mprotect_p68(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let addr = frame.arg0_rdi;
    let len = frame.arg1_rsi;
    let prot = frame.arg2_rdx as i32;
    if (prot & !VM_PROT_MASK) != 0 {
        return Err(Errno::Einval);
    }
    let (start, end) = validate_vm_page_range(addr, len, Errno::Enomem)?;
    if len == 0 {
        return Ok(0);
    }
    let req_prot_u32 = (prot & VM_PROT_MASK) as u32;
    for s in crate::vm_map_seal_v38::GLOBAL_VM_MAP_SEAL_V38.snapshot_sealed_regions() {
        if s.owner_pid == proc.pid
            && start < s.vma_base.saturating_add(s.vma_len)
            && end > s.vma_base
            && (req_prot_u32 & !s.cur_max_prot) != 0
        {
            return Err(Errno::Eperm);
        }
    }
    proc.task
        .vm
        .lock()
        .mprotect_region_raw_allow_rwx(
            start,
            (end - start) as usize,
            prot,
            proc.task.is_single_user_null_bootstrap(),
        )
        .map_err(Errno::from_kern_return)?;
    Ok(0)
}

/// Handles Darwin `#75 SYS_MADVISE(addr, len, advice)` after range validation.
pub fn handle_sys_madvise_p68(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let _ = validate_vm_page_range(frame.arg0_rdi, frame.arg1_rsi, Errno::Einval)?;
    proc.vfs
        .phase22
        .vm_madvise_mincore
        .handle_sys_madvise(proc, frame)
}

/// Handles Darwin `#78 SYS_MINCORE(addr, len, vec)` enforcing non-null user `vec`
/// (`EFAULT`) and page-aligned range bounds (`EINVAL`) before delegating.
pub fn handle_sys_mincore_p68(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let vec_va = frame.arg2_rdx;
    if vec_va == 0 || vec_va >= USER_VA_LIMIT {
        return Err(Errno::Efault);
    }
    let _ = validate_vm_page_range(frame.arg0_rdi, frame.arg1_rsi, Errno::Einval)?;
    proc.vfs
        .phase22
        .vm_madvise_mincore
        .handle_sys_mincore(proc, frame)
}

/// Handles Darwin `#201 SYS_FTRUNCATE(fd, length)` rejecting negative lengths with `EINVAL`.
pub fn handle_sys_ftruncate_p68(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let raw_len = frame.arg1_rsi as i64;
    if raw_len < 0 {
        return Err(Errno::Einval);
    }
    proc.fds
        .lock()
        .ftruncate(frame.arg0_rdi as i32, raw_len as usize)?;
    Ok(0)
}

/// Handles Darwin `#200 SYS_TRUNCATE(path, length)` rejecting negative lengths (`EINVAL`)
/// and null path pointers (`EFAULT`), closing the temporary fd on every exit path.
pub fn handle_sys_truncate_p68(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let raw_len = frame.arg1_rsi as i64;
    if raw_len < 0 {
        return Err(Errno::Einval);
    }
    let path_va = frame.arg0_rdi;
    if path_va == 0 || path_va >= USER_VA_LIMIT {
        return Err(Errno::Efault);
    }
    let raw_path = proc
        .task
        .vm
        .lock()
        .read_user_cstring(path_va, 1024)
        .map_err(Errno::from_kern_return)?;
    let cwd = proc.cwd.read().clone();
    let path = resolve_cwd_path(&cwd, &raw_path)?;
    let fd = proc.fds.lock().open(&path, 0x0002)?;
    let res = proc.fds.lock().ftruncate(fd, raw_len as usize);
    let _ = proc.fds.lock().close(fd);
    res?;
    Ok(0)
}

/// Validates `#135 SYS_SOCKETPAIR(domain, type, protocol, sv)` arguments before delegating.
pub fn validate_socketpair_args_p68(frame: &SyscallFrame) -> BsdResult<()> {
    let domain = frame.arg0_rdi as u8;
    if domain != AF_UNIX_DARWIN {
        return Err(Errno::Eafnosupport);
    }
    let base_type = (frame.arg1_rsi as i32) & 0xFF;
    if base_type != SOCK_STREAM_DARWIN && base_type != SOCK_DGRAM_DARWIN {
        return Err(Errno::Einval);
    }
    let sv_va = frame.arg3_r10;
    if sv_va == 0 || sv_va.checked_add(8).map_or(true, |e| e > USER_VA_LIMIT) {
        return Err(Errno::Efault);
    }
    Ok(())
}

/// Validates `#104 SYS_BIND(fd, addr, addrlen)` pointer and minimum length bounds.
#[inline]
pub fn validate_bind_args_p68(frame: &SyscallFrame) -> BsdResult<usize> {
    let addr_va = frame.arg1_rsi;
    let addr_len = (frame.arg2_rdx as usize).min(128);
    if addr_len < 4 {
        return Err(Errno::Einval);
    }
    if addr_va == 0 || addr_va >= USER_VA_LIMIT {
        return Err(Errno::Efault);
    }
    Ok(addr_len)
}

/// Hardened `#106 SYS_LISTEN(fd, backlog)` clamping backlog to `[0, SOMAXCONN_DARWIN]`.
pub fn handle_sys_listen_p68(proc: &Arc<BsdProcess>, frame: &SyscallFrame) -> BsdResult<i64> {
    let fd = frame.arg0_rdi as i32;
    let backlog = clamp_listen_backlog(frame.arg1_rsi as i32);
    if let Some(vid) = proc.fds.lock().get_vsock_id(fd) {
        proc.vfs.vsock.listen(vid, backlog)?;
        return Ok(0);
    }
    let sid = proc.fds.lock().get_socket_id(fd)?;
    proc.vfs
        .net_stack
        .listen(sid)
        .map_err(Errno::from_net_error)?;
    Ok(0)
}

/// Hardened `#31 SYS_GETPEERNAME(fd, addr, addrlen)` rejecting null output pointers
/// with `EFAULT` before probing the peer socket.
pub fn handle_sys_getpeername_p68(proc: &Arc<BsdProcess>, frame: &SyscallFrame) -> BsdResult<i64> {
    let fd = frame.arg0_rdi as i32;
    let addr_va = frame.arg1_rsi;
    let len_va = frame.arg2_rdx;
    if addr_va == 0 || len_va == 0 || addr_va >= USER_VA_LIMIT || len_va >= USER_VA_LIMIT {
        return Err(Errno::Efault);
    }
    if let Some(vid) = proc.fds.lock().get_vsock_id(fd) {
        let enc = proc.vfs.vsock.getpeername(vid)?;
        ConnectxSubsystem::write_clamped_sockaddr(proc, addr_va, len_va, &enc)?;
        return Ok(0);
    }
    let sid = proc.fds.lock().get_socket_id(fd)?;
    let wire = proc
        .vfs
        .net_stack
        .getpeername_wire(sid)
        .map_err(Errno::from_net_error)?;
    ConnectxSubsystem::write_clamped_sockaddr(proc, addr_va, len_va, &wire)?;
    Ok(0)
}
