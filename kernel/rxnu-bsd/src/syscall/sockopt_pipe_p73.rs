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

/// Darwin `<sys/socket.h>` (`xnu-12377.121.6/bsd/sys/socket.h`) MAC socket label options.
pub const SO_LABEL_DARWIN: i32 = 0x1010;
pub const SO_PEERLABEL_DARWIN: i32 = 0x1011;

pub use crate::net_tracker_qos_consts::{
    is_darwin_private_sockopt, is_valid_flush_tc, SO_TC_ALL, SO_TC_MAX, SO_TC_UNSPEC,
};

const SOCKET_LABEL_SHARDS: usize = 16;

#[repr(align(64))]
struct SocketLabelShard(rxnu_hal::sync::IrqRwLock<alloc::collections::BTreeMap<u32, alloc::string::String>>);

impl SocketLabelShard {
    const fn new() -> Self {
        Self(rxnu_hal::sync::IrqRwLock::new(alloc::collections::BTreeMap::new()))
    }
}

static SOCKET_LABEL_ACTIVE: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

static SOCKET_LABEL_MAP: [SocketLabelShard; SOCKET_LABEL_SHARDS] = [
    SocketLabelShard::new(), SocketLabelShard::new(),
    SocketLabelShard::new(), SocketLabelShard::new(),
    SocketLabelShard::new(), SocketLabelShard::new(),
    SocketLabelShard::new(), SocketLabelShard::new(),
    SocketLabelShard::new(), SocketLabelShard::new(),
    SocketLabelShard::new(), SocketLabelShard::new(),
    SocketLabelShard::new(), SocketLabelShard::new(),
    SocketLabelShard::new(), SocketLabelShard::new(),
];

#[inline]
fn socket_label_shard_idx(sid: u32) -> usize {
    let mut h = (sid as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 27;
    (h as usize) & (SOCKET_LABEL_SHARDS - 1)
}

/// Looks up the per-socket MAC label override for `sid`, falling back to `fallback_pid`'s label
/// from `MacLabelSubsystem` (0-lock fast-path when no overrides are active).
#[inline]
pub fn lookup_socket_mac_label(
    proc: &BsdProcess,
    sid: u32,
    fallback_pid: u32,
) -> alloc::string::String {
    if SOCKET_LABEL_ACTIVE.load(core::sync::atomic::Ordering::Acquire) != 0 {
        if let Some(lbl) = SOCKET_LABEL_MAP[socket_label_shard_idx(sid)]
            .0
            .read()
            .get(&sid)
            .cloned()
        {
            return lbl;
        }
    }
    proc.vfs.mac_label.lookup_proc_label(fallback_pid)
}

/// Handles `setsockopt(fd, SOL_SOCKET, SO_LABEL | SO_PEERLABEL, optval, optlen)`.
pub fn handle_so_label_setsockopt(
    proc: &Arc<BsdProcess>,
    sid: u32,
    optname: i32,
    optval_va: u64,
    optlen: usize,
) -> BsdResult<i64> {
    if optname == SO_PEERLABEL_DARWIN {
        return Err(Errno::Enoprotoopt);
    }
    if optval_va == 0 {
        return Err(Errno::Efault);
    }
    if optlen == 0 {
        return Err(Errno::Einval);
    }
    let read_len = optlen.min(crate::mac_label::MAC_MAX_LABEL_LEN + 1);
    let raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(optval_va, read_len)
        .map_err(Errno::from_kern_return)?;
    let nul_pos = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let label_str = core::str::from_utf8(&raw[..nul_pos]).map_err(|_| Errno::Einval)?;
    if !crate::mac_label::is_valid_mac_label(label_str) {
        return Err(Errno::Einval);
    }
    let owned = alloc::string::String::from(label_str);
    let mut guard = SOCKET_LABEL_MAP[socket_label_shard_idx(sid)].0.write();
    if guard.insert(sid, owned).is_none() {
        SOCKET_LABEL_ACTIVE.fetch_add(1, core::sync::atomic::Ordering::Release);
    }
    Ok(0)
}

/// Handles `getsockopt(fd, SOL_SOCKET, SO_LABEL | SO_PEERLABEL, optval, optlenp)`.
pub fn handle_so_label_getsockopt(
    proc: &Arc<BsdProcess>,
    sid: u32,
    optname: i32,
    optval_va: u64,
    optlen_va: u64,
) -> BsdResult<i64> {
    let label = if optname == SO_PEERLABEL_DARWIN {
        let peer_sid = proc
            .vfs
            .net_stack
            .connected_peer_socket_id(sid)
            .ok_or(Errno::Enotconn)?;
        let peer_pid = proc
            .vfs
            .net_stack
            .get_socket_peer_cred(sid)
            .map(|c| c.pid)
            .unwrap_or(proc.pid);
        lookup_socket_mac_label(proc, peer_sid, peer_pid)
    } else {
        lookup_socket_mac_label(proc, sid, proc.pid)
    };
    let mut bytes = label.into_bytes();
    bytes.push(0);
    crate::connectx::ConnectxSubsystem::write_clamped_sockopt(proc, optval_va, optlen_va, &bytes)?;
    Ok(0)
}
