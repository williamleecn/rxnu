#![forbid(unsafe_code)]

//! Wave 15 (`Phase LI`, `M253`, `v50.0.0` Golden Jubilee GA) & Phase LX (`M297`) — BSD `SYS_SHUTDOWN` (`#134`, `how`),
//! `SYS_SOCKET` (`#97`), `SYS_SOCKETPAIR` (`#135`), `SYS_BIND` (`#104`), `SYS_LISTEN` (`#106`),
//! `SYS_ACCEPT` (`#30`), `SYS_SETSOCKOPT` (`#105`), `SYS_GETSOCKOPT` (`#118`),
//! & `SYS_GETSOCKNAME` (`#32`) / `SYS_GETPEERNAME` (`#31`) Helpers.

use crate::connectx::ConnectxSubsystem;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::syscall::consts::SYS_GETSOCKNAME;
use crate::syscall::net_tcp_conn_info::{
    note_socket_opened, try_handle_getsockopt, try_handle_setsockopt, TcpSocketOrigin,
};
use crate::vfs::pump_hw_network_io;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use rxnu_hal::arch::SyscallFrame;
use rxnu_net::{SockAddrIn, SockAddrIn6, AF_INET6};

pub(super) fn handle_sys_socket(
    proc: &Arc<BsdProcess>,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    let domain = frame.arg0_rdi as u8;
    let sock_type = (frame.arg1_rsi as i32) & 0xFF;
    let protocol = frame.arg2_rdx as i32;
    if domain == crate::vsock_consts::AF_VSOCK_DARWIN {
        let vid = proc.vfs.vsock.alloc_socket(sock_type)?;
        proc.vfs.vsock.set_owner_pid(vid, proc.pid);
        let fd = proc.fds.lock().alloc_vsock_fd(vid)?;
        return Ok(fd as i64);
    }
    let sid = proc
        .vfs
        .net_stack
        .socket_with_proto(domain, sock_type, protocol)
        .map_err(Errno::from_net_error)?;
    proc.vfs.net_stack.set_socket_owner_pid(sid, proc.pid);
    note_socket_opened(&proc.vfs.net_stack, sid, TcpSocketOrigin::ClientOrListener);
    let fd = proc.fds.lock().alloc_socket_fd(sid)?;
    Ok(fd as i64)
}

pub(super) fn handle_sys_socketpair(
    proc: &Arc<BsdProcess>,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    let domain = frame.arg0_rdi as u8;
    let sock_type = frame.arg1_rsi as i32;
    let sv_va = frame.arg3_r10;
    let (sid_a, sid_b) = proc
        .vfs
        .net_stack
        .socketpair(sock_type)
        .map_err(Errno::from_net_error)?;
    if domain == 1 {
        proc.vfs.net_stack.set_unix_socket_path(sid_a, "");
        proc.vfs.net_stack.set_unix_socket_path(sid_b, "");
    }
    proc.vfs.net_stack.set_socket_owner_pid(sid_a, proc.pid);
    proc.vfs.net_stack.set_socket_owner_pid(sid_b, proc.pid);
    note_socket_opened(&proc.vfs.net_stack, sid_a, TcpSocketOrigin::Socketpair);
    note_socket_opened(&proc.vfs.net_stack, sid_b, TcpSocketOrigin::Socketpair);
    let (fd_a, fd_b) = {
        let mut fg = proc.fds.lock();
        let a = fg.alloc_socket_fd(sid_a)?;
        let b = match fg.alloc_socket_fd(sid_b) {
            Ok(fd) => fd,
            Err(e) => {
                let _ = fg.close(a);
                return Err(e);
            }
        };
        (a, b)
    };
    let mut pair = [0u8; 8];
    pair[0..4].copy_from_slice(&fd_a.to_le_bytes());
    pair[4..8].copy_from_slice(&fd_b.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(sv_va, &pair)
        .map_err(Errno::from_kern_return)?;
    Ok(0)
}

pub(super) fn handle_sys_bind(
    proc: &Arc<BsdProcess>,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    let fd = frame.arg0_rdi as i32;
    let addr_va = frame.arg1_rsi;
    let addr_len = (frame.arg2_rdx as usize).min(128);
    if addr_len < 4 {
        return Err(Errno::Einval);
    }
    let vid_opt = proc.fds.lock().get_vsock_id(fd);
    if let Some(vid) = vid_opt {
        let raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(addr_va, addr_len)
            .map_err(Errno::from_kern_return)?;
        proc.vfs.vsock.bind(vid, &raw)?;
        return Ok(0);
    }
    let sid = proc.fds.lock().get_socket_id(fd)?;
    let raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(addr_va, addr_len)
        .map_err(Errno::from_kern_return)?;
    let fam = if raw[1] != 0 { raw[1] } else { raw[0] };
    if fam == 1 {
        let path_slice = &raw[2..];
        let end = path_slice
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(path_slice.len());
        if let Ok(sun_p) = core::str::from_utf8(&path_slice[..end]) {
            let cwd = proc.cwd.lock().clone();
            if let Ok(abs_p) = crate::vfs::resolve_cwd_path(&cwd, sun_p) {
                let _ = proc.vfs.insert_file_with_mode(&abs_p, 0o140755, vec![]);
                proc.vfs.net_stack.set_unix_socket_path(sid, &abs_p);
            }
        }
        let sa = SockAddrIn {
            ip: [127, 0, 0, 1],
            port: 0,
        };
        let _ = proc.vfs.net_stack.bind(sid, sa);
        return Ok(0);
    } else if fam == AF_INET6 {
        if addr_len < SockAddrIn6::SIZE {
            return Err(Errno::Einval);
        }
        let sa6 = SockAddrIn6::decode_darwin(&raw[..SockAddrIn6::SIZE])
            .map_err(Errno::from_net_error)?;
        proc.vfs
            .net_stack
            .bind_v6(sid, sa6)
            .map_err(Errno::from_net_error)?;
        return Ok(0);
    }
    if addr_len < SockAddrIn::SIZE {
        return Err(Errno::Einval);
    }
    let sa = SockAddrIn::decode_darwin(&raw[..SockAddrIn::SIZE]).map_err(Errno::from_net_error)?;
    proc.vfs
        .net_stack
        .bind(sid, sa)
        .map_err(Errno::from_net_error)?;
    Ok(0)
}

pub(super) fn handle_sys_accept(
    proc: &Arc<BsdProcess>,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    pump_hw_network_io();
    let fd = frame.arg0_rdi as i32;
    let addr_va = frame.arg1_rsi;
    let addrlen_va = frame.arg2_rdx;
    let vid_opt = proc.fds.lock().get_vsock_id(fd);
    if let Some(vid) = vid_opt {
        let (peer_vid, peer_raw) = proc.vfs.vsock.accept(vid)?;
        proc.vfs.vsock.set_owner_pid(peer_vid, proc.pid);
        let new_fd = proc.fds.lock().alloc_vsock_fd(peer_vid)?;
        if addr_va != 0 {
            ConnectxSubsystem::write_clamped_sockaddr(proc, addr_va, addrlen_va, &peer_raw)?;
        }
        return Ok(new_fd as i64);
    }
    let listen_sid = proc.fds.lock().get_socket_id(fd)?;
    let (peer_sid, peer_wire) = proc
        .vfs
        .net_stack
        .accept_with_wire_addr(listen_sid)
        .map_err(Errno::from_net_error)?;
    proc.vfs.net_stack.set_socket_owner_pid(peer_sid, proc.pid);
    note_socket_opened(&proc.vfs.net_stack, peer_sid, TcpSocketOrigin::AcceptedServer);
    let new_fd = proc.fds.lock().alloc_socket_fd(peer_sid)?;
    if addr_va != 0 {
        ConnectxSubsystem::write_clamped_sockaddr(proc, addr_va, addrlen_va, &peer_wire)?;
    }
    Ok(new_fd as i64)
}

pub(super) fn handle_sys_setsockopt(
    proc: &Arc<BsdProcess>,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    let fd = frame.arg0_rdi as i32;
    let level = frame.arg1_rsi as i32;
    let optname = frame.arg2_rdx as i32;
    let optval_va = frame.arg3_r10;
    let optlen = frame.arg4_r8 as usize;
    if optlen > 0 && optval_va == 0 {
        return Err(Errno::Efault);
    }
    let val_u32 = if optlen >= 4 {
        let raw4 = proc
            .task
            .vm
            .lock()
            .read_user_bytes(optval_va, 4)
            .map_err(Errno::from_kern_return)?;
        u32::from_le_bytes([raw4[0], raw4[1], raw4[2], raw4[3]])
    } else if optlen >= 1 {
        proc.task
            .vm
            .lock()
            .read_user_bytes(optval_va, 1)
            .map_err(Errno::from_kern_return)?[0] as u32
    } else {
        0
    };
    if proc.fds.lock().get_vsock_id(fd).is_some() {
        if (level, optname) == (0xFFFF, 0x1022) {
            crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.set_fd_nosigpipe(
                proc.pid,
                fd,
                val_u32 != 0,
            );
        }
        return Ok(0);
    }
    let sid = proc.fds.lock().get_socket_id(fd)?;
    if level == crate::kctl_utun::SYSPROTO_CONTROL_DARWIN
        && proc
            .vfs
            .phase25
            .kctl_utun
            .has_utun_session(proc.pid, sid as u64)
        && optval_va != 0
        && optlen >= 4
    {
        match optname {
            crate::kctl_utun::UTUN_OPT_FLAGS => {
                proc.vfs
                    .phase25
                    .kctl_utun
                    .set_utun_flags_raw(proc.pid, sid as u64, val_u32)?;
            }
            crate::kctl_utun::UTUN_OPT_EXT_IFDATA_STATS => {
                proc.vfs
                    .phase25
                    .kctl_utun
                    .set_utun_ext_ifdata_stats_raw(proc.pid, sid as u64, val_u32 != 0)?;
            }
            _ => {}
        }
    }
    if let Some(res) = try_handle_setsockopt(proc, sid, level, optname, optval_va, optlen) {
        return res;
    }
    proc.vfs
        .net_stack
        .set_socket_option(sid, level, optname, val_u32)
        .map_err(Errno::from_net_error)?;
    if (level, optname) == (0xFFFF, 0x1022) {
        crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.set_fd_nosigpipe(
            proc.pid,
            fd,
            val_u32 != 0,
        );
    }
    Ok(0)
}

pub(super) fn handle_sys_getsockopt(
    proc: &Arc<BsdProcess>,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    pump_hw_network_io();
    let fd = frame.arg0_rdi as i32;
    let level = frame.arg1_rsi as i32;
    let optname = frame.arg2_rdx as i32;
    let optval_va = frame.arg3_r10;
    let optlen_va = frame.arg4_r8;
    let vid_opt = proc.fds.lock().get_vsock_id(fd);
    if let Some(vid) = vid_opt {
        let (rd_avail, _) = proc.vfs.vsock.poll_readiness(vid);
        let nosig = crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
            .get_fd_nosigpipe(proc.pid, fd);
        let payload: Vec<u8> = match (level, optname) {
            (0xFFFF, 0x1008) => proc.vfs.vsock.socket_type(vid)?.to_le_bytes().to_vec(),
            (0xFFFF, 0x1020) => (rd_avail as i32).to_le_bytes().to_vec(),
            (0xFFFF, 0x1022) => (nosig as i32).to_le_bytes().to_vec(),
            (0xFFFF, 0x1001 | 0x1002) => 65536i32.to_le_bytes().to_vec(),
            (0xFFFF, 0x1083) => vec![0u8; 8],
            (0, 1) => {
                let mut xu = vec![0u8; 76];
                xu[4..8].copy_from_slice(&proc.euid.load(core::sync::atomic::Ordering::Acquire).to_le_bytes());
                xu[8..10].copy_from_slice(&1i16.to_le_bytes());
                xu[12..16].copy_from_slice(&proc.egid.load(core::sync::atomic::Ordering::Acquire).to_le_bytes());
                xu
            }
            (0, 2 | 3) => (proc.pid as i32).to_le_bytes().to_vec(),
            _ => 0i32.to_le_bytes().to_vec(),
        };
        ConnectxSubsystem::write_clamped_sockopt(proc, optval_va, optlen_va, &payload)?;
        return Ok(0);
    }
    let sid = proc.fds.lock().get_socket_id(fd)?;
    if level == crate::kctl_utun::SYSPROTO_CONTROL_DARWIN
        && proc
            .vfs
            .phase25
            .kctl_utun
            .has_utun_session(proc.pid, sid as u64)
    {
        match optname {
            crate::kctl_utun::UTUN_OPT_IFNAME => {
                let ifname = proc
                    .vfs
                    .phase25
                    .kctl_utun
                    .get_utun_ifname_raw(proc.pid, sid as u64)?;
                let mut cbytes = ifname.into_bytes();
                cbytes.push(0);
                ConnectxSubsystem::write_clamped_sockopt(proc, optval_va, optlen_va, &cbytes)?;
                return Ok(0);
            }
            crate::kctl_utun::UTUN_OPT_FLAGS => {
                let fl = proc
                    .vfs
                    .phase25
                    .kctl_utun
                    .get_utun_flags_raw(proc.pid, sid as u64)?;
                ConnectxSubsystem::write_clamped_sockopt(
                    proc,
                    optval_va,
                    optlen_va,
                    &fl.to_le_bytes(),
                )?;
                return Ok(0);
            }
            _ => {}
        }
    }
    if level == 0 && optname == 1 && proc.vfs.net_stack.socket_domain(sid) != Ok(1) {
        let _ = ConnectxSubsystem::read_getsockopt_cap(proc, optlen_va, 0)?;
        if optlen_va != 0 {
            proc.task
                .vm
                .lock()
                .write_user_bytes(optlen_va, &0u32.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }
        return Ok(0);
    }
    if let Some(res) = try_handle_getsockopt(proc, sid, level, optname, optval_va, optlen_va) {
        return res;
    }
    let payload = proc
        .vfs
        .net_stack
        .get_socket_option_bytes(sid, level, optname)
        .map_err(Errno::from_net_error)?;
    ConnectxSubsystem::write_clamped_sockopt(proc, optval_va, optlen_va, &payload)?;
    Ok(0)
}

pub(super) fn handle_sys_getsock_or_peer_name(
    proc: &Arc<BsdProcess>,
    num: u32,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    let fd = frame.arg0_rdi as i32;
    let addr_va = frame.arg1_rsi;
    let len_va = frame.arg2_rdx;
    let vid_opt = proc.fds.lock().get_vsock_id(fd);
    if let Some(vid) = vid_opt {
        let enc = if num == SYS_GETSOCKNAME {
            proc.vfs.vsock.getsockname(vid)?
        } else {
            proc.vfs.vsock.getpeername(vid)?
        };
        ConnectxSubsystem::write_clamped_sockaddr(proc, addr_va, len_va, &enc)?;
        return Ok(0);
    }
    let sid = proc.fds.lock().get_socket_id(fd)?;
    let wire = if num == SYS_GETSOCKNAME {
        proc.vfs.net_stack.getsockname_wire(sid)
    } else {
        proc.vfs.net_stack.getpeername_wire(sid)
    }
    .map_err(Errno::from_net_error)?;
    ConnectxSubsystem::write_clamped_sockaddr(proc, addr_va, len_va, &wire)?;
    Ok(0)
}

pub(super) fn handle_sys_listen(proc: &Arc<BsdProcess>, frame: &SyscallFrame) -> BsdResult<i64> {
    let fd = frame.arg0_rdi as i32;
    let vid_opt = proc.fds.lock().get_vsock_id(fd);
    if let Some(vid) = vid_opt {
        proc.vfs.vsock.listen(vid, frame.arg1_rsi as i32)?;
        return Ok(0);
    }
    let sid = proc.fds.lock().get_socket_id(fd)?;
    proc.vfs
        .net_stack
        .listen(sid)
        .map_err(Errno::from_net_error)?;
    Ok(0)
}

/// Handles Darwin BSD `#134 shutdown(int s, int how)`:
/// passes `how = frame.arg1_rsi as i32` (`SHUT_RD = 0`, `SHUT_WR = 1`, `SHUT_RDWR = 2`, returning
/// `EINVAL` on invalid `how`) to `net_stack.shutdown_how(sid, how)` and wakes blocked `poll`/`select`/`kqueue` waiters.
pub(super) fn handle_sys_shutdown(proc: &Arc<BsdProcess>, frame: &SyscallFrame) -> BsdResult<i64> {
    let fd = frame.arg0_rdi as i32;
    let how = frame.arg1_rsi as i32;
    let vid_opt = proc.fds.lock().get_vsock_id(fd);
    if let Some(vid) = vid_opt {
        proc.vfs.vsock.shutdown(vid, how)?;
        crate::sched::note_sched_async_wake();
        return Ok(0);
    }
    let sid = proc.fds.lock().get_socket_id(fd)?;
    proc.vfs
        .net_stack
        .shutdown_how(sid, how)
        .map_err(Errno::from_net_error)?;
    pump_hw_network_io();
    crate::sched::note_sched_async_wake();
    Ok(0)
}
