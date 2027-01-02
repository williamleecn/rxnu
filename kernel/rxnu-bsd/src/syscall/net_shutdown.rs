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

use alloc::collections::BTreeMap;
use rxnu_hal::sync::IrqRwLock;

const VSOCK_SOCKOPT_SHARDS: usize = 16;
const MAX_VSOCK_SOCKOPT_PER_SHARD: usize = 256; // 16 * 256 = 4096 total

#[repr(align(64))]
struct AlignedVsockSockoptShard(IrqRwLock<BTreeMap<(u32, i32, i32), Vec<u8>>>);

impl AlignedVsockSockoptShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[inline]
fn vsock_sockopt_shard(
    vid: u32,
    level: i32,
    optname: i32,
) -> &'static IrqRwLock<BTreeMap<(u32, i32, i32), Vec<u8>>> {
    let mut z = (vid as u64)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ ((level as u32 as u64) << 32)
        ^ (optname as u32 as u64);
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    &VSOCK_SOCKOPTS[((z ^ (z >> 31)) as usize) & (VSOCK_SOCKOPT_SHARDS - 1)].0
}

static VSOCK_SOCKOPTS: [AlignedVsockSockoptShard; VSOCK_SOCKOPT_SHARDS] = [
    AlignedVsockSockoptShard::new(), AlignedVsockSockoptShard::new(),
    AlignedVsockSockoptShard::new(), AlignedVsockSockoptShard::new(),
    AlignedVsockSockoptShard::new(), AlignedVsockSockoptShard::new(),
    AlignedVsockSockoptShard::new(), AlignedVsockSockoptShard::new(),
    AlignedVsockSockoptShard::new(), AlignedVsockSockoptShard::new(),
    AlignedVsockSockoptShard::new(), AlignedVsockSockoptShard::new(),
    AlignedVsockSockoptShard::new(), AlignedVsockSockoptShard::new(),
    AlignedVsockSockoptShard::new(), AlignedVsockSockoptShard::new(),
];

fn is_darwin_vsock_sockopt(level: i32, optname: i32) -> bool {
    level == rxnu_net::SOL_SOCKET_DARWIN
        && matches!(
            optname,
            rxnu_net::SO_TIMESTAMP_MONOTONIC
                | rxnu_net::SO_RANDOMPORT
                | rxnu_net::SO_NP_EXTENSIONS
                | rxnu_net::SO_TRAFFIC_CLASS
                | rxnu_net::SO_DELEGATED
                | rxnu_net::SO_DELEGATED_UUID
                | rxnu_net::SO_NECP_ATTRIBUTES
                | rxnu_net::SO_NECP_CLIENTUUID
                | rxnu_net::SO_NET_SERVICE_TYPE
                | rxnu_net::SO_NECP_LISTENUUID
        )
}

pub(super) fn set_vsock_sockopt(vid: u32, level: i32, optname: i32, raw: &[u8]) {
    if !is_darwin_vsock_sockopt(level, optname) {
        return;
    }
    let stored = match optname {
        rxnu_net::SO_DELEGATED_UUID
        | rxnu_net::SO_NECP_CLIENTUUID
        | rxnu_net::SO_NECP_LISTENUUID => {
            let mut out = vec![0u8; 16];
            let n = raw.len().min(16);
            out[..n].copy_from_slice(&raw[..n]);
            out
        }
        rxnu_net::SO_NP_EXTENSIONS => {
            let mut out = vec![0u8; 8];
            let n = raw.len().min(8);
            out[..n].copy_from_slice(&raw[..n]);
            out
        }
        _ => {
            let mut out = vec![0u8; 4];
            let n = raw.len().min(4);
            out[..n].copy_from_slice(&raw[..n]);
            out
        }
    };
    let mut map = vsock_sockopt_shard(vid, level, optname).write();
    if map.len() >= MAX_VSOCK_SOCKOPT_PER_SHARD && !map.contains_key(&(vid, level, optname)) {
        if let Some(first) = map.keys().next().copied() {
            map.remove(&first);
        }
    }
    map.insert((vid, level, optname), stored);
}

pub(super) fn get_vsock_sockopt(vid: u32, level: i32, optname: i32) -> Option<Vec<u8>> {
    if !is_darwin_vsock_sockopt(level, optname) {
        return None;
    }
    vsock_sockopt_shard(vid, level, optname)
        .read()
        .get(&(vid, level, optname))
        .cloned()
}

pub(crate) fn snapshot_proc_socket_cred(proc: &BsdProcess) -> rxnu_net::SocketPeerCred {
    let egid = proc.egid.load(core::sync::atomic::Ordering::Acquire);
    let mut groups = [0u32; 16];
    groups[0] = egid;
    rxnu_net::SocketPeerCred {
        pid: proc.pid,
        euid: proc.euid.load(core::sync::atomic::Ordering::Acquire),
        egid,
        groups,
        ngroups: 1,
    }
}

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
    proc.vfs.net_stack.set_socket_owner_cred(sid, snapshot_proc_socket_cred(proc));
    note_socket_opened(&proc.vfs.net_stack, sid, TcpSocketOrigin::ClientOrListener);
    let fd = proc.fds.lock().alloc_socket_fd(sid)?;
    Ok(fd as i64)
}

pub(super) fn handle_sys_socketpair(
    proc: &Arc<BsdProcess>,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    crate::syscall::mem_fs_sock_p68::validate_socketpair_args_p68(frame)?;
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
    let cred = snapshot_proc_socket_cred(proc);
    proc.vfs.net_stack.set_socket_owner_pid(sid_a, proc.pid);
    proc.vfs.net_stack.set_socket_owner_pid(sid_b, proc.pid);
    proc.vfs.net_stack.set_socket_owner_cred(sid_a, cred);
    proc.vfs.net_stack.set_socket_owner_cred(sid_b, cred);
    proc.vfs.net_stack.set_socket_peer_cred(sid_a, cred);
    proc.vfs.net_stack.set_socket_peer_cred(sid_b, cred);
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
    let addr_len = crate::syscall::mem_fs_sock_p68::validate_bind_args_p68(frame)?;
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
            let cwd = proc.cwd.read().clone();
            if let Ok(abs_p) = crate::vfs::resolve_cwd_path(&cwd, sun_p) {
                let canon_p = crate::connectx::ConnectxSubsystem::canonicalize_unix_socket_path(
                    proc, &abs_p,
                );
                let _ = proc.vfs.insert_file_with_mode(&canon_p, 0o140755, vec![]);
                proc.vfs.net_stack.set_unix_socket_path(sid, &canon_p);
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
    proc.vfs.net_stack.set_socket_owner_cred(peer_sid, snapshot_proc_socket_cred(proc));
    proc.vfs.net_stack.latch_connected_peer_creds(peer_sid);
    note_socket_opened(&proc.vfs.net_stack, peer_sid, TcpSocketOrigin::AcceptedServer);
    let new_fd = proc.fds.lock().alloc_socket_fd(peer_sid)?;
    if addr_va != 0 {
        ConnectxSubsystem::write_clamped_sockaddr(proc, addr_va, addrlen_va, &peer_wire)?;
    }
    Ok(new_fd as i64)
}

pub(crate) fn handle_sys_setsockopt(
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
    if let Some(vid) = proc.fds.lock().get_vsock_id(fd) {
        if (level, optname) == (0xFFFF, 0x1022) {
            crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.set_fd_nosigpipe(
                proc.pid,
                fd,
                val_u32 != 0,
            );
        } else if is_darwin_vsock_sockopt(level, optname) {
            let raw_bytes = if optlen > 0 {
                proc.task
                    .vm
                    .lock()
                    .read_user_bytes(optval_va, optlen.min(64))
                    .map_err(Errno::from_kern_return)?
            } else {
                Vec::new()
            };
            set_vsock_sockopt(vid, level, optname, &raw_bytes);
        }
        return Ok(0);
    }
    let sid = proc.fds.lock().get_socket_id(fd)?;
    if level == rxnu_net::SOL_SOCKET_DARWIN
        && crate::net_tracker_qos_consts::is_darwin_private_sockopt(optname)
    {
        let raw_bytes = if optlen > 0 {
            proc.task
                .vm
                .lock()
                .read_user_bytes(optval_va, optlen.min(64))
                .map_err(Errno::from_kern_return)?
        } else {
            Vec::new()
        };
        proc.vfs
            .net_tracker_qos
            .set_socket_private_opt(proc, sid, optname, &raw_bytes)?;
        return Ok(0);
    }
    if level == rxnu_net::SOL_SOCKET_DARWIN
        && matches!(
            optname,
            crate::syscall::sockopt_pipe_p73::SO_LABEL_DARWIN
                | crate::syscall::sockopt_pipe_p73::SO_PEERLABEL_DARWIN
        )
    {
        return crate::syscall::sockopt_pipe_p73::handle_so_label_setsockopt(
            proc, sid, optname, optval_va, optlen,
        );
    }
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
    let raw_bytes = if optlen > 0 {
        proc.task
            .vm
            .lock()
            .read_user_bytes(optval_va, optlen.min(1024))
            .map_err(Errno::from_kern_return)?
    } else {
        Vec::new()
    };
    let ok = proc
        .vfs
        .net_stack
        .set_socket_option_bytes(sid, level, optname, &raw_bytes)
        .map_err(Errno::from_net_error)?;
    if !ok
        && !proc.task.is_native_ipc()
        && level != crate::kctl_utun::SYSPROTO_CONTROL_DARWIN
        && level != rxnu_net::SOL_LOCAL
    {
        return Err(Errno::Enoprotoopt);
    }
    if (level, optname) == (0xFFFF, 0x1022) {
        crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.set_fd_nosigpipe(
            proc.pid,
            fd,
            val_u32 != 0,
        );
    }
    Ok(0)
}

#[path = "net_shutdown_get_p65.rs"]
mod net_shutdown_get_p65;
pub(crate) use self::net_shutdown_get_p65::{handle_sys_getsockopt, handle_sys_getsock_or_peer_name, handle_sys_shutdown};
