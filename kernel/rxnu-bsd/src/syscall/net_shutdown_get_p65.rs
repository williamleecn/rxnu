#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — getsockopt/getsockname/listen helpers.

use super::*;

fn build_peer_audit_token(
    proc: &BsdProcess,
    peer_pid: u32,
    fallback_euid: u32,
    fallback_egid: u32,
) -> [u8; 32] {
    let vals = if peer_pid == proc.pid {
        proc.task.current_audit_token().vals
    } else {
        let task_opt = proc
            .vfs
            .proc_signals
            .read()
            .get(&peer_pid)
            .and_then(|m| m.task.upgrade());
        if let Some(t) = task_opt {
            t.current_audit_token().vals
        } else {
            [0, fallback_euid, fallback_egid, fallback_euid, fallback_egid, peer_pid, 0, 1]
        }
    };
    let mut tok = [0u8; 32];
    for (i, w) in vals.iter().enumerate() {
        tok[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    tok
}

pub(crate) fn handle_sys_getsockopt(
    proc: &Arc<BsdProcess>,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    pump_hw_network_io();
    let fd = frame.arg0_rdi as i32;
    let level = frame.arg1_rsi as i32;
    let optname = frame.arg2_rdx as i32;
    let optval_va = frame.arg3_r10;
    let optlen_va = frame.arg4_r8;
    let vid_opt = proc.fds.read().get_vsock_id(fd);
    if let Some(vid) = vid_opt {
        let (rd_avail, _) = proc.vfs.vsock.poll_readiness(vid);
        let nosig = crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
            .get_fd_nosigpipe(proc.pid, fd);
        let payload: Vec<u8> = match (level, optname) {
            (0xFFFF, 0x1007) => 0i32.to_le_bytes().to_vec(),
            (0xFFFF, 0x1008) => proc.vfs.vsock.socket_type(vid)?.to_le_bytes().to_vec(),
            (0xFFFF, 0x1020) => (rd_avail as i32).to_le_bytes().to_vec(),
            (0xFFFF, 0x1022) => (nosig as i32).to_le_bytes().to_vec(),
            (0xFFFF, 0x1001 | 0x1002) => 65536i32.to_le_bytes().to_vec(),
            (0xFFFF, 0x1003 | 0x1004) => 1i32.to_le_bytes().to_vec(),
            (0xFFFF, 0x0080) => vec![0u8; 8],
            (0xFFFF, 0x1083) => get_vsock_sockopt(vid, level, optname).unwrap_or_else(|| vec![0u8; 8]),
            (0xFFFF, 0x1108 | 0x1111 | 0x1120) => {
                get_vsock_sockopt(vid, level, optname).unwrap_or_else(|| vec![0u8; 16])
            }
            (0xFFFF, 0x1005 | 0x1006) => vec![0u8; 16],
            (0xFFFF, 0x0800 | 0x1082 | 0x1086 | 0x1107 | 0x1109 | 0x1116) => {
                get_vsock_sockopt(vid, level, optname)
                    .unwrap_or_else(|| 0i32.to_le_bytes().to_vec())
            }
            (0xFFFF, 0x0004 | 0x0008 | 0x0010 | 0x0020 | 0x0200 | 0x1080..=0x11FF) => {
                0i32.to_le_bytes().to_vec()
            }
            (0, 7..=64) => 0i32.to_le_bytes().to_vec(),
            (0, 1..=6) => {
                let peer_pid = proc.vfs.vsock.connected_peer_pid(vid)?;
                let (p_uid, p_gid) = proc
                    .vfs
                    .proc_signals
                    .read()
                    .get(&peer_pid)
                    .map(|m| (m.uid.load(core::sync::atomic::Ordering::Acquire), m.gid.load(core::sync::atomic::Ordering::Acquire)))
                    .unwrap_or((0, 0));
                match optname {
                    1 => {
                        let mut xu = vec![0u8; 76];
                        xu[4..8].copy_from_slice(&p_uid.to_le_bytes());
                        xu[8..10].copy_from_slice(&1i16.to_le_bytes());
                        xu[12..16].copy_from_slice(&p_gid.to_le_bytes());
                        xu
                    }
                    2 | 3 => (peer_pid as i32).to_le_bytes().to_vec(),
                    4 | 5 => vec![0u8; 16],
                    _ => build_peer_audit_token(proc, peer_pid, p_uid, p_gid).to_vec(),
                }
            }
            _ => return Err(Errno::Enoprotoopt),
        };
        ConnectxSubsystem::write_clamped_sockopt(proc, optval_va, optlen_va, &payload)?;
        return Ok(0);
    }
    let sid = proc.fds.read().get_socket_id(fd)?;
    if level == rxnu_net::SOL_SOCKET_DARWIN
        && crate::net_tracker_qos_consts::is_darwin_private_sockopt(optname)
    {
        let payload = proc
            .vfs
            .net_tracker_qos
            .get_socket_private_opt(sid, optname)?;
        ConnectxSubsystem::write_clamped_sockopt(proc, optval_va, optlen_va, &payload)?;
        return Ok(0);
    }
    if level == rxnu_net::SOL_SOCKET_DARWIN
        && matches!(
            optname,
            crate::syscall::sockopt_pipe_p73::SO_LABEL_DARWIN
                | crate::syscall::sockopt_pipe_p73::SO_PEERLABEL_DARWIN
        )
    {
        return crate::syscall::sockopt_pipe_p73::handle_so_label_getsockopt(
            proc, sid, optname, optval_va, optlen_va,
        );
    }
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
    if level == rxnu_net::SOL_LOCAL {
        if proc.vfs.net_stack.socket_domain(sid) == Ok(1) {
            if !matches!(
                optname,
                rxnu_net::LOCAL_PEERCRED
                    | rxnu_net::LOCAL_PEERPID
                    | rxnu_net::LOCAL_PEEREPID
                    | rxnu_net::LOCAL_PEERUUID
                    | rxnu_net::LOCAL_PEEREUUID
                    | rxnu_net::LOCAL_PEERTOKEN
            ) {
                return Err(Errno::Enoprotoopt);
            }
            let pc = proc
                .vfs
                .net_stack
                .get_socket_peer_cred(sid)
                .ok_or(Errno::Enotconn)?;
            let payload: Vec<u8> = match optname {
                rxnu_net::LOCAL_PEERCRED => {
                    let mut xu = vec![0u8; 76];
                    let ng = (pc.ngroups as usize).clamp(1, 16);
                    xu[4..8].copy_from_slice(&pc.euid.to_le_bytes());
                    xu[8..10].copy_from_slice(&(ng as i16).to_le_bytes());
                    for i in 0..ng {
                        let off = 12 + i * 4;
                        xu[off..off + 4].copy_from_slice(&pc.groups[i].to_le_bytes());
                    }
                    xu
                }
                rxnu_net::LOCAL_PEERPID | rxnu_net::LOCAL_PEEREPID => {
                    (pc.pid as i32).to_le_bytes().to_vec()
                }
                rxnu_net::LOCAL_PEERUUID | rxnu_net::LOCAL_PEEREUUID => vec![0u8; 16],
                _ => build_peer_audit_token(proc, pc.pid, pc.euid, pc.egid).to_vec(),
            };
            ConnectxSubsystem::write_clamped_sockopt(proc, optval_va, optlen_va, &payload)?;
            return Ok(0);
        } else if optname == rxnu_net::LOCAL_PEERCRED {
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
    }
    if let Some(res) = try_handle_getsockopt(proc, sid, level, optname, optval_va, optlen_va) {
        return res;
    }
    let payload = match proc
        .vfs
        .net_stack
        .get_socket_option_bytes_checked(sid, level, optname)
        .map_err(Errno::from_net_error)?
    {
        Some(p) => p,
        None if proc.task.is_native_ipc() => 0i32.to_le_bytes().to_vec(),
        None => return Err(Errno::Enoprotoopt),
    };
    ConnectxSubsystem::write_clamped_sockopt(proc, optval_va, optlen_va, &payload)?;
    Ok(0)
}

pub(crate) fn handle_sys_getsock_or_peer_name(
    proc: &Arc<BsdProcess>,
    num: u32,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    let fd = frame.arg0_rdi as i32;
    let addr_va = frame.arg1_rsi;
    let len_va = frame.arg2_rdx;
    let vid_opt = proc.fds.read().get_vsock_id(fd);
    if let Some(vid) = vid_opt {
        let enc = if num == SYS_GETSOCKNAME {
            proc.vfs.vsock.getsockname(vid)?
        } else {
            proc.vfs.vsock.getpeername(vid)?
        };
        ConnectxSubsystem::write_clamped_sockaddr(proc, addr_va, len_va, &enc)?;
        return Ok(0);
    }
    let sid = proc.fds.read().get_socket_id(fd)?;
    let wire = if num == SYS_GETSOCKNAME {
        proc.vfs.net_stack.getsockname_wire(sid)
    } else {
        proc.vfs.net_stack.getpeername_wire(sid)
    }
    .map_err(Errno::from_net_error)?;
    ConnectxSubsystem::write_clamped_sockaddr(proc, addr_va, len_va, &wire)?;
    Ok(0)
}

/// Handles Darwin BSD `#134 shutdown(int s, int how)`:
/// passes `how = frame.arg1_rsi as i32` (`SHUT_RD = 0`, `SHUT_WR = 1`, `SHUT_RDWR = 2`, returning
/// `EINVAL` on invalid `how`) to `net_stack.shutdown_how(sid, how)` and wakes blocked `poll`/`select`/`kqueue` waiters.
pub(crate) fn handle_sys_shutdown(proc: &Arc<BsdProcess>, frame: &SyscallFrame) -> BsdResult<i64> {
    let fd = frame.arg0_rdi as i32;
    let how = frame.arg1_rsi as i32;
    let vid_opt = proc.fds.read().get_vsock_id(fd);
    if let Some(vid) = vid_opt {
        proc.vfs.vsock.shutdown(vid, how)?;
        crate::sched::note_sched_async_wake();
        return Ok(0);
    }
    let sid = proc.fds.read().get_socket_id(fd)?;
    proc.vfs
        .net_stack
        .shutdown_how(sid, how)
        .map_err(Errno::from_net_error)?;
    pump_hw_network_io();
    crate::sched::note_sched_async_wake();
    Ok(0)
}
