//! Darwin BSD Sockets (`socket`/`socketpair`/`connect`/`sendmsg`/`recvmsg` + `AF_INET6` + `AF_UNIX` + `PF_SYSTEM` + `SCM_RIGHTS`) & `ioctl` Syscalls.

use super::*;
use crate::connectx::ConnectxSubsystem;
use rxnu_net::{SockAddrIn6, AF_INET6, AF_SYSTEM, SOCK_STREAM};

#[path = "net_shutdown.rs"]
mod net_shutdown;

const MSG_CTRUNC_DARWIN: i32 = 0x20;

fn recvfrom_blocking_aware(
    proc: &BsdProcess,
    fd: i32,
    sid: u32,
    kbuf: &mut [u8],
    is_native: bool,
) -> BsdResult<(usize, Option<SockAddrIn>)> {
    let is_nb = proc.fds.lock().is_fd_nonblocking(fd);
    match proc.vfs.net_stack.recvfrom(sid, kbuf) {
        Ok(res) => return Ok(res),
        Err(rxnu_net::NetError::WouldBlock)
            if !is_nb && is_native && proc.vfs.net_stack.is_icmp_socket(sid) => {}
        Err(e) => return Err(Errno::from_net_error(e)),
    }
    let deadline = monotonic_ns().saturating_add(50_000_000);
    while monotonic_ns() < deadline {
        pump_hw_network_io();
        if proc.signals.lock().has_deliverable_signal() {
            return Err(Errno::Eintr);
        }
        match proc.vfs.net_stack.recvfrom(sid, kbuf) {
            Ok(res) => return Ok(res),
            Err(rxnu_net::NetError::WouldBlock) => core::hint::spin_loop(),
            Err(e) => return Err(Errno::from_net_error(e)),
        }
    }
    Err(Errno::Eagain)
}

fn recvfrom_cmsg_blocking_aware(
    proc: &BsdProcess,
    fd: i32,
    sid: u32,
    kbuf: &mut [u8],
    is_native: bool,
) -> BsdResult<(usize, Option<SockAddrIn>, usize, bool)> {
    let is_nb = proc.fds.lock().is_fd_nonblocking(fd);
    match proc.vfs.net_stack.recvfrom_cmsg_aware(sid, kbuf) {
        Ok(res) => return Ok(res),
        Err(rxnu_net::NetError::WouldBlock)
            if !is_nb && is_native && proc.vfs.net_stack.is_icmp_socket(sid) => {}
        Err(e) => return Err(Errno::from_net_error(e)),
    }
    let deadline = monotonic_ns().saturating_add(50_000_000);
    while monotonic_ns() < deadline {
        pump_hw_network_io();
        if proc.signals.lock().has_deliverable_signal() {
            return Err(Errno::Eintr);
        }
        match proc.vfs.net_stack.recvfrom_cmsg_aware(sid, kbuf) {
            Ok(res) => return Ok(res),
            Err(rxnu_net::NetError::WouldBlock) => core::hint::spin_loop(),
            Err(e) => return Err(Errno::from_net_error(e)),
        }
    }
    Err(Errno::Eagain)
}

#[inline]
fn is_stream_send_broken_pipe(proc: &BsdProcess, sid: u32) -> bool {
    proc.vfs.net_stack.is_loopback_stream_peer_closed(sid)
        || (proc.vfs.net_stack.socket_type(sid) == Ok(SOCK_STREAM)
            && proc.vfs.net_stack.is_socket_shut_wr(sid))
}

impl XnuSyscallRouter {
    pub(super) fn try_handle_net_kq_syscall(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        _stats: &mut SyscallStats,
        is_native: bool,
    ) -> Option<BsdResult<i64>> {
        let mut handled = true;
        let res: BsdResult<i64> = (|| {
            match num {
                SYS_SOCKET => net_shutdown::handle_sys_socket(proc, frame),
                SYS_SOCKETPAIR => net_shutdown::handle_sys_socketpair(proc, frame),
                SYS_BIND => net_shutdown::handle_sys_bind(proc, frame),
                SYS_SETSOCKOPT => net_shutdown::handle_sys_setsockopt(proc, frame),
                SYS_GETSOCKOPT => net_shutdown::handle_sys_getsockopt(proc, frame),
                SYS_GETSOCKNAME | SYS_GETPEERNAME => {
                    net_shutdown::handle_sys_getsock_or_peer_name(proc, num, frame)
                }
                SYS_LISTEN => net_shutdown::handle_sys_listen(proc, frame),
                SYS_ACCEPT | SYS_ACCEPT_NOCANCEL => net_shutdown::handle_sys_accept(proc, frame),

                SYS_CONNECT | SYS_CONNECT_NOCANCEL => {
                    let fd = frame.arg0_rdi as i32;
                    let addr_va = frame.arg1_rsi;
                    let addr_len = (frame.arg2_rdx as usize).min(128);
                    if addr_len < 2 {
                        return Err(Errno::Einval);
                    }
                    let vid_opt = proc.fds.lock().get_vsock_id(fd);
                    if let Some(vid) = vid_opt {
                        if addr_len < 12 {
                            return Err(Errno::Einval);
                        }
                        let raw = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(addr_va, addr_len)
                            .map_err(Errno::from_kern_return)?;
                        proc.vfs.vsock.connect(vid, &raw)?;
                        return Ok(0);
                    }
                    let (sid, is_nb) = {
                        let fg = proc.fds.lock();
                        (fg.get_socket_id(fd)?, fg.is_fd_nonblocking(fd))
                    };
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(addr_va, addr_len)
                        .map_err(Errno::from_kern_return)?;
                    let fam = if raw[1] != 0 { raw[1] } else { raw[0] };
                    if fam == 1 {
                        ConnectxSubsystem::connect_unix_destination(proc, sid, &raw)?;
                        return Ok(0);
                    }
                    if fam == AF_SYSTEM || proc.vfs.net_stack.socket_domain(sid) == Ok(AF_SYSTEM) {
                        if addr_len < 12 {
                            return Err(Errno::Einval);
                        }
                        if let Some(sctl) = crate::kctl_utun::SockaddrCtlWire::decode(&raw) {
                            if sctl.sc_id == crate::kctl_utun::KCTL_ID_UTUN_CONTROL {
                                let euid = proc.euid.load(Ordering::Acquire);
                                let _ = proc.vfs.phase25.kctl_utun.connect_utun_session_raw(
                                    euid,
                                    proc.pid,
                                    sid as u64,
                                    sctl.sc_unit,
                                )?;
                            }
                        }
                        proc.vfs
                            .net_stack
                            .connect_pf_system(sid, &raw)
                            .map_err(Errno::from_net_error)?;
                        return Ok(0);
                    }
                    if fam == AF_INET6 {
                        if addr_len < SockAddrIn6::SIZE {
                            return Err(Errno::Einval);
                        }
                        let sa6 = SockAddrIn6::decode_darwin(&raw[..SockAddrIn6::SIZE])
                            .map_err(Errno::from_net_error)?;
                        proc.vfs
                            .net_stack
                            .connect_v6(sid, sa6)
                            .map_err(Errno::from_net_error)?;
                        return Ok(0);
                    }
                    if addr_len < SockAddrIn::SIZE {
                        return Err(Errno::Einval);
                    }
                    let sa = SockAddrIn::decode_darwin(&raw[..SockAddrIn::SIZE])
                        .map_err(Errno::from_net_error)?;
                    proc.vfs
                        .net_stack
                        .connect(sid, sa)
                        .map_err(Errno::from_net_error)?;
                    pump_hw_network_io();
                    let (_, wr_ready) = proc.vfs.net_stack.poll_readiness(sid);
                    if sa.ip[0] != 127 && !wr_ready {
                        if is_nb {
                            return Err(Errno::Einprogress);
                        }
                        let deadline = monotonic_ns().saturating_add(1_500_000_000);
                        while monotonic_ns() < deadline {
                            pump_hw_network_io();
                            let (_, w) = proc.vfs.net_stack.poll_readiness(sid);
                            if w {
                                break;
                            }
                            core::hint::spin_loop();
                        }
                    }
                    Ok(0)
                }
                SYS_CONNECTX => match proc.vfs.connectx.handle_sys_connectx(proc, frame) {
                    Ok(v) => Ok(v),
                    Err(Errno::Einval | Errno::Eafnosupport) if is_native => Err(Errno::Enotsup),
                    Err(e) => Err(e),
                },
                SYS_DISCONNECTX => proc.vfs.connectx.handle_sys_disconnectx(proc, frame),
                SYS_PEELOFF => proc.vfs.connectx.handle_sys_peeloff(proc, frame),

                SYS_SENDTO | SYS_SENDTO_NOCANCEL => {
                    let fd = frame.arg0_rdi as i32;
                    let buf_va = frame.arg1_rsi;
                    let len = (frame.arg2_rdx as usize).min(65536);
                    let to_va = frame.arg4_r8;
                    let to_len = (frame.arg5_r9 as usize).min(128);
                    let vid_opt = proc.fds.lock().get_vsock_id(fd);
                    if let Some(vid) = vid_opt {
                        let kbuf = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(buf_va, len)
                            .map_err(Errno::from_kern_return)?;
                        let sent = proc.vfs.vsock.send_stream(vid, &kbuf)?;
                        return Ok(sent as i64);
                    }
                    let sid = proc.fds.lock().get_socket_id(fd)?;
                    if proc.vfs.net_stack.is_ipv6_or_icmp6_socket(sid) {
                        let (kbuf, dst6_opt) = {
                            let mut vm = proc.task.vm.lock();
                            let b = vm
                                .read_user_bytes(buf_va, len)
                                .map_err(Errno::from_kern_return)?;
                            let d = if to_va != 0 && to_len >= SockAddrIn6::SIZE {
                                let raw_sa = vm
                                    .read_user_bytes(to_va, SockAddrIn6::SIZE)
                                    .map_err(Errno::from_kern_return)?;
                                Some(
                                    SockAddrIn6::decode_darwin(&raw_sa)
                                        .map_err(Errno::from_net_error)?,
                                )
                            } else {
                                None
                            };
                            (b, d)
                        };
                        let sent = proc
                            .vfs
                            .net_stack
                            .sendto_v6(sid, &kbuf, dst6_opt)
                            .map_err(Errno::from_net_error)?;
                        pump_hw_network_io();
                        return Ok(sent as i64);
                    }
                    let (kbuf, raw_to_opt) = {
                        let mut vm = proc.task.vm.lock();
                        let b = vm
                            .read_user_bytes(buf_va, len)
                            .map_err(Errno::from_kern_return)?;
                        let r = if to_va != 0 && to_len >= 3 {
                            Some(
                                vm.read_user_bytes(to_va, to_len)
                                    .map_err(Errno::from_kern_return)?,
                            )
                        } else {
                            None
                        };
                        (b, r)
                    };
                    let dst_opt = match raw_to_opt {
                        Some(ref raw_sa)
                            if (if raw_sa[1] != 0 { raw_sa[1] } else { raw_sa[0] }) == 1 =>
                        {
                            let (_, sa, _) = ConnectxSubsystem::resolve_unix_target(proc, raw_sa)?;
                            Some(sa)
                        }
                        Some(ref raw_sa) if raw_sa.len() >= SockAddrIn::SIZE => Some(
                            SockAddrIn::decode_darwin(&raw_sa[..SockAddrIn::SIZE])
                                .map_err(Errno::from_net_error)?,
                        ),
                        Some(_) => return Err(Errno::Einval),
                        None => None,
                    };
                    if dst_opt.is_none() && is_stream_send_broken_pipe(proc, sid) {
                        if !proc.vfs.net_stack.socket_nosigpipe(sid)
                            && crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
                                .get_fd_nosigpipe(proc.pid, fd)
                                == 0
                        {
                            let _ = proc.signals.lock().post_signal(crate::signal::SIGPIPE);
                        }
                        return Err(Errno::Epipe);
                    }
                    let sent = proc
                        .vfs
                        .net_stack
                        .sendto(sid, &kbuf, dst_opt)
                        .map_err(Errno::from_net_error)?;
                    pump_hw_network_io();
                    Ok(sent as i64)
                }

                SYS_SENDMSG | SYS_SENDMSG_NOCANCEL => {
                    let fd = frame.arg0_rdi as i32;
                    let msg_va = frame.arg1_rsi;
                    let sid = proc.fds.lock().get_socket_id(fd)?;
                    let is_v6 = proc.vfs.net_stack.is_ipv6_or_icmp6_socket(sid);
                    let (payload, raw_name_opt, passed_fds) = {
                        let mut vm = proc.task.vm.lock();
                        let mh = vm
                            .read_user_bytes(msg_va, 48)
                            .map_err(Errno::from_kern_return)?;
                        let name_va = u64::from_le_bytes(mh[0..8].try_into().unwrap());
                        let namelen =
                            (u32::from_le_bytes(mh[8..12].try_into().unwrap()) as usize).min(128);
                        let iov_va = u64::from_le_bytes(mh[16..24].try_into().unwrap());
                        let iovlen =
                            (i32::from_le_bytes(mh[24..28].try_into().unwrap()).max(0) as usize)
                                .min(32);
                        let ctrl_va = u64::from_le_bytes(mh[32..40].try_into().unwrap());
                        let ctrllen = (u32::from_le_bytes(mh[40..44].try_into().unwrap()) as usize)
                            .min(4096);
                        let raw_name = if name_va != 0 && namelen >= 3 {
                            Some(
                                vm.read_user_bytes(name_va, namelen)
                                    .map_err(Errno::from_kern_return)?,
                            )
                        } else {
                            None
                        };
                        let raw_iov = if iovlen > 0 {
                            vm.read_user_bytes(iov_va, iovlen * 16)
                                .map_err(Errno::from_kern_return)?
                        } else {
                            Vec::new()
                        };
                        let mut all = Vec::new();
                        for ch in raw_iov.chunks_exact(16) {
                            let b_va = u64::from_le_bytes(ch[0..8].try_into().unwrap());
                            let b_ln = (u64::from_le_bytes(ch[8..16].try_into().unwrap()) as usize)
                                .min(65536);
                            if b_ln > 0 {
                                all.extend_from_slice(
                                    &vm.read_user_bytes(b_va, b_ln)
                                        .map_err(Errno::from_kern_return)?,
                                );
                            }
                        }
                        let mut fds = Vec::new();
                        if ctrl_va != 0 && ctrllen >= 16 {
                            if let Ok(raw_ctrl) = vm.read_user_bytes(ctrl_va, ctrllen) {
                                let mut off = 0usize;
                                while off + 12 <= raw_ctrl.len() {
                                    let clen = u32::from_le_bytes(
                                        raw_ctrl[off..off + 4].try_into().unwrap(),
                                    ) as usize;
                                    if clen < 12 || off + clen > raw_ctrl.len() {
                                        break;
                                    }
                                    let clevel = i32::from_le_bytes(
                                        raw_ctrl[off + 4..off + 8].try_into().unwrap(),
                                    );
                                    let ctype = i32::from_le_bytes(
                                        raw_ctrl[off + 8..off + 12].try_into().unwrap(),
                                    );
                                    if clevel == 0xFFFF && ctype == 1 {
                                        for chunk in raw_ctrl[off + 12..off + clen].chunks_exact(4)
                                        {
                                            fds.push(i32::from_le_bytes(chunk.try_into().unwrap()));
                                        }
                                    }
                                    off += (clen + 3) & !3;
                                }
                            }
                        }
                        (all, raw_name, fds)
                    };
                    let (dst4_opt, dst6_opt, explicit_peer_opt) = match raw_name_opt {
                        Some(ref raw_sa)
                            if (if raw_sa[1] != 0 { raw_sa[1] } else { raw_sa[0] }) == 1 =>
                        {
                            let (peer_sid, sa, _) =
                                ConnectxSubsystem::resolve_unix_target(proc, raw_sa)?;
                            (Some(sa), None, Some(peer_sid))
                        }
                        Some(ref raw_sa) if is_v6 && raw_sa.len() >= SockAddrIn6::SIZE => (
                            None,
                            Some(
                                SockAddrIn6::decode_darwin(&raw_sa[..SockAddrIn6::SIZE])
                                    .map_err(Errno::from_net_error)?,
                            ),
                            None,
                        ),
                        Some(ref raw_sa) if !is_v6 && raw_sa.len() >= SockAddrIn::SIZE => (
                            Some(
                                SockAddrIn::decode_darwin(&raw_sa[..SockAddrIn::SIZE])
                                    .map_err(Errno::from_net_error)?,
                            ),
                            None,
                            None,
                        ),
                        Some(_) => return Err(Errno::Einval),
                        None => (None, None, None),
                    };
                    let open_files = if !passed_fds.is_empty() {
                        let mut files = Vec::with_capacity(passed_fds.len());
                        let fg = proc.fds.lock();
                        for pfd in passed_fds {
                            files.push(fg.clone_open_file_for_ipc(pfd)?);
                        }
                        files
                    } else {
                        Vec::new()
                    };
                    let sent = if is_v6 {
                        proc.vfs
                            .net_stack
                            .sendto_v6(sid, &payload, dst6_opt)
                            .map_err(Errno::from_net_error)?
                    } else {
                        if dst4_opt.is_none() && is_stream_send_broken_pipe(proc, sid) {
                            if !proc.vfs.net_stack.socket_nosigpipe(sid)
                                && crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
                                    .get_fd_nosigpipe(proc.pid, fd)
                                    == 0
                            {
                                let _ = proc.signals.lock().post_signal(crate::signal::SIGPIPE);
                            }
                            return Err(Errno::Epipe);
                        }
                        if !open_files.is_empty() {
                            let peer_opt = explicit_peer_opt
                                .or_else(|| proc.vfs.net_stack.connected_peer_id(sid))
                                .or_else(|| {
                                    proc.vfs
                                        .net_stack
                                        .resolve_peer_socket_id_for_dst(sid, dst4_opt)
                                });
                            if let Some(psid) = peer_opt {
                                proc.vfs.push_scm_rights(psid, open_files);
                                match proc
                                    .vfs
                                    .net_stack
                                    .sendto_with_cmsg(sid, &payload, dst4_opt, true)
                                {
                                    Ok((n, Some(actual_psid))) if actual_psid == psid => n,
                                    Ok((n, _)) => {
                                        proc.vfs.pop_back_scm_rights(psid);
                                        n
                                    }
                                    Err(e) => {
                                        proc.vfs.pop_back_scm_rights(psid);
                                        return Err(Errno::from_net_error(e));
                                    }
                                }
                            } else {
                                proc.vfs
                                    .net_stack
                                    .sendto(sid, &payload, dst4_opt)
                                    .map_err(Errno::from_net_error)?
                            }
                        } else {
                            proc.vfs
                                .net_stack
                                .sendto(sid, &payload, dst4_opt)
                                .map_err(Errno::from_net_error)?
                        }
                    };
                    pump_hw_network_io();
                    Ok(sent as i64)
                }

                SYS_RECVFROM | SYS_RECVFROM_NOCANCEL => {
                    pump_hw_network_io();
                    let fd = frame.arg0_rdi as i32;
                    let buf_va = frame.arg1_rsi;
                    let len = (frame.arg2_rdx as usize).min(65536);
                    let from_va = frame.arg4_r8;
                    let fromlen_va = frame.arg5_r9;
                    let vid_opt = proc.fds.lock().get_vsock_id(fd);
                    if let Some(vid) = vid_opt {
                        let mut kbuf = vec![0u8; len];
                        let n = proc.vfs.vsock.recv_stream(vid, &mut kbuf)?;
                        if n > 0 {
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(buf_va, &kbuf[..n])
                                .map_err(Errno::from_kern_return)?;
                        }
                        return Ok(n as i64);
                    }
                    let sid = proc.fds.lock().get_socket_id(fd)?;
                    let mut kbuf = vec![0u8; len];
                    if proc.vfs.net_stack.is_ipv6_or_icmp6_socket(sid) {
                        let (n, peer6_opt) = proc
                            .vfs
                            .net_stack
                            .recvfrom_v6(sid, &mut kbuf)
                            .map_err(Errno::from_net_error)?;
                        if n > 0 {
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(buf_va, &kbuf[..n])
                                .map_err(Errno::from_kern_return)?;
                        }
                        if from_va != 0 {
                            if let Some((peer6, _)) = peer6_opt {
                                ConnectxSubsystem::write_clamped_sockaddr(
                                    proc,
                                    from_va,
                                    fromlen_va,
                                    &peer6.encode_darwin(),
                                )?;
                            }
                        }
                        return Ok(n as i64);
                    }
                    let (n, peer_opt) = recvfrom_blocking_aware(proc, fd, sid, &mut kbuf, is_native)?;
                    if n > 0 {
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(buf_va, &kbuf[..n])
                            .map_err(Errno::from_kern_return)?;
                    }
                    if from_va != 0 {
                        if proc.vfs.net_stack.socket_domain(sid) == Ok(1) {
                            let wire = proc
                                .vfs
                                .net_stack
                                .getpeername_wire(sid)
                                .unwrap_or_else(|_| alloc::vec![2u8, 1u8]);
                            ConnectxSubsystem::write_clamped_sockaddr(
                                proc,
                                from_va,
                                fromlen_va,
                                &wire,
                            )?;
                        } else if let Some(peer) = peer_opt {
                            ConnectxSubsystem::write_clamped_sockaddr(
                                proc,
                                from_va,
                                fromlen_va,
                                &peer.encode_darwin(),
                            )?;
                        }
                    }
                    Ok(n as i64)
                }

                SYS_RECVMSG | SYS_RECVMSG_NOCANCEL => {
                    pump_hw_network_io();
                    let fd = frame.arg0_rdi as i32;
                    let msg_va = frame.arg1_rsi;
                    let sid = proc.fds.lock().get_socket_id(fd)?;
                    let is_v6 = proc.vfs.net_stack.is_ipv6_or_icmp6_socket(sid);
                    let (name_va, namelen, ctrl_va, ctrllen, iovs) = {
                        let mut vm = proc.task.vm.lock();
                        let mh = vm
                            .read_user_bytes(msg_va, 48)
                            .map_err(Errno::from_kern_return)?;
                        let n_va = u64::from_le_bytes(mh[0..8].try_into().unwrap());
                        let n_ln = u32::from_le_bytes(mh[8..12].try_into().unwrap()) as usize;
                        let iov_va = u64::from_le_bytes(mh[16..24].try_into().unwrap());
                        let iovlen =
                            (i32::from_le_bytes(mh[24..28].try_into().unwrap()).max(0) as usize)
                                .min(32);
                        let c_va = u64::from_le_bytes(mh[32..40].try_into().unwrap());
                        let c_ln = (u32::from_le_bytes(mh[40..44].try_into().unwrap()) as usize)
                            .min(4096);
                        let raw_iov = if iovlen > 0 {
                            vm.read_user_bytes(iov_va, iovlen * 16)
                                .map_err(Errno::from_kern_return)?
                        } else {
                            Vec::new()
                        };
                        let mut list = Vec::with_capacity(iovlen);
                        let mut total_cap = 0usize;
                        for ch in raw_iov.chunks_exact(16) {
                            let b_va = u64::from_le_bytes(ch[0..8].try_into().unwrap());
                            let b_ln = (u64::from_le_bytes(ch[8..16].try_into().unwrap()) as usize)
                                .min(65536);
                            total_cap = total_cap.saturating_add(b_ln);
                            list.push((b_va, b_ln));
                        }
                        (n_va, n_ln, c_va, c_ln, (list, total_cap.min(65536)))
                    };
                    let mut kbuf = vec![0u8; iovs.1];
                    if is_v6 {
                        let (n, peer6_opt) = proc
                            .vfs
                            .net_stack
                            .recvfrom_v6(sid, &mut kbuf)
                            .map_err(Errno::from_net_error)?;
                        let mut vm = proc.task.vm.lock();
                        let mut pos = 0usize;
                        for (b_va, b_ln) in iovs.0 {
                            if pos >= n {
                                break;
                            }
                            let take = (n - pos).min(b_ln);
                            if take > 0 {
                                vm.write_user_bytes(b_va, &kbuf[pos..pos + take])
                                    .map_err(Errno::from_kern_return)?;
                                pos += take;
                            }
                        }
                        if name_va != 0 && namelen > 0 {
                            if let Some((peer6, _)) = peer6_opt {
                                let enc = peer6.encode_darwin();
                                let copy_n = namelen.min(SockAddrIn6::SIZE);
                                vm.write_user_bytes(name_va, &enc[..copy_n])
                                    .map_err(Errno::from_kern_return)?;
                                vm.write_user_bytes(
                                    msg_va + 8,
                                    &(SockAddrIn6::SIZE as u32).to_le_bytes(),
                                )
                                .map_err(Errno::from_kern_return)?;
                            }
                        }
                        let mut written_ctrl = 0u32;
                        if ctrl_va != 0 && ctrllen >= 16 {
                            let (addr6, if_idx) = peer6_opt
                                .map(|(p, idx)| (p.addr, idx))
                                .unwrap_or((SockAddrIn6::LOOPBACK_ADDR, 1));
                            let cmsgs =
                                rxnu_net::encode_darwin_ipv6_pktinfo_hoplimit_cmsgs(addr6, if_idx);
                            let mut fit = 0usize;
                            while fit + 12 <= cmsgs.len() {
                                let cl = u32::from_le_bytes(cmsgs[fit..fit + 4].try_into().unwrap())
                                    as usize;
                                let aligned = (cl + 3) & !3;
                                if cl < 12 || fit + aligned > ctrllen || fit + cl > cmsgs.len() {
                                    break;
                                }
                                fit += aligned;
                            }
                            if fit > 0 {
                                vm.write_user_bytes(ctrl_va, &cmsgs[..fit])
                                    .map_err(Errno::from_kern_return)?;
                                written_ctrl = fit as u32;
                            }
                        }
                        let _ = vm.write_user_bytes(msg_va + 40, &written_ctrl.to_le_bytes());
                        let _ = vm.write_user_bytes(msg_va + 44, &0i32.to_le_bytes());
                        return Ok(n as i64);
                    }

                    let (n, peer_opt, stale_drops, has_cmsg) =
                        recvfrom_cmsg_blocking_aware(proc, fd, sid, &mut kbuf, is_native)?;
                    for _ in 0..stale_drops {
                        let _ = proc.vfs.pop_scm_rights(sid);
                    }
                    let mut new_fds = Vec::new();
                    let mut out_msg_flags = 0i32;
                    if has_cmsg {
                        if let Some(files) = proc.vfs.pop_scm_rights(sid) {
                            let max_fds = if ctrl_va != 0 && ctrllen >= 16 {
                                (ctrllen - 12) / 4
                            } else {
                                0
                            };
                            if max_fds < files.len() {
                                out_msg_flags |= MSG_CTRUNC_DARWIN;
                            }
                            if max_fds > 0 {
                                let mut fg = proc.fds.lock();
                                for f in files.into_iter().take(max_fds) {
                                    match fg.install_open_file(f, false) {
                                        Ok(nfd) => new_fds.push(nfd),
                                        Err(_) => {
                                            out_msg_flags |= MSG_CTRUNC_DARWIN;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    let is_unix = proc.vfs.net_stack.socket_domain(sid) == Ok(1);
                    let unix_peer_wire = if is_unix && name_va != 0 && namelen > 0 {
                        Some(
                            proc.vfs
                                .net_stack
                                .getpeername_wire(sid)
                                .unwrap_or_else(|_| alloc::vec![2u8, 1u8]),
                        )
                    } else {
                        None
                    };
                    let mut vm = proc.task.vm.lock();
                    let mut pos = 0usize;
                    for (b_va, b_ln) in iovs.0 {
                        if pos >= n {
                            break;
                        }
                        let take = (n - pos).min(b_ln);
                        if take > 0 {
                            vm.write_user_bytes(b_va, &kbuf[pos..pos + take])
                                .map_err(Errno::from_kern_return)?;
                            pos += take;
                        }
                    }
                    if name_va != 0 && namelen > 0 {
                        if let Some(ref uwire) = unix_peer_wire {
                            let copy_n = namelen.min(uwire.len());
                            vm.write_user_bytes(name_va, &uwire[..copy_n])
                                .map_err(Errno::from_kern_return)?;
                            vm.write_user_bytes(msg_va + 8, &(uwire.len() as u32).to_le_bytes())
                                .map_err(Errno::from_kern_return)?;
                        } else if let Some(peer) = peer_opt {
                            let enc = peer.encode_darwin();
                            let copy_n = namelen.min(SockAddrIn::SIZE);
                            vm.write_user_bytes(name_va, &enc[..copy_n])
                                .map_err(Errno::from_kern_return)?;
                            vm.write_user_bytes(
                                msg_va + 8,
                                &(SockAddrIn::SIZE as u32).to_le_bytes(),
                            )
                            .map_err(Errno::from_kern_return)?;
                        }
                    }
                    let mut written_ctrl = 0u32;
                    let clen = 12 + 4 * new_fds.len();
                    if !new_fds.is_empty() && ctrl_va != 0 && clen <= ctrllen {
                        let mut cbuf = Vec::with_capacity(clen);
                        cbuf.extend_from_slice(&(clen as u32).to_le_bytes());
                        cbuf.extend_from_slice(&0xFFFFi32.to_le_bytes());
                        cbuf.extend_from_slice(&1i32.to_le_bytes());
                        for nfd in new_fds {
                            cbuf.extend_from_slice(&nfd.to_le_bytes());
                        }
                        vm.write_user_bytes(ctrl_va, &cbuf)
                            .map_err(Errno::from_kern_return)?;
                        written_ctrl = clen as u32;
                    }
                    let _ = vm.write_user_bytes(msg_va + 40, &written_ctrl.to_le_bytes());
                    let _ = vm.write_user_bytes(msg_va + 44, &out_msg_flags.to_le_bytes());
                    Ok(n as i64)
                }

                SYS_SHUTDOWN => net_shutdown::handle_sys_shutdown(proc, frame),

                SYS_IOCTL => super::tty_dev_ioctl::handle_sys_ioctl(
                    proc,
                    frame.arg0_rdi as i32,
                    frame.arg1_rsi,
                    frame.arg2_rdx,
                ),

                _ => {
                    handled = false;
                    Ok(0)
                }
            }
        })();
        if handled { Some(res) } else { None }
    }
}
