#![forbid(unsafe_code)]

//! Darwin BSD Sockets (`socket`/`socketpair`/`connect`/`sendto`/`sendmsg`/`recvfrom`/`recvmsg` +
//! `AF_INET6` + `AF_UNIX` + `PF_SYSTEM` + `SCM_RIGHTS`) & `ioctl` Syscalls.

use super::*;
use crate::connectx::ConnectxSubsystem;
use rxnu_net::{SockAddrIn6, AF_INET6, AF_SYSTEM, SOCK_STREAM};

#[path = "net_msg_io.rs"]
mod net_msg_io;
#[path = "net_shutdown.rs"]
mod net_shutdown;

#[inline]
fn is_stream_send_broken_pipe(proc: &BsdProcess, sid: u32) -> bool {
    proc.vfs.net_stack.is_loopback_stream_peer_closed(sid)
        || (proc.vfs.net_stack.socket_type(sid) == Ok(SOCK_STREAM)
            && proc.vfs.net_stack.is_socket_shut_wr(sid))
}

#[inline]
fn map_net_err(e: rxnu_net::NetError) -> Errno {
    if e == rxnu_net::NetError::Unreachable {
        Errno::Enetunreach
    } else {
        Errno::from_net_error(e)
    }
}

#[inline]
fn maybe_post_sigpipe(proc: &BsdProcess, fd: i32, sid: u32) {
    if !proc.vfs.net_stack.socket_nosigpipe(sid)
        && crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
            .get_fd_nosigpipe(proc.pid, fd)
            == 0
    {
        let _ = proc.signals.lock().post_signal(crate::signal::SIGPIPE);
    }
}

impl XnuSyscallRouter {
    fn handle_v6_sendmsg(
        proc: &Arc<BsdProcess>,
        fd: i32,
        sid: u32,
        msg_va: u64,
    ) -> BsdResult<i64> {
        let (payload, dst6_opt) = {
            let mut vm = proc.task.vm.lock();
            let mh = vm
                .read_user_bytes(msg_va, 48)
                .map_err(Errno::from_kern_return)?;
            let name_va = u64::from_le_bytes(mh[0..8].try_into().unwrap());
            let namelen = (u32::from_le_bytes(mh[8..12].try_into().unwrap()) as usize).min(128);
            let iov_va = u64::from_le_bytes(mh[16..24].try_into().unwrap());
            let iovlen =
                (i32::from_le_bytes(mh[24..28].try_into().unwrap()).max(0) as usize).min(32);
            let dst6 = if name_va != 0 && namelen >= SockAddrIn6::SIZE {
                let raw_sa = vm
                    .read_user_bytes(name_va, SockAddrIn6::SIZE)
                    .map_err(Errno::from_kern_return)?;
                Some(SockAddrIn6::decode_darwin(&raw_sa).map_err(map_net_err)?)
            } else if name_va != 0 && namelen > 0 {
                return Err(Errno::Einval);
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
                let b_ln = (u64::from_le_bytes(ch[8..16].try_into().unwrap()) as usize).min(65536);
                if b_ln > 0 {
                    all.extend_from_slice(
                        &vm.read_user_bytes(b_va, b_ln)
                            .map_err(Errno::from_kern_return)?,
                    );
                }
            }
            (all, dst6)
        };
        if dst6_opt.is_none() && is_stream_send_broken_pipe(proc, sid) {
            maybe_post_sigpipe(proc, fd, sid);
            return Err(Errno::Epipe);
        }
        let sent = proc
            .vfs
            .net_stack
            .sendto_v6(sid, &payload, dst6_opt)
            .map_err(map_net_err)?;
        pump_hw_network_io();
        Ok(sent as i64)
    }

    fn handle_v6_recvmsg(proc: &Arc<BsdProcess>, sid: u32, msg_va: u64) -> BsdResult<i64> {
        pump_hw_network_io();
        let is_icmp = proc.vfs.net_stack.is_icmp_socket(sid);
        let (name_va, namelen, ctrl_va, ctrllen, iovs, total_cap) = {
            let mut vm = proc.task.vm.lock();
            let mh = vm
                .read_user_bytes(msg_va, 48)
                .map_err(Errno::from_kern_return)?;
            let n_va = u64::from_le_bytes(mh[0..8].try_into().unwrap());
            let n_ln = u32::from_le_bytes(mh[8..12].try_into().unwrap()) as usize;
            let iov_va = u64::from_le_bytes(mh[16..24].try_into().unwrap());
            let iovlen =
                (i32::from_le_bytes(mh[24..28].try_into().unwrap()).max(0) as usize).min(32);
            let c_va = u64::from_le_bytes(mh[32..40].try_into().unwrap());
            let c_ln = (u32::from_le_bytes(mh[40..44].try_into().unwrap()) as usize).min(4096);
            let raw_iov = if iovlen > 0 {
                vm.read_user_bytes(iov_va, iovlen * 16)
                    .map_err(Errno::from_kern_return)?
            } else {
                Vec::new()
            };
            let mut list = Vec::with_capacity(iovlen);
            let mut cap = 0usize;
            for ch in raw_iov.chunks_exact(16) {
                let b_va = u64::from_le_bytes(ch[0..8].try_into().unwrap());
                let b_ln = (u64::from_le_bytes(ch[8..16].try_into().unwrap()) as usize).min(65536);
                cap = cap.saturating_add(b_ln);
                list.push((b_va, b_ln));
            }
            (n_va, n_ln, c_va, c_ln, list, cap.min(65536))
        };
        let mut kbuf = vec![0u8; total_cap];
        let (n, peer6_opt) = proc
            .vfs
            .net_stack
            .recvfrom_v6(sid, &mut kbuf)
            .map_err(map_net_err)?;
        let mut vm = proc.task.vm.lock();
        let mut pos = 0usize;
        for (b_va, b_ln) in iovs {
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
                vm.write_user_bytes(msg_va + 8, &(SockAddrIn6::SIZE as u32).to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
        }
        let mut written_ctrl = 0u32;
        if is_icmp && ctrl_va != 0 && ctrllen >= 16 {
            let (addr6, if_idx) = peer6_opt
                .map(|(p, idx)| (p.addr, idx))
                .unwrap_or((SockAddrIn6::LOOPBACK_ADDR, 1));
            let cmsgs = rxnu_net::encode_darwin_ipv6_pktinfo_hoplimit_cmsgs(addr6, if_idx);
            let mut fit = 0usize;
            while fit + 12 <= cmsgs.len() {
                let cl = u32::from_le_bytes(cmsgs[fit..fit + 4].try_into().unwrap()) as usize;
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
        Ok(n as i64)
    }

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
                            .map_err(map_net_err)?;
                        return Ok(0);
                    }
                    if fam == AF_INET6 {
                        if addr_len < SockAddrIn6::SIZE {
                            return Err(Errno::Einval);
                        }
                        let sa6 = SockAddrIn6::decode_darwin(&raw[..SockAddrIn6::SIZE])
                            .map_err(map_net_err)?;
                        proc.vfs
                            .net_stack
                            .connect_v6(sid, sa6)
                            .map_err(map_net_err)?;
                        pump_hw_network_io();
                        return Ok(0);
                    }
                    if addr_len < SockAddrIn::SIZE {
                        return Err(Errno::Einval);
                    }
                    let sa = SockAddrIn::decode_darwin(&raw[..SockAddrIn::SIZE])
                        .map_err(map_net_err)?;
                    proc.vfs
                        .net_stack
                        .connect(sid, sa)
                        .map_err(map_net_err)?;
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
                                Some(SockAddrIn6::decode_darwin(&raw_sa).map_err(map_net_err)?)
                            } else if to_va != 0 && to_len > 0 {
                                return Err(Errno::Einval);
                            } else {
                                None
                            };
                            (b, d)
                        };
                        if dst6_opt.is_none() && is_stream_send_broken_pipe(proc, sid) {
                            maybe_post_sigpipe(proc, fd, sid);
                            return Err(Errno::Epipe);
                        }
                        let sent = proc
                            .vfs
                            .net_stack
                            .sendto_v6(sid, &kbuf, dst6_opt)
                            .map_err(map_net_err)?;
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
                                .map_err(map_net_err)?,
                        ),
                        Some(_) => return Err(Errno::Einval),
                        None => None,
                    };
                    if dst_opt.is_none() && is_stream_send_broken_pipe(proc, sid) {
                        maybe_post_sigpipe(proc, fd, sid);
                        return Err(Errno::Epipe);
                    }
                    let sent = proc
                        .vfs
                        .net_stack
                        .sendto(sid, &kbuf, dst_opt)
                        .map_err(map_net_err)?;
                    pump_hw_network_io();
                    Ok(sent as i64)
                }

                SYS_SENDMSG | SYS_SENDMSG_NOCANCEL => {
                    let fd = frame.arg0_rdi as i32;
                    let v6_sid = proc
                        .fds
                        .lock()
                        .get_socket_id(fd)
                        .ok()
                        .filter(|&sid| proc.vfs.net_stack.is_ipv6_or_icmp6_socket(sid));
                    if let Some(sid) = v6_sid {
                        Self::handle_v6_sendmsg(proc, fd, sid, frame.arg1_rsi)
                    } else {
                        net_msg_io::handle_sys_sendmsg(proc, frame)
                    }
                }

                SYS_RECVFROM | SYS_RECVFROM_NOCANCEL => {
                    net_msg_io::handle_sys_recvfrom(proc, frame, is_native)
                }

                SYS_RECVMSG | SYS_RECVMSG_NOCANCEL => {
                    let fd = frame.arg0_rdi as i32;
                    let v6_sid = proc
                        .fds
                        .lock()
                        .get_socket_id(fd)
                        .ok()
                        .filter(|&sid| proc.vfs.net_stack.is_ipv6_or_icmp6_socket(sid));
                    if let Some(sid) = v6_sid {
                        Self::handle_v6_recvmsg(proc, sid, frame.arg1_rsi)
                    } else {
                        net_msg_io::handle_sys_recvmsg(proc, frame, is_native)
                    }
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
