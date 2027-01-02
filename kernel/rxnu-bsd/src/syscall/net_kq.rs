#![forbid(unsafe_code)]

//! Darwin BSD Sockets (`socket`/`socketpair`/`connect`/`sendto`/`sendmsg`/`recvfrom`/`recvmsg` +
//! `AF_INET6` + `AF_UNIX` + `PF_SYSTEM` + `SCM_RIGHTS`) & `ioctl` Syscalls.

use super::*;
use crate::connectx::ConnectxSubsystem;
use rxnu_net::{SockAddrIn6, AF_INET6, AF_SYSTEM, SOCK_STREAM};

#[path = "net_kq_p64.rs"]
mod net_kq_p64;
#[path = "net_msg_io.rs"]
mod net_msg_io;
#[path = "net_shutdown.rs"]
pub(crate) mod net_shutdown;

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
                SYS_SETSOCKOPT => super::sockopt_pipe_p73::handle_sys_setsockopt_p73(proc, frame),
                SYS_GETSOCKOPT => super::sockopt_pipe_p73::handle_sys_getsockopt_p73(proc, frame),
                SYS_GETSOCKNAME => {
                    super::sockopt_pipe_p73::handle_sys_getsockname_p73(proc, frame)
                }
                SYS_GETPEERNAME => {
                    super::mem_fs_sock_p68::handle_sys_getpeername_p68(proc, frame)
                }
                SYS_LISTEN => super::mem_fs_sock_p68::handle_sys_listen_p68(proc, frame),
                SYS_ACCEPT | SYS_ACCEPT_NOCANCEL => net_shutdown::handle_sys_accept(proc, frame),

                SYS_CONNECT | SYS_CONNECT_NOCANCEL => {
                    let fd = frame.arg0_rdi as i32;
                    let addr_va = frame.arg1_rsi;
                    let addr_len = (frame.arg2_rdx as usize).min(128);
                    if addr_len < 2 {
                        return Err(Errno::Einval);
                    }
                    let vid_opt = proc.fds.read().get_vsock_id(fd);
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
                        let fg = proc.fds.read();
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
                        super::net_tcp_conn_info::note_live_net_telemetry(proc, sid, 64, true);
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
                    super::net_tcp_conn_info::note_live_net_telemetry(proc, sid, 64, true);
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
                    let vid_opt = proc.fds.read().get_vsock_id(fd);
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
                    let sid = proc.fds.read().get_socket_id(fd)?;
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
                        if sent > 0 {
                            super::net_tcp_conn_info::note_live_net_telemetry(proc, sid, sent, false);
                        }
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
                    if sent > 0 {
                        super::net_tcp_conn_info::note_live_net_telemetry(proc, sid, sent, false);
                    }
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

                SYS_SHUTDOWN => super::sockopt_pipe_p73::handle_sys_shutdown_p73(proc, frame),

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
