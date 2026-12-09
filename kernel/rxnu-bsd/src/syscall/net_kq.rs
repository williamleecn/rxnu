//! Darwin BSD Sockets (`socket`/`socketpair`/`connect`/`sendmsg`/`recvmsg`), `ioctl`, Signals & `kqueue`/`kevent_qos` Syscalls.

use super::*;

impl XnuSyscallRouter {
    pub(super) fn try_handle_net_kq_syscall(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        _stats: &mut SyscallStats,
        is_native: bool,
    ) -> Option<BsdResult<i64>> {
        let _ = is_native;
        let mut handled = true;
        let res: BsdResult<i64> = (|| {
            match num {
            SYS_SOCKET => {
                let domain = frame.arg0_rdi as u8;
                let sock_type = (frame.arg1_rsi as i32) & 0xFF;
                let sid = proc
                    .vfs
                    .net_stack
                    .socket(domain, sock_type)
                    .map_err(Errno::from_net_error)?;
                let fd = proc.fds.lock().alloc_socket_fd(sid)?;
                Ok(fd as i64)
            }
            SYS_SOCKETPAIR => {
                let sock_type = frame.arg1_rsi as i32;
                let sv_va = frame.arg3_r10;
                let (sid_a, sid_b) = proc
                    .vfs
                    .net_stack
                    .socketpair(sock_type)
                    .map_err(Errno::from_net_error)?;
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

            SYS_BIND => {
                let fd = frame.arg0_rdi as i32;
                let addr_va = frame.arg1_rsi;
                let addr_len = frame.arg2_rdx as usize;
                if addr_len < SockAddrIn::SIZE {
                    return Err(Errno::Einval);
                }
                let sid = proc.fds.lock().get_socket_id(fd)?;
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(addr_va, SockAddrIn::SIZE)
                    .map_err(Errno::from_kern_return)?;
                let sa = SockAddrIn::decode_darwin(&raw).map_err(Errno::from_net_error)?;
                proc.vfs
                    .net_stack
                    .bind(sid, sa)
                    .map_err(Errno::from_net_error)?;
                Ok(0)
            }

            SYS_SETSOCKOPT => {
                let _sid = proc.fds.lock().get_socket_id(frame.arg0_rdi as i32)?;
                Ok(0)
            }
            SYS_GETSOCKOPT => {
                pump_hw_network_io();
                let fd = frame.arg0_rdi as i32;
                let level = frame.arg1_rsi as i32;
                let optname = frame.arg2_rdx as i32;
                let optval_va = frame.arg3_r10;
                let optlen_va = frame.arg4_r8;
                let sid = proc.fds.lock().get_socket_id(fd)?;
                let (rd_avail, _) = proc.vfs.net_stack.poll_readiness(sid);
                let val_i32: i32 = match (level, optname) {
                    (0xFFFF, 0x1007) => proc
                        .vfs
                        .net_stack
                        .take_socket_error(sid)
                        .map_err(Errno::from_net_error)?, // SO_ERROR
                    (0xFFFF, 0x1008) => proc
                        .vfs
                        .net_stack
                        .socket_type(sid)
                        .map_err(Errno::from_net_error)?, // SO_TYPE
                    (0xFFFF, 0x1020) => rd_avail as i32, // SO_NREAD
                    (0xFFFF, 0x1001 | 0x1002) => 65536,  // SO_SNDBUF / SO_RCVBUF
                    _ => 0,
                };
                let mut vm = proc.task.vm.lock();
                if optval_va != 0 {
                    vm.write_user_bytes(optval_va, &val_i32.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                if optlen_va != 0 {
                    vm.write_user_bytes(optlen_va, &4u32.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_GETSOCKNAME | SYS_GETPEERNAME => {
                let fd = frame.arg0_rdi as i32;
                let addr_va = frame.arg1_rsi;
                let len_va = frame.arg2_rdx;
                let sid = proc.fds.lock().get_socket_id(fd)?;
                let sa = if num == SYS_GETSOCKNAME {
                    proc.vfs
                        .net_stack
                        .getsockname(sid)
                        .map_err(Errno::from_net_error)?
                } else {
                    proc.vfs
                        .net_stack
                        .getpeername(sid)
                        .map_err(Errno::from_net_error)?
                };
                let mut vm = proc.task.vm.lock();
                if addr_va != 0 {
                    vm.write_user_bytes(addr_va, &sa.encode_darwin())
                        .map_err(Errno::from_kern_return)?;
                }
                if len_va != 0 {
                    vm.write_user_bytes(len_va, &(SockAddrIn::SIZE as u32).to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_LISTEN => {
                let sid = proc.fds.lock().get_socket_id(frame.arg0_rdi as i32)?;
                proc.vfs
                    .net_stack
                    .listen(sid)
                    .map_err(Errno::from_net_error)?;
                Ok(0)
            }

            SYS_CONNECT | SYS_CONNECT_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                let addr_va = frame.arg1_rsi;
                let addr_len = frame.arg2_rdx as usize;
                if addr_len < SockAddrIn::SIZE {
                    return Err(Errno::Einval);
                }
                let (sid, is_nb) = {
                    let fg = proc.fds.lock();
                    (fg.get_socket_id(fd)?, fg.is_fd_nonblocking(fd))
                };
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(addr_va, SockAddrIn::SIZE)
                    .map_err(Errno::from_kern_return)?;
                let sa = SockAddrIn::decode_darwin(&raw).map_err(Errno::from_net_error)?;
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
            SYS_CONNECTX | SYS_DISCONNECTX => Err(Errno::Enotsup),

            SYS_ACCEPT | SYS_ACCEPT_NOCANCEL => {
                pump_hw_network_io();
                let fd = frame.arg0_rdi as i32;
                let addr_va = frame.arg1_rsi;
                let addrlen_va = frame.arg2_rdx;
                let listen_sid = proc.fds.lock().get_socket_id(fd)?;
                let (peer_sid, peer_sa) = proc
                    .vfs
                    .net_stack
                    .accept(listen_sid)
                    .map_err(Errno::from_net_error)?;
                let new_fd = proc.fds.lock().alloc_socket_fd(peer_sid)?;
                if addr_va != 0 {
                    let mut vm = proc.task.vm.lock();
                    vm.write_user_bytes(addr_va, &peer_sa.encode_darwin())
                        .map_err(Errno::from_kern_return)?;
                    if addrlen_va != 0 {
                        vm.write_user_bytes(addrlen_va, &(SockAddrIn::SIZE as u32).to_le_bytes())
                            .map_err(Errno::from_kern_return)?;
                    }
                }
                Ok(new_fd as i64)
            }

            SYS_SENDTO | SYS_SENDTO_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                let buf_va = frame.arg1_rsi;
                let len = (frame.arg2_rdx as usize).min(65536);
                let to_va = frame.arg4_r8;
                let to_len = frame.arg5_r9 as usize;
                let sid = proc.fds.lock().get_socket_id(fd)?;
                let (kbuf, dst_opt) = {
                    let mut vm = proc.task.vm.lock();
                    let b = vm
                        .read_user_bytes(buf_va, len)
                        .map_err(Errno::from_kern_return)?;
                    let d = if to_va != 0 && to_len >= SockAddrIn::SIZE {
                        let raw_sa = vm
                            .read_user_bytes(to_va, SockAddrIn::SIZE)
                            .map_err(Errno::from_kern_return)?;
                        Some(SockAddrIn::decode_darwin(&raw_sa).map_err(Errno::from_net_error)?)
                    } else {
                        None
                    };
                    (b, d)
                };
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
                let (payload, dst_opt) = {
                    let mut vm = proc.task.vm.lock();
                    let mh = vm
                        .read_user_bytes(msg_va, 48)
                        .map_err(Errno::from_kern_return)?;
                    let name_va = u64::from_le_bytes(mh[0..8].try_into().unwrap());
                    let namelen = u32::from_le_bytes(mh[8..12].try_into().unwrap()) as usize;
                    let iov_va = u64::from_le_bytes(mh[16..24].try_into().unwrap());
                    let iovlen =
                        (i32::from_le_bytes(mh[24..28].try_into().unwrap()).max(0) as usize)
                            .min(32);
                    let dst = if name_va != 0 && namelen >= SockAddrIn::SIZE {
                        let raw_sa = vm
                            .read_user_bytes(name_va, SockAddrIn::SIZE)
                            .map_err(Errno::from_kern_return)?;
                        Some(SockAddrIn::decode_darwin(&raw_sa).map_err(Errno::from_net_error)?)
                    } else {
                        None
                    };
                    let raw_iov = vm
                        .read_user_bytes(iov_va, iovlen * 16)
                        .map_err(Errno::from_kern_return)?;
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
                    (all, dst)
                };
                let sent = proc
                    .vfs
                    .net_stack
                    .sendto(sid, &payload, dst_opt)
                    .map_err(Errno::from_net_error)?;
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
                let sid = proc.fds.lock().get_socket_id(fd)?;
                let mut kbuf = vec![0u8; len];
                let (n, peer_opt) = proc
                    .vfs
                    .net_stack
                    .recvfrom(sid, &mut kbuf)
                    .map_err(Errno::from_net_error)?;
                let mut vm = proc.task.vm.lock();
                if n > 0 {
                    vm.write_user_bytes(buf_va, &kbuf[..n])
                        .map_err(Errno::from_kern_return)?;
                }
                if from_va != 0 {
                    if let Some(peer) = peer_opt {
                        vm.write_user_bytes(from_va, &peer.encode_darwin())
                            .map_err(Errno::from_kern_return)?;
                        if fromlen_va != 0 {
                            vm.write_user_bytes(
                                fromlen_va,
                                &(SockAddrIn::SIZE as u32).to_le_bytes(),
                            )
                            .map_err(Errno::from_kern_return)?;
                        }
                    }
                }
                Ok(n as i64)
            }

            SYS_RECVMSG | SYS_RECVMSG_NOCANCEL => {
                pump_hw_network_io();
                let fd = frame.arg0_rdi as i32;
                let msg_va = frame.arg1_rsi;
                let sid = proc.fds.lock().get_socket_id(fd)?;
                let (name_va, namelen, iovs) = {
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
                    let raw_iov = vm
                        .read_user_bytes(iov_va, iovlen * 16)
                        .map_err(Errno::from_kern_return)?;
                    let mut list = Vec::with_capacity(iovlen);
                    let mut total_cap = 0usize;
                    for ch in raw_iov.chunks_exact(16) {
                        let b_va = u64::from_le_bytes(ch[0..8].try_into().unwrap());
                        let b_ln = (u64::from_le_bytes(ch[8..16].try_into().unwrap()) as usize)
                            .min(65536);
                        total_cap = total_cap.saturating_add(b_ln);
                        list.push((b_va, b_ln));
                    }
                    (n_va, n_ln, (list, total_cap.min(65536)))
                };
                let mut kbuf = vec![0u8; iovs.1];
                let (n, peer_opt) = proc
                    .vfs
                    .net_stack
                    .recvfrom(sid, &mut kbuf)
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
                if name_va != 0 && namelen >= SockAddrIn::SIZE {
                    if let Some(peer) = peer_opt {
                        vm.write_user_bytes(name_va, &peer.encode_darwin())
                            .map_err(Errno::from_kern_return)?;
                        vm.write_user_bytes(
                            msg_va + 8,
                            &(SockAddrIn::SIZE as u32).to_le_bytes(),
                        )
                        .map_err(Errno::from_kern_return)?;
                    }
                }
                let _ = vm.write_user_bytes(msg_va + 40, &0u32.to_le_bytes()); // msg_controllen = 0
                let _ = vm.write_user_bytes(msg_va + 44, &0i32.to_le_bytes()); // msg_flags = 0
                Ok(n as i64)
            }

            SYS_SHUTDOWN => {
                let sid = proc.fds.lock().get_socket_id(frame.arg0_rdi as i32)?;
                proc.vfs
                    .net_stack
                    .shutdown_or_close(sid, false)
                    .map_err(Errno::from_net_error)?;
                pump_hw_network_io();
                Ok(0)
            }

            SYS_IOCTL => {
                let fd = frame.arg0_rdi as i32;
                let cmd = frame.arg1_rsi;
                let arg_uptr = frame.arg2_rdx;
                match cmd {
                    FIOCLEX | FIONCLEX => {
                        let _ = proc.fds.lock().get_fd_flags(fd)?;
                        return Ok(0);
                    }
                    FIONBIO => {
                        let raw = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(arg_uptr, 4)
                            .map_err(Errno::from_kern_return)?;
                        let nb = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != 0;
                        let mut fg = proc.fds.lock();
                        let cur = fg.get_fd_flags(fd)?;
                        let next = if nb { cur | 0x0004 } else { cur & !0x0004 };
                        fg.set_fd_flags(fd, next)?;
                        return Ok(0);
                    }
                    FIONREAD => {
                        pump_hw_network_io();
                        let fg = proc.fds.lock();
                        let _ = fg.get_fd_flags(fd)?;
                        let (rd, _) = fg.poll_fd_readiness(fd);
                        drop(fg);
                        if arg_uptr != 0 {
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(arg_uptr, &(rd as i32).to_le_bytes())
                                .map_err(Errno::from_kern_return)?;
                        }
                        return Ok(0);
                    }
                    TIOCSCTTY => {
                        let _ = proc.fds.lock().get_tty_pty(fd)?;
                        return Ok(0);
                    }
                    TIOCOUTQ => {
                        let _ = proc.fds.lock().get_tty_pty(fd)?;
                        if arg_uptr != 0 {
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(arg_uptr, &0i32.to_le_bytes())
                                .map_err(Errno::from_kern_return)?;
                        }
                        return Ok(0);
                    }
                    _ => {}
                }
                let pty_opt = proc.fds.lock().get_tty_pty(fd)?;
                match cmd {
                    TIOCGWINSZ => {
                        let out = if let Some(pty) = pty_opt {
                            pty.winsize_bytes()
                        } else {
                            [25, 0, 80, 0, 0, 0, 0, 0]
                        };
                        if arg_uptr != 0 {
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(arg_uptr, &out)
                                .map_err(Errno::from_kern_return)?;
                        }
                        Ok(0)
                    }
                    TIOCSWINSZ => {
                        let raw = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(arg_uptr, 8)
                            .map_err(Errno::from_kern_return)?;
                        if let Some(pty) = pty_opt {
                            pty.set_winsize_bytes(&raw)?;
                        }
                        Ok(0)
                    }
                    TIOCGETA => {
                        let t = pty_opt.map(|p| p.get_termios()).unwrap_or_default();
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(arg_uptr, &t.encode())
                            .map_err(Errno::from_kern_return)?;
                        Ok(0)
                    }
                    TIOCSETA | TIOCSETAW | TIOCSETAF => {
                        let raw = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(arg_uptr, DarwinTermios::SIZE)
                            .map_err(Errno::from_kern_return)?;
                        let decoded = DarwinTermios::decode(&raw)?;
                        if let Some(pty) = pty_opt {
                            pty.set_termios(decoded, cmd == TIOCSETAF);
                        }
                        Ok(0)
                    }
                    TIOCGPGRP => {
                        let fg = pty_opt
                            .map(|p| p.foreground_pgid())
                            .unwrap_or_else(|| proc.pgid.load(Ordering::Acquire));
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(arg_uptr, &(fg as i32).to_le_bytes())
                            .map_err(Errno::from_kern_return)?;
                        Ok(0)
                    }
                    TIOCSPGRP => {
                        let raw = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(arg_uptr, 4)
                            .map_err(Errno::from_kern_return)?;
                        let pgid = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                        if pgid <= 0 {
                            return Err(Errno::Einval);
                        }
                        if let Some(pty) = pty_opt {
                            pty.set_foreground_pgid(pgid as u32);
                        }
                        Ok(0)
                    }
                    _ => Err(Errno::Enotty),
                }
            }

            SYS_SIGACTION => {
                let sig = frame.arg0_rdi as u32;
                let act_uptr = frame.arg1_rsi;
                let oact_uptr = frame.arg2_rdx;
                let new_entry = if act_uptr != 0 {
                    let b = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(act_uptr, 24)
                        .map_err(Errno::from_kern_return)?;
                    SigActionEntry {
                        handler_rip: u64::from_le_bytes(b[0..8].try_into().unwrap()),
                        tramp_rip: u64::from_le_bytes(b[8..16].try_into().unwrap()),
                        sa_mask: u32::from_le_bytes(b[16..20].try_into().unwrap()),
                        sa_flags: i32::from_le_bytes(b[20..24].try_into().unwrap()),
                    }
                } else {
                    proc.signals
                        .lock()
                        .set_action(sig, SigActionEntry::default())?
                };
                let prev = if act_uptr != 0 {
                    proc.signals.lock().set_action(sig, new_entry)?
                } else {
                    new_entry
                };
                if oact_uptr != 0 {
                    if is_native {
                        // Darwin `struct sigaction` (`oact`) is 16 bytes (`{ __sigaction_u(8B), sa_mask(4B), sa_flags(4B) }`)!
                        let mut ob = [0u8; 16];
                        ob[0..8].copy_from_slice(&prev.handler_rip.to_le_bytes());
                        ob[8..12].copy_from_slice(&prev.sa_mask.to_le_bytes());
                        ob[12..16].copy_from_slice(&prev.sa_flags.to_le_bytes());
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(oact_uptr, &ob)
                            .map_err(Errno::from_kern_return)?;
                    } else {
                        let mut ob = [0u8; 24];
                        ob[0..8].copy_from_slice(&prev.handler_rip.to_le_bytes());
                        ob[8..16].copy_from_slice(&prev.tramp_rip.to_le_bytes());
                        ob[16..20].copy_from_slice(&prev.sa_mask.to_le_bytes());
                        ob[20..24].copy_from_slice(&prev.sa_flags.to_le_bytes());
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(oact_uptr, &ob)
                            .map_err(Errno::from_kern_return)?;
                    }
                }
                Ok(0)
            }

            SYS_SIGPROCMASK => {
                let how = frame.arg0_rdi as i32;
                let set_uptr = frame.arg1_rsi;
                let oset_uptr = frame.arg2_rdx;
                let prev = proc.signals.lock().blocked_mask;
                if set_uptr != 0 {
                    let b = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(set_uptr, 4)
                        .map_err(Errno::from_kern_return)?;
                    let mask = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                    let mut sigs = proc.signals.lock();
                    match how {
                        1 => sigs.blocked_mask |= mask,
                        2 => sigs.blocked_mask &= !mask,
                        3 => sigs.blocked_mask = mask,
                        _ => return Err(Errno::Einval),
                    }
                }
                if oset_uptr != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(oset_uptr, &prev.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_KILL => {
                let raw_pid = frame.arg0_rdi as i32;
                let sig = frame.arg1_rsi as u32;
                if raw_pid == (proc.pid as i32) {
                    if sig != 0 {
                        proc.signals.lock().post_signal(sig)?;
                    }
                    Ok(0)
                } else if raw_pid == 0 {
                    let pg = proc.pgid.load(Ordering::Acquire);
                    proc.vfs.signal_process_group(pg, sig)?;
                    Ok(0)
                } else if raw_pid < -1 {
                    proc.vfs.signal_process_group((-raw_pid) as u32, sig)?;
                    Ok(0)
                } else if raw_pid > 0 {
                    proc.vfs.signal_pid(raw_pid as u32, sig)?;
                    Ok(0)
                } else {
                    Err(Errno::Einval)
                }
            }

            SYS_KQUEUE | SYS_GUARDED_KQUEUE_NP => {
                let fd = proc.fds.lock().alloc_kqueue()?;
                Ok(fd as i64)
            }

            SYS_KEVENT => {
                pump_hw_network_io();
                let kq_fd = frame.arg0_rdi as i32;
                let ch_ptr = frame.arg1_rsi;
                let nchanges = (frame.arg2_rdx as usize).min(64);
                let ev_ptr = frame.arg3_r10;
                let nevents = (frame.arg4_r8 as usize).min(64);
                let timeout_va = frame.arg5_r9;

                let kq = proc.fds.lock().get_kqueue(kq_fd)?;
                let mut changes = Vec::with_capacity(nchanges);
                if ch_ptr != 0 && nchanges > 0 {
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(ch_ptr, nchanges * KeventWire::SIZE)
                        .map_err(Errno::from_kern_return)?;
                    for chunk in raw.chunks_exact(KeventWire::SIZE) {
                        changes.push(KeventWire::decode(chunk)?);
                    }
                }
                let mut ready = {
                    let fds_guard = proc.fds.lock();
                    let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                    kq.process_kevent_with_fd_poll(
                        &proc.task.ipc.lock(),
                        Some(&poll_cb),
                        &changes,
                        nevents,
                    )
                };
                if ready.is_empty() && nevents > 0 {
                    let wait_ns = if timeout_va == 0 {
                        25_000_000u64
                    } else {
                        let tb = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(timeout_va, 16)
                            .map_err(Errno::from_kern_return)?;
                        let s = i64::from_le_bytes(tb[0..8].try_into().unwrap()).max(0) as u64;
                        let ns = i64::from_le_bytes(tb[8..16].try_into().unwrap()).max(0) as u64;
                        s.saturating_mul(1_000_000_000)
                            .saturating_add(ns)
                            .min(25_000_000)
                    };
                    if wait_ns > 0 {
                        let deadline = monotonic_ns().saturating_add(wait_ns);
                        while monotonic_ns() < deadline {
                            pump_hw_network_io();
                            let fds_guard = proc.fds.lock();
                            let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                            ready = kq.process_kevent_with_fd_poll(
                                &proc.task.ipc.lock(),
                                Some(&poll_cb),
                                &[],
                                nevents,
                            );
                            if !ready.is_empty() {
                                break;
                            }
                            core::hint::spin_loop();
                        }
                    }
                }
                if ev_ptr != 0 && !ready.is_empty() {
                    let mut out_bytes = Vec::with_capacity(ready.len() * KeventWire::SIZE);
                    for ev in &ready {
                        ev.encode(&mut out_bytes);
                    }
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(ev_ptr, &out_bytes)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(ready.len() as i64)
            }

            SYS_KEVENT64 => {
                pump_hw_network_io();
                let kq_fd = frame.arg0_rdi as i32;
                let ch_ptr = frame.arg1_rsi;
                let nchanges = (frame.arg2_rdx as usize).min(64);
                let ev_ptr = frame.arg3_r10;
                let kevent64_flags = frame.arg5_r9 as u32;
                let nevents = if (kevent64_flags & 0x0002) != 0 {
                    0
                } else {
                    (frame.arg4_r8 as usize).min(64)
                };

                let kq = if kq_fd == -1 || (kevent64_flags & 0x0020) != 0 {
                    Arc::clone(&proc.workq_kqueue.lock())
                } else {
                    proc.fds.lock().get_kqueue(kq_fd)?
                };
                let mut changes = Vec::with_capacity(nchanges);
                if ch_ptr != 0 && nchanges > 0 {
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(ch_ptr, nchanges * Kevent64Wire::SIZE)
                        .map_err(Errno::from_kern_return)?;
                    for chunk in raw.chunks_exact(Kevent64Wire::SIZE) {
                        changes.push(Kevent64Wire::decode(chunk)?);
                    }
                }

                let ready = {
                    let fds_guard = proc.fds.lock();
                    let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                    kq.process_kevent64_with_fd_poll(
                        &proc.task.ipc.lock(),
                        Some(&poll_cb),
                        &changes,
                        nevents,
                    )
                };
                if ev_ptr != 0 && !ready.is_empty() {
                    let mut out_bytes = Vec::with_capacity(ready.len() * Kevent64Wire::SIZE);
                    for ev in &ready {
                        ev.encode(&mut out_bytes);
                    }
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(ev_ptr, &out_bytes)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(ready.len() as i64)
            }

            SYS_KEVENT_QOS | SYS_KEVENT_ID => {
                pump_hw_network_io();
                let ch_ptr = frame.arg1_rsi;
                let nchanges = (frame.arg2_rdx as usize).min(64);
                let ev_ptr = frame.arg3_r10;
                let (data_avail_ptr, kevent_flags) = {
                    let mut vm = proc.task.vm.lock();
                    let da = vm
                        .read_user_bytes(frame.user_rsp.wrapping_add(8), 8)
                        .ok()
                        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                        .unwrap_or(0);
                    let fl = vm
                        .read_user_bytes(frame.user_rsp.wrapping_add(16), 4)
                        .ok()
                        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                        .unwrap_or(0);
                    (da, fl)
                };
                // KEVENT_FLAG_ERROR_EVENTS (0x0002): register changes only, return 0 when all changes succeed!
                let nevents = if (kevent_flags & 0x0002) != 0 {
                    0
                } else {
                    (frame.arg4_r8 as usize).min(64)
                };

                let kq = if num == SYS_KEVENT_ID {
                    let wl_id = frame.arg0_rdi;
                    Arc::clone(
                        proc.workloop_kqueues
                            .lock()
                            .entry(wl_id)
                            .or_insert_with(KqueueInstance::new),
                    )
                } else {
                    let kq_fd = frame.arg0_rdi as i32;
                    if kq_fd == -1 || (kevent_flags & 0x0020) != 0 {
                        Arc::clone(&proc.workq_kqueue.lock())
                    } else {
                        proc.fds.lock().get_kqueue(kq_fd)?
                    }
                };
                let mut changes = Vec::with_capacity(nchanges);
                if ch_ptr != 0 && nchanges > 0 {
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(ch_ptr, nchanges * KeventQosWire::SIZE)
                        .map_err(Errno::from_kern_return)?;
                    for chunk in raw.chunks_exact(KeventQosWire::SIZE) {
                        changes.push(KeventQosWire::decode(chunk)?);
                    }
                }

                let mut ready = {
                    let fds_guard = proc.fds.lock();
                    let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                    kq.process_qos_with_fd_poll(
                        &proc.task.ipc.lock(),
                        Some(&poll_cb),
                        &changes,
                        nevents,
                    )
                };
                for ev in &mut ready {
                    if ev.filter == crate::kqueue::EVFILT_MACHPORT
                        && (ev.fflags & crate::kqueue::MACH_RCV_MSG_FFLAG) != 0
                        && ev.ext[0] >= 0x1000
                        && ev.ext[1] >= (MachMsgHeaderWire::SIZE as u64)
                    {
                        let rcv_va = ev.ext[0];
                        let rcv_cap = ev.ext[1] as usize;
                        let popped = proc
                            .task
                            .ipc
                            .lock()
                            .try_recv_from_port_or_pset(PortName(ev.ident as u32))
                            .ok()
                            .flatten();
                        if let Some((msg, member_port, member_ctx)) = popped {
                            let mut wire =
                                Vec::with_capacity(MachMsgHeaderWire::SIZE + msg.payload.len() + 68);
                            MachMsgHeaderWire {
                                msgh_bits: msg.msgh_bits,
                                msgh_size: 0,
                                msgh_remote_port: msg.local_port,
                                msgh_local_port: member_port,
                                msgh_voucher_port: 0,
                                msgh_id: msg.msgh_id,
                            }
                            .encode(&mut wire);
                            wire.extend_from_slice(&msg.payload);
                            finalize_mach_msg_size(&mut wire);
                            if wire.len() <= rcv_cap {
                                let tcap = (rcv_cap - wire.len()).min(68);
                                if tcap > 0 {
                                    let mut trailer = vec![0u8; tcap];
                                    if tcap >= 8 {
                                        trailer[4..8].copy_from_slice(&(tcap as u32).to_le_bytes());
                                    }
                                    if tcap >= 52 {
                                        trailer[20..52]
                                            .copy_from_slice(&proc.task.audit_token.to_le_bytes());
                                    }
                                    if tcap >= 60 {
                                        trailer[52..60].copy_from_slice(&member_ctx.to_le_bytes());
                                    }
                                    wire.extend_from_slice(&trailer);
                                }
                                if proc.task.vm.lock().write_user_bytes(rcv_va, &wire).is_ok() {
                                    ev.ext[1] = wire.len() as u64;
                                    ev.data = member_port.raw() as i64;
                                    ev.fflags = 0;
                                }
                            }
                        }
                    }
                }
                if data_avail_ptr != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(data_avail_ptr, &0u64.to_le_bytes());
                }
                if ev_ptr != 0 && !ready.is_empty() {
                    let mut out_bytes = Vec::with_capacity(ready.len() * KeventQosWire::SIZE);
                    for ev in &ready {
                        ev.encode(&mut out_bytes);
                    }
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(ev_ptr, &out_bytes)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(ready.len() as i64)
            }

                _ => {
                    handled = false;
                    Ok(0)
                }
            }
        })();
        if handled { Some(res) } else { None }
    }
}
