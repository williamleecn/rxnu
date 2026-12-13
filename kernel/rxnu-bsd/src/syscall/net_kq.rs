//! Darwin BSD Sockets (`socket`/`socketpair`/`connect`/`sendmsg`/`recvmsg` + `AF_INET6` + `PF_SYSTEM` + `SCM_RIGHTS`) & `ioctl` Syscalls.

use super::*;
use rxnu_net::{SockAddrIn6, AF_INET6, AF_SYSTEM};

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
            SYS_SOCKET => {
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
                proc.vfs.net_stack.set_socket_owner_pid(sid_a, proc.pid);
                proc.vfs.net_stack.set_socket_owner_pid(sid_b, proc.pid);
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
                let addr_len = (frame.arg2_rdx as usize).min(128);
                if addr_len < 4 {
                    return Err(Errno::Einval);
                }
                let vid_opt = proc.fds.lock().get_vsock_id(fd);
                if let Some(vid) = vid_opt {
                    let raw = proc.task.vm.lock().read_user_bytes(addr_va, addr_len).map_err(Errno::from_kern_return)?;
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
                    let end = path_slice.iter().position(|&b| b == 0).unwrap_or(path_slice.len());
                    if let Ok(sun_p) = core::str::from_utf8(&path_slice[..end]) {
                        let cwd = proc.cwd.lock().clone();
                        if let Ok(abs_p) = crate::vfs::resolve_cwd_path(&cwd, sun_p) {
                            let _ = proc.vfs.insert_file_with_mode(&abs_p, 0o140755, alloc::vec![]);
                            proc.vfs.net_stack.set_unix_socket_path(sid, &abs_p);
                        }
                    }
                    let sa = SockAddrIn { ip: [127, 0, 0, 1], port: 0 };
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

            SYS_SETSOCKOPT => {
                let fd = frame.arg0_rdi as i32;
                let level = frame.arg1_rsi as i32;
                let optname = frame.arg2_rdx as i32;
                let optval_va = frame.arg3_r10;
                let optlen = frame.arg4_r8 as usize;
                if proc.fds.lock().get_vsock_id(fd).is_some() {
                    return Ok(0);
                }
                let sid = proc.fds.lock().get_socket_id(fd)?;
                if level == crate::kctl_utun::SYSPROTO_CONTROL_DARWIN
                    && proc.vfs.phase25.kctl_utun.has_utun_session(proc.pid, sid as u64)
                    && optval_va != 0
                    && optlen >= 4
                {
                    let raw4 = proc.task.vm.lock().read_user_bytes(optval_va, 4).map_err(Errno::from_kern_return)?;
                    let val = u32::from_le_bytes([raw4[0], raw4[1], raw4[2], raw4[3]]);
                    match optname {
                        crate::kctl_utun::UTUN_OPT_FLAGS => {
                            proc.vfs.phase25.kctl_utun.set_utun_flags_raw(proc.pid, sid as u64, val)?;
                        }
                        crate::kctl_utun::UTUN_OPT_EXT_IFDATA_STATS => {
                            proc.vfs.phase25.kctl_utun.set_utun_ext_ifdata_stats_raw(proc.pid, sid as u64, val != 0)?;
                        }
                        _ => {}
                    }
                }
                Ok(0)
            }
            SYS_GETSOCKOPT => {
                pump_hw_network_io();
                let fd = frame.arg0_rdi as i32;
                let level = frame.arg1_rsi as i32;
                let optname = frame.arg2_rdx as i32;
                let optval_va = frame.arg3_r10;
                let optlen_va = frame.arg4_r8;
                let vid_opt = proc.fds.lock().get_vsock_id(fd);
                if let Some(vid) = vid_opt {
                    let (rd_avail, _) = proc.vfs.vsock.poll_readiness(vid);
                    let val_i32 = match (level, optname) {
                        (0xFFFF, 0x1008) => proc.vfs.vsock.socket_type(vid)?,
                        (0xFFFF, 0x1020) => rd_avail as i32,
                        (0xFFFF, 0x1001 | 0x1002) => 65536,
                        _ => 0,
                    };
                    let mut vm = proc.task.vm.lock();
                    if optval_va != 0 {
                        vm.write_user_bytes(optval_va, &val_i32.to_le_bytes()).map_err(Errno::from_kern_return)?;
                    }
                    if optlen_va != 0 {
                        vm.write_user_bytes(optlen_va, &4u32.to_le_bytes()).map_err(Errno::from_kern_return)?;
                    }
                    return Ok(0);
                }
                let sid = proc.fds.lock().get_socket_id(fd)?;
                if level == crate::kctl_utun::SYSPROTO_CONTROL_DARWIN
                    && proc.vfs.phase25.kctl_utun.has_utun_session(proc.pid, sid as u64)
                {
                    match optname {
                        crate::kctl_utun::UTUN_OPT_IFNAME => {
                            let ifname = proc.vfs.phase25.kctl_utun.get_utun_ifname_raw(proc.pid, sid as u64)?;
                            let mut cbytes = ifname.into_bytes();
                            cbytes.push(0);
                            let mut vm = proc.task.vm.lock();
                            let cap = if optlen_va != 0 {
                                let lb = vm.read_user_bytes(optlen_va, 4).map_err(Errno::from_kern_return)?;
                                (u32::from_le_bytes([lb[0], lb[1], lb[2], lb[3]]) as usize).min(cbytes.len())
                            } else {
                                cbytes.len()
                            };
                            if optval_va != 0 && cap > 0 {
                                vm.write_user_bytes(optval_va, &cbytes[..cap]).map_err(Errno::from_kern_return)?;
                            }
                            if optlen_va != 0 {
                                vm.write_user_bytes(optlen_va, &(cap as u32).to_le_bytes()).map_err(Errno::from_kern_return)?;
                            }
                            return Ok(0);
                        }
                        crate::kctl_utun::UTUN_OPT_FLAGS => {
                            let fl = proc.vfs.phase25.kctl_utun.get_utun_flags_raw(proc.pid, sid as u64)?;
                            let mut vm = proc.task.vm.lock();
                            if optval_va != 0 {
                                vm.write_user_bytes(optval_va, &fl.to_le_bytes()).map_err(Errno::from_kern_return)?;
                            }
                            if optlen_va != 0 {
                                vm.write_user_bytes(optlen_va, &4u32.to_le_bytes()).map_err(Errno::from_kern_return)?;
                            }
                            return Ok(0);
                        }
                        _ => {}
                    }
                }
                if level == 0 && optname == 1 && proc.vfs.net_stack.socket_domain(sid) != Ok(1) {
                    if optlen_va != 0 {
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(optlen_va, &0u32.to_le_bytes())
                            .map_err(Errno::from_kern_return)?;
                    }
                    return Ok(0);
                }
                let (rd_avail, _) = proc.vfs.net_stack.poll_readiness(sid);
                let val_i32: i32 = match (level, optname) {
                    (0xFFFF, 0x1007) => proc
                        .vfs
                        .net_stack
                        .take_socket_error(sid)
                        .map_err(Errno::from_net_error)?,
                    (0xFFFF, 0x1008) => proc
                        .vfs
                        .net_stack
                        .socket_type(sid)
                        .map_err(Errno::from_net_error)?,
                    (0xFFFF, 0x1020) => rd_avail as i32,
                    (0xFFFF, 0x1001 | 0x1002) => 65536,
                    (41, 4 | 10) => 64,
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
                let vid_opt = proc.fds.lock().get_vsock_id(fd);
                if let Some(vid) = vid_opt {
                    let enc = if num == SYS_GETSOCKNAME {
                        proc.vfs.vsock.getsockname(vid)?
                    } else {
                        proc.vfs.vsock.getpeername(vid)?
                    };
                    let mut vm = proc.task.vm.lock();
                    if addr_va != 0 {
                        vm.write_user_bytes(addr_va, &enc).map_err(Errno::from_kern_return)?;
                    }
                    if len_va != 0 {
                        vm.write_user_bytes(len_va, &16u32.to_le_bytes()).map_err(Errno::from_kern_return)?;
                    }
                    return Ok(0);
                }
                let sid = proc.fds.lock().get_socket_id(fd)?;
                if proc.vfs.net_stack.is_ipv6_or_icmp6_socket(sid) {
                    let sa6 = if num == SYS_GETSOCKNAME {
                        proc.vfs
                            .net_stack
                            .getsockname_v6(sid)
                            .map_err(Errno::from_net_error)?
                    } else {
                        proc.vfs
                            .net_stack
                            .getpeername_v6(sid)
                            .map_err(Errno::from_net_error)?
                    };
                    let enc = sa6.encode_darwin();
                    let mut vm = proc.task.vm.lock();
                    let cap = if len_va != 0 {
                        let lb = vm
                            .read_user_bytes(len_va, 4)
                            .map_err(Errno::from_kern_return)?;
                        u32::from_le_bytes([lb[0], lb[1], lb[2], lb[3]]) as usize
                    } else {
                        SockAddrIn6::SIZE
                    };
                    if addr_va != 0 && cap > 0 {
                        let n = cap.min(SockAddrIn6::SIZE);
                        vm.write_user_bytes(addr_va, &enc[..n])
                            .map_err(Errno::from_kern_return)?;
                    }
                    if len_va != 0 {
                        vm.write_user_bytes(len_va, &(SockAddrIn6::SIZE as u32).to_le_bytes())
                            .map_err(Errno::from_kern_return)?;
                    }
                    return Ok(0);
                }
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

            SYS_CONNECT | SYS_CONNECT_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                let addr_va = frame.arg1_rsi;
                let addr_len = (frame.arg2_rdx as usize).min(128);
                if addr_len < 12 {
                    return Err(Errno::Einval);
                }
                let vid_opt = proc.fds.lock().get_vsock_id(fd);
                if let Some(vid) = vid_opt {
                    let raw = proc.task.vm.lock().read_user_bytes(addr_va, addr_len).map_err(Errno::from_kern_return)?;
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
                if fam == AF_SYSTEM || proc.vfs.net_stack.socket_domain(sid) == Ok(AF_SYSTEM) {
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
                let sa = SockAddrIn::decode_darwin(&raw[..SockAddrIn::SIZE]).map_err(Errno::from_net_error)?;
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

            SYS_ACCEPT | SYS_ACCEPT_NOCANCEL => {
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
                        let mut vm = proc.task.vm.lock();
                        vm.write_user_bytes(addr_va, &peer_raw).map_err(Errno::from_kern_return)?;
                        if addrlen_va != 0 {
                            vm.write_user_bytes(addrlen_va, &16u32.to_le_bytes()).map_err(Errno::from_kern_return)?;
                        }
                    }
                    return Ok(new_fd as i64);
                }
                let listen_sid = proc.fds.lock().get_socket_id(fd)?;
                let (peer_sid, peer_sa) = proc
                    .vfs
                    .net_stack
                    .accept(listen_sid)
                    .map_err(Errno::from_net_error)?;
                proc.vfs.net_stack.set_socket_owner_pid(peer_sid, proc.pid);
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
                let vid_opt = proc.fds.lock().get_vsock_id(fd);
                if let Some(vid) = vid_opt {
                    let kbuf = proc.task.vm.lock().read_user_bytes(buf_va, len).map_err(Errno::from_kern_return)?;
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
                    return Ok(sent as i64);
                }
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
                let is_v6 = proc.vfs.net_stack.is_ipv6_or_icmp6_socket(sid);
                let (payload, dst4_opt, dst6_opt, passed_fds) = {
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
                    let ctrl_va = u64::from_le_bytes(mh[32..40].try_into().unwrap());
                    let ctrllen = (u32::from_le_bytes(mh[40..44].try_into().unwrap()) as usize)
                        .min(4096);
                    let (dst4, dst6) = if is_v6 && name_va != 0 && namelen >= SockAddrIn6::SIZE {
                        let raw_sa = vm
                            .read_user_bytes(name_va, SockAddrIn6::SIZE)
                            .map_err(Errno::from_kern_return)?;
                        (
                            None,
                            Some(
                                SockAddrIn6::decode_darwin(&raw_sa)
                                    .map_err(Errno::from_net_error)?,
                            ),
                        )
                    } else if !is_v6 && name_va != 0 && namelen >= SockAddrIn::SIZE {
                        let raw_sa = vm
                            .read_user_bytes(name_va, SockAddrIn::SIZE)
                            .map_err(Errno::from_kern_return)?;
                        (
                            Some(SockAddrIn::decode_darwin(&raw_sa).map_err(Errno::from_net_error)?),
                            None,
                        )
                    } else {
                        (None, None)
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
                    let mut fds = Vec::new();
                    if ctrl_va != 0 && ctrllen >= 16 {
                        if let Ok(raw_ctrl) = vm.read_user_bytes(ctrl_va, ctrllen) {
                            let mut off = 0usize;
                            while off + 12 <= raw_ctrl.len() {
                                let clen =
                                    u32::from_le_bytes(raw_ctrl[off..off + 4].try_into().unwrap())
                                        as usize;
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
                                    for chunk in raw_ctrl[off + 12..off + clen].chunks_exact(4) {
                                        fds.push(i32::from_le_bytes(chunk.try_into().unwrap()));
                                    }
                                }
                                off += (clen + 3) & !3;
                            }
                        }
                    }
                    (all, dst4, dst6, fds)
                };
                if !passed_fds.is_empty() {
                    if let Some(peer_sid) = proc.vfs.net_stack.connected_peer_socket_id(sid) {
                        let mut open_files = Vec::with_capacity(passed_fds.len());
                        {
                            let fg = proc.fds.lock();
                            for pfd in passed_fds {
                                open_files.push(fg.clone_open_file_for_ipc(pfd)?);
                            }
                        }
                        proc.vfs.push_scm_rights(peer_sid, open_files);
                    }
                }
                let sent = if is_v6 {
                    proc.vfs
                        .net_stack
                        .sendto_v6(sid, &payload, dst6_opt)
                        .map_err(Errno::from_net_error)?
                } else {
                    proc.vfs
                        .net_stack
                        .sendto(sid, &payload, dst4_opt)
                        .map_err(Errno::from_net_error)?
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
                        proc.task.vm.lock().write_user_bytes(buf_va, &kbuf[..n]).map_err(Errno::from_kern_return)?;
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
                    let mut vm = proc.task.vm.lock();
                    if n > 0 {
                        vm.write_user_bytes(buf_va, &kbuf[..n])
                            .map_err(Errno::from_kern_return)?;
                    }
                    if from_va != 0 {
                        if let Some((peer6, _)) = peer6_opt {
                            vm.write_user_bytes(from_va, &peer6.encode_darwin())
                                .map_err(Errno::from_kern_return)?;
                            if fromlen_va != 0 {
                                vm.write_user_bytes(
                                    fromlen_va,
                                    &(SockAddrIn6::SIZE as u32).to_le_bytes(),
                                )
                                .map_err(Errno::from_kern_return)?;
                            }
                        }
                    }
                    return Ok(n as i64);
                }
                let (n, peer_opt) = recvfrom_blocking_aware(proc, fd, sid, &mut kbuf, is_native)?;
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
                    if name_va != 0 && namelen >= SockAddrIn6::SIZE {
                        if let Some((peer6, _)) = peer6_opt {
                            vm.write_user_bytes(name_va, &peer6.encode_darwin())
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
                            let cl =
                                u32::from_le_bytes(cmsgs[fit..fit + 4].try_into().unwrap()) as usize;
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

                let (n, peer_opt) = recvfrom_blocking_aware(proc, fd, sid, &mut kbuf, is_native)?;
                let mut new_fds = Vec::new();
                if n > 0 && ctrl_va != 0 && ctrllen >= 16 {
                    if let Some(files) = proc.vfs.pop_scm_rights(sid) {
                        let mut fg = proc.fds.lock();
                        for f in files {
                            if let Ok(nfd) = fg.install_open_file(f, false) {
                                new_fds.push(nfd);
                            }
                        }
                    }
                }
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
                let _ = vm.write_user_bytes(msg_va + 44, &0i32.to_le_bytes());
                Ok(n as i64)
            }

            SYS_SHUTDOWN => {
                let fd = frame.arg0_rdi as i32;
                let vid_opt = proc.fds.lock().get_vsock_id(fd);
                if let Some(vid) = vid_opt {
                    proc.vfs.vsock.shutdown(vid, frame.arg1_rsi as i32)?;
                    return Ok(0);
                }
                let sid = proc.fds.lock().get_socket_id(fd)?;
                proc.vfs
                    .net_stack
                    .shutdown_or_close(sid, false)
                    .map_err(Errno::from_net_error)?;
                pump_hw_network_io();
                Ok(0)
            }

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
