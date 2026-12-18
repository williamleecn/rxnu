#![forbid(unsafe_code)]

//! Wave 15 (`Phase LI`, `M253`) & Phase LVIII (`M286b`) — Collision-Free Ephemeral Port
//! Selection, Dual-Stack `AF_INET` / `AF_INET6` Bind & Listener Isolation, `SO_REUSEPORT` /
//! `SO_REUSEADDR` Bind Parity, `socketpair`, `listen`, `connect`, `accept`, & Wire Addresses.

#[path = "tcp_close_reuse_syn.rs"]
mod tcp_close_reuse_syn;

use crate::socket_entry::{SocketEntry, UnackedTcpSegment};
use crate::*;

impl NetStack {
    /// Allocates an ephemeral client port in `EPHEMERAL_PORT_MIN..=EPHEMERAL_PORT_MAX` (`49152..=65535`),
    /// skipping any port currently bound by an active local socket (`s.tcp_state != TcpState::Closed`
    /// or `SOCK_DGRAM`) so client ephemeral ports never collide with `18080` or active listeners.
    pub(crate) fn alloc_ephemeral_port_locked(g: &mut NetStackInner) -> u16 {
        let mut cand = if g.ephemeral_port < EPHEMERAL_PORT_MIN {
            EPHEMERAL_PORT_MIN
        } else {
            g.ephemeral_port
        };
        let span = (EPHEMERAL_PORT_MAX - EPHEMERAL_PORT_MIN) as usize + 1;
        for _ in 0..span {
            let next = if cand == EPHEMERAL_PORT_MAX {
                EPHEMERAL_PORT_MIN
            } else {
                cand + 1
            };
            let in_use = g.sockets.values().any(|s| {
                s.local.is_some_and(|la| {
                    la.port == cand
                        && (s.tcp_state != TcpState::Closed || s.sock_type == SOCK_DGRAM)
                })
            });
            g.ephemeral_port = next;
            if !in_use {
                return cand;
            }
            cand = next;
        }
        cand
    }

    #[inline]
    fn is_reusable_closing_socket(sock: &SocketEntry, meta: SocketHalfCloseMeta) -> bool {
        if sock.sock_type == SOCK_DGRAM {
            return meta.shut_rd && meta.shut_wr;
        }
        sock.tcp_state == TcpState::Closed
            || matches!(
                meta.close_sub,
                TcpCloseSubstate::FinWait2 | TcpCloseSubstate::LastAck | TcpCloseSubstate::TimeWait
            )
    }

    pub fn socket(&self, domain: u8, sock_type: i32) -> Result<u32, NetError> {
        self.socket_with_proto(domain, sock_type, 0)
    }

    /// Creates a pre-connected full-duplex loopback socket pair (`bsd/kern/uipc_syscalls.c` `socketpair` `#135`).
    pub fn socketpair(&self, sock_type: i32) -> Result<(u32, u32), NetError> {
        let eff_type = if (sock_type & 0xFF) == SOCK_DGRAM {
            SOCK_DGRAM
        } else {
            SOCK_STREAM
        };
        let mut g = self.inner.lock();
        let id_a = g.next_sock_id;
        let id_b = id_a + 1;
        g.next_sock_id += 2;
        let port_a = Self::alloc_ephemeral_port_locked(&mut g);
        let port_b = Self::alloc_ephemeral_port_locked(&mut g);

        let addr_a = SockAddrIn {
            ip: [127, 0, 0, 1],
            port: port_a,
        };
        let addr_b = SockAddrIn {
            ip: [127, 0, 0, 1],
            port: port_b,
        };
        let mut sa = SocketEntry::new(id_a, eff_type);
        let mut sb = SocketEntry::new(id_b, eff_type);
        sa.local = Some(addr_a);
        sa.remote = Some(addr_b);
        sb.local = Some(addr_b);
        sb.remote = Some(addr_a);
        if eff_type == SOCK_STREAM {
            sa.cwnd = 65_535;
            sb.cwnd = 65_535;
            sa.tcp_state = TcpState::Established;
            sb.tcp_state = TcpState::Established;
            sa.rcv_nxt = sb.snd_nxt;
            sb.rcv_nxt = sa.snd_nxt;
        }
        g.sockets.insert(id_a, sa);
        g.sockets.insert(id_b, sb);
        Ok((id_a, id_b))
    }

    /// Binds `sid` to `(ip, port)` enforcing BSD `SO_REUSEADDR` / `SO_REUSEPORT` conflict rules
    /// while isolating `AF_INET` vs `AF_INET6` port bindings.
    pub fn bind(&self, sid: u32, addr: SockAddrIn) -> Result<(), NetError> {
        self.bind_with_domain(sid, None, addr, None).map(|_| ())
    }

    /// Atomically checks domain-scoped (`AF_INET` vs `AF_INET6`) port conflicts and commits `local`
    /// (plus `local_v6` only after bind succeeds, leaving `local_v6` untouched on `AddrInUse`).
    pub(crate) fn bind_with_domain(
        &self,
        sid: u32,
        expected_domain: Option<u8>,
        mut addr: SockAddrIn,
        v6_bind: Option<SockAddrIn6>,
    ) -> Result<u16, NetError> {
        let mut g = self.inner.lock();
        let (sock_domain, sock_type, new_reuseaddr, new_reuseport) = {
            let s = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
            (s.domain, s.sock_type, s.so_reuseaddr, s.so_reuseport)
        };
        if let Some(exp) = expected_domain {
            if sock_domain != exp {
                return Err(NetError::BadFamily);
            }
        }
        let is_wildcard = if let Some(sa6) = v6_bind {
            sa6.addr == SockAddrIn6::UNSPEC_ADDR
        } else {
            addr.ip == [0, 0, 0, 0]
        };
        if addr.ip == [0, 0, 0, 0] {
            addr.ip = [127, 0, 0, 1];
        }
        if addr.port != 0 && sock_domain != 1 {
            let conflict = g.sockets.iter().any(|(&oid, other)| {
                if oid == sid || other.domain != sock_domain || other.sock_type != sock_type {
                    return false;
                }
                let Some(la) = other.local else {
                    return false;
                };
                if la.port != addr.port {
                    return false;
                }
                let same_addr = if sock_domain == AF_INET6 {
                    other.bound_wildcard
                        || is_wildcard
                        || match (other.local_v6, v6_bind) {
                            (Some(ov6), Some(sa6)) => {
                                ov6.addr == sa6.addr
                                    && (ov6.scope_id == 0
                                        || sa6.scope_id == 0
                                        || ov6.scope_id == sa6.scope_id)
                            }
                            _ => la.ip == addr.ip,
                        }
                } else {
                    la.ip == addr.ip || other.bound_wildcard || is_wildcard
                };
                if !same_addr {
                    return false;
                }
                if other.so_reuseport && new_reuseport {
                    return false;
                }
                let other_meta = g.half_close.get(&oid).copied().unwrap_or_default();
                if Self::is_reusable_closing_socket(other, other_meta)
                    && (new_reuseaddr || new_reuseport)
                {
                    return false;
                }
                true
            });
            if conflict {
                return Err(NetError::AddrInUse);
            }
        }
        if addr.port == 0 {
            addr.port = Self::alloc_ephemeral_port_locked(&mut g);
        }
        let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
        sock.local = Some(addr);
        sock.bound_wildcard = is_wildcard;
        if let Some(sa6) = v6_bind {
            sock.local_v6 = Some(SockAddrIn6 {
                port: addr.port,
                ..sa6
            });
        } else if let Some(ref mut v6) = sock.local_v6 {
            if v6.port == 0 {
                v6.port = addr.port;
            }
        }
        Ok(addr.port)
    }

    pub fn listen(&self, sid: u32) -> Result<(), NetError> {
        let mut g = self.inner.lock();
        let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
        if sock.sock_type != SOCK_STREAM || sock.local.is_none() {
            return Err(NetError::NotBound);
        }
        sock.tcp_state = TcpState::Listen;
        Ok(())
    }

    pub fn connect(&self, sid: u32, dst: SockAddrIn) -> Result<(), NetError> {
        let mut g = self.inner.lock();
        g.clock_us += 250;
        let now_us = g.clock_us;
        let default_ip = if dst.ip[0] == 127 {
            [127, 0, 0, 1]
        } else {
            g.local_ip
        };
        let needs_ephemeral = {
            let sock = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
            if sock.sock_type == SOCK_STREAM {
                if sock.tcp_state == TcpState::SynSent {
                    return Err(NetError::AlreadyConnecting);
                }
                if sock.tcp_state == TcpState::Established {
                    return Err(NetError::AlreadyConnected);
                }
                if sock.last_error == 61 {
                    return Err(NetError::ConnRefused);
                }
            }
            sock.local.is_none_or(|la| la.port == 0)
        };
        let allocated_eph = if needs_ephemeral {
            Some(Self::alloc_ephemeral_port_locked(&mut g))
        } else {
            None
        };
        let (sock_type, local_addr, syn_seq, rcv_wnd, rto_us) = {
            let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
            match (sock.local, allocated_eph) {
                (None, Some(eph)) => {
                    sock.local = Some(SockAddrIn {
                        ip: default_ip,
                        port: eph,
                    });
                }
                (Some(mut la), Some(eph)) => {
                    if dst.ip[0] != 127 && (la.ip == [0, 0, 0, 0] || la.ip == [127, 0, 0, 1]) {
                        la.ip = default_ip;
                    }
                    la.port = eph;
                    sock.local = Some(la);
                }
                (Some(ref mut la), None)
                    if dst.ip[0] != 127 && (la.ip == [0, 0, 0, 0] || la.ip == [127, 0, 0, 1]) =>
                {
                    la.ip = default_ip;
                }
                _ => {}
            }
            if let (Some(la), Some(ref mut v6)) = (sock.local, sock.local_v6.as_mut()) {
                if v6.port == 0 {
                    v6.port = la.port;
                }
            }
            sock.remote = Some(dst);
            let st = sock.sock_type;
            let la = sock.local.unwrap();
            let seq = sock.snd_nxt;
            if st == SOCK_STREAM {
                if dst.ip[0] == 127 && sock.owner_pid != 0 {
                    sock.cwnd = 65_535;
                }
                sock.tcp_state = TcpState::SynSent;
                sock.snd_nxt = sock.snd_nxt.wrapping_add(1);
            }
            (st, la, seq, sock.rcv_wnd, sock.rto_us)
        };
        g.half_close.remove(&sid);
        if sock_type == SOCK_DGRAM {
            return Ok(());
        }

        let syn_seg = build_tcp_segment(
            local_addr.ip,
            dst.ip,
            local_addr.port,
            dst.port,
            syn_seq,
            0,
            TCP_SYN,
            rcv_wnd,
            &[],
        );
        if dst.ip[0] != 127 {
            if let Some(sock) = g.sockets.get_mut(&sid) {
                sock.unacked_queue.push_back(UnackedTcpSegment {
                    seq_end: syn_seq.wrapping_add(1),
                    sent_ts_us: now_us,
                    deadline_us: now_us + rto_us,
                    src_ip: local_addr.ip,
                    dst_ip: dst.ip,
                    raw_tcp: syn_seg.clone(),
                });
            }
        }
        if let Err(e) =
            Self::route_ipv4_locked(&self.pf, &mut g, local_addr.ip, dst.ip, IPPROTO_TCP, &syn_seg)
        {
            if let Some(sock) = g.sockets.get_mut(&sid) {
                sock.tcp_state = TcpState::Closed;
                sock.remote = None;
                sock.unacked_queue.clear();
            }
            return Err(e);
        }

        let state = g.sockets.get(&sid).unwrap().tcp_state;
        if dst.ip[0] == 127 && state != TcpState::Established {
            if let Some(sock) = g.sockets.get_mut(&sid) {
                sock.tcp_state = TcpState::Closed;
                sock.remote = None;
                sock.unacked_queue.clear();
            }
            return Err(NetError::ConnRefused);
        }
        Ok(())
    }

    pub fn accept(&self, listen_sid: u32) -> Result<(u32, SockAddrIn), NetError> {
        let mut g = self.inner.lock();
        let peer_sid = {
            let ls = g
                .sockets
                .get_mut(&listen_sid)
                .ok_or(NetError::BadDescriptor)?;
            if ls.tcp_state != TcpState::Listen {
                return Err(NetError::NotListening);
            }
            ls.accept_queue.pop_front().ok_or(NetError::WouldBlock)?
        };
        let remote = g
            .sockets
            .get(&peer_sid)
            .and_then(|s| s.remote)
            .ok_or(NetError::BadDescriptor)?;
        Ok((peer_sid, remote))
    }

    pub fn getsockname_wire(&self, sid: SocketId) -> Result<Vec<u8>, NetError> {
        {
            let g = self.inner.lock();
            let s = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
            if s.domain == 1 {
                return Ok(SocketEntry::encode_darwin_sockaddr_un(&s.unix_path));
            }
        }
        if self.is_ipv6_or_icmp6_socket(sid) {
            Ok(self.getsockname_v6(sid)?.encode_darwin().to_vec())
        } else {
            Ok(self.getsockname(sid)?.encode_darwin().to_vec())
        }
    }

    pub fn getpeername_wire(&self, sid: SocketId) -> Result<Vec<u8>, NetError> {
        {
            let g = self.inner.lock();
            let s = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
            if s.domain == 1 {
                let la = s.local.ok_or(NetError::NotConnected)?;
                let ra = s.remote.ok_or(NetError::NotConnected)?;
                let mut path = s.unix_path.clone();
                if path.is_empty() {
                    if let Some((_, peer)) = g
                        .sockets
                        .iter()
                        .find(|(&oid, o)| oid != sid && o.local == Some(ra) && o.remote == Some(la))
                    {
                        path = peer.unix_path.clone();
                    }
                }
                return Ok(SocketEntry::encode_darwin_sockaddr_un(&path));
            }
        }
        if self.is_ipv6_or_icmp6_socket(sid) {
            Ok(self.getpeername_v6(sid)?.encode_darwin().to_vec())
        } else {
            Ok(self.getpeername(sid)?.encode_darwin().to_vec())
        }
    }

    pub fn accept_with_wire_addr(&self, listen_sid: SocketId) -> Result<(u32, Vec<u8>), NetError> {
        let (peer_sid, peer_sa4) = self.accept(listen_sid)?;
        let g = self.inner.lock();
        let s = g.sockets.get(&peer_sid).ok_or(NetError::BadDescriptor)?;
        let wire = if s.domain == 1 {
            SocketEntry::encode_darwin_sockaddr_un(&s.unix_path)
        } else if s.domain == AF_INET6 {
            s.remote_v6
                .unwrap_or_else(|| SockAddrIn6::loopback(peer_sa4.port))
                .encode_darwin()
                .to_vec()
        } else {
            peer_sa4.encode_darwin().to_vec()
        };
        Ok((peer_sid, wire))
    }
}
