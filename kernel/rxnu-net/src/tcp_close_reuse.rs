//! Wave 15 (`Phase LI`, `M253`, `v50.0.0` Golden Jubilee GA) — TCP Directional Half-Close
//! (`CloseWait -> LastAck -> Closed`, `FinWait1 -> FinWait2 -> TimeWait/Closed`, `shutdown_how`),
//! `SO_REUSEPORT` / `SO_REUSEADDR` Bind Parity, Collision-Free Ephemeral Port Selection,
//! Stream/Datagram `sendto`/`recvfrom`, & Exact `readable_bytes` / `socket_eof_and_error` Queries.

use crate::socket_entry::{SocketEntry, SocketProtoKind, UnackedTcpSegment};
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

    /// Binds `sid` to `(ip, port)` enforcing BSD `SO_REUSEADDR` / `SO_REUSEPORT` conflict rules:
    /// allows re-binding when existing bound sockets are in `Closed`/`TimeWait`/`LastAck`/`FinWait2`
    /// and the binding socket has `so_reuseaddr || so_reuseport`, or when both existing and new sockets
    /// have `so_reuseport == true`.
    pub fn bind(&self, sid: u32, mut addr: SockAddrIn) -> Result<(), NetError> {
        let mut g = self.inner.lock();
        let is_wildcard = addr.ip == [0, 0, 0, 0];
        if is_wildcard {
            addr.ip = [127, 0, 0, 1];
        }
        if addr.port == 0 {
            addr.port = Self::alloc_ephemeral_port_locked(&mut g);
        }
        let (sock_domain, sock_type, new_reuseaddr, new_reuseport) = {
            let s = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
            (s.domain, s.sock_type, s.so_reuseaddr, s.so_reuseport)
        };
        if sock_domain != 1 {
            let conflict = g.sockets.iter().any(|(&oid, other)| {
                if oid == sid || other.domain != sock_domain || other.sock_type != sock_type {
                    return false;
                }
                let Some(la) = other.local else {
                    return false;
                };
                let same_addr = la.port == addr.port
                    && (la.ip == addr.ip || other.bound_wildcard || is_wildcard);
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
        let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
        sock.local = Some(addr);
        if let Some(ref mut v6) = sock.local_v6 {
            if v6.port == 0 {
                v6.port = addr.port;
            }
        }
        sock.bound_wildcard = is_wildcard;
        Ok(())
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

    #[inline]
    pub fn send_to(
        &self,
        sid: u32,
        payload: &[u8],
        dst_override: Option<SockAddrIn>,
    ) -> Result<usize, NetError> {
        self.sendto(sid, payload, dst_override)
    }

    #[inline]
    pub fn sendto(
        &self,
        sid: u32,
        payload: &[u8],
        dst_override: Option<SockAddrIn>,
    ) -> Result<usize, NetError> {
        self.sendto_with_cmsg(sid, payload, dst_override, false)
            .map(|(n, _)| n)
    }

    pub fn sendto_with_cmsg(
        &self,
        id: SocketId,
        payload: &[u8],
        dst_override: Option<SockAddrIn>,
        has_cmsg: bool,
    ) -> Result<(usize, Option<SocketId>), NetError> {
        const MAX_TCP_WIRE_CHUNK: usize = 1400;
        let (special_kind, is_shut_wr) = {
            let g = self.inner.lock();
            let kind = g
                .sockets
                .get(&id)
                .ok_or(NetError::BadDescriptor)?
                .proto_kind;
            let shut_wr = g.half_close.get(&id).is_some_and(|m| m.shut_wr);
            (kind, shut_wr)
        };
        if is_shut_wr {
            return Err(NetError::BrokenPipe);
        }
        if special_kind != SocketProtoKind::TcpOrUdp {
            return self
                .handle_special_sendto(id, special_kind, payload, dst_override)
                .map(|n| (n, None));
        }
        let mut g = self.inner.lock();
        if g.half_close.get(&id).is_some_and(|m| m.shut_wr) {
            return Err(NetError::BrokenPipe);
        }
        g.clock_us += 500;
        let now_us = g.clock_us;
        let def_ip = g.local_ip;
        let needs_eph = g
            .sockets
            .get(&id)
            .ok_or(NetError::BadDescriptor)?
            .local
            .is_none();
        let alloc_eph = if needs_eph {
            Some(Self::alloc_ephemeral_port_locked(&mut g))
        } else {
            None
        };

        let (sock_type, mut local_addr, dst_addr, mut seq, ack, rcv_wnd, rto_us, send_len) = {
            let sock = g.sockets.get_mut(&id).ok_or(NetError::BadDescriptor)?;
            let dst = dst_override.or(sock.remote).ok_or(NetError::NotConnected)?;
            if let (None, Some(eph)) = (sock.local, alloc_eph) {
                let ip = if dst.ip[0] == 127 {
                    [127, 0, 0, 1]
                } else {
                    def_ip
                };
                sock.local = Some(SockAddrIn { ip, port: eph });
            }
            let la = sock.local.unwrap();
            let mut actual_len = payload.len();
            if sock.sock_type == SOCK_STREAM {
                if sock.last_error == 54 {
                    return Err(NetError::ConnReset);
                }
                if sock.tcp_state != TcpState::Established && sock.tcp_state != TcpState::CloseWait
                {
                    return Err(NetError::NotConnected);
                }
                let in_flight = sock.snd_nxt.wrapping_sub(sock.snd_una) as usize;
                let eff_wnd = (sock.snd_wnd as usize).min(sock.cwnd as usize).max(1);
                let avail_wnd = eff_wnd.saturating_sub(in_flight);
                if avail_wnd == 0 && !payload.is_empty() {
                    return Err(NetError::WouldBlock);
                }
                actual_len = payload.len().min(avail_wnd);
            }
            let sq = sock.snd_nxt;
            if sock.sock_type == SOCK_STREAM {
                sock.snd_nxt = sock.snd_nxt.wrapping_add(actual_len as u32);
            }
            (
                sock.sock_type,
                la,
                dst,
                sq,
                sock.rcv_nxt,
                sock.rcv_wnd,
                sock.rto_us,
                actual_len,
            )
        };
        if dst_addr.ip[0] != 127
            && (local_addr.ip == [0, 0, 0, 0] || local_addr.ip == [127, 0, 0, 1])
        {
            local_addr.ip = def_ip;
        }

        if sock_type == SOCK_DGRAM {
            let udp = build_udp_segment(
                local_addr.ip,
                dst_addr.ip,
                local_addr.port,
                dst_addr.port,
                payload,
            );
            Self::route_ipv4_locked(&self.pf, &mut g, local_addr.ip, dst_addr.ip, IPPROTO_UDP, &udp)?;
            let psid = Self::resolve_and_record_cmsg_locked(
                &mut g,
                id,
                true,
                local_addr,
                dst_addr,
                payload.len(),
                has_cmsg,
            );
            return Ok((payload.len(), psid));
        }

        if send_len == 0 {
            let tcp = build_tcp_segment(
                local_addr.ip,
                dst_addr.ip,
                local_addr.port,
                dst_addr.port,
                seq,
                ack,
                TCP_PSH | TCP_ACK,
                rcv_wnd,
                &[],
            );
            if g.drop_next_tx_once {
                g.drop_next_tx_once = false;
            } else {
                Self::route_ipv4_locked(
                    &self.pf,
                    &mut g,
                    local_addr.ip,
                    dst_addr.ip,
                    IPPROTO_TCP,
                    &tcp,
                )?;
            }
            let psid = Self::resolve_and_record_cmsg_locked(
                &mut g, id, false, local_addr, dst_addr, 0, has_cmsg,
            );
            return Ok((0, psid));
        }

        for chunk in payload[..send_len].chunks(MAX_TCP_WIRE_CHUNK) {
            let tcp = build_tcp_segment(
                local_addr.ip,
                dst_addr.ip,
                local_addr.port,
                dst_addr.port,
                seq,
                ack,
                TCP_PSH | TCP_ACK,
                rcv_wnd,
                chunk,
            );
            if let Some(sock) = g.sockets.get_mut(&id) {
                sock.unacked_queue.push_back(UnackedTcpSegment {
                    seq_end: seq.wrapping_add(chunk.len() as u32),
                    sent_ts_us: now_us,
                    deadline_us: now_us + rto_us,
                    src_ip: local_addr.ip,
                    dst_ip: dst_addr.ip,
                    raw_tcp: tcp.clone(),
                });
            }
            seq = seq.wrapping_add(chunk.len() as u32);
            if g.drop_next_tx_once {
                g.drop_next_tx_once = false;
            } else {
                Self::route_ipv4_locked(
                    &self.pf,
                    &mut g,
                    local_addr.ip,
                    dst_addr.ip,
                    IPPROTO_TCP,
                    &tcp,
                )?;
            }
        }
        let psid = Self::resolve_and_record_cmsg_locked(
            &mut g, id, false, local_addr, dst_addr, send_len, has_cmsg,
        );
        Ok((send_len, psid))
    }

    #[inline]
    pub fn recv_from(
        &self,
        sid: u32,
        dst: &mut [u8],
    ) -> Result<(usize, Option<SockAddrIn>), NetError> {
        self.recvfrom(sid, dst)
    }

    pub fn recvfrom(
        &self,
        sid: u32,
        dst: &mut [u8],
    ) -> Result<(usize, Option<SockAddrIn>), NetError> {
        let mut g = self.inner.lock();
        let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
        if sock.sock_type == SOCK_DGRAM {
            if sock.rx_dgrams.is_empty() && sock.eof {
                return Ok((0, sock.remote));
            }
            let (peer, dgram) = sock.rx_dgrams.pop_front().ok_or(NetError::WouldBlock)?;
            sock.rx_dgrams_popped = sock.rx_dgrams_popped.saturating_add(1);
            let n = dgram.len().min(dst.len());
            dst[..n].copy_from_slice(&dgram[..n]);
            Ok((n, Some(peer)))
        } else {
            if sock.rx_stream.is_empty() {
                if sock.eof {
                    return Ok((0, sock.remote));
                }
                return Err(NetError::WouldBlock);
            }
            let prev_wnd = sock.rcv_wnd;
            let n = sock.rx_stream.len().min(dst.len());
            for slot in dst.iter_mut().take(n) {
                *slot = sock.rx_stream.pop_front().unwrap();
            }
            sock.rx_stream_read_total = sock.rx_stream_read_total.saturating_add(n as u64);
            let cur_off = sock.rx_stream_read_total;
            while sock.rx_cmsg_records.front().is_some_and(|&(st, ln)| {
                (ln == 0 && st < cur_off) || (ln > 0 && st.saturating_add(ln as u64) <= cur_off)
            }) {
                sock.rx_cmsg_records.pop_front();
            }
            sock.update_rcv_wnd();
            let new_wnd = sock.rcv_wnd;
            let remote = sock.remote;
            let win_update = if sock.tcp_state == TcpState::Established {
                match (sock.local, sock.remote) {
                    (Some(la), Some(ra))
                        if (prev_wnd < 16384 && new_wnd >= 32768)
                            || (prev_wnd == 0 && new_wnd > 0)
                            || (ra.ip[0] == 127 && new_wnd > prev_wnd) =>
                    {
                        Some((la, ra, sock.snd_nxt, sock.rcv_nxt, new_wnd))
                    }
                    _ => None,
                }
            } else {
                None
            };
            if let Some((la, ra, sq, ak, wnd)) = win_update {
                let ack_seg =
                    build_tcp_segment(la.ip, ra.ip, la.port, ra.port, sq, ak, TCP_ACK, wnd, &[]);
                let _ =
                    Self::route_ipv4_locked(&self.pf, &mut g, la.ip, ra.ip, IPPROTO_TCP, &ack_seg);
            }
            Ok((n, remote))
        }
    }

    fn apply_shutdown_locked(
        pf: &PfFirewall,
        g: &mut NetStackInner,
        sid: u32,
        do_rd: bool,
        do_wr: bool,
        remove_entry: bool,
    ) -> Result<(), NetError> {
        let mut hc = g.half_close.get(&sid).copied().unwrap_or_default();
        let was_shut_wr = hc.shut_wr;
        if do_rd {
            hc.shut_rd = true;
        }
        if do_wr {
            hc.shut_wr = true;
        }
        let fin_info = {
            let Some(sock) = g.sockets.get_mut(&sid) else {
                return Ok(());
            };
            if do_rd {
                sock.eof = true;
            }
            if do_wr
                && !was_shut_wr
                && sock.sock_type == SOCK_STREAM
                && matches!(sock.tcp_state, TcpState::Established | TcpState::CloseWait)
            {
                if let (Some(la), Some(ra)) = (sock.local, sock.remote) {
                    if sock.tcp_state == TcpState::Established {
                        sock.tcp_state = TcpState::FinWait1;
                        hc.close_sub = TcpCloseSubstate::None;
                    } else {
                        hc.close_sub = TcpCloseSubstate::LastAck;
                    }
                    let seq = sock.snd_nxt;
                    sock.snd_nxt = sock.snd_nxt.wrapping_add(1);
                    Some((la, ra, seq, sock.rcv_nxt, sock.rcv_wnd, sock.rto_us))
                } else {
                    None
                }
            } else {
                None
            }
        };
        g.half_close.insert(sid, hc);

        if let Some((la, ra, seq, ack, wnd, rto_us)) = fin_info {
            let fin = build_tcp_segment(
                la.ip,
                ra.ip,
                la.port,
                ra.port,
                seq,
                ack,
                TCP_FIN | TCP_ACK,
                wnd,
                &[],
            );
            if !remove_entry && ra.ip[0] != 127 {
                let now_us = g.clock_us;
                if let Some(sock) = g.sockets.get_mut(&sid) {
                    sock.unacked_queue.push_back(UnackedTcpSegment {
                        seq_end: seq.wrapping_add(1),
                        sent_ts_us: now_us,
                        deadline_us: now_us + rto_us,
                        src_ip: la.ip,
                        dst_ip: ra.ip,
                        raw_tcp: fin.clone(),
                    });
                }
            }
            let _ = Self::route_ipv4_locked(pf, g, la.ip, ra.ip, IPPROTO_TCP, &fin);
        }
        if remove_entry {
            g.sockets.remove(&sid);
            g.half_close.remove(&sid);
        }
        Ok(())
    }

    /// Directional POSIX `shutdown(fd, how)` (`SHUT_RD = 0`, `SHUT_WR = 1`, `SHUT_RDWR = 2`):
    /// - `SHUT_RD` marks `shut_rd = true` (`eof = true`) without sending `TCP_FIN` or breaking `sendto`.
    /// - `SHUT_WR` / `SHUT_RDWR` marks `shut_wr = true` and emits `TCP_FIN | TCP_ACK` from both
    ///   `TcpState::Established` (`-> FinWait1`) and `TcpState::CloseWait` (`-> LastAck`).
    pub fn shutdown_how(&self, sid: u32, how: i32) -> Result<(), NetError> {
        let (do_rd, do_wr) = match how {
            SHUT_RD => (true, false),
            SHUT_WR => (false, true),
            SHUT_RDWR => (true, true),
            _ => return Err(NetError::InvalidArgument),
        };
        let mut g = self.inner.lock();
        if !g.sockets.contains_key(&sid) {
            return Err(NetError::BadDescriptor);
        }
        Self::apply_shutdown_locked(&self.pf, &mut g, sid, do_rd, do_wr, false)
    }

    pub fn shutdown_or_close(&self, sid: u32, remove_entry: bool) -> Result<(), NetError> {
        let mut g = self.inner.lock();
        if !g.sockets.contains_key(&sid) {
            return Ok(());
        }
        Self::apply_shutdown_locked(&self.pf, &mut g, sid, true, true, remove_entry)
    }

    pub fn is_socket_shut_wr(&self, sid: u32) -> bool {
        self.inner
            .lock()
            .half_close
            .get(&sid)
            .is_some_and(|m| m.shut_wr)
    }

    pub fn is_socket_shut_rd(&self, sid: u32) -> bool {
        self.inner
            .lock()
            .half_close
            .get(&sid)
            .is_some_and(|m| m.shut_rd)
    }

    /// Exact unread payload byte count for `getsockopt(SO_NREAD)` (`0x1020`) and `ioctl(FIONREAD)`
    /// (`0` at empty stream EOF, never `1`).
    pub fn readable_bytes(&self, sid: u32) -> usize {
        let g = self.inner.lock();
        let Some(sock) = g.sockets.get(&sid) else {
            return 0;
        };
        if sock.sock_type == SOCK_DGRAM {
            sock.rx_dgrams.front().map(|(_, b)| b.len()).unwrap_or(0)
        } else if sock.tcp_state == TcpState::Listen {
            sock.accept_queue.len()
        } else {
            sock.rx_stream.len()
        }
    }

    /// Returns `(eof, last_error)` for `kqueue` `EVFILT_READ` `EV_EOF` and BSD socket inspection.
    pub fn socket_eof_and_error(&self, sid: u32) -> (bool, i32) {
        let g = self.inner.lock();
        let Some(sock) = g.sockets.get(&sid) else {
            return (false, 0);
        };
        (sock.eof, sock.last_error)
    }

    /// Returns `(readable_items_or_bytes, is_writable)` for `poll`/`select` and `kqueue` `EVFILT_READ` / `EVFILT_WRITE`!
    pub fn poll_readiness(&self, sid: u32) -> (usize, bool) {
        let g = self.inner.lock();
        let Some(sock) = g.sockets.get(&sid) else {
            return (0, false);
        };
        let hc = g.half_close.get(&sid).copied().unwrap_or_default();
        if sock.sock_type == SOCK_DGRAM {
            let r = sock
                .rx_dgrams
                .front()
                .map(|(_, b)| b.len().max(1))
                .unwrap_or(usize::from(sock.eof));
            (r, !hc.shut_wr)
        } else if sock.tcp_state == TcpState::Listen {
            (sock.accept_queue.len().max(usize::from(sock.eof)), false)
        } else {
            if sock.last_error != 0 {
                return (1, true);
            }
            let r = if !sock.rx_stream.is_empty() {
                sock.rx_stream.len()
            } else if sock
                .rx_cmsg_records
                .front()
                .is_some_and(|&(st, ln)| st <= sock.rx_stream_read_total && ln == 0)
            {
                1
            } else {
                usize::from(sock.eof)
            };
            let in_flight = sock.snd_nxt.wrapping_sub(sock.snd_una) as usize;
            let eff_wnd = (sock.snd_wnd as usize).min(sock.cwnd as usize).max(1);
            let w = !hc.shut_wr
                && (sock.tcp_state == TcpState::Established
                    || sock.tcp_state == TcpState::CloseWait)
                && in_flight < eff_wnd;
            (r, w)
        }
    }
}
