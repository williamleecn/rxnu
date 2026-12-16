//! `NetStack` Live Ethernet II / ARP / IPv4 / TCP / UDP Ingress & RFC 6298 Retransmit Engine.

use super::*;

impl NetStack {
    pub fn ingest_ethernet_frame(&self, frame: &[u8]) -> Result<ParsedEthEvent, NetError> {
        let ev = parse_ethernet_frame(frame)?;
        let mut g = self.inner.lock();
        g.clock_us += 250;
        match ev {
            ParsedEthEvent::ArpReply {
                sender_mac,
                sender_ip,
            } => {
                g.arp_cache.insert(sender_ip, sender_mac);
            }
            ParsedEthEvent::ArpRequest {
                sender_mac,
                sender_ip,
                target_ip,
            } => {
                g.arp_cache.insert(sender_ip, sender_mac);
                if target_ip == g.local_ip {
                    let reply =
                        build_ethernet_arp_reply(g.local_mac, g.local_ip, sender_mac, sender_ip);
                    g.nic_tx_queue.push_back(reply);
                }
            }
            ParsedEthEvent::Ipv4Packet {
                src_ip,
                dst_ip,
                proto,
                ref l4_payload,
            } => {
                Self::deliver_ipv4_locked(&self.pf, &mut g, src_ip, dst_ip, proto, l4_payload)?;
            }
            ParsedEthEvent::IcmpEchoReply {
                src_ip,
                id,
                seq,
                ref payload,
            } => {
                let icmp_l4 = build_icmp_echo_reply(id, seq, payload);
                let dst = g.local_ip;
                if self.pf.is_running() {
                    let (sp, dp) = crate::pf::extract_pf_l4_ports(IPPROTO_ICMP, &icmp_l4);
                    if self.pf.evaluate_ipv4(PF_IN, b"en0", IPPROTO_ICMP, src_ip, sp, dst, dp, 20 + icmp_l4.len(), g.clock_us) == PF_DROP {
                        return Ok(ev);
                    }
                }
                Self::deliver_icmp_to_raw_sockets_locked(&mut g, src_ip, dst, &icmp_l4);
            }
        }
        Ok(ev)
    }

    /// Injects a raw TCP segment directly into the IPv4/TCP state machine (used for out-of-order segment tests!).
    pub fn inject_tcp_segment(
        &self,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        tcp_seg: &[u8],
    ) -> Result<(), NetError> {
        let mut g = self.inner.lock();
        g.clock_us += 250;
        Self::deliver_ipv4_locked(&self.pf, &mut g, src_ip, dst_ip, IPPROTO_TCP, tcp_seg)
    }

    /// Arms a deterministic single-packet loss fault on the next outgoing TCP data segment to test RTO retransmission!
    pub fn set_drop_next_tx_once(&self) {
        self.inner.lock().drop_next_tx_once = true;
    }

    /// Advances the TCP retransmission clock to `now_us`, retransmitting any unacknowledged segments
    /// whose adaptive `RTO` deadline has expired with exponential backoff!
    pub fn poll_retransmit_timers(&self, now_us: u64) -> usize {
        let mut g = self.inner.lock();
        if now_us > g.clock_us {
            g.clock_us = now_us;
        }
        let cur_us = g.clock_us;
        let mut due_list: Vec<([u8; 4], [u8; 4], Vec<u8>)> = Vec::new();

        for sock in g.sockets.values_mut() {
            if sock.unacked_queue.is_empty() {
                continue;
            }
            let next_rto = (sock.rto_us * 2).min(MAX_RTO_US);
            let mut fired_on_sock = false;
            for seg in &mut sock.unacked_queue {
                if cur_us >= seg.deadline_us {
                    seg.deadline_us = cur_us + next_rto;
                    due_list.push((seg.src_ip, seg.dst_ip, seg.raw_tcp.clone()));
                    fired_on_sock = true;
                }
            }
            if fired_on_sock {
                let flight = sock.snd_nxt.wrapping_sub(sock.snd_una);
                sock.ssthresh = (flight / 2).max(2 * TCP_DEFAULT_MSS);
                sock.cwnd = TCP_DEFAULT_MSS;
                sock.rto_us = next_rto;
            }
        }

        let count = due_list.len();
        g.tcp_metrics.retransmissions += count as u64;
        for (sip, dip, raw_tcp) in due_list {
            let _ = Self::route_ipv4_locked(&self.pf, &mut g, sip, dip, IPPROTO_TCP, &raw_tcp);
        }
        count
    }

    /// Returns `(cwnd, ssthresh)` congestion control state for socket `sid`.
    pub fn socket_congestion_info(&self, sid: u32) -> Option<(u32, u32)> {
        let g = self.inner.lock();
        let s = g.sockets.get(&sid)?;
        Some((s.cwnd, s.ssthresh))
    }

    /// Overrides `(cwnd, ssthresh)` on `sid` (for deterministic Slow-Start -> AIMD boundary tests).
    pub fn set_socket_ssthresh(&self, sid: u32, ssthresh: u32) -> Result<(), NetError> {
        let mut g = self.inner.lock();
        let s = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
        s.ssthresh = ssthresh;
        Ok(())
    }

    pub fn configure_dhcp_lease(&self, lease: &DhcpLease) {
        let mut g = self.inner.lock();
        g.local_ip = lease.yiaddr;
        if lease.router_ip != [0, 0, 0, 0] {
            g.gateway_ip = lease.router_ip;
        }
    }

    pub fn local_ipv4(&self) -> [u8; 4] {
        self.inner.lock().local_ip
    }

    pub fn socket_tcp_info(&self, sid: u32) -> Option<(u16, u16, u64, u64, usize)> {
        let g = self.inner.lock();
        let s = g.sockets.get(&sid)?;
        Some((
            s.snd_wnd,
            s.rcv_wnd,
            s.srtt_us,
            s.rto_us,
            s.unacked_queue.len(),
        ))
    }

    pub fn tcp_transport_metrics(&self) -> TcpTransportMetrics {
        self.inner.lock().tcp_metrics
    }

    pub fn stats(&self) -> (u64, u64) {
        let g = self.inner.lock();
        (g.packets_routed, g.tcp_handshakes_completed)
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
        let port_a = g.ephemeral_port;
        let port_b = port_a.wrapping_add(1);
        g.ephemeral_port = port_a.wrapping_add(2);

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

    pub fn bind(&self, sid: u32, mut addr: SockAddrIn) -> Result<(), NetError> {
        let mut g = self.inner.lock();
        let is_wildcard = addr.ip == [0, 0, 0, 0];
        if is_wildcard {
            addr.ip = [127, 0, 0, 1];
        }
        if addr.port == 0 {
            addr.port = g.ephemeral_port;
            g.ephemeral_port = g.ephemeral_port.wrapping_add(1);
        }
        let sock_domain = g
            .sockets
            .get(&sid)
            .ok_or(NetError::BadDescriptor)?
            .domain;
        let conflict = g
            .sockets
            .values()
            .any(|s| s.domain == sock_domain && s.local == Some(addr) && s.tcp_state == TcpState::Listen);
        if conflict {
            return Err(NetError::AddrInUse);
        }
        let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
        sock.local = Some(addr);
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
        let eph = g.ephemeral_port;
        let default_ip = if dst.ip[0] == 127 {
            [127, 0, 0, 1]
        } else {
            g.local_ip
        };
        let (sock_type, local_addr, syn_seq, rcv_wnd, rto_us) = {
            let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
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
            match sock.local {
                None => {
                    sock.local = Some(SockAddrIn {
                        ip: default_ip,
                        port: eph,
                    });
                }
                Some(ref mut la) if dst.ip[0] != 127 && (la.ip == [0, 0, 0, 0] || la.ip == [127, 0, 0, 1]) => {
                    la.ip = default_ip;
                }
                _ => {}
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
        if local_addr.port == eph {
            g.ephemeral_port = g.ephemeral_port.wrapping_add(1);
        }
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
        if let Err(e) = Self::route_ipv4_locked(&self.pf, &mut g, local_addr.ip, dst.ip, IPPROTO_TCP, &syn_seg) {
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
        let special_kind = {
            let g = self.inner.lock();
            g.sockets.get(&id).ok_or(NetError::BadDescriptor)?.proto_kind
        };
        if special_kind != SocketProtoKind::TcpOrUdp {
            return self
                .handle_special_sendto(id, special_kind, payload, dst_override)
                .map(|n| (n, None));
        }
        let mut g = self.inner.lock();
        g.clock_us += 500;
        let now_us = g.clock_us;
        let eph = g.ephemeral_port;
        let def_ip = g.local_ip;

        let (sock_type, mut local_addr, dst_addr, mut seq, ack, rcv_wnd, rto_us, send_len) = {
            let sock = g.sockets.get_mut(&id).ok_or(NetError::BadDescriptor)?;
            let dst = dst_override.or(sock.remote).ok_or(NetError::NotConnected)?;
            if sock.local.is_none() {
                let ip = if dst.ip[0] == 127 { [127, 0, 0, 1] } else { def_ip };
                sock.local = Some(SockAddrIn { ip, port: eph });
            }
            let la = sock.local.unwrap();
            let mut actual_len = payload.len();
            if sock.sock_type == SOCK_STREAM {
                if sock.last_error == 54 {
                    return Err(NetError::ConnReset);
                }
                if sock.tcp_state != TcpState::Established && sock.tcp_state != TcpState::CloseWait {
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
            (sock.sock_type, la, dst, sq, sock.rcv_nxt, sock.rcv_wnd, sock.rto_us, actual_len)
        };
        if local_addr.port == eph {
            g.ephemeral_port = g.ephemeral_port.wrapping_add(1);
        }
        if dst_addr.ip[0] != 127 && (local_addr.ip == [0, 0, 0, 0] || local_addr.ip == [127, 0, 0, 1]) {
            local_addr.ip = def_ip;
        }

        if sock_type == SOCK_DGRAM {
            let udp = build_udp_segment(local_addr.ip, dst_addr.ip, local_addr.port, dst_addr.port, payload);
            Self::route_ipv4_locked(&self.pf, &mut g, local_addr.ip, dst_addr.ip, IPPROTO_UDP, &udp)?;
            let psid = Self::resolve_and_record_cmsg_locked(&mut g, id, true, local_addr, dst_addr, payload.len(), has_cmsg);
            return Ok((payload.len(), psid));
        }

        if send_len == 0 {
            let tcp = build_tcp_segment(
                local_addr.ip, dst_addr.ip, local_addr.port, dst_addr.port, seq, ack, TCP_PSH | TCP_ACK, rcv_wnd, &[],
            );
            if g.drop_next_tx_once {
                g.drop_next_tx_once = false;
            } else {
                Self::route_ipv4_locked(&self.pf, &mut g, local_addr.ip, dst_addr.ip, IPPROTO_TCP, &tcp)?;
            }
            let psid = Self::resolve_and_record_cmsg_locked(&mut g, id, false, local_addr, dst_addr, 0, has_cmsg);
            return Ok((0, psid));
        }

        for chunk in payload[..send_len].chunks(MAX_TCP_WIRE_CHUNK) {
            let tcp = build_tcp_segment(
                local_addr.ip, dst_addr.ip, local_addr.port, dst_addr.port, seq, ack, TCP_PSH | TCP_ACK, rcv_wnd, chunk,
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
                Self::route_ipv4_locked(&self.pf, &mut g, local_addr.ip, dst_addr.ip, IPPROTO_TCP, &tcp)?;
            }
        }
        let psid = Self::resolve_and_record_cmsg_locked(&mut g, id, false, local_addr, dst_addr, send_len, has_cmsg);
        Ok((send_len, psid))
    }

    pub fn recvfrom(
        &self,
        sid: u32,
        dst: &mut [u8],
    ) -> Result<(usize, Option<SockAddrIn>), NetError> {
        let mut g = self.inner.lock();
        let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
        if sock.sock_type == SOCK_DGRAM {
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
                let ack_seg = build_tcp_segment(
                    la.ip, ra.ip, la.port, ra.port, sq, ak, TCP_ACK, wnd, &[],
                );
                let _ = Self::route_ipv4_locked(&self.pf, &mut g, la.ip, ra.ip, IPPROTO_TCP, &ack_seg);
            }
            Ok((n, remote))
        }
    }

    pub fn shutdown_or_close(&self, sid: u32, remove_entry: bool) -> Result<(), NetError> {
        let mut g = self.inner.lock();
        let fin_info = {
            let Some(sock) = g.sockets.get_mut(&sid) else {
                return Ok(());
            };
            if sock.sock_type == SOCK_STREAM && sock.tcp_state == TcpState::Established {
                sock.tcp_state = TcpState::FinWait1;
                let seq = sock.snd_nxt;
                sock.snd_nxt = sock.snd_nxt.wrapping_add(1);
                Some((
                    sock.local.unwrap(),
                    sock.remote.unwrap(),
                    seq,
                    sock.rcv_nxt,
                    sock.rcv_wnd,
                ))
            } else {
                None
            }
        };
        if let Some((la, ra, seq, ack, wnd)) = fin_info {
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
            let _ = Self::route_ipv4_locked(&self.pf, &mut g, la.ip, ra.ip, IPPROTO_TCP, &fin);
        }
        if remove_entry {
            g.sockets.remove(&sid);
        }
        Ok(())
    }

    /// Returns `(readable_items_or_bytes, is_writable)` for `poll` and `kqueue` `EVFILT_READ` / `EVFILT_WRITE`!
    pub fn poll_readiness(&self, sid: u32) -> (usize, bool) {
        let g = self.inner.lock();
        let Some(sock) = g.sockets.get(&sid) else {
            return (0, false);
        };
        if sock.sock_type == SOCK_DGRAM {
            let r = sock.rx_dgrams.front().map(|(_, b)| b.len().max(1)).unwrap_or(0);
            (r, true)
        } else if sock.tcp_state == TcpState::Listen {
            (sock.accept_queue.len(), false)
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
            let w = (sock.tcp_state == TcpState::Established || sock.tcp_state == TcpState::CloseWait)
                && in_flight < eff_wnd;
            (r, w)
        }
    }

    pub(crate) fn route_ipv4_locked(
        pf: &PfFirewall,
        g: &mut NetStackInner,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        proto: u8,
        l4: &[u8],
    ) -> Result<(), NetError> {
        let is_lo = dst_ip[0] == 127 || dst_ip == g.local_ip;
        if pf.is_running() {
            let (sp, dp) = crate::pf::extract_pf_l4_ports(proto, l4);
            let ifn: &[u8] = if is_lo { b"lo0" } else { b"en0" };
            if pf.evaluate_ipv4(PF_OUT, ifn, proto, src_ip, sp, dst_ip, dp, 20 + l4.len(), g.clock_us) == PF_DROP {
                return Err(NetError::PacketFiltered);
            }
        }
        g.packets_routed += 1;
        if is_lo {
            g.ip_ident = g.ip_ident.wrapping_add(1);
            Self::deliver_ipv4_locked(pf, g, src_ip, dst_ip, proto, l4)
        } else {
            let next_hop = if dst_ip[0] == g.local_ip[0]
                && dst_ip[1] == g.local_ip[1]
                && dst_ip[2] == g.local_ip[2]
            {
                dst_ip
            } else {
                g.gateway_ip
            };
            let dst_mac = if let Some(&m) = g.arp_cache.get(&next_hop) {
                m
            } else {
                let arp_q = build_ethernet_arp_request(g.local_mac, g.local_ip, next_hop);
                g.nic_tx_queue.push_back(arp_q);
                g.arp_cache
                    .get(&g.gateway_ip)
                    .copied()
                    .unwrap_or([0xFF; 6])
            };
            let id = g.ip_ident;
            g.ip_ident = g.ip_ident.wrapping_add(1);
            let eth = build_ethernet_ipv4_frame(
                g.local_mac,
                dst_mac,
                src_ip,
                dst_ip,
                proto,
                id,
                l4,
            );
            g.nic_tx_queue.push_back(eth);
            Ok(())
        }
    }

    fn deliver_ipv4_locked(
        pf: &PfFirewall,
        g: &mut NetStackInner,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        proto: u8,
        l4: &[u8],
    ) -> Result<(), NetError> {
        if pf.is_running() {
            let (sp, dp) = crate::pf::extract_pf_l4_ports(proto, l4);
            let ifn: &[u8] = if src_ip[0] == 127 || dst_ip[0] == 127 { b"lo0" } else { b"en0" };
            if pf.evaluate_ipv4(PF_IN, ifn, proto, src_ip, sp, dst_ip, dp, 20 + l4.len(), g.clock_us) == PF_DROP {
                return Ok(());
            }
        }
        match proto {
            IPPROTO_UDP => {
                if l4.len() < 8 {
                    return Err(NetError::BadPacket);
                }
                if raw_transport_checksum(src_ip, dst_ip, IPPROTO_UDP, l4) != 0
                    && u16::from_be_bytes([l4[6], l4[7]]) != 0
                {
                    return Err(NetError::BadPacket);
                }
                let sport = u16::from_be_bytes([l4[0], l4[1]]);
                let dport = u16::from_be_bytes([l4[2], l4[3]]);
                let ulen = (u16::from_be_bytes([l4[4], l4[5]]) as usize).min(l4.len());
                if ulen < 8 {
                    return Err(NetError::BadPacket);
                }
                let src_sa = SockAddrIn {
                    ip: src_ip,
                    port: sport,
                };
                for sock in g.sockets.values_mut() {
                    if sock.sock_type == SOCK_DGRAM {
                        if let Some(la) = sock.local {
                            if la.port == dport && (la.ip == dst_ip || la.ip == [0, 0, 0, 0] || la.ip == [127, 0, 0, 1]) {
                                sock.rx_dgrams.push_back((src_sa, l4[8..ulen].to_vec()));
                                sock.rx_dgrams_pushed = sock.rx_dgrams_pushed.saturating_add(1);
                                break;
                            }
                        }
                    }
                }
                Ok(())
            }
            IPPROTO_TCP => {
                if l4.len() < 20 || raw_transport_checksum(src_ip, dst_ip, IPPROTO_TCP, l4) != 0 {
                    return Err(NetError::BadPacket);
                }
                let sport = u16::from_be_bytes([l4[0], l4[1]]);
                let dport = u16::from_be_bytes([l4[2], l4[3]]);
                let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                let ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
                let doff = ((l4[12] >> 4) as usize) * 4;
                let flags = l4[13];
                let peer_wnd = u16::from_be_bytes([l4[14], l4[15]]);
                if doff < 20 || doff > l4.len() {
                    return Err(NetError::BadPacket);
                }
                let data = &l4[doff..];
                let peer_sa = SockAddrIn {
                    ip: src_ip,
                    port: sport,
                };
                let dst_sa = SockAddrIn {
                    ip: dst_ip,
                    port: dport,
                };

                let connected_sid = g
                    .sockets
                    .iter()
                    .find(|(_, s)| {
                        s.sock_type == SOCK_STREAM
                            && s.tcp_state != TcpState::Listen
                            && s.local == Some(dst_sa)
                            && s.remote == Some(peer_sa)
                    })
                    .map(|(&id, _)| id);

                if let Some(cid) = connected_sid {
                    g.clock_us += 150;
                    let now_us = g.clock_us;
                    let mut reply_seg: Option<Vec<u8>> = None;
                    let mut completed_accept_for_listener = false;
                    let mut ooo_buf_inc = 0u64;
                    let mut ooo_reasm_inc = 0u64;
                    {
                        let sock = g.sockets.get_mut(&cid).unwrap();
                        if (flags & TCP_RST) != 0 {
                            sock.last_error = if sock.tcp_state == TcpState::SynSent { 61 } else { 54 };
                            sock.eof = true;
                            sock.tcp_state = TcpState::Closed;
                            sock.unacked_queue.clear();
                            return Ok(());
                        }
                        sock.snd_wnd = peer_wnd;
                        if (flags & TCP_ACK) != 0 {
                            sock.record_ack_and_update_rto(ack, now_us);
                        }

                        match sock.tcp_state {
                            TcpState::SynSent
                                if (flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) =>
                            {
                                sock.rcv_nxt = seq.wrapping_add(1);
                                sock.tcp_state = TcpState::Established;
                                reply_seg = Some(build_tcp_segment(
                                    dst_ip,
                                    src_ip,
                                    dport,
                                    sport,
                                    sock.snd_nxt,
                                    sock.rcv_nxt,
                                    TCP_ACK,
                                    sock.rcv_wnd,
                                    &[],
                                ));
                            }
                            TcpState::SynReceived
                                if (flags & TCP_ACK) != 0 && ack == sock.snd_nxt =>
                            {
                                sock.tcp_state = TcpState::Established;
                                completed_accept_for_listener = true;
                                if !data.is_empty() && seq == sock.rcv_nxt {
                                    sock.rx_stream.extend(data.iter().copied());
                                    sock.rcv_nxt = sock.rcv_nxt.wrapping_add(data.len() as u32);
                                    sock.update_rcv_wnd();
                                    reply_seg = Some(build_tcp_segment(
                                        dst_ip,
                                        src_ip,
                                        dport,
                                        sport,
                                        sock.snd_nxt,
                                        sock.rcv_nxt,
                                        TCP_ACK,
                                        sock.rcv_wnd,
                                        &[],
                                    ));
                                }
                            }
                            TcpState::Established | TcpState::FinWait1 => {
                                if !data.is_empty() {
                                    let seq_delta = seq.wrapping_sub(sock.rcv_nxt) as i32;
                                    if seq_delta <= 0 && ((-seq_delta) as usize) < data.len() {
                                        let trim = (-seq_delta) as usize;
                                        let fresh = &data[trim..];
                                        sock.rx_stream.extend(fresh.iter().copied());
                                        sock.rcv_nxt = sock.rcv_nxt.wrapping_add(fresh.len() as u32);
                                        // Drain contiguous Out-of-Order segments!
                                        while let Some(contig) =
                                            sock.ooo_segments.remove(&sock.rcv_nxt)
                                        {
                                            sock.rcv_nxt =
                                                sock.rcv_nxt.wrapping_add(contig.len() as u32);
                                            sock.rx_stream.extend(contig);
                                            ooo_reasm_inc += 1;
                                        }
                                        sock.update_rcv_wnd();
                                    } else if seq_delta > 0
                                        && (seq_delta as usize) < (sock.rcv_wnd as usize)
                                    {
                                        // Out-of-order segment: buffer in `ooo_segments` & emit duplicate ACK!
                                        sock.ooo_segments.entry(seq).or_insert_with(|| {
                                            ooo_buf_inc += 1;
                                            data.to_vec()
                                        });
                                    }
                                    reply_seg = Some(build_tcp_segment(
                                        dst_ip,
                                        src_ip,
                                        dport,
                                        sport,
                                        sock.snd_nxt,
                                        sock.rcv_nxt,
                                        TCP_ACK,
                                        sock.rcv_wnd,
                                        &[],
                                    ));
                                }
                                if (flags & TCP_FIN) != 0 {
                                    sock.eof = true;
                                    sock.rcv_nxt = sock.rcv_nxt.wrapping_add(1);
                                    sock.tcp_state = if sock.tcp_state == TcpState::FinWait1 {
                                        TcpState::Closed
                                    } else {
                                        TcpState::CloseWait
                                    };
                                    reply_seg = Some(build_tcp_segment(
                                        dst_ip,
                                        src_ip,
                                        dport,
                                        sport,
                                        sock.snd_nxt,
                                        sock.rcv_nxt,
                                        TCP_ACK,
                                        sock.rcv_wnd,
                                        &[],
                                    ));
                                }
                            }
                            _ => {}
                        }
                    }
                    g.tcp_metrics.ooo_buffered += ooo_buf_inc;
                    g.tcp_metrics.ooo_reassembled += ooo_reasm_inc;

                    if completed_accept_for_listener {
                        g.tcp_handshakes_completed += 1;
                        if let Some(ls) = g.sockets.values_mut().find(|s| {
                            s.sock_type == SOCK_STREAM
                                && s.tcp_state == TcpState::Listen
                                && s.local.is_some_and(|la| {
                                    la.port == dport
                                        && (la.ip == dst_ip
                                            || la.ip == [0, 0, 0, 0]
                                            || s.bound_wildcard)
                                })
                        }) {
                            ls.accept_queue.push_back(cid);
                        }
                    }
                    if let Some(seg) = reply_seg {
                        Self::route_ipv4_locked(pf, g, dst_ip, src_ip, IPPROTO_TCP, &seg)?;
                    }
                    return Ok(());
                }

                if (flags & TCP_SYN) != 0 && (flags & TCP_ACK) == 0 {
                    let listener_meta = g
                        .sockets
                        .values()
                        .find(|s| {
                            s.sock_type == SOCK_STREAM
                                && s.tcp_state == TcpState::Listen
                                && s.local.is_some_and(|la| {
                                    la.port == dport
                                        && (la.ip == dst_ip
                                            || la.ip == [0, 0, 0, 0]
                                            || s.bound_wildcard)
                                })
                        })
                        .map(|ls| (ls.domain, ls.unix_path.clone()));
                    if let Some((ls_domain, ls_unix_path)) = listener_meta {
                        let new_id = g.next_sock_id;
                        g.next_sock_id += 1;
                        let iss = 0x2000_0000u32.wrapping_add(new_id.wrapping_mul(0x1_0000));
                        let rcv_nxt = seq.wrapping_add(1);
                        let mut srv_sock = SocketEntry::new(new_id, SOCK_STREAM);
                        srv_sock.domain = ls_domain;
                        srv_sock.unix_path = ls_unix_path;
                        if dst_ip[0] == 127 {
                            srv_sock.cwnd = 65_535;
                        }
                        if ls_domain == AF_INET6 {
                            srv_sock.local_v6 = Some(SockAddrIn6::loopback(dport));
                            srv_sock.remote_v6 = Some(SockAddrIn6::loopback(sport));
                        }
                        srv_sock.local = Some(dst_sa);
                        srv_sock.remote = Some(peer_sa);
                        srv_sock.tcp_state = TcpState::SynReceived;
                        srv_sock.snd_una = iss;
                        srv_sock.snd_nxt = iss.wrapping_add(1);
                        srv_sock.snd_wnd = peer_wnd;
                        srv_sock.rcv_nxt = rcv_nxt;
                        g.sockets.insert(new_id, srv_sock);

                        let syn_ack = build_tcp_segment(
                            dst_ip,
                            src_ip,
                            dport,
                            sport,
                            iss,
                            rcv_nxt,
                            TCP_SYN | TCP_ACK,
                            DEFAULT_TCP_WINDOW as u16,
                            &[],
                        );
                        Self::route_ipv4_locked(pf, g, dst_ip, src_ip, IPPROTO_TCP, &syn_ack)?;
                    }
                }
                Ok(())
            }
            IPPROTO_ICMP => {
                Self::deliver_icmp_to_raw_sockets_locked(g, src_ip, dst_ip, l4);
                if l4.len() >= 8 && l4[0] == 8 && internet_checksum(l4) == 0 {
                    let id = u16::from_be_bytes([l4[4], l4[5]]);
                    let seq = u16::from_be_bytes([l4[6], l4[7]]);
                    let reply = build_icmp_echo_reply(id, seq, &l4[8..]);
                    let _ = Self::route_ipv4_locked(pf, g, dst_ip, src_ip, IPPROTO_ICMP, &reply);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}
