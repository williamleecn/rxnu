//! `NetStack` Live Ethernet II / ARP / IPv4 / TCP / UDP Ingress & RFC 6298 Retransmit Engine.

use super::*;

#[path = "tcp_close_reuse.rs"]
mod tcp_close_reuse;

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
                    if self.pf.evaluate_ipv4(
                        PF_IN,
                        b"en0",
                        IPPROTO_ICMP,
                        src_ip,
                        sp,
                        dst,
                        dp,
                        20 + icmp_l4.len(),
                        g.clock_us,
                    ) == PF_DROP
                    {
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
            if pf.evaluate_ipv4(
                PF_OUT,
                ifn,
                proto,
                src_ip,
                sp,
                dst_ip,
                dp,
                20 + l4.len(),
                g.clock_us,
            ) == PF_DROP
            {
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
            let ifn: &[u8] = if src_ip[0] == 127 || dst_ip[0] == 127 {
                b"lo0"
            } else {
                b"en0"
            };
            if pf.evaluate_ipv4(
                PF_IN,
                ifn,
                proto,
                src_ip,
                sp,
                dst_ip,
                dp,
                20 + l4.len(),
                g.clock_us,
            ) == PF_DROP
            {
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
                for (&sid, sock) in &mut g.sockets {
                    let shut_rd = g.half_close.get(&sid).is_some_and(|m| m.shut_rd);
                    if sock.sock_type == SOCK_DGRAM && !shut_rd {
                        if let Some(la) = sock.local {
                            if la.port == dport
                                && (la.ip == dst_ip
                                    || la.ip == [0, 0, 0, 0]
                                    || la.ip == [127, 0, 0, 1])
                            {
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
                            && s.tcp_state != TcpState::Closed
                            && s.local == Some(dst_sa)
                            && s.remote == Some(peer_sa)
                    })
                    .map(|(&id, _)| id);

                if let Some(cid) = connected_sid {
                    g.clock_us += 150;
                    let now_us = g.clock_us;
                    let mut hc_meta = g.half_close.get(&cid).copied().unwrap_or_default();
                    let mut reply_seg: Option<Vec<u8>> = None;
                    let mut completed_accept_for_listener = false;
                    let mut ooo_buf_inc = 0u64;
                    let mut ooo_reasm_inc = 0u64;
                    {
                        let sock = g.sockets.get_mut(&cid).unwrap();
                        if (flags & TCP_RST) != 0 {
                            sock.last_error = if sock.tcp_state == TcpState::SynSent {
                                61
                            } else {
                                54
                            };
                            sock.eof = true;
                            sock.tcp_state = TcpState::Closed;
                            hc_meta.close_sub = TcpCloseSubstate::None;
                            sock.unacked_queue.clear();
                            g.half_close.insert(cid, hc_meta);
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
                                    if !hc_meta.shut_rd {
                                        sock.rx_stream.extend(data.iter().copied());
                                    }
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
                                if sock.tcp_state == TcpState::FinWait1
                                    && (flags & TCP_ACK) != 0
                                    && sock.snd_una == sock.snd_nxt
                                {
                                    if hc_meta.close_sub == TcpCloseSubstate::LastAck {
                                        sock.tcp_state = TcpState::Closed;
                                        hc_meta.close_sub = TcpCloseSubstate::TimeWait;
                                    } else if hc_meta.close_sub == TcpCloseSubstate::None {
                                        hc_meta.close_sub = TcpCloseSubstate::FinWait2;
                                    }
                                }
                                if !data.is_empty() {
                                    let seq_delta = seq.wrapping_sub(sock.rcv_nxt) as i32;
                                    if seq_delta <= 0 && ((-seq_delta) as usize) < data.len() {
                                        let trim = (-seq_delta) as usize;
                                        let fresh = &data[trim..];
                                        if !hc_meta.shut_rd {
                                            sock.rx_stream.extend(fresh.iter().copied());
                                        }
                                        sock.rcv_nxt =
                                            sock.rcv_nxt.wrapping_add(fresh.len() as u32);
                                        while let Some(contig) =
                                            sock.ooo_segments.remove(&sock.rcv_nxt)
                                        {
                                            sock.rcv_nxt =
                                                sock.rcv_nxt.wrapping_add(contig.len() as u32);
                                            if !hc_meta.shut_rd {
                                                sock.rx_stream.extend(contig);
                                            }
                                            ooo_reasm_inc += 1;
                                        }
                                        sock.update_rcv_wnd();
                                    } else if seq_delta > 0
                                        && (seq_delta as usize) < (sock.rcv_wnd as usize)
                                    {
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
                                if (flags & TCP_FIN) != 0 && sock.tcp_state != TcpState::Closed {
                                    sock.eof = true;
                                    sock.rcv_nxt = sock.rcv_nxt.wrapping_add(1);
                                    if sock.tcp_state == TcpState::Established {
                                        sock.tcp_state = TcpState::CloseWait;
                                        hc_meta.close_sub = TcpCloseSubstate::None;
                                    } else if hc_meta.close_sub == TcpCloseSubstate::FinWait2
                                        || sock.snd_una == sock.snd_nxt
                                    {
                                        sock.tcp_state = TcpState::Closed;
                                        hc_meta.close_sub = TcpCloseSubstate::TimeWait;
                                    } else {
                                        hc_meta.close_sub = TcpCloseSubstate::LastAck;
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
                            }
                            TcpState::CloseWait => {
                                if hc_meta.close_sub == TcpCloseSubstate::LastAck
                                    && (flags & TCP_ACK) != 0
                                    && sock.snd_una == sock.snd_nxt
                                {
                                    sock.tcp_state = TcpState::Closed;
                                    hc_meta.close_sub = TcpCloseSubstate::None;
                                }
                            }
                            _ => {}
                        }
                    }
                    g.half_close.insert(cid, hc_meta);
                    g.tcp_metrics.ooo_buffered += ooo_buf_inc;
                    g.tcp_metrics.ooo_reassembled += ooo_reasm_inc;

                    if completed_accept_for_listener {
                        g.tcp_handshakes_completed += 1;
                        let target_ls = g
                            .sockets
                            .iter()
                            .rev()
                            .find(|(&lid, s)| {
                                !g.half_close.get(&lid).is_some_and(|m| m.shut_rd)
                                    && s.sock_type == SOCK_STREAM
                                    && s.tcp_state == TcpState::Listen
                                    && s.local.is_some_and(|la| {
                                        la.port == dport
                                            && (la.ip == dst_ip
                                                || la.ip == [0, 0, 0, 0]
                                                || s.bound_wildcard)
                                    })
                            })
                            .map(|(&lid, _)| lid);
                        if let Some(lid) = target_ls {
                            if let Some(ls) = g.sockets.get_mut(&lid) {
                                ls.accept_queue.push_back(cid);
                            }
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
                        .iter()
                        .rev()
                        .find(|(&lid, s)| {
                            !g.half_close.get(&lid).is_some_and(|m| m.shut_rd)
                                && s.sock_type == SOCK_STREAM
                                && s.tcp_state == TcpState::Listen
                                && s.local.is_some_and(|la| {
                                    la.port == dport
                                        && (la.ip == dst_ip
                                            || la.ip == [0, 0, 0, 0]
                                            || s.bound_wildcard)
                                })
                        })
                        .map(|(_, ls)| (ls.domain, ls.unix_path.clone()));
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
