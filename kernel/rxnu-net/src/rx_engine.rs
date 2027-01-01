#![forbid(unsafe_code)]

//! `NetStack` Live Ethernet II / ARP / IPv4 / Dual-Stack IPv6 Loopback / TCP / UDP Ingress & RFC 6298 Retransmit Engine.

use super::*;

#[path = "tcp_close_reuse.rs"]
mod tcp_close_reuse;
#[path = "tcp_io_shutdown.rs"]
mod tcp_io_shutdown;
#[path = "rx_deliver_ipv4.rs"]
mod rx_deliver_ipv4;

impl NetStack {
    fn ingest_parsed_event_locked(
        &self,
        g: &mut NetStackInner,
        ev: &ParsedEthEvent,
    ) -> Result<(), NetError> {
        g.clock_us += 250;
        match ev {
            ParsedEthEvent::ArpReply {
                sender_mac,
                sender_ip,
            } => {
                g.arp_cache.insert(*sender_ip, *sender_mac);
            }
            ParsedEthEvent::ArpRequest {
                sender_mac,
                sender_ip,
                target_ip,
            } => {
                g.arp_cache.insert(*sender_ip, *sender_mac);
                if *target_ip == g.local_ip {
                    let reply =
                        build_ethernet_arp_reply(g.local_mac, g.local_ip, *sender_mac, *sender_ip);
                    g.nic_tx_queue.push_back(reply);
                }
            }
            ParsedEthEvent::Ipv4Packet {
                src_ip,
                dst_ip,
                proto,
                l4_payload,
            } => {
                Self::deliver_ipv4_locked(&self.pf, g, *src_ip, *dst_ip, *proto, l4_payload)?;
            }
            ParsedEthEvent::IcmpEchoReply {
                src_ip,
                id,
                seq,
                payload,
            } => {
                let icmp_l4 = build_icmp_echo_reply(*id, *seq, payload);
                let dst = g.local_ip;
                if self.pf.is_running() {
                    let (sp, dp) = crate::pf::extract_pf_l4_ports(IPPROTO_ICMP, &icmp_l4);
                    if self.pf.evaluate_ipv4(
                        PF_IN,
                        b"en0",
                        IPPROTO_ICMP,
                        *src_ip,
                        sp,
                        dst,
                        dp,
                        20 + icmp_l4.len(),
                        g.clock_us,
                    ) == PF_DROP
                    {
                        return Ok(());
                    }
                }
                Self::deliver_icmp_to_raw_sockets_locked(g, *src_ip, dst, &icmp_l4);
            }
        }
        Ok(())
    }

    pub fn ingest_ethernet_frame(&self, frame: &[u8]) -> Result<ParsedEthEvent, NetError> {
        let ev = parse_ethernet_frame(frame)?;
        let mut g = self.inner.lock();
        self.ingest_parsed_event_locked(&mut g, &ev)?;
        Ok(ev)
    }

    /// Batch-ingests Ethernet frames under a single lock acquisition with deferred TCP ACK
    /// coalescing, emitting one cumulative ACK per socket at the end of the burst.
    pub fn ingest_ethernet_frames_batch(&self, frames: &[Vec<u8>]) -> usize {
        if frames.is_empty() {
            return 0;
        }
        let mut parsed = Vec::with_capacity(frames.len());
        for frame in frames {
            if let Ok(ev) = parse_ethernet_frame(frame) {
                parsed.push(ev);
            }
        }
        if parsed.is_empty() {
            return 0;
        }
        let mut g = self.inner.lock();
        g.defer_data_ack = true;
        let mut ingested = 0usize;
        for ev in &parsed {
            if self.ingest_parsed_event_locked(&mut g, ev).is_ok() {
                ingested += 1;
            }
        }
        g.defer_data_ack = false;

        let mut pending_acks: Vec<(SockAddrIn, SockAddrIn, u32, u32, u16)> = Vec::new();
        for sock in g.sockets.values_mut() {
            if !sock.pending_ack {
                continue;
            }
            if matches!(sock.tcp_state, TcpState::Established | TcpState::FinWait1) {
                if let (Some(la), Some(ra)) = (sock.local, sock.remote) {
                    sock.note_sent_ack();
                    pending_acks.push((la, ra, sock.snd_nxt, sock.rcv_nxt, sock.rcv_wnd));
                    continue;
                }
            }
            sock.pending_ack = false;
            sock.unacked_rx_segs = 0;
        }
        for (la, ra, sq, ak, wnd) in pending_acks {
            let ack_seg =
                build_tcp_segment(la.ip, ra.ip, la.port, ra.port, sq, ak, TCP_ACK, wnd, &[]);
            let _ = Self::route_ipv4_locked(&self.pf, &mut g, la.ip, ra.ip, IPPROTO_TCP, &ack_seg);
        }
        ingested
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
        if self.inner.active_rtx_sid_count() == 0 {
            return 0;
        }
        let mut g = self.inner.write();
        if now_us > g.clock_us {
            g.clock_us = now_us;
        }
        let cur_us = g.clock_us;
        if g.rtx_active_sids.is_empty() {
            return 0;
        }
        let active_sids: Vec<u32> = g.rtx_active_sids.iter().copied().collect();
        let mut due_list: Vec<([u8; 4], [u8; 4], Vec<u8>)> = Vec::new();
        let mut empty_sids: Vec<u32> = Vec::new();

        for sid in active_sids {
            let Some(sock) = g.sockets.get_mut(&sid) else {
                empty_sids.push(sid);
                continue;
            };
            if sock.unacked_queue.is_empty() {
                empty_sids.push(sid);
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
        for sid in empty_sids {
            g.rtx_active_sids.remove(&sid);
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
        let g = self.inner.read();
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
        self.inner.read().local_ip
    }

    pub fn socket_tcp_info(&self, sid: u32) -> Option<(u16, u16, u64, u64, usize)> {
        let g = self.inner.read();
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
        self.inner.read().tcp_metrics
    }

    pub fn stats(&self) -> (u64, u64) {
        let g = self.inner.read();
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
}
