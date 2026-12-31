#![forbid(unsafe_code)]

//! `NetStack` IPv4 L4 Demultiplexer (`UDP`, `TCP` State Machine & OOO Reassembly, `ICMPv4`) & `PF_IN` Hook.

use crate::*;

impl NetStack {
    pub(super) fn deliver_ipv4_locked(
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
                let udp_dom = g
                    .sockets
                    .values()
                    .find(|s| s.sock_type == SOCK_DGRAM && s.local == Some(src_sa))
                    .map(|s| s.domain);
                for exact in [true, false] {
                    for (&sid, sock) in &mut g.sockets {
                        let shut_rd = g.half_close.get(&sid).is_some_and(|m| m.shut_rd);
                        if sock.sock_type == SOCK_DGRAM
                            && !shut_rd
                            && (!exact || udp_dom.is_none_or(|d| sock.domain == d))
                        {
                            if let Some(la) = sock.local {
                                if la.port == dport
                                    && (la.ip == dst_ip
                                        || la.ip == [0, 0, 0, 0]
                                        || la.ip == [127, 0, 0, 1])
                                {
                                    sock.rx_dgrams.push_back((src_sa, l4[8..ulen].to_vec()));
                                    sock.rx_dgrams_pushed = sock.rx_dgrams_pushed.saturating_add(1);
                                    return Ok(());
                                }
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
                let seg_adv =
                    (data.len() as u32) + u32::from((flags & (TCP_SYN | TCP_FIN)) != 0);
                let sender_dom_opt = g
                    .sockets
                    .values()
                    .find(|s| {
                        s.sock_type == SOCK_STREAM
                            && s.tcp_state != TcpState::Listen
                            && s.tcp_state != TcpState::Closed
                            && s.local == Some(peer_sa)
                            && s.remote == Some(dst_sa)
                            && (s.snd_nxt == seq
                                || s.snd_nxt == seq.wrapping_add(seg_adv)
                                || s.unacked_queue
                                    .iter()
                                    .any(|u| u.seq_end == seq.wrapping_add(data.len() as u32)))
                    })
                    .map(|s| s.domain);

                let connected_sid = g
                    .sockets
                    .iter()
                    .find(|(_, s)| {
                        s.sock_type == SOCK_STREAM
                            && Some(s.domain) == sender_dom_opt
                            && s.tcp_state != TcpState::Listen
                            && s.tcp_state != TcpState::Closed
                            && s.local == Some(dst_sa)
                            && s.remote == Some(peer_sa)
                    })
                    .or_else(|| {
                        g.sockets.iter().find(|(_, s)| {
                            s.sock_type == SOCK_STREAM
                                && s.tcp_state != TcpState::Listen
                                && s.tcp_state != TcpState::Closed
                                && s.local == Some(dst_sa)
                                && s.remote == Some(peer_sa)
                        })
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
                            sock.pending_ack = false;
                            sock.unacked_rx_segs = 0;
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
                                sock.reset_rcv_adv();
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
                                    sock.note_sent_ack();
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
                                    let in_order_fresh = seq_delta <= 0 && (seq_delta.unsigned_abs() as usize) < data.len();
                                    if in_order_fresh {
                                        let trim = seq_delta.unsigned_abs() as usize;
                                        let fresh = &data[trim..];
                                        if !hc_meta.shut_rd {
                                            sock.rx_stream.extend(fresh.iter().copied());
                                        }
                                        sock.rcv_nxt =
                                            sock.rcv_nxt.wrapping_add(fresh.len() as u32);
                                        loop {
                                            let next_key = sock.ooo_segments.keys().copied().find(|&k| {
                                                (k.wrapping_sub(sock.rcv_nxt) as i32) <= 0
                                            });
                                            let Some(k) = next_key else { break };
                                            let seg_bytes = sock.ooo_segments.remove(&k).unwrap();
                                            let ov = (k.wrapping_sub(sock.rcv_nxt) as i32).unsigned_abs() as usize;
                                            if ov < seg_bytes.len() {
                                                let tail = &seg_bytes[ov..];
                                                sock.rcv_nxt = sock.rcv_nxt.wrapping_add(tail.len() as u32);
                                                if !hc_meta.shut_rd {
                                                    sock.rx_stream.extend(tail.iter().copied());
                                                }
                                                ooo_reasm_inc += 1;
                                            }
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
                                    if in_order_fresh && g.defer_data_ack && (flags & TCP_FIN) == 0
                                    {
                                        sock.unacked_rx_segs =
                                            sock.unacked_rx_segs.saturating_add(1);
                                        sock.pending_ack = true;
                                        if sock.unacked_rx_segs >= 16 || sock.rcv_wnd < 16_384 {
                                            sock.note_sent_ack();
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
                                    } else {
                                        sock.note_sent_ack();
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
                                let fin_seq = seq.wrapping_add(data.len() as u32);
                                if (flags & TCP_FIN) != 0
                                    && sock.tcp_state != TcpState::Closed
                                    && fin_seq == sock.rcv_nxt
                                {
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
                                    sock.note_sent_ack();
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
                        Self::enqueue_completed_accept_locked(g, cid, dst_ip, dport);
                    }
                    if let Some(seg) = reply_seg {
                        Self::route_ipv4_locked(pf, g, dst_ip, src_ip, IPPROTO_TCP, &seg)?;
                    }
                    return Ok(());
                }

                if dst_ip[0] == 127
                    && (flags & TCP_PSH) != 0
                    && (flags & (TCP_SYN | TCP_FIN | TCP_RST)) == 0
                {
                    if let Some(res) =
                        Self::handle_closewait_sink_locked(g, sender_dom_opt, peer_sa, dst_sa)
                    {
                        return res;
                    }
                }

                if (flags & TCP_SYN) != 0 && (flags & TCP_ACK) == 0 {
                    Self::accept_tcp_syn_locked(
                        pf, g, src_ip, dst_ip, sport, dport, seq, peer_wnd,
                    )?;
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
