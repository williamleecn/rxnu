#![forbid(unsafe_code)]

//! TCP Inbound SYN Listener Matching, Accept Queue Enqueue & `CloseWait` Half-Close Sink Helpers.

use crate::socket_entry::SocketEntry;
use crate::*;

impl NetStack {
    pub(crate) fn enqueue_completed_accept_locked(
        g: &mut NetStackInner,
        cid: u32,
        dst_ip: [u8; 4],
        dport: u16,
    ) {
        g.tcp_handshakes_completed += 1;
        let (srv_dom, srv_lv6) = {
            let s = g.sockets.get(&cid).unwrap();
            (s.domain, s.local_v6)
        };
        let target_ls = g
            .sockets
            .iter()
            .rev()
            .find(|(&lid, s)| {
                !g.half_close.get(&lid).is_some_and(|m| m.shut_rd)
                    && s.domain == srv_dom
                    && s.sock_type == SOCK_STREAM
                    && s.tcp_state == TcpState::Listen
                    && s.local.is_some_and(|la| {
                        if la.port != dport {
                            return false;
                        }
                        if srv_dom == AF_INET6 {
                            s.bound_wildcard
                                || s.local_v6.zip(srv_lv6).is_some_and(|(lv6, sv6)| {
                                    lv6.addr == sv6.addr
                                        && (lv6.scope_id == 0
                                            || sv6.scope_id == 0
                                            || lv6.scope_id == sv6.scope_id)
                                })
                        } else {
                            la.ip == dst_ip || la.ip == [0, 0, 0, 0] || s.bound_wildcard
                        }
                    })
            })
            .map(|(&lid, _)| lid);
        if let Some(lid) = target_ls {
            if let Some(ls) = g.sockets.get_mut(&lid) {
                ls.accept_queue.push_back(cid);
            }
        }
    }

    pub(crate) fn handle_closewait_sink_locked(
        g: &mut NetStackInner,
        sender_dom_opt: Option<u8>,
        peer_sa: SockAddrIn,
        dst_sa: SockAddrIn,
    ) -> Option<Result<(), NetError>> {
        let ssid = g
            .sockets
            .iter()
            .find(|(_, s)| {
                s.sock_type == SOCK_STREAM
                    && sender_dom_opt.is_none_or(|d| s.domain == d)
                    && s.tcp_state == TcpState::CloseWait
                    && s.local == Some(peer_sa)
                    && s.remote == Some(dst_sa)
            })
            .map(|(&id, _)| id)?;
        let mut hc = g.half_close.get(&ssid).copied().unwrap_or_default();
        let has_unread = g.sockets.get(&ssid).is_some_and(|s| !s.rx_stream.is_empty());
        if has_unread
            && (!hc.closewait_sink_written || hc.closewait_sink_clock_us == g.clock_us)
        {
            hc.closewait_sink_written = true;
            hc.closewait_sink_clock_us = g.clock_us;
            g.half_close.insert(ssid, hc);
            if let Some(sender) = g.sockets.get_mut(&ssid) {
                sender.unacked_queue.clear();
                sender.snd_una = sender.snd_nxt;
            }
            return Some(Ok(()));
        }
        if let Some(sender) = g.sockets.get_mut(&ssid) {
            sender.unacked_queue.clear();
            sender.snd_nxt = sender.snd_una;
        }
        Some(Err(NetError::BrokenPipe))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn accept_tcp_syn_locked(
        pf: &PfFirewall,
        g: &mut NetStackInner,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        peer_wnd: u16,
    ) -> Result<(), NetError> {
        let peer_sa = SockAddrIn {
            ip: src_ip,
            port: sport,
        };
        let dst_sa = SockAddrIn {
            ip: dst_ip,
            port: dport,
        };
        let syn_client = g
            .sockets
            .values()
            .find(|s| {
                s.sock_type == SOCK_STREAM
                    && s.tcp_state == TcpState::SynSent
                    && s.local == Some(peer_sa)
                    && s.remote == Some(dst_sa)
            })
            .map(|s| (s.domain, s.local_v6, s.remote_v6));
        let (cli_domain, cli_local_v6, cli_remote_v6) =
            syn_client.unwrap_or((AF_INET, None, None));

        let listener_meta = if cli_domain == AF_INET6 {
            let target6 = cli_remote_v6.unwrap_or_else(|| SockAddrIn6::loopback(dport));
            g.sockets
                .iter()
                .rev()
                .find(|(&lid, s)| {
                    !g.half_close.get(&lid).is_some_and(|m| m.shut_rd)
                        && s.domain == AF_INET6
                        && s.sock_type == SOCK_STREAM
                        && s.tcp_state == TcpState::Listen
                        && s.local.is_some_and(|la| la.port == dport)
                        && (s.bound_wildcard
                            || s.local_v6.is_some_and(|lv6| {
                                lv6.addr == target6.addr
                                    && (lv6.scope_id == 0
                                        || target6.scope_id == 0
                                        || lv6.scope_id == target6.scope_id)
                            }))
                })
                .map(|(_, ls)| (ls.domain, ls.unix_path.clone(), ls.local_v6))
        } else if cli_domain == 1 {
            g.sockets
                .iter()
                .rev()
                .find(|(&lid, s)| {
                    !g.half_close.get(&lid).is_some_and(|m| m.shut_rd)
                        && s.domain == 1
                        && s.sock_type == SOCK_STREAM
                        && s.tcp_state == TcpState::Listen
                        && s.local.is_some_and(|la| la.port == dport)
                })
                .map(|(_, ls)| (ls.domain, ls.unix_path.clone(), ls.local_v6))
        } else {
            g.sockets
                .iter()
                .rev()
                .find(|(&lid, s)| {
                    !g.half_close.get(&lid).is_some_and(|m| m.shut_rd)
                        && s.domain == AF_INET
                        && s.sock_type == SOCK_STREAM
                        && s.tcp_state == TcpState::Listen
                        && s.local.is_some_and(|la| {
                            la.port == dport
                                && (la.ip == dst_ip
                                    || la.ip == [0, 0, 0, 0]
                                    || s.bound_wildcard)
                        })
                })
                .or_else(|| {
                    g.sockets.iter().rev().find(|(&lid, s)| {
                        !g.half_close.get(&lid).is_some_and(|m| m.shut_rd)
                            && s.domain == AF_INET6
                            && s.bound_wildcard
                            && !s.ipv6_v6only
                            && s.sock_type == SOCK_STREAM
                            && s.tcp_state == TcpState::Listen
                            && s.local.is_some_and(|la| la.port == dport)
                    })
                })
                .map(|(_, ls)| (ls.domain, ls.unix_path.clone(), ls.local_v6))
        };

        if let Some((ls_domain, ls_unix_path, ls_local_v6)) = listener_meta {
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
                if cli_domain == AF_INET6 {
                    let resolved_l6 = match ls_local_v6 {
                        Some(lv6) if lv6.addr != SockAddrIn6::UNSPEC_ADDR => {
                            SockAddrIn6 { port: dport, ..lv6 }
                        }
                        Some(lv6) => cli_remote_v6.unwrap_or(SockAddrIn6 {
                            port: dport,
                            addr: SockAddrIn6::LOOPBACK_ADDR,
                            ..lv6
                        }),
                        None => cli_remote_v6.unwrap_or_else(|| SockAddrIn6::loopback(dport)),
                    };
                    srv_sock.local_v6 = Some(resolved_l6);
                    srv_sock.remote_v6 =
                        Some(cli_local_v6.unwrap_or_else(|| SockAddrIn6::loopback(sport)));
                } else {
                    let v4mapped = |ip: [u8; 4], port: u16| SockAddrIn6 {
                        port,
                        flowinfo: 0,
                        addr: [
                            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, ip[0], ip[1], ip[2], ip[3],
                        ],
                        scope_id: 0,
                    };
                    srv_sock.local_v6 = Some(v4mapped(dst_ip, dport));
                    srv_sock.remote_v6 = Some(v4mapped(src_ip, sport));
                }
            }
            srv_sock.local = Some(dst_sa);
            srv_sock.remote = Some(peer_sa);
            srv_sock.tcp_state = TcpState::SynReceived;
            srv_sock.snd_una = iss;
            srv_sock.snd_nxt = iss.wrapping_add(1);
            srv_sock.snd_wnd = peer_wnd;
            srv_sock.rcv_nxt = rcv_nxt;
            srv_sock.reset_rcv_adv();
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
        Ok(())
    }
}
