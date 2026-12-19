#![forbid(unsafe_code)]

use super::*;

impl NetStack {
    pub fn recvfrom_cmsg_aware(
        &self,
        sid: SocketId,
        dst: &mut [u8],
    ) -> Result<(usize, Option<SockAddrIn>, usize, bool), NetError> {
        let mut g = self.inner.lock();
        let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
        if sock.sock_type == SOCK_DGRAM {
            if sock.rx_dgrams.is_empty() && sock.eof {
                return Ok((0, sock.remote, 0, false));
            }
            let (peer, dgram) = sock.rx_dgrams.pop_front().ok_or(NetError::WouldBlock)?;
            let cur_seq = sock.rx_dgrams_popped;
            sock.rx_dgrams_popped = sock.rx_dgrams_popped.saturating_add(1);
            let mut stale = 0usize;
            while sock.rx_dgram_cmsg_seqs.front().is_some_and(|&s| s < cur_seq) {
                sock.rx_dgram_cmsg_seqs.pop_front();
                stale += 1;
            }
            let has_cmsg = if sock.rx_dgram_cmsg_seqs.front() == Some(&cur_seq) {
                sock.rx_dgram_cmsg_seqs.pop_front();
                true
            } else {
                false
            };
            let n = dgram.len().min(dst.len());
            dst[..n].copy_from_slice(&dgram[..n]);
            return Ok((n, Some(peer), stale, has_cmsg));
        }

        let cur_off = sock.rx_stream_read_total;
        let stale = sock
            .rx_cmsg_records
            .iter()
            .take_while(|&&(st, ln)| {
                if ln == 0 {
                    st < cur_off
                } else {
                    st.saturating_add(ln as u64) <= cur_off
                }
            })
            .count();

        if let Some((st, 0)) = sock.rx_cmsg_records.get(stale).copied() {
            if st == cur_off {
                for _ in 0..=stale {
                    sock.rx_cmsg_records.pop_front();
                }
                return Ok((0, sock.remote, stale, true));
            }
        }

        if sock.rx_stream.is_empty() {
            if sock.eof {
                for _ in 0..stale {
                    sock.rx_cmsg_records.pop_front();
                }
                return Ok((0, sock.remote, stale, false));
            }
            return Err(NetError::WouldBlock);
        }

        for _ in 0..stale {
            sock.rx_cmsg_records.pop_front();
        }

        let (max_take, has_cmsg) = match sock.rx_cmsg_records.front().copied() {
            Some((st, _)) if cur_off < st => ((st - cur_off) as usize, false),
            Some((_, ln)) => {
                if dst.is_empty() && ln > 0 {
                    (0, false)
                } else {
                    sock.rx_cmsg_records.pop_front();
                    (ln, true)
                }
            }
            None => (dst.len(), false),
        };

        let prev_wnd = sock.rcv_wnd;
        let n = sock.rx_stream.len().min(dst.len()).min(max_take);
        for slot in dst.iter_mut().take(n) {
            *slot = sock.rx_stream.pop_front().unwrap();
        }
        sock.rx_stream_read_total = sock.rx_stream_read_total.saturating_add(n as u64);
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
            let ack_seg = build_tcp_segment(la.ip, ra.ip, la.port, ra.port, sq, ak, TCP_ACK, wnd, &[]);
            let _ = Self::route_ipv4_locked(&self.pf, &mut g, la.ip, ra.ip, IPPROTO_TCP, &ack_seg);
        }
        Ok((n, remote, stale, has_cmsg))
    }

    pub fn inspect_socket(&self, sid: u32) -> Option<SocketInspectSnapshot> {
        let g = self.inner.lock();
        let s = g.sockets.get(&sid)?;
        let family = s.domain as i32;
        let protocol = match s.proto_kind {
            SocketProtoKind::Icmp => {
                if s.domain == AF_INET6 {
                    IPPROTO_ICMPV6 as i32
                } else {
                    IPPROTO_ICMP as i32
                }
            }
            SocketProtoKind::TcpOrUdp if family == 2 || family == 30 => {
                if s.sock_type == SOCK_STREAM {
                    IPPROTO_TCP as i32
                } else {
                    IPPROTO_UDP as i32
                }
            }
            _ => 0,
        };
        let loc = s.local.unwrap_or(SockAddrIn { ip: [0; 4], port: 0 });
        let rem = s.remote.unwrap_or(SockAddrIn { ip: [0; 4], port: 0 });
        let connected = s.remote.is_some()
            || matches!(
                s.tcp_state,
                TcpState::Established | TcpState::CloseWait | TcpState::FinWait1
            );
        Some(SocketInspectSnapshot {
            sock_id: sid,
            owner_pid: s.owner_pid,
            family,
            sock_type: s.sock_type,
            protocol,
            connected,
            tcp_state: s.tcp_state,
            local_ip: loc.ip,
            local_port: loc.port,
            remote_ip: rem.ip,
            remote_port: rem.port,
            rx_queued: s.rx_stream.len() + s.rx_dgrams.len(),
            unix_path: s.unix_path.clone(),
        })
    }
}
