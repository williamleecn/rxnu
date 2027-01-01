#![forbid(unsafe_code)]

//! Wave 15 (`Phase LI`, `M253`, `v50.0.0` Golden Jubilee GA) — Stream/Datagram `sendto`/`recvfrom`,
//! TCP Directional Half-Close (`CloseWait -> LastAck -> Closed`, `FinWait1 -> FinWait2 -> TimeWait/Closed`,
//! `shutdown_how`), & Exact `readable_bytes` / `socket_eof_and_error` / `poll_readiness` Queries.

use crate::socket_entry::{SocketProtoKind, UnackedTcpSegment};
use crate::*;

#[path = "tcp_shutdown_poll_p64.rs"]
mod tcp_shutdown_poll_p64;

impl NetStack {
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
            Some(Self::alloc_ephemeral_port_locked(&mut g)?)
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
            Self::route_ipv4_locked(
                &self.pf,
                &mut g,
                local_addr.ip,
                dst_addr.ip,
                IPPROTO_UDP,
                &udp,
            )?;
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
                if let Some(sock) = g.sockets.get_mut(&id) {
                    sock.note_sent_ack();
                }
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
            let mut pushed_rtx = false;
            if let Some(sock) = g.sockets.get_mut(&id) {
                sock.unacked_queue.push_back(UnackedTcpSegment {
                    seq_end: seq.wrapping_add(chunk.len() as u32),
                    sent_ts_us: now_us,
                    deadline_us: now_us + rto_us,
                    src_ip: local_addr.ip,
                    dst_ip: dst_addr.ip,
                    raw_tcp: tcp.clone(),
                });
                pushed_rtx = true;
            }
            if pushed_rtx {
                g.rtx_active_sids.insert(id);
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
                if let Some(sock) = g.sockets.get_mut(&id) {
                    sock.note_sent_ack();
                }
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
                    (Some(la), Some(ra)) if sock.should_send_window_update(ra.ip, prev_wnd) => {
                        sock.note_sent_ack();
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
}
