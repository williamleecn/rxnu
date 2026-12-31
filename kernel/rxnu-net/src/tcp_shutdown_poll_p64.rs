#![forbid(unsafe_code)]

//! TCP Directional Half-Close (`shutdown_how`, `shutdown_or_close`) & Socket Poll/Readiness Queries.

use crate::socket_entry::UnackedTcpSegment;
use crate::*;

impl NetStack {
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

    /// Returns XNU `EVFILT_SOCK (-13)` lifecycle/error state (`filt_sockev_common`) for `sid`.
    pub fn poll_sock_event_state(&self, sid: u32) -> Option<SockEventState> {
        let g = self.inner.lock();
        let sock = g.sockets.get(&sid)?;
        let hc = g.half_close.get(&sid).copied().unwrap_or_default();
        let is_dgram = sock.sock_type == SOCK_DGRAM;
        let connected = if is_dgram {
            sock.remote.is_some() || sock.remote_v6.is_some()
        } else {
            matches!(
                sock.tcp_state,
                TcpState::Established | TcpState::CloseWait | TcpState::FinWait1
            )
        };
        let disconnected = !is_dgram
            && sock.tcp_state == TcpState::Closed
            && (sock.eof || sock.last_error != 0 || hc.shut_rd || hc.shut_wr);
        let read_closed = hc.shut_rd || (sock.eof && sock.rx_stream.is_empty());
        let write_closed = hc.shut_wr || sock.tcp_state == TcpState::FinWait1;
        let conn_reset = sock.last_error == 54;
        Some(SockEventState {
            connected,
            disconnected,
            read_closed,
            write_closed,
            conn_reset,
            last_error: sock.last_error,
        })
    }
}
