//! TCP Connection State Machine & Per-Socket Receive/Retransmit Buffers.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketPeerCred {
    pub pid: u32,
    pub euid: u32,
    pub egid: u32,
    pub groups: [u32; 16],
    pub ngroups: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    CloseWait,
    FinWait1,
}

/// Socket lifecycle & error state snapshot for XNU `EVFILT_SOCK (-13)` (`filt_sockev_common`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SockEventState {
    pub connected: bool,
    pub disconnected: bool,
    pub read_closed: bool,
    pub write_closed: bool,
    pub conn_reset: bool,
    pub last_error: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SocketProtoKind {
    TcpOrUdp,
    Icmp,
    Route,
    SystemControl,
}

#[derive(Debug, Clone)]
pub(crate) struct UnackedTcpSegment {
    pub(crate) seq_end: u32,
    pub(crate) sent_ts_us: u64,
    pub(crate) deadline_us: u64,
    pub(crate) src_ip: [u8; 4],
    pub(crate) dst_ip: [u8; 4],
    pub(crate) raw_tcp: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct SocketEntry {
    pub(crate) domain: u8,
    pub(crate) sock_type: i32,
    pub(crate) unix_path: alloc::string::String,
    pub(crate) proto_kind: SocketProtoKind,
    pub(crate) owner_pid: u32,
    pub(crate) owner_cred: Option<SocketPeerCred>,
    pub(crate) peer_cred: Option<SocketPeerCred>,
    pub(crate) local: Option<SockAddrIn>,
    pub(crate) bound_wildcard: bool,
    pub(crate) remote: Option<SockAddrIn>,
    pub(crate) local_v6: Option<SockAddrIn6>,
    pub(crate) remote_v6: Option<SockAddrIn6>,
    pub(crate) tcp_state: TcpState,
    pub(crate) snd_una: u32,
    pub(crate) snd_nxt: u32,
    pub(crate) snd_wnd: u16,
    pub(crate) cwnd: u32,
    pub(crate) ssthresh: u32,
    pub(crate) rcv_nxt: u32,
    pub(crate) rcv_wnd: u16,
    pub(crate) rcv_adv: u32,
    pub(crate) pending_ack: bool,
    pub(crate) unacked_rx_segs: u16,
    pub(crate) srtt_us: u64,
    pub(crate) rttvar_us: u64,
    pub(crate) rto_us: u64,
    pub(crate) unacked_queue: VecDeque<UnackedTcpSegment>,
    pub(crate) ooo_segments: BTreeMap<u32, Vec<u8>>,
    pub(crate) accept_queue: VecDeque<u32>,
    pub(crate) rx_stream: VecDeque<u8>,
    pub(crate) rx_stream_read_total: u64,
    pub(crate) rx_cmsg_records: VecDeque<(u64, usize)>,
    pub(crate) rx_dgrams: VecDeque<(SockAddrIn, Vec<u8>)>,
    pub(crate) rx_dgrams_pushed: u64,
    pub(crate) rx_dgrams_popped: u64,
    pub(crate) rx_dgram_cmsg_seqs: VecDeque<u64>,
    pub(crate) rx_dgrams_v6: VecDeque<(SockAddrIn6, u32, Vec<u8>)>,
    pub(crate) kctl_id: u32,
    pub(crate) kctl_unit: u32,
    pub(crate) kev_filter: (u32, u32, u32),
    pub(crate) so_nosigpipe: bool,
    pub(crate) so_reuseaddr: bool,
    pub(crate) so_reuseport: bool,
    pub(crate) so_keepalive: bool,
    pub(crate) so_sndbuf: u32,
    pub(crate) so_rcvbuf: u32,
    pub(crate) so_np_extensions: u32,
    pub(crate) tcp_nodelay: bool,
    pub(crate) tcp_keepalive: u32,
    pub(crate) ipv6_v6only: bool,
    pub(crate) eof: bool,
    pub(crate) last_error: i32,
}

impl SocketEntry {
    pub(crate) fn new(id: u32, sock_type: i32) -> Self {
        let iss = 0x1000_0000u32.wrapping_add(id.wrapping_mul(0x1_0000));
        Self {
            domain: AF_INET,
            sock_type,
            unix_path: alloc::string::String::new(),
            proto_kind: SocketProtoKind::TcpOrUdp,
            owner_pid: 0,
            owner_cred: None,
            peer_cred: None,
            local: None,
            bound_wildcard: false,
            remote: None,
            local_v6: None,
            remote_v6: None,
            tcp_state: TcpState::Closed,
            snd_una: iss,
            snd_nxt: iss,
            snd_wnd: DEFAULT_TCP_WINDOW as u16,
            cwnd: 2 * TCP_DEFAULT_MSS,
            ssthresh: DEFAULT_TCP_WINDOW as u32,
            rcv_nxt: 0,
            rcv_wnd: DEFAULT_TCP_WINDOW as u16,
            rcv_adv: 0,
            pending_ack: false,
            unacked_rx_segs: 0,
            srtt_us: 0,
            rttvar_us: 0,
            rto_us: INITIAL_RTO_US,
            unacked_queue: VecDeque::new(),
            ooo_segments: BTreeMap::new(),
            accept_queue: VecDeque::new(),
            rx_stream: VecDeque::new(),
            rx_stream_read_total: 0,
            rx_cmsg_records: VecDeque::new(),
            rx_dgrams: VecDeque::new(),
            rx_dgrams_pushed: 0,
            rx_dgrams_popped: 0,
            rx_dgram_cmsg_seqs: VecDeque::new(),
            rx_dgrams_v6: VecDeque::new(),
            kctl_id: 0,
            kctl_unit: 0,
            kev_filter: (0, 0, 0),
            so_nosigpipe: false,
            so_reuseaddr: false,
            so_reuseport: false,
            so_keepalive: false,
            so_sndbuf: DEFAULT_TCP_WINDOW as u32,
            so_rcvbuf: DEFAULT_TCP_WINDOW as u32,
            so_np_extensions: 0,
            tcp_nodelay: false,
            tcp_keepalive: 7_200,
            ipv6_v6only: false,
            eof: false,
            last_error: 0,
        }
    }

    pub(crate) fn update_rcv_wnd(&mut self) {
        self.rcv_wnd = DEFAULT_TCP_WINDOW.saturating_sub(self.rx_stream.len()) as u16;
    }

    pub(crate) fn reset_rcv_adv(&mut self) {
        self.rcv_adv = self.rcv_nxt.wrapping_add(self.rcv_wnd as u32);
        self.pending_ack = false;
        self.unacked_rx_segs = 0;
    }

    pub(crate) fn note_sent_ack(&mut self) {
        let adv = self.rcv_nxt.wrapping_add(self.rcv_wnd as u32);
        if (adv.wrapping_sub(self.rcv_adv) as i32) > 0 {
            self.rcv_adv = adv;
        }
        self.pending_ack = false;
        self.unacked_rx_segs = 0;
    }

    /// RFC 1122 Section 4.2.3.3 receiver-side window-update check using `rcv_adv`
    /// (the right edge last advertised to the peer) so TLS `<= 16 KiB` reads never
    /// fall into a dead zone and trigger the peer's 5-second zero-window persist timer.
    pub(crate) fn should_send_window_update(&self, remote_ip: [u8; 4], prev_wnd: u16) -> bool {
        let new_edge = self.rcv_nxt.wrapping_add(self.rcv_wnd as u32);
        let adv_delta = new_edge.wrapping_sub(self.rcv_adv) as i32;
        let peer_rem = self.rcv_adv.wrapping_sub(self.rcv_nxt) as i32;
        adv_delta >= 16_384
            || (peer_rem < (2 * TCP_DEFAULT_MSS as i32) && adv_delta >= (TCP_DEFAULT_MSS as i32))
            || (prev_wnd == 0 && self.rcv_wnd > 0)
            || (remote_ip[0] == 127 && self.rcv_wnd > prev_wnd)
    }

    /// Encodes a Darwin `<sys/un.h>` `struct sockaddr_un` (`sun_len`, `AF_UNIX = 1`, NUL-padded `sun_path`).
    pub(crate) fn encode_darwin_sockaddr_un(path: &str) -> Vec<u8> {
        if path.is_empty() {
            return alloc::vec![2u8, 1u8];
        }
        let pb = path.as_bytes();
        let copy_n = pb.len().min(103);
        let sun_len = (2 + copy_n + 1) as u8;
        let mut out = Vec::with_capacity(sun_len as usize);
        out.push(sun_len);
        out.push(1u8);
        out.extend_from_slice(&pb[..copy_n]);
        out.push(0u8);
        out
    }

    /// Encodes a 108-byte Darwin `<netinet/tcp.h>` `struct tcp_connection_info` (`TCP_CONNECTION_INFO = 0x106`).
    pub(crate) fn encode_darwin_tcp_connection_info(&self) -> [u8; 108] {
        let mut out = [0u8; 108];
        out[0] = match self.tcp_state {
            TcpState::Closed => 0,
            TcpState::Listen => 1,
            TcpState::SynSent => 2,
            TcpState::SynReceived => 3,
            TcpState::Established => 4,
            TcpState::CloseWait => 5,
            TcpState::FinWait1 => 6,
        };
        let rto_ms = (self.rto_us / 1_000) as u32;
        let srtt_ms = (self.srtt_us / 1_000) as u32;
        let rttvar_ms = (self.rttvar_us / 1_000) as u32;
        let sbbytes = if self.sock_type == SOCK_STREAM {
            self.snd_nxt.wrapping_sub(self.snd_una)
        } else {
            0
        };
        out[12..16].copy_from_slice(&rto_ms.to_le_bytes());
        out[16..20].copy_from_slice(&TCP_DEFAULT_MSS.to_le_bytes());
        out[20..24].copy_from_slice(&self.ssthresh.to_le_bytes());
        out[24..28].copy_from_slice(&self.cwnd.to_le_bytes());
        out[28..32].copy_from_slice(&(self.snd_wnd as u32).to_le_bytes());
        out[32..36].copy_from_slice(&sbbytes.to_le_bytes());
        out[36..40].copy_from_slice(&(self.rcv_wnd as u32).to_le_bytes());
        out[40..44].copy_from_slice(&srtt_ms.to_le_bytes());
        out[44..48].copy_from_slice(&srtt_ms.to_le_bytes());
        out[48..52].copy_from_slice(&rttvar_ms.to_le_bytes());
        out
    }

    /// RFC 6298 Jacobson/Karels adaptive RTO estimator!
    pub(crate) fn record_ack_and_update_rto(&mut self, ack: u32, now_us: u64) {
        let mut rtt_sample: Option<u64> = None;
        while let Some(front) = self.unacked_queue.front() {
            let diff = ack.wrapping_sub(front.seq_end) as i32;
            if diff >= 0 {
                let seg = self.unacked_queue.pop_front().unwrap();
                rtt_sample = Some(now_us.saturating_sub(seg.sent_ts_us).max(50));
            } else {
                break;
            }
        }
        let acked_delta = ack.wrapping_sub(self.snd_una) as i32;
        if acked_delta > 0 {
            let acked = acked_delta as u32;
            self.snd_una = ack;
            if self.cwnd < self.ssthresh {
                self.cwnd = self.cwnd.saturating_add(acked.min(TCP_DEFAULT_MSS));
            } else {
                let inc = ((TCP_DEFAULT_MSS * TCP_DEFAULT_MSS) / self.cwnd.max(1)).max(1);
                self.cwnd = self.cwnd.saturating_add(inc);
            }
        }
        if let Some(r) = rtt_sample {
            if self.srtt_us == 0 {
                self.srtt_us = r;
                self.rttvar_us = r / 2;
            } else {
                let delta = self.srtt_us.abs_diff(r);
                self.rttvar_us = (3 * self.rttvar_us + delta) / 4;
                self.srtt_us = (7 * self.srtt_us + r) / 8;
            }
            let rto = self.srtt_us + (4 * self.rttvar_us).max(1_000);
            self.rto_us = rto.clamp(MIN_RTO_US, MAX_RTO_US);
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TcpTransportMetrics {
    pub ooo_buffered: u64,
    pub ooo_reassembled: u64,
    pub retransmissions: u64,
}
