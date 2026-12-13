//! TCP Connection State Machine & Per-Socket Receive/Retransmit Buffers.

use super::*;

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
    pub(crate) srtt_us: u64,
    pub(crate) rttvar_us: u64,
    pub(crate) rto_us: u64,
    pub(crate) unacked_queue: VecDeque<UnackedTcpSegment>,
    pub(crate) ooo_segments: BTreeMap<u32, Vec<u8>>,
    pub(crate) accept_queue: VecDeque<u32>,
    pub(crate) rx_stream: VecDeque<u8>,
    pub(crate) rx_dgrams: VecDeque<(SockAddrIn, Vec<u8>)>,
    pub(crate) rx_dgrams_v6: VecDeque<(SockAddrIn6, u32, Vec<u8>)>,
    pub(crate) kctl_id: u32,
    pub(crate) kctl_unit: u32,
    pub(crate) kev_filter: (u32, u32, u32),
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
            srtt_us: 0,
            rttvar_us: 0,
            rto_us: INITIAL_RTO_US,
            unacked_queue: VecDeque::new(),
            ooo_segments: BTreeMap::new(),
            accept_queue: VecDeque::new(),
            rx_stream: VecDeque::new(),
            rx_dgrams: VecDeque::new(),
            rx_dgrams_v6: VecDeque::new(),
            kctl_id: 0,
            kctl_unit: 0,
            kev_filter: (0, 0, 0),
            eof: false,
            last_error: 0,
        }
    }

    pub(crate) fn update_rcv_wnd(&mut self) {
        self.rcv_wnd = DEFAULT_TCP_WINDOW.saturating_sub(self.rx_stream.len()) as u16;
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
