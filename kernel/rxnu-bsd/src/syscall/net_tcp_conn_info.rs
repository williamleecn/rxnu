#![forbid(unsafe_code)]

//! Phase LX (`M297` — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`):
//! Safe-Rust `IPPROTO_TCP` (`6`) `TCP_CONNECTION_INFO` (`0x106`, 112-byte `x86_64` Darwin
//! `struct tcp_connection_info`) & Per-Socket `IPPROTO_TCP` / `SOL_SOCKET` Introspection Engine.

use alloc::collections::BTreeMap;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_net::{NetStack, SocketInspectSnapshot, TcpState, AF_INET, AF_INET6, SOCK_STREAM};

use crate::connectx::ConnectxSubsystem;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

pub const IPPROTO_TCP_LEVEL: i32 = 6;
pub const SOL_SOCKET_LEVEL: i32 = 0xFFFF;

pub const TCP_NODELAY_OPT: i32 = 0x01;
pub const TCP_MAXSEG_OPT: i32 = 0x02;
pub const TCP_KEEPALIVE: i32 = 0x10;
pub const TCP_CONNECTIONTIMEOUT: i32 = 0x20;
pub const TCP_ADAPTIVE_READ_TIMEOUT: i32 = 0x21;
pub const TCP_ADAPTIVE_WRITE_TIMEOUT: i32 = 0x22;
pub const TCP_RXT_CONNDROPTIME: i32 = 0x80;
pub const TCP_RXT_FINDROP: i32 = 0x100;
pub const TCP_KEEPINTVL: i32 = 0x101;
pub const TCP_KEEPCNT: i32 = 0x102;
pub const TCP_CONNECTION_INFO: i32 = 0x106;
pub const TCP_NOTSENT_LOWAT: i32 = 0x201;

pub const SO_NREAD_OPT: i32 = 0x1020;
pub const SO_NWRITE_OPT: i32 = 0x1024;
pub const SO_NP_EXTENSIONS_OPT: i32 = 0x1083;
pub const SO_NUMRCVPKT: i32 = 0x1112;
pub const SONPX_SETOPTSHUT: u32 = 0x0000_0001;

pub const TCPS_CLOSED: u8 = 0;
pub const TCPS_LISTEN: u8 = 1;
pub const TCPS_SYN_SENT: u8 = 2;
pub const TCPS_SYN_RECEIVED: u8 = 3;
pub const TCPS_ESTABLISHED: u8 = 4;
pub const TCPS_CLOSE_WAIT: u8 = 5;
pub const TCPS_FIN_WAIT_1: u8 = 6;
pub const TCPS_CLOSING: u8 = 7;
pub const TCPS_LAST_ACK: u8 = 8;
pub const TCPS_FIN_WAIT_2: u8 = 9;
pub const TCPS_TIME_WAIT: u8 = 10;

pub const TCPCI_OPT_TIMESTAMPS: u32 = 0x0000_0001;
pub const TCPCI_OPT_SACK: u32 = 0x0000_0002;
pub const TCPCI_OPT_WSCALE: u32 = 0x0000_0004;
pub const TCPCI_OPT_ECN: u32 = 0x0000_0008;
pub const TCPCI_DEFAULT_ESTABLISHED_OPTS: u32 =
    TCPCI_OPT_TIMESTAMPS | TCPCI_OPT_SACK | TCPCI_OPT_WSCALE;
pub const TCPCI_FLAG_LOSSRECOVERY: u32 = 0x0000_0001;
pub const TCPCI_FLAG_REORDERING_DETECTED: u32 = 0x0000_0002;

pub const TCP_CONNECTION_INFO_WIRE_SIZE: usize = 112;
pub const SO_NP_EXTENSIONS_WIRE_SIZE: usize = 8;
pub const DARWIN_LOOPBACK_TCP_MAXSEG: u32 = 16_344;
pub const DARWIN_ETHERNET_TCP_MAXSEG: u32 = 1_448;
pub const DARWIN_DEFAULT_WSCALE: u8 = 7;
pub const DARWIN_DEFAULT_SSTHRESH: u32 = 0x3FFF_FFFF;
pub const DARWIN_DEFAULT_CWND: u32 = 65_536;
pub const DARWIN_DEFAULT_SOCK_WND: u32 = 131_072;
pub const DARWIN_DEFAULT_RTO_MS: u32 = 200;
pub const DARWIN_DEFAULT_KEEPALIVE_SECS: u32 = 7_200;
pub const DARWIN_DEFAULT_CONNECTIONTIMEOUT_SECS: u32 = 75;
pub const DARWIN_DEFAULT_KEEPINTVL_SECS: u32 = 75;
pub const DARWIN_DEFAULT_KEEPCNT: u32 = 8;

/// 8-byte Darwin `<sys/socket.h>` `struct so_np_extensions` (`SO_NP_EXTENSIONS = 0x1083`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SoNpExtensionsWire {
    pub npx_flags: u32,
    pub npx_mask: u32,
}

impl SoNpExtensionsWire {
    pub fn encode_le(&self) -> [u8; SO_NP_EXTENSIONS_WIRE_SIZE] {
        let mut out = [0u8; SO_NP_EXTENSIONS_WIRE_SIZE];
        out[0..4].copy_from_slice(&self.npx_flags.to_le_bytes());
        out[4..8].copy_from_slice(&self.npx_mask.to_le_bytes());
        out
    }

    pub fn decode_le(raw: &[u8]) -> Option<Self> {
        (raw.len() >= SO_NP_EXTENSIONS_WIRE_SIZE).then(|| Self {
            npx_flags: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            npx_mask: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        })
    }
}

/// 112-byte Darwin 25 `x86_64` `<netinet/tcp.h>` `struct tcp_connection_info` (`0x106`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpConnectionInfoWire {
    pub tcpi_state: u8,
    pub tcpi_snd_wscale: u8,
    pub tcpi_rcv_wscale: u8,
    pub pad1: u8,
    pub tcpi_options: u32,
    pub tcpi_flags: u32,
    pub tcpi_rto: u32,
    pub tcpi_maxseg: u32,
    pub tcpi_snd_ssthresh: u32,
    pub tcpi_snd_cwnd: u32,
    pub tcpi_snd_wnd: u32,
    pub tcpi_snd_sbbytes: u32,
    pub tcpi_rcv_wnd: u32,
    pub tcpi_rttcur: u32,
    pub tcpi_srtt: u32,
    pub tcpi_rttvar: u32,
    pub tcpi_tfo_bits: u32,
    pub tcpi_txpackets: u64,
    pub tcpi_txbytes: u64,
    pub tcpi_txretransmitbytes: u64,
    pub tcpi_rxpackets: u64,
    pub tcpi_rxbytes: u64,
    pub tcpi_rxoutoforderbytes: u64,
    pub tcpi_txretransmitpackets: u64,
}

impl TcpConnectionInfoWire {
    pub fn encode_le(&self) -> [u8; TCP_CONNECTION_INFO_WIRE_SIZE] {
        let mut out = [0u8; TCP_CONNECTION_INFO_WIRE_SIZE];
        out[0..4].copy_from_slice(&[self.tcpi_state, self.tcpi_snd_wscale, self.tcpi_rcv_wscale, self.pad1]);
        let words = [
            self.tcpi_options, self.tcpi_flags, self.tcpi_rto, self.tcpi_maxseg,
            self.tcpi_snd_ssthresh, self.tcpi_snd_cwnd, self.tcpi_snd_wnd, self.tcpi_snd_sbbytes,
            self.tcpi_rcv_wnd, self.tcpi_rttcur, self.tcpi_srtt, self.tcpi_rttvar, self.tcpi_tfo_bits,
        ];
        for (i, &w) in words.iter().enumerate() {
            out[4 + i * 4..8 + i * 4].copy_from_slice(&w.to_le_bytes());
        }
        let qwords = [
            self.tcpi_txpackets, self.tcpi_txbytes, self.tcpi_txretransmitbytes,
            self.tcpi_rxpackets, self.tcpi_rxbytes, self.tcpi_rxoutoforderbytes, self.tcpi_txretransmitpackets,
        ];
        for (i, &q) in qwords.iter().enumerate() {
            out[56 + i * 8..64 + i * 8].copy_from_slice(&q.to_le_bytes());
        }
        out
    }

    pub fn decode_le(raw: &[u8]) -> Option<Self> {
        if raw.len() < 104 {
            return None;
        }
        let rd32 = |o: usize| u32::from_le_bytes(raw[o..o + 4].try_into().unwrap());
        let rd64 = |o: usize| u64::from_le_bytes(raw[o..o + 8].try_into().unwrap());
        let tx_retx_pkts = if raw.len() >= TCP_CONNECTION_INFO_WIRE_SIZE { rd64(104) } else { 0 };
        Some(Self {
            tcpi_state: raw[0], tcpi_snd_wscale: raw[1], tcpi_rcv_wscale: raw[2], pad1: raw[3],
            tcpi_options: rd32(4), tcpi_flags: rd32(8), tcpi_rto: rd32(12), tcpi_maxseg: rd32(16),
            tcpi_snd_ssthresh: rd32(20), tcpi_snd_cwnd: rd32(24), tcpi_snd_wnd: rd32(28),
            tcpi_snd_sbbytes: rd32(32), tcpi_rcv_wnd: rd32(36), tcpi_rttcur: rd32(40),
            tcpi_srtt: rd32(44), tcpi_rttvar: rd32(48), tcpi_tfo_bits: rd32(52),
            tcpi_txpackets: rd64(56), tcpi_txbytes: rd64(64), tcpi_txretransmitbytes: rd64(72),
            tcpi_rxpackets: rd64(80), tcpi_rxbytes: rd64(88), tcpi_rxoutoforderbytes: rd64(96),
            tcpi_txretransmitpackets: tx_retx_pkts,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TcpSocketOrigin {
    #[default]
    Unknown,
    ClientOrListener,
    AcceptedServer,
    Socketpair,
}

const TCP_OPT_IDS: [i32; 10] = [
    TCP_NODELAY_OPT, TCP_KEEPALIVE, TCP_CONNECTIONTIMEOUT, TCP_ADAPTIVE_READ_TIMEOUT,
    TCP_ADAPTIVE_WRITE_TIMEOUT, TCP_RXT_CONNDROPTIME, TCP_RXT_FINDROP, TCP_KEEPINTVL,
    TCP_KEEPCNT, TCP_NOTSENT_LOWAT,
];
const DEFAULT_TCP_OPTS: [u32; 10] = [0, 7_200, 75, 0, 0, 0, 0, 75, 8, 0];

#[inline]
fn tcp_opt_slot(optname: i32) -> Option<usize> {
    TCP_OPT_IDS.iter().position(|&id| id == optname)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSocketOptMeta {
    pub origin: TcpSocketOrigin,
    pub tcp_opts: [u32; 10],
    pub np_extensions: SoNpExtensionsWire,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub peer_data_snd_base: Option<u32>,
}

impl Default for TcpSocketOptMeta {
    fn default() -> Self {
        Self::with_origin(TcpSocketOrigin::Unknown)
    }
}

impl TcpSocketOptMeta {
    pub const fn with_origin(origin: TcpSocketOrigin) -> Self {
        Self {
            origin,
            tcp_opts: DEFAULT_TCP_OPTS,
            np_extensions: SoNpExtensionsWire { npx_flags: 0, npx_mask: 0 },
            tx_packets: 0, tx_bytes: 0, rx_packets: 0, rx_bytes: 0,
            peer_data_snd_base: None,
        }
    }
}

static TCP_SOCKET_OPT_TABLE: IrqSpinLock<BTreeMap<usize, TcpSocketOptMeta>> =
    IrqSpinLock::new(BTreeMap::new());

#[inline]
pub fn socket_opt_table_key(net_stack: &NetStack, sid: u32) -> usize {
    (core::ptr::from_ref(net_stack) as usize).rotate_left(21)
        ^ ((sid as usize).wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

pub fn note_socket_opened(net_stack: &NetStack, sid: u32, origin: TcpSocketOrigin) {
    let key = socket_opt_table_key(net_stack, sid);
    TCP_SOCKET_OPT_TABLE.lock().insert(key, TcpSocketOptMeta::with_origin(origin));
    if origin == TcpSocketOrigin::AcceptedServer {
        let _ = sync_socket_opt_meta(net_stack, sid);
    }
}

fn infer_data_snd_base(sender_sid: u32, origin: TcpSocketOrigin, rx_nxt: u32) -> Option<u32> {
    if rx_nxt == 0 {
        return None;
    }
    let c_pair = 0x1000_0000u32.wrapping_add(sender_sid.wrapping_mul(0x1_0000));
    let (c_cli, c_acc) = (
        c_pair.wrapping_add(1),
        0x2000_0000u32.wrapping_add(sender_sid.wrapping_mul(0x1_0000)).wrapping_add(1),
    );
    match origin {
        TcpSocketOrigin::ClientOrListener => Some(c_cli),
        TcpSocketOrigin::AcceptedServer => Some(c_acc),
        TcpSocketOrigin::Socketpair => Some(c_pair),
        TcpSocketOrigin::Unknown => [c_acc, c_cli, c_pair]
            .into_iter()
            .find(|&c| rx_nxt.wrapping_sub(c) < 0x0800_0000),
    }
}

fn bump_counters(bytes_slot: &mut u64, pkts_slot: &mut u64, cand: u64) {
    if cand > *bytes_slot && cand < 0x0800_0000 {
        *pkts_slot = pkts_slot.saturating_add((cand - *bytes_slot).div_ceil(1_400));
        *bytes_slot = cand;
    }
}

pub fn sync_socket_opt_meta(net_stack: &NetStack, sid: u32) -> TcpSocketOptMeta {
    let Some(snap) = net_stack.inspect_socket(sid) else {
        return TcpSocketOptMeta::default();
    };
    let key = socket_opt_table_key(net_stack, sid);
    if snap.sock_type != SOCK_STREAM {
        return *TCP_SOCKET_OPT_TABLE.lock().entry(key).or_default();
    }
    let rcv_nxt_self = net_stack.socket_rcv_nxt(sid).unwrap_or(0);
    let eof_self = net_stack.socket_eof_and_error(sid).0;
    let (shut_rd_self, shut_wr_self) =
        (net_stack.is_socket_shut_rd(sid), net_stack.is_socket_shut_wr(sid));
    let peer_live = net_stack.connected_peer_socket_id(sid).map(|psid| {
        (psid, net_stack.socket_rcv_nxt(psid).unwrap_or(0), net_stack.socket_eof_and_error(psid).0, net_stack.is_socket_shut_wr(psid))
    });

    let mut table = TCP_SOCKET_OPT_TABLE.lock();
    let peer_origin = peer_live
        .and_then(|(psid, _, _, _)| table.get(&socket_opt_table_key(net_stack, psid)).map(|m| m.origin))
        .unwrap_or(TcpSocketOrigin::Unknown);
    let meta = table.entry(key).or_default();

    if let Some((psid, rcv_nxt_peer, eof_peer, _)) = peer_live {
        if meta.peer_data_snd_base.is_none() {
            meta.peer_data_snd_base = infer_data_snd_base(psid, peer_origin, rcv_nxt_self);
        }
        if let Some(self_base) = infer_data_snd_base(sid, meta.origin, rcv_nxt_peer) {
            let tx = (rcv_nxt_peer.wrapping_sub(self_base) as u64)
                .saturating_sub(u64::from(shut_wr_self && eof_peer));
            bump_counters(&mut meta.tx_bytes, &mut meta.tx_packets, tx);
        }
    }
    let fin_in = peer_live.map_or(eof_self && !shut_rd_self, |(_, _, _, sw)| sw && eof_self);
    if let Some(peer_base) = meta.peer_data_snd_base {
        let rx = (rcv_nxt_self.wrapping_sub(peer_base) as u64).saturating_sub(u64::from(fin_in));
        bump_counters(&mut meta.rx_bytes, &mut meta.rx_packets, rx);
    }
    *meta
}

fn is_wire_loopback(wire: &[u8]) -> bool {
    if wire.len() < 4 || u16::from_be_bytes([wire[2], wire[3]]) == 0 {
        return false;
    }
    let fam = if wire[1] != 0 { wire[1] } else { wire[0] };
    if fam == AF_INET && wire.len() >= 8 {
        return wire[4] == 127;
    }
    if fam == AF_INET6 && wire.len() >= 28 {
        let (addr, scope) = (&wire[8..24], u32::from_le_bytes(wire[24..28].try_into().unwrap()));
        let is_v6_lo = addr == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let is_v4_lo = addr[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF] && addr[12] == 127;
        let is_lo0_ll = addr == [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] && scope <= 1;
        return is_v6_lo || is_v4_lo || is_lo0_ll;
    }
    false
}

fn is_loopback_tcp(net_stack: &NetStack, sid: u32, snap: &SocketInspectSnapshot) -> bool {
    if let Ok(pw) = net_stack.getpeername_wire(sid) {
        return is_wire_loopback(&pw);
    }
    net_stack.getsockname_wire(sid).is_ok_and(|lw| is_wire_loopback(&lw))
        || (snap.family == AF_INET as i32 && snap.remote_port != 0 && snap.remote_ip[0] == 127)
}

fn ensure_inet_tcp(net_stack: &NetStack, sid: u32) -> BsdResult<SocketInspectSnapshot> {
    let snap = net_stack.inspect_socket(sid).ok_or(Errno::Enotsock)?;
    if snap.sock_type != SOCK_STREAM || (snap.family != AF_INET as i32 && snap.family != AF_INET6 as i32) {
        return Err(Errno::Enoprotoopt);
    }
    Ok(snap)
}

pub fn build_tcp_connection_info(net_stack: &NetStack, sid: u32) -> BsdResult<TcpConnectionInfoWire> {
    let snap = ensure_inet_tcp(net_stack, sid)?;
    let meta = sync_socket_opt_meta(net_stack, sid);
    let has_peer = net_stack.getpeername_wire(sid).is_ok();
    let eof_self = net_stack.socket_eof_and_error(sid).0;
    let shut_wr = net_stack.is_socket_shut_wr(sid);
    let _ = net_stack.poll_readiness(sid);
    let rd_avail = net_stack.readable_bytes(sid) as u32;

    let tcpi_state = match snap.tcp_state {
        TcpState::Listen => TCPS_LISTEN,
        TcpState::SynSent => TCPS_SYN_SENT,
        TcpState::SynReceived => TCPS_SYN_RECEIVED,
        TcpState::Established => TCPS_ESTABLISHED,
        TcpState::CloseWait => if shut_wr { TCPS_LAST_ACK } else { TCPS_CLOSE_WAIT },
        TcpState::FinWait1 => TCPS_FIN_WAIT_1,
        TcpState::Closed => if has_peer && !eof_self && !shut_wr { TCPS_ESTABLISHED } else { TCPS_CLOSED },
    };

    let (is_lo, is_neg) = (is_loopback_tcp(net_stack, sid, &snap), tcpi_state >= TCPS_SYN_RECEIVED);
    let (snd_wnd_raw, rcv_wnd_raw, srtt_us, rto_us, unacked_len) =
        net_stack.socket_tcp_info(sid).unwrap_or((65_535, 65_535, 0, 200_000, 0));
    let (cwnd_raw, ssthresh_raw) =
        net_stack.socket_congestion_info(sid).unwrap_or((DARWIN_DEFAULT_CWND, 65_535));
    let sbbytes = net_stack
        .get_socket_option_bytes(sid, SOL_SOCKET_LEVEL, SO_NWRITE_OPT)
        .ok()
        .filter(|b| b.len() >= 4)
        .map_or(0, |b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]).max(0) as u32);

    let snd_wnd = if !is_neg || snd_wnd_raw == 0 {
        0
    } else if is_lo {
        (snd_wnd_raw as u32).max(DARWIN_DEFAULT_SOCK_WND)
    } else {
        snd_wnd_raw as u32
    };
    let (rttcur, srtt, rttvar) = if is_neg {
        let s = ((srtt_us / 1_000) as u32).max(1);
        (s, s, (s / 2).max(1))
    } else {
        (0, 0, 0)
    };
    let ws = if is_neg { DARWIN_DEFAULT_WSCALE } else { 0 };
    let opts = if is_neg { TCPCI_DEFAULT_ESTABLISHED_OPTS } else { 0 };
    let flags = u32::from(unacked_len > 0 && net_stack.tcp_transport_metrics().retransmissions > 0)
        * TCPCI_FLAG_LOSSRECOVERY;
    let rto = if is_neg || tcpi_state == TCPS_SYN_SENT {
        ((rto_us / 1_000) as u32).max(DARWIN_DEFAULT_RTO_MS)
    } else {
        0
    };
    let maxseg = if is_lo { DARWIN_LOOPBACK_TCP_MAXSEG } else { DARWIN_ETHERNET_TCP_MAXSEG };
    let ssthresh = if ssthresh_raw >= 65_535 { DARWIN_DEFAULT_SSTHRESH } else { ssthresh_raw };
    let cwnd = if is_neg && is_lo { cwnd_raw.max(DARWIN_DEFAULT_CWND) } else { cwnd_raw };
    let rcv_wnd = if is_neg && is_lo { DARWIN_DEFAULT_SOCK_WND.saturating_sub(rd_avail) } else { rcv_wnd_raw as u32 };

    Ok(TcpConnectionInfoWire {
        tcpi_state, tcpi_snd_wscale: ws, tcpi_rcv_wscale: ws, tcpi_options: opts,
        tcpi_flags: flags, tcpi_rto: rto, tcpi_maxseg: maxseg, tcpi_snd_ssthresh: ssthresh,
        tcpi_snd_cwnd: cwnd, tcpi_snd_wnd: snd_wnd, tcpi_snd_sbbytes: sbbytes, tcpi_rcv_wnd: rcv_wnd,
        tcpi_rttcur: rttcur, tcpi_srtt: srtt, tcpi_rttvar: rttvar,
        tcpi_txpackets: meta.tx_packets, tcpi_txbytes: meta.tx_bytes,
        tcpi_rxpackets: meta.rx_packets, tcpi_rxbytes: meta.rx_bytes,
        ..Default::default()
    })
}

fn read_user_opt(proc: &BsdProcess, va: u64, optlen: usize, want: usize) -> BsdResult<[u8; 8]> {
    if optlen < 4 {
        return Err(Errno::Einval);
    }
    if va == 0 {
        return Err(Errno::Efault);
    }
    let n = want.min(8);
    let raw = proc.task.vm.lock().read_user_bytes(va, n).map_err(Errno::from_kern_return)?;
    let mut out = [0u8; 8];
    out[..n].copy_from_slice(&raw);
    Ok(out)
}

pub fn try_handle_setsockopt(
    proc: &BsdProcess, sid: u32, level: i32, optname: i32, optval_va: u64, optlen: usize,
) -> Option<BsdResult<i64>> {
    if level == IPPROTO_TCP_LEVEL {
        if let Err(e) = ensure_inet_tcp(&proc.vfs.net_stack, sid) {
            return Some(Err(e));
        }
        if optname == TCP_CONNECTION_INFO || optname == TCP_MAXSEG_OPT {
            return Some(Err(Errno::Enoprotoopt));
        }
        let raw = match read_user_opt(proc, optval_va, optlen, 4) {
            Ok(b) => b,
            Err(e) => return Some(Err(e)),
        };
        let slot = tcp_opt_slot(optname)?;
        let raw_val = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let val = if optname == TCP_NODELAY_OPT { u32::from(raw_val != 0) } else { raw_val };
        let key = socket_opt_table_key(&proc.vfs.net_stack, sid);
        TCP_SOCKET_OPT_TABLE.lock().entry(key).or_default().tcp_opts[slot] = val;
        if optname == TCP_NODELAY_OPT || optname == TCP_KEEPALIVE {
            let _ = proc.vfs.net_stack.set_socket_option(sid, level, optname, val);
        }
        return Some(Ok(0));
    }
    (level == SOL_SOCKET_LEVEL).then(|| match optname {
        SO_NREAD_OPT | SO_NWRITE_OPT | SO_NUMRCVPKT => Some(Err(Errno::Enoprotoopt)),
        SO_NP_EXTENSIONS_OPT => {
            if proc.vfs.net_stack.inspect_socket(sid).is_none() {
                return Some(Err(Errno::Enotsock));
            }
            let want = if optlen >= SO_NP_EXTENSIONS_WIRE_SIZE { 8 } else { 4 };
            let raw = match read_user_opt(proc, optval_va, optlen, want) {
                Ok(b) => b,
                Err(e) => return Some(Err(e)),
            };
            let flags = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let key = socket_opt_table_key(&proc.vfs.net_stack, sid);
            {
                let mut table = TCP_SOCKET_OPT_TABLE.lock();
                let meta = table.entry(key).or_default();
                meta.np_extensions.npx_flags = flags;
                if want == 8 {
                    meta.np_extensions.npx_mask = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
                }
            }
            let _ = proc.vfs.net_stack.set_socket_option(sid, level, optname, flags);
            Some(Ok(0))
        }
        _ => None,
    })?
}

pub fn try_handle_getsockopt(
    proc: &BsdProcess, sid: u32, level: i32, optname: i32, optval_va: u64, optlen_va: u64,
) -> Option<BsdResult<i64>> {
    let write_opt = |bytes: &[u8]| -> BsdResult<i64> {
        ConnectxSubsystem::write_clamped_sockopt(proc, optval_va, optlen_va, bytes).map(|()| 0)
    };
    if level == IPPROTO_TCP_LEVEL {
        if let Err(e) = ensure_inet_tcp(&proc.vfs.net_stack, sid) {
            return Some(Err(e));
        }
        if optname == TCP_CONNECTION_INFO {
            return Some(build_tcp_connection_info(&proc.vfs.net_stack, sid).and_then(|i| write_opt(&i.encode_le())));
        }
        if optname == TCP_MAXSEG_OPT {
            return Some(build_tcp_connection_info(&proc.vfs.net_stack, sid).and_then(|i| write_opt(&i.tcpi_maxseg.to_le_bytes())));
        }
        let slot = tcp_opt_slot(optname)?;
        let val = sync_socket_opt_meta(&proc.vfs.net_stack, sid).tcp_opts[slot];
        return Some(write_opt(&val.to_le_bytes()));
    }
    if level != SOL_SOCKET_LEVEL {
        return None;
    }
    let Some(snap) = proc.vfs.net_stack.inspect_socket(sid) else {
        return Some(Err(Errno::Enotsock));
    };
    match optname {
        SO_NREAD_OPT => {
            let ((poll_rd, _), exact_rd) = (proc.vfs.net_stack.poll_readiness(sid), proc.vfs.net_stack.readable_bytes(sid));
            let eof = proc.vfs.net_stack.socket_eof_and_error(sid).0;
            let nread = if eof && exact_rd == 0 { 0i32 } else { exact_rd.max(poll_rd.min(exact_rd)) as i32 };
            Some(write_opt(&nread.to_le_bytes()))
        }
        SO_NWRITE_OPT => Some(
            proc.vfs.net_stack.get_socket_option_bytes(sid, SOL_SOCKET_LEVEL, SO_NWRITE_OPT)
                .map_err(Errno::from_net_error).and_then(|b| write_opt(&b)),
        ),
        SO_NUMRCVPKT => {
            let (meta, exact_rd) = (sync_socket_opt_meta(&proc.vfs.net_stack, sid), proc.vfs.net_stack.readable_bytes(sid));
            let cnt = if snap.sock_type == SOCK_STREAM {
                if meta.rx_packets > 0 { meta.rx_packets as i32 } else { i32::from(exact_rd > 0) }
            } else {
                (meta.rx_packets as usize).max(snap.rx_queued) as i32
            };
            Some(write_opt(&cnt.to_le_bytes()))
        }
        SO_NP_EXTENSIONS_OPT => Some(write_opt(&sync_socket_opt_meta(&proc.vfs.net_stack, sid).np_extensions.encode_le())),
        _ => None,
    }
}
