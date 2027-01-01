#![forbid(unsafe_code)]

//! Phase LX (`M297` — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`):
//! Safe-Rust `IPPROTO_TCP` (`6`) `TCP_CONNECTION_INFO` (`0x106`, 112-byte `x86_64` Darwin
//! `struct tcp_connection_info`) & Per-Socket `IPPROTO_TCP` / `SOL_SOCKET` Introspection Engine.

#[path = "net_tcp_conn_info_p63.rs"]
mod net_tcp_conn_info_p63;
pub use self::net_tcp_conn_info_p63::*;

use alloc::collections::BTreeMap;
use rxnu_hal::sync::{IrqRwLock, IrqRwWriteGuard};
use rxnu_net::{NetStack, SocketInspectSnapshot, AF_INET, AF_INET6, SOCK_STREAM};

use crate::errno::{BsdResult, Errno};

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
pub const TCP_SENDMOREACKS: i32 = 0x103;
pub const TCP_ENABLE_ECN: i32 = 0x104;
pub const TCP_FASTOPEN: i32 = 0x105;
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

const TCP_OPT_IDS: [i32; 13] = [
    TCP_NODELAY_OPT, TCP_KEEPALIVE, TCP_CONNECTIONTIMEOUT, TCP_ADAPTIVE_READ_TIMEOUT,
    TCP_ADAPTIVE_WRITE_TIMEOUT, TCP_RXT_CONNDROPTIME, TCP_RXT_FINDROP, TCP_KEEPINTVL,
    TCP_KEEPCNT, TCP_SENDMOREACKS, TCP_ENABLE_ECN, TCP_FASTOPEN, TCP_NOTSENT_LOWAT,
];
const DEFAULT_TCP_OPTS: [u32; 13] = [0, 7_200, 75, 0, 0, 0, 0, 75, 8, 0, 0, 0, 0];

#[inline]
fn tcp_opt_slot(optname: i32) -> Option<usize> {
    TCP_OPT_IDS.iter().position(|&id| id == optname)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSocketOptMeta {
    pub origin: TcpSocketOrigin,
    pub tcp_opts: [u32; 13],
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

pub const TCP_OPT_SHARDS: usize = 16;

#[repr(align(64))]
struct TcpOptShard(IrqRwLock<BTreeMap<usize, TcpSocketOptMeta>>);

impl TcpOptShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[inline]
pub const fn splitmix64_mix(key: usize) -> usize {
    let mut z = (key as u64).wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (z ^ (z >> 31)) as usize
}

#[inline]
pub const fn tcp_opt_shard_index(key: usize) -> usize {
    splitmix64_mix(key) & (TCP_OPT_SHARDS - 1)
}

#[inline]
pub const fn tcp_opt_shard_count() -> usize {
    TCP_OPT_SHARDS
}

#[inline]
pub const fn tcp_opt_shard_align() -> usize {
    core::mem::align_of::<TcpOptShard>()
}

struct ShardedTcpOptTable {
    shards: [TcpOptShard; TCP_OPT_SHARDS],
}

impl ShardedTcpOptTable {
    const fn new() -> Self {
        Self {
            shards: [
                TcpOptShard::new(), TcpOptShard::new(), TcpOptShard::new(), TcpOptShard::new(),
                TcpOptShard::new(), TcpOptShard::new(), TcpOptShard::new(), TcpOptShard::new(),
                TcpOptShard::new(), TcpOptShard::new(), TcpOptShard::new(), TcpOptShard::new(),
                TcpOptShard::new(), TcpOptShard::new(), TcpOptShard::new(), TcpOptShard::new(),
            ],
        }
    }

    #[inline]
    fn shard_for_key(&self, key: usize) -> &IrqRwLock<BTreeMap<usize, TcpSocketOptMeta>> {
        &self.shards[tcp_opt_shard_index(key)].0
    }

    #[inline]
    fn read_key(&self, key: usize) -> Option<TcpSocketOptMeta> {
        self.shard_for_key(key).read().get(&key).copied()
    }

    #[inline]
    fn insert_key(&self, key: usize, meta: TcpSocketOptMeta) {
        self.shard_for_key(key).write().insert(key, meta);
    }

    #[inline]
    fn remove_key(&self, key: usize) -> Option<TcpSocketOptMeta> {
        self.shard_for_key(key).write().remove(&key)
    }

    #[inline]
    fn lock(&self) -> TcpOptTableLock<'_> {
        TcpOptTableLock { table: self, guard: None }
    }
}

struct TcpOptTableLock<'a> {
    table: &'a ShardedTcpOptTable,
    guard: Option<IrqRwWriteGuard<'a, BTreeMap<usize, TcpSocketOptMeta>>>,
}

impl<'a> TcpOptTableLock<'a> {
    #[inline]
    fn entry(&mut self, key: usize) -> TcpOptEntryHandle<'_, 'a> {
        self.guard = None;
        self.guard = Some(self.table.shard_for_key(key).write());
        TcpOptEntryHandle { guard: self.guard.as_mut().unwrap(), key }
    }
}

struct TcpOptEntryHandle<'g, 'a> {
    guard: &'g mut IrqRwWriteGuard<'a, BTreeMap<usize, TcpSocketOptMeta>>,
    key: usize,
}

impl<'g, 'a> TcpOptEntryHandle<'g, 'a> {
    #[inline]
    fn or_default(self) -> &'g mut TcpSocketOptMeta {
        self.guard.entry(self.key).or_default()
    }
}

static TCP_SOCKET_OPT_TABLE: ShardedTcpOptTable = ShardedTcpOptTable::new();

#[inline]
pub fn socket_opt_table_key(net_stack: &NetStack, sid: u32) -> usize {
    (core::ptr::from_ref(net_stack) as usize).rotate_left(21)
        ^ ((sid as usize).wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

#[inline]
pub fn read_socket_opt_meta(net_stack: &NetStack, sid: u32) -> Option<TcpSocketOptMeta> {
    TCP_SOCKET_OPT_TABLE.read_key(socket_opt_table_key(net_stack, sid))
}

#[inline]
pub fn remove_socket_opt_meta(net_stack: &NetStack, sid: u32) -> Option<TcpSocketOptMeta> {
    TCP_SOCKET_OPT_TABLE.remove_key(socket_opt_table_key(net_stack, sid))
}

pub fn note_socket_opened(net_stack: &NetStack, sid: u32, origin: TcpSocketOrigin) {
    let key = socket_opt_table_key(net_stack, sid);
    TCP_SOCKET_OPT_TABLE.insert_key(key, TcpSocketOptMeta::with_origin(origin));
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
        if let Some(meta) = TCP_SOCKET_OPT_TABLE.read_key(key) {
            return meta;
        }
        return *TCP_SOCKET_OPT_TABLE.shard_for_key(key).write().entry(key).or_default();
    }
    let rcv_nxt_self = net_stack.socket_rcv_nxt(sid).unwrap_or(0);
    let eof_self = net_stack.socket_eof_and_error(sid).0;
    let (shut_rd_self, shut_wr_self) =
        (net_stack.is_socket_shut_rd(sid), net_stack.is_socket_shut_wr(sid));
    let peer_live = net_stack.connected_peer_socket_id(sid).map(|psid| {
        (psid, net_stack.socket_rcv_nxt(psid).unwrap_or(0), net_stack.socket_eof_and_error(psid).0, net_stack.is_socket_shut_wr(psid))
    });

    let peer_origin = peer_live
        .and_then(|(psid, _, _, _)| {
            TCP_SOCKET_OPT_TABLE.read_key(socket_opt_table_key(net_stack, psid)).map(|m| m.origin)
        })
        .unwrap_or(TcpSocketOrigin::Unknown);

    let update_meta = |meta: &mut TcpSocketOptMeta| {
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
    };

    if let Some(existing) = TCP_SOCKET_OPT_TABLE.read_key(key) {
        let mut candidate = existing;
        update_meta(&mut candidate);
        if candidate == existing {
            return existing;
        }
    }

    let mut shard = TCP_SOCKET_OPT_TABLE.shard_for_key(key).write();
    let meta = shard.entry(key).or_default();
    update_meta(meta);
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

/// Lock-minimal live telemetry hook updating per-`RamFs` `IFCQ` `FQ-CoDel` packet/byte counters
/// and `BBRv3` flow rate/RTT state without dropping, delaying, or holding nested locks.
#[inline]
pub(crate) fn note_live_net_telemetry(
    proc: &crate::proc::BsdProcess,
    sid: u32,
    bytes: usize,
    app_limited: bool,
) {
    let rtt_us = proc
        .vfs
        .net_stack
        .socket_tcp_info(sid)
        .map(|(_, _, srtt_us, _, _)| (srtt_us as u32).max(200))
        .unwrap_or(1_000);
    let flow_hash = sid.wrapping_mul(0x9E37_79B9) ^ proc.pid.rotate_left(13);
    proc.vfs
        .phase31
        .dummynet_fqcodel
        .record_live_packet(flow_hash, bytes);
    proc.vfs
        .phase39
        .net_tcp_bbr_v3
        .record_live_flow_delivery(proc.pid, sid, rtt_us, bytes, app_limited);
}

fn ensure_inet_tcp(net_stack: &NetStack, sid: u32) -> BsdResult<SocketInspectSnapshot> {
    let snap = net_stack.inspect_socket(sid).ok_or(Errno::Enotsock)?;
    if snap.sock_type != SOCK_STREAM || (snap.family != AF_INET as i32 && snap.family != AF_INET6 as i32) {
        return Err(Errno::Enoprotoopt);
    }
    Ok(snap)
}
