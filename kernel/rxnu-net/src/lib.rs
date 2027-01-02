#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-net` (`v50.0.0` M253 / Phase LVIII `M286b`) — 100% `#![forbid(unsafe_code)]` Pure-Rust Network Stack:
//! - `Ethernet II` + `ARP` + `IPv4` + `ICMPv4` (`SOCK_DGRAM`/`SOCK_RAW` `IPPROTO_ICMP`) + `UDP`
//! - Dual-Stack `IPv6` (`AF_INET6 = 30`, `::1`, KAME-scoped `fe80::`, RFC 4443 `ICMPv6` Echo + `IPV6_PKTINFO`/`IPV6_HOPLIMIT`)
//! - `TCP` 3-way handshake, Full Directional Half-Close (`SHUT_RD`/`SHUT_WR`/`SHUT_RDWR`, `CloseWait -> LastAck -> Closed`,
//!   `FinWait1 -> FinWait2 -> TimeWait/Closed`), `SO_REUSEADDR`/`SO_REUSEPORT`, Sliding Window (`snd_una`/`snd_wnd`/`rcv_wnd`),
//!   Out-of-Order Reassembly (`BTreeMap<u32, Vec<u8>>`), and RFC 6298 Jacobson/Karels Adaptive `RTO` Retransmission Queue
//! - RFC 1035 UDP `DNS` Query/Response Wire Codec (with `0xC0` label compression pointers)
//! - Darwin `AF_INET`, `AF_INET6`, `AF_ROUTE` (`PF_ROUTE`), and `AF_SYSTEM` (`PF_SYSTEM` `SYSPROTO_CONTROL` / `SYSPROTO_EVENT`)
//!   + `NET_RT_IFLIST2` / `NET_RT_DUMP2` / `pcblist_n` binary `sysctl` wire encoders
//! - Stage M58 Darwin `/dev/pf` Stateful & Stateless IPv4/IPv6 Packet Filter Firewall (`PfFirewall`).

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

pub mod consts;
pub mod consts_if_pktap;
pub mod consts_route;
pub mod dhcpv4_flow_divert_darwin25;
pub mod dns_sd_mdns_edns0_darwin25;
pub mod icmp_route;
pub mod if_media_dl_arp_vlan_darwin25;
pub mod if_fake_pktap_dummynet_darwin25;
pub mod ifmib_ndrv_ipfilter_in6attach_darwin25;
pub mod ipsec_esp_ah_droptap_darwin25;
pub mod ipsec6_ipcomp_gif6_scope6_darwin25;
pub mod ipv6_pfsystem;
pub mod lacp_rstp_syncookie_pacing_darwin25;
pub mod mptcp_isakmp_ecn_pflog_darwin25;
pub mod nd6_mld6_igmp_darwin25;
pub mod net_kev_ifstatus_iff_ecmp_darwin25;
pub mod pf;
pub mod pf_consts;
pub mod pfkeyv2_nat464_ntstat_darwin25;
pub mod radix_bloom_flowadv_pktlog_darwin25;
pub mod skywalk_pbufpool_netsrc_rawcb_darwin25;
pub mod skywalk_rule_pktq_llc_mcast_darwin25;
pub mod tcp_fsm_icmp_dlil_darwin25;
pub mod wire_proto;

pub use consts::*;
pub use self::consts_if_pktap::*;
pub use consts_route::*;
pub use icmp_route::{encode_sockaddr_dl, NetIfSnapshot};
pub use ipv6_pfsystem::*;
pub use pf::{PfFirewall, PfRule, PfStateEntry};
pub use pf_consts::*;
pub use wire_proto::*;

mod rx_engine;
mod socket_entry;
mod socket_opts_cmsg;
mod socket_opts_ext;
pub use socket_entry::{SockEventState, SocketPeerCred, TcpState, TcpTransportMetrics};
pub use socket_opts_cmsg::SocketInspectSnapshot;
pub use socket_opts_ext::is_supported_sockopt;

pub type SocketId = u32;

#[allow(non_upper_case_globals)]
impl NetError {
    /// Invalid `shutdown(how)` or socket argument (`EINVAL`).
    pub const InvalidArgument: Self = Self::NotBound;
    /// Write direction shut down via `SHUT_WR` / `SHUT_RDWR` (`EPIPE` / `ENOTCONN`).
    pub const BrokenPipe: Self = Self::NotConnected;
    /// Non-local or unreachable IPv6 destination (`ENETUNREACH`).
    pub const Unreachable: Self = Self::BadSockType;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum TcpCloseSubstate {
    #[default]
    None,
    FinWait2,
    LastAck,
    TimeWait,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SocketHalfCloseMeta {
    pub(crate) shut_rd: bool,
    pub(crate) shut_wr: bool,
    pub(crate) close_sub: TcpCloseSubstate,
    pub(crate) closewait_sink_written: bool,
    pub(crate) closewait_sink_clock_us: u64,
}

use socket_entry::SocketEntry;

pub(crate) struct NetStackInner {
    pub(crate) next_sock_id: u32,
    pub(crate) ephemeral_port: u16,
    pub(crate) ip_ident: u16,
    pub(crate) clock_us: u64,
    pub(crate) drop_next_tx_once: bool,
    pub(crate) defer_data_ack: bool,
    pub(crate) local_mac: [u8; 6],
    pub(crate) local_ip: [u8; 4],
    pub(crate) gateway_ip: [u8; 4],
    pub(crate) arp_cache: BTreeMap<[u8; 4], [u8; 6]>,
    pub(crate) sockets: BTreeMap<u32, SocketEntry>,
    pub(crate) half_close: BTreeMap<u32, SocketHalfCloseMeta>,
    pub(crate) sock_opts_ext: BTreeMap<u32, socket_opts_ext::SocketOptsExt>,
    pub(crate) loopback_peers: BTreeMap<u32, u32>,
    pub(crate) rtx_active_sids: BTreeSet<u32>,
    pub(crate) nic_tx_queue: VecDeque<Vec<u8>>,
    pub(crate) packets_routed: u64,
    pub(crate) tcp_handshakes_completed: u64,
    pub(crate) tcp_metrics: TcpTransportMetrics,
}

/// `IrqRwLock<NetStackInner>` wrapper whose write guard updates atomic shadow counters
/// on drop (strictly while the write lock is still held) so idle NIC TX drains, idle TCP
/// retransmit ticks, `socket_nosigpipe` queries, and stale `sync_clock_us` calls skip
/// acquiring the write lock completely, while read-only queries share `.read()`.
pub(crate) struct SyncedTxQueueLock {
    inner: IrqRwLock<NetStackInner>,
    pending_tx_frames: AtomicUsize,
    active_rtx_sids: AtomicUsize,
    active_sockets: AtomicUsize,
    active_so_nosigpipe: AtomicUsize,
    clock_us_shadow: AtomicU64,
}

impl SyncedTxQueueLock {
    fn new(inner: NetStackInner) -> Self {
        let pending_tx = inner.nic_tx_queue.len();
        let active_rtx = inner.rtx_active_sids.len();
        let active_socks = inner.sockets.len();
        let active_nosigpipe = inner.sockets.values().filter(|s| s.so_nosigpipe).count();
        let clock_us = inner.clock_us;
        Self {
            inner: IrqRwLock::new(inner),
            pending_tx_frames: AtomicUsize::new(pending_tx),
            active_rtx_sids: AtomicUsize::new(active_rtx),
            active_sockets: AtomicUsize::new(active_socks),
            active_so_nosigpipe: AtomicUsize::new(active_nosigpipe),
            clock_us_shadow: AtomicU64::new(clock_us),
        }
    }

    #[inline]
    pub(crate) fn read(&self) -> IrqRwReadGuard<'_, NetStackInner> {
        self.inner.read()
    }

    #[inline]
    pub(crate) fn write(&self) -> SyncedNetStackGuard<'_> {
        SyncedNetStackGuard {
            guard: self.inner.write(),
            lock: self,
        }
    }

    #[inline]
    pub(crate) fn lock(&self) -> SyncedNetStackGuard<'_> {
        self.write()
    }

    #[inline]
    pub(crate) fn pending_tx_frame_count(&self) -> usize {
        self.pending_tx_frames.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn active_rtx_sid_count(&self) -> usize {
        self.active_rtx_sids.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn active_socket_count(&self) -> usize {
        self.active_sockets.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn active_so_nosigpipe_count(&self) -> usize {
        self.active_so_nosigpipe.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn clock_us_shadow(&self) -> u64 {
        self.clock_us_shadow.load(Ordering::Acquire)
    }
}

pub(crate) struct SyncedNetStackGuard<'a> {
    guard: IrqRwWriteGuard<'a, NetStackInner>,
    lock: &'a SyncedTxQueueLock,
}

impl Deref for SyncedNetStackGuard<'_> {
    type Target = NetStackInner;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl DerefMut for SyncedNetStackGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for SyncedNetStackGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        // Strictly before `self.guard` releases the write lock.
        self.lock
            .pending_tx_frames
            .store(self.guard.nic_tx_queue.len(), Ordering::Release);
        self.lock
            .active_rtx_sids
            .store(self.guard.rtx_active_sids.len(), Ordering::Release);
        self.lock
            .active_sockets
            .store(self.guard.sockets.len(), Ordering::Release);
        let nosigpipe_cnt = self
            .guard
            .sockets
            .values()
            .filter(|s| s.so_nosigpipe)
            .count();
        self.lock
            .active_so_nosigpipe
            .store(nosigpipe_cnt, Ordering::Release);
        self.lock
            .clock_us_shadow
            .store(self.guard.clock_us, Ordering::Release);
    }
}

/// Thread-safe Network Stack + BSD Socket Table + Darwin `/dev/pf` Stateful Packet Filter Firewall.
pub struct NetStack {
    pub pf: PfFirewall,
    pub(crate) inner: SyncedTxQueueLock,
}

impl NetStack {
    pub fn socket_rcv_nxt(&self, sock_id: u32) -> Option<u32> {
        self.inner.read().sockets.get(&sock_id).map(|s| s.rcv_nxt)
    }

    pub fn set_unix_socket_path(&self, sid: u32, path: &str) {
        if let Some(s) = self.inner.lock().sockets.get_mut(&sid) {
            s.domain = 1;
            s.unix_path = alloc::string::String::from(path);
        }
    }

    pub fn socket_nosigpipe(&self, sid: SocketId) -> bool {
        if self.inner.active_so_nosigpipe_count() == 0 {
            return false;
        }
        self.inner
            .read()
            .sockets
            .get(&sid)
            .is_some_and(|s| s.so_nosigpipe)
    }

    pub fn is_loopback_stream_peer_closed(&self, sid: SocketId) -> bool {
        let mut g = self.inner.lock();
        let rx_empty = {
            let Some(sock) = g.sockets.get(&sid) else {
                return false;
            };
            if sock.sock_type != SOCK_STREAM || sock.tcp_state != TcpState::CloseWait {
                return false;
            }
            let Some(ra) = sock.remote else {
                return false;
            };
            if sock.local.is_none() || ra.ip[0] != 127 {
                return false;
            }
            sock.rx_stream.is_empty()
        };
        if socket_opts_ext::lookup_loopback_peer_cached(&mut g, sid, true).is_some() {
            return false;
        }
        let sink_written = g
            .half_close
            .get(&sid)
            .is_some_and(|m| m.closewait_sink_written);
        !(!rx_empty && !sink_written)
    }

    pub fn set_socket_cwnd(&self, sock_id: u32, cwnd: u32) {
        if let Some(s) = self.inner.lock().sockets.get_mut(&sock_id) {
            s.cwnd = cwnd;
        }
    }

    pub fn new(local_mac: [u8; 6], local_ip: [u8; 4]) -> Self {
        let mut arp = BTreeMap::new();
        arp.insert([127, 0, 0, 1], [0, 0, 0, 0, 0, 1]);
        Self {
            pf: PfFirewall::new(),
            inner: SyncedTxQueueLock::new(NetStackInner {
                next_sock_id: 1,
                ephemeral_port: EPHEMERAL_PORT_MIN,
                ip_ident: 1,
                clock_us: 1_000,
                drop_next_tx_once: false,
                defer_data_ack: false,
                local_mac,
                local_ip,
                gateway_ip: [local_ip[0], local_ip[1], local_ip[2], 2],
                arp_cache: arp,
                sockets: BTreeMap::new(),
                half_close: BTreeMap::new(),
                sock_opts_ext: BTreeMap::new(),
                loopback_peers: BTreeMap::new(),
                rtx_active_sids: BTreeSet::new(),
                nic_tx_queue: VecDeque::new(),
                packets_routed: 0,
                tcp_handshakes_completed: 0,
                tcp_metrics: TcpTransportMetrics::default(),
            }),
        }
    }

    pub fn set_local_mac(&self, mac: [u8; 6]) {
        self.inner.lock().local_mac = mac;
    }

    pub fn lookup_arp(&self, ip: [u8; 4]) -> Option<[u8; 6]> {
        self.inner.read().arp_cache.get(&ip).copied()
    }

    pub fn insert_arp_entry(&self, ip: [u8; 4], mac: [u8; 6]) {
        self.inner.lock().arp_cache.insert(ip, mac);
    }

    pub fn sync_clock_us(&self, now_us: u64) {
        if self.inner.clock_us_shadow() >= now_us {
            return;
        }
        let mut g = self.inner.write();
        if now_us > g.clock_us {
            g.clock_us = now_us;
        }
    }

    pub fn socket_type(&self, sid: u32) -> Result<i32, NetError> {
        let g = self.inner.read();
        Ok(g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?.sock_type)
    }

    pub fn take_socket_error(&self, sid: u32) -> Result<i32, NetError> {
        let mut g = self.inner.lock();
        let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
        let err = sock.last_error;
        sock.last_error = 0;
        Ok(err)
    }

    pub fn getsockname(&self, sid: u32) -> Result<SockAddrIn, NetError> {
        let g = self.inner.read();
        let sock = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
        Ok(sock.local.unwrap_or(SockAddrIn {
            ip: g.local_ip,
            port: 0,
        }))
    }

    pub fn getpeername(&self, sid: u32) -> Result<SockAddrIn, NetError> {
        let g = self.inner.read();
        let sock = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
        sock.remote.ok_or(NetError::NotConnected)
    }

    /// Lock-free snapshot of the number of open sockets in the socket table.
    #[inline]
    pub fn active_socket_count(&self) -> usize {
        self.inner.active_socket_count()
    }

    pub fn queue_arp_request(&self, target_ip: [u8; 4]) {
        let mut g = self.inner.lock();
        let frame = build_ethernet_arp_request(g.local_mac, g.local_ip, target_ip);
        g.nic_tx_queue.push_back(frame);
    }

    /// Lock-free check indicating whether at least one Ethernet frame is queued for NIC TX.
    #[inline]
    pub fn has_pending_tx_frames(&self) -> bool {
        self.inner.pending_tx_frame_count() != 0
    }

    /// Lock-free snapshot of the number of Ethernet frames currently queued for NIC TX.
    #[inline]
    pub fn pending_tx_frame_count(&self) -> usize {
        self.inner.pending_tx_frame_count()
    }

    pub fn drain_nic_tx_frames(&self) -> Vec<Vec<u8>> {
        if !self.has_pending_tx_frames() {
            return Vec::new();
        }
        let mut g = self.inner.lock();
        if g.nic_tx_queue.is_empty() {
            return Vec::new();
        }
        g.nic_tx_queue.drain(..).collect()
    }
}
