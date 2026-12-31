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

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use rxnu_hal::sync::IrqSpinLock;

pub mod consts;
pub mod consts_route;
pub mod icmp_route;
pub mod ipv6_pfsystem;
pub mod pf;
pub mod pf_consts;
pub mod wire_proto;

pub use consts::*;
pub use consts_route::*;
pub use icmp_route::{encode_sockaddr_dl, NetIfSnapshot};
pub use ipv6_pfsystem::*;
pub use pf::{PfFirewall, PfRule, PfStateEntry};
pub use pf_consts::*;
pub use wire_proto::*;

mod rx_engine;
mod socket_entry;
mod socket_opts_cmsg;
pub use socket_entry::{SockEventState, TcpState, TcpTransportMetrics};
pub use socket_opts_cmsg::SocketInspectSnapshot;

pub type SocketId = u32;

#[allow(non_upper_case_globals)]
impl NetError {
    /// Invalid `shutdown(how)` or socket argument (`EINVAL`).
    pub const InvalidArgument: Self = Self::NotBound;
    /// Write direction shut down via `SHUT_WR` / `SHUT_RDWR` (`EPIPE` / `ENOTCONN`).
    pub const BrokenPipe: Self = Self::NotConnected;
    /// Non-local IPv6 bind address (`EADDRNOTAVAIL`).
    pub const AddrNotAvail: Self = Self::NotListening;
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
    pub(crate) nic_tx_queue: VecDeque<Vec<u8>>,
    pub(crate) packets_routed: u64,
    pub(crate) tcp_handshakes_completed: u64,
    pub(crate) tcp_metrics: TcpTransportMetrics,
}

/// Thread-safe Network Stack + BSD Socket Table + Darwin `/dev/pf` Stateful Packet Filter Firewall.
pub struct NetStack {
    pub pf: PfFirewall,
    pub(crate) inner: IrqSpinLock<NetStackInner>,
}

impl NetStack {
    pub fn socket_rcv_nxt(&self, sock_id: u32) -> Option<u32> {
        self.inner.lock().sockets.get(&sock_id).map(|s| s.rcv_nxt)
    }

    pub fn set_unix_socket_path(&self, sid: u32, path: &str) {
        if let Some(s) = self.inner.lock().sockets.get_mut(&sid) {
            s.domain = 1;
            s.unix_path = alloc::string::String::from(path);
        }
    }

    pub fn socket_nosigpipe(&self, sid: SocketId) -> bool {
        self.inner
            .lock()
            .sockets
            .get(&sid)
            .is_some_and(|s| s.so_nosigpipe)
    }

    pub fn is_loopback_stream_peer_closed(&self, sid: SocketId) -> bool {
        let g = self.inner.lock();
        let Some(sock) = g.sockets.get(&sid) else {
            return false;
        };
        if sock.sock_type != SOCK_STREAM || sock.tcp_state != TcpState::CloseWait {
            return false;
        }
        let (Some(la), Some(ra)) = (sock.local, sock.remote) else {
            return false;
        };
        if ra.ip[0] != 127 {
            return false;
        }
        let sock_is_v4mapped_v6 = sock.domain == AF_INET6
            && sock
                .remote_v6
                .is_some_and(|rv6| rv6.addr[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF]);
        let peer_alive = g.sockets.iter().any(|(&oid, other)| {
            if oid == sid
                || other.sock_type != SOCK_STREAM
                || other.tcp_state == TcpState::Listen
                || other.local != Some(ra)
                || other.remote != Some(la)
            {
                return false;
            }
            other.domain == sock.domain
                || (sock_is_v4mapped_v6 && other.domain == AF_INET)
                || (sock.domain == AF_INET
                    && other.domain == AF_INET6
                    && other.remote_v6.is_some_and(|rv6| {
                        rv6.addr[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF]
                    }))
        });
        if peer_alive {
            return false;
        }
        let sink_written = g
            .half_close
            .get(&sid)
            .is_some_and(|m| m.closewait_sink_written);
        !(!sock.rx_stream.is_empty() && !sink_written)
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
            inner: IrqSpinLock::new(NetStackInner {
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
        self.inner.lock().arp_cache.get(&ip).copied()
    }

    pub fn insert_arp_entry(&self, ip: [u8; 4], mac: [u8; 6]) {
        self.inner.lock().arp_cache.insert(ip, mac);
    }

    pub fn sync_clock_us(&self, now_us: u64) {
        let mut g = self.inner.lock();
        if now_us > g.clock_us {
            g.clock_us = now_us;
        }
    }

    pub fn socket_type(&self, sid: u32) -> Result<i32, NetError> {
        let g = self.inner.lock();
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
        let g = self.inner.lock();
        let sock = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
        Ok(sock.local.unwrap_or(SockAddrIn {
            ip: g.local_ip,
            port: 0,
        }))
    }

    pub fn getpeername(&self, sid: u32) -> Result<SockAddrIn, NetError> {
        let g = self.inner.lock();
        let sock = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
        sock.remote.ok_or(NetError::NotConnected)
    }

    pub fn queue_arp_request(&self, target_ip: [u8; 4]) {
        let mut g = self.inner.lock();
        let frame = build_ethernet_arp_request(g.local_mac, g.local_ip, target_ip);
        g.nic_tx_queue.push_back(frame);
    }

    pub fn drain_nic_tx_frames(&self) -> Vec<Vec<u8>> {
        let mut g = self.inner.lock();
        g.nic_tx_queue.drain(..).collect()
    }
}
