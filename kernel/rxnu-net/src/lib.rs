#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-net` (`v10.3.0` M58) — 100% `#![forbid(unsafe_code)]` Production-Grade Pure-Rust Network Stack:
//! - `Ethernet II` + `ARP` + `IPv4` + `ICMPv4` (`SOCK_DGRAM`/`SOCK_RAW` `IPPROTO_ICMP`) + `UDP`
//! - Dual-Stack `IPv6` (`AF_INET6 = 30`, `::1`, KAME-scoped `fe80::`, RFC 4443 `ICMPv6` Echo + `IPV6_PKTINFO`/`IPV6_HOPLIMIT`)
//! - `TCP` 3-way handshake, Sliding Window (`snd_una`/`snd_wnd`/`rcv_wnd`), Out-of-Order Reassembly
//!   (`BTreeMap<u32, Vec<u8>>`), and RFC 6298 Jacobson/Karels Adaptive `RTO` Retransmission Queue
//! - RFC 1035 UDP `DNS` Query/Response Wire Codec (with `0xC0` label compression pointers)
//! - Darwin `AF_INET`, `AF_INET6`, `AF_ROUTE` (`PF_ROUTE`), and `AF_SYSTEM` (`PF_SYSTEM` `SYSPROTO_CONTROL` / `SYSPROTO_EVENT`)
//!   + `NET_RT_IFLIST2` / `NET_RT_DUMP2` / `pcblist_n` binary `sysctl` wire encoders
//! - Stage M58 Darwin `/dev/pf` Stateful & Stateless IPv4/IPv6 Packet Filter Firewall (`PfFirewall`).

extern crate alloc;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec;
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
pub use socket_entry::{TcpState, TcpTransportMetrics};

#[derive(Debug, Clone)]
pub struct SocketInspectSnapshot {
    pub sock_id: u32,
    pub owner_pid: u32,
    pub family: i32,
    pub sock_type: i32,
    pub protocol: i32,
    pub connected: bool,
    pub tcp_state: TcpState,
    pub local_ip: [u8; 4],
    pub local_port: u16,
    pub remote_ip: [u8; 4],
    pub remote_port: u16,
    pub rx_queued: usize,
    pub unix_path: alloc::string::String,
}
use socket_entry::{SocketEntry, SocketProtoKind, UnackedTcpSegment};

pub(crate) struct NetStackInner {
    pub(crate) next_sock_id: u32,
    pub(crate) ephemeral_port: u16,
    pub(crate) ip_ident: u16,
    pub(crate) clock_us: u64,
    pub(crate) drop_next_tx_once: bool,
    pub(crate) local_mac: [u8; 6],
    pub(crate) local_ip: [u8; 4],
    pub(crate) gateway_ip: [u8; 4],
    pub(crate) arp_cache: BTreeMap<[u8; 4], [u8; 6]>,
    pub(crate) sockets: BTreeMap<u32, SocketEntry>,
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

    /// Resolves the connected loopback / `socketpair` peer `sock_id` for `SCM_RIGHTS` FD-passing.
    pub fn connected_peer_socket_id(&self, sid: u32) -> Option<u32> {
        let g = self.inner.lock();
        let sock = g.sockets.get(&sid)?;
        let la = sock.local?;
        let ra = sock.remote?;
        g.sockets
            .iter()
            .find(|(&other_id, other)| {
                other_id != sid && other.local == Some(ra) && other.remote == Some(la)
            })
            .map(|(&other_id, _)| other_id)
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
                ephemeral_port: 49152,
                ip_ident: 1,
                clock_us: 1_000,
                drop_next_tx_once: false,
                local_mac,
                local_ip,
                gateway_ip: [local_ip[0], local_ip[1], local_ip[2], 2],
                arp_cache: arp,
                sockets: BTreeMap::new(),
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
