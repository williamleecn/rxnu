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
use socket_entry::{SocketEntry, SocketProtoKind};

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

    pub fn set_socket_option(
        &self,
        sid: SocketId,
        level: i32,
        optname: i32,
        val_u32: u32,
    ) -> Result<(), NetError> {
        let mut g = self.inner.lock();
        let s = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
        match (level, optname) {
            (SOL_SOCKET_DARWIN, SO_NOSIGPIPE) => s.so_nosigpipe = val_u32 != 0,
            (SOL_SOCKET_DARWIN, SO_REUSEADDR) => s.so_reuseaddr = val_u32 != 0,
            (SOL_SOCKET_DARWIN, SO_REUSEPORT) => s.so_reuseport = val_u32 != 0,
            (SOL_SOCKET_DARWIN, SO_KEEPALIVE) => s.so_keepalive = val_u32 != 0,
            (SOL_SOCKET_DARWIN, SO_SNDBUF) => s.so_sndbuf = val_u32.clamp(4_096, 4 * 1024 * 1024),
            (SOL_SOCKET_DARWIN, SO_RCVBUF) => s.so_rcvbuf = val_u32.clamp(4_096, 4 * 1024 * 1024),
            (SOL_SOCKET_DARWIN, SO_NP_EXTENSIONS) => s.so_np_extensions = val_u32,
            (6, 0x01) => s.tcp_nodelay = val_u32 != 0,
            (6, 0x10) => s.tcp_keepalive = val_u32,
            (41, 27) => s.ipv6_v6only = val_u32 != 0,
            _ => {}
        }
        Ok(())
    }

    pub fn get_socket_option_bytes(
        &self,
        sid: SocketId,
        level: i32,
        optname: i32,
    ) -> Result<Vec<u8>, NetError> {
        if (level, optname) == (SOL_SOCKET_DARWIN, SO_ERROR) {
            return Ok(self.take_socket_error(sid)?.to_le_bytes().to_vec());
        }
        let exact_nread = self.readable_bytes(sid);
        let g = self.inner.lock();
        let s = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
        let bytes = match (level, optname) {
            (SOL_SOCKET_DARWIN, SO_TYPE) => s.sock_type.to_le_bytes().to_vec(),
            (SOL_SOCKET_DARWIN, SO_NREAD) => (exact_nread as i32).to_le_bytes().to_vec(),
            (SOL_SOCKET_DARWIN, SO_NWRITE) => {
                let nwrite = if s.sock_type == SOCK_STREAM {
                    s.snd_nxt.wrapping_sub(s.snd_una) as i32
                } else {
                    0
                };
                nwrite.to_le_bytes().to_vec()
            }
            (SOL_SOCKET_DARWIN, SO_NOSIGPIPE) => i32::from(s.so_nosigpipe).to_le_bytes().to_vec(),
            (SOL_SOCKET_DARWIN, SO_REUSEADDR) => i32::from(s.so_reuseaddr).to_le_bytes().to_vec(),
            (SOL_SOCKET_DARWIN, SO_REUSEPORT) => i32::from(s.so_reuseport).to_le_bytes().to_vec(),
            (SOL_SOCKET_DARWIN, SO_KEEPALIVE) => i32::from(s.so_keepalive).to_le_bytes().to_vec(),
            (SOL_SOCKET_DARWIN, SO_SNDBUF) => (s.so_sndbuf as i32).to_le_bytes().to_vec(),
            (SOL_SOCKET_DARWIN, SO_RCVBUF) => (s.so_rcvbuf as i32).to_le_bytes().to_vec(),
            (SOL_SOCKET_DARWIN, SO_NP_EXTENSIONS) => {
                let mut b = [0u8; 8];
                b[0..4].copy_from_slice(&s.so_np_extensions.to_le_bytes());
                b.to_vec()
            }
            (SOL_SOCKET_DARWIN, SO_LINGER) => vec![0u8; 8],
            (6, 0x01) => i32::from(s.tcp_nodelay).to_le_bytes().to_vec(),
            (6, 0x02) => (TCP_DEFAULT_MSS as i32).to_le_bytes().to_vec(),
            (6, 0x10) => (s.tcp_keepalive as i32).to_le_bytes().to_vec(),
            (6, 0x106) => s.encode_darwin_tcp_connection_info().to_vec(),
            (41, 27) => i32::from(s.ipv6_v6only).to_le_bytes().to_vec(),
            (41, 4 | 10) => 64i32.to_le_bytes().to_vec(),
            _ => 0i32.to_le_bytes().to_vec(),
        };
        Ok(bytes)
    }

    /// Finds a bound `AF_UNIX` socket (`TcpState::Listen` or `SOCK_DGRAM`) by canonical VFS path.
    pub fn resolve_unix_socket_by_path(&self, abs_path: &str) -> Option<(u32, u16)> {
        let g = self.inner.lock();
        let mut fallback = None;
        for (&cand_id, s) in &g.sockets {
            if s.unix_path == abs_path {
                if let Some(la) = s.local {
                    if la.port != 0 {
                        if s.tcp_state == TcpState::Listen || s.sock_type == SOCK_DGRAM {
                            return Some((cand_id, la.port));
                        }
                        fallback = Some((cand_id, la.port));
                    }
                }
            }
        }
        fallback
    }

    /// Resolves the connected loopback / `socketpair` peer `sock_id` for `SCM_RIGHTS` FD-passing.
    pub fn connected_peer_socket_id(&self, sid: u32) -> Option<u32> {
        let g = self.inner.lock();
        let sock = g.sockets.get(&sid)?;
        let la = sock.local?;
        let ra = sock.remote?;
        let sock_domain = sock.domain;
        g.sockets
            .iter()
            .find(|(&other_id, other)| {
                other_id != sid
                    && other.domain == sock_domain
                    && other.local == Some(ra)
                    && other.remote == Some(la)
            })
            .or_else(|| {
                g.sockets.iter().find(|(&other_id, other)| {
                    other_id != sid && other.local == Some(ra) && other.remote == Some(la)
                })
            })
            .map(|(&other_id, _)| other_id)
    }

    #[inline]
    pub fn connected_peer_id(&self, sid: SocketId) -> Option<SocketId> {
        self.connected_peer_socket_id(sid)
    }

    /// Resolves target `peer_sid` for either an explicit `SOCK_DGRAM` destination or a connected peer.
    pub fn resolve_peer_socket_id_for_dst(
        &self,
        sid: u32,
        dst_override: Option<SockAddrIn>,
    ) -> Option<u32> {
        if let Some(dst) = dst_override {
            let g = self.inner.lock();
            let sender_dom = g.sockets.get(&sid).map(|s| s.domain);
            for pass_exact in [true, false] {
                for (&other_id, other) in &g.sockets {
                    if other_id != sid
                        && other.sock_type == SOCK_DGRAM
                        && (!pass_exact || Some(other.domain) == sender_dom)
                    {
                        if let Some(la) = other.local {
                            if la.port == dst.port
                                && (la.ip == dst.ip
                                    || la.ip == [127, 0, 0, 1]
                                    || la.ip == [0, 0, 0, 0])
                            {
                                return Some(other_id);
                            }
                        }
                    }
                }
            }
        }
        self.connected_peer_socket_id(sid)
    }

    pub(crate) fn resolve_and_record_cmsg_locked(
        g: &mut NetStackInner,
        sid: SocketId,
        is_dgram: bool,
        local_addr: SockAddrIn,
        dst_addr: SockAddrIn,
        sent_len: usize,
        has_cmsg: bool,
    ) -> Option<SocketId> {
        let sender_dom = g.sockets.get(&sid).map(|s| s.domain);
        let peer_sid = if is_dgram {
            g.sockets
                .iter()
                .find(|(&oid, other)| {
                    oid != sid
                        && Some(other.domain) == sender_dom
                        && other.sock_type == SOCK_DGRAM
                        && other.local.is_some_and(|la| {
                            la.port == dst_addr.port
                                && (la.ip == dst_addr.ip
                                    || la.ip == [0, 0, 0, 0]
                                    || la.ip == [127, 0, 0, 1])
                        })
                })
                .or_else(|| {
                    g.sockets.iter().find(|(&oid, other)| {
                        oid != sid
                            && other.sock_type == SOCK_DGRAM
                            && other.local.is_some_and(|la| {
                                la.port == dst_addr.port
                                    && (la.ip == dst_addr.ip
                                        || la.ip == [0, 0, 0, 0]
                                        || la.ip == [127, 0, 0, 1])
                            })
                    })
                })
                .map(|(&oid, _)| oid)
        } else {
            g.sockets
                .iter()
                .find(|(&oid, other)| {
                    oid != sid
                        && Some(other.domain) == sender_dom
                        && other.sock_type == SOCK_STREAM
                        && other.tcp_state != TcpState::Listen
                        && other.local == Some(dst_addr)
                        && other.remote == Some(local_addr)
                })
                .or_else(|| {
                    g.sockets.iter().find(|(&oid, other)| {
                        oid != sid
                            && other.sock_type == SOCK_STREAM
                            && other.tcp_state != TcpState::Listen
                            && other.local == Some(dst_addr)
                            && other.remote == Some(local_addr)
                    })
                })
                .map(|(&oid, _)| oid)
        }?;
        if has_cmsg {
            if let Some(peer) = g.sockets.get_mut(&peer_sid) {
                if peer.sock_type == SOCK_DGRAM {
                    let seq = peer.rx_dgrams_pushed.saturating_sub(1);
                    peer.rx_dgram_cmsg_seqs.push_back(seq);
                } else {
                    let end_off = peer
                        .rx_stream_read_total
                        .saturating_add(peer.rx_stream.len() as u64);
                    let start_off = end_off.saturating_sub(sent_len as u64);
                    peer.rx_cmsg_records.push_back((start_off, sent_len));
                }
            }
        }
        Some(peer_sid)
    }

    /// Receives payload bytes while respecting `SCM_RIGHTS` control boundaries and `0`-byte control packets.
    /// Returns `(bytes_read, peer_addr, stale_cmsg_drops, deliver_cmsg_now)`.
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
