#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-net` — 100% `#![forbid(unsafe_code)]` Pure-Rust Network Stack (`Ethernet II` + `ARP` +
//! `IPv4` + `ICMPv4` + `UDP` + `TCP` 3-way handshake/stream state machine) and Darwin `AF_INET`
//! BSD Socket engine (`SOCK_STREAM` / `SOCK_DGRAM`).

extern crate alloc;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec;
use alloc::vec::Vec;
use rxnu_hal::sync::IrqSpinLock;

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;

pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

pub const AF_INET: u8 = 2;
pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetError {
    BadPacket,
    BadFamily,
    BadSockType,
    BadDescriptor,
    AddrInUse,
    NotBound,
    NotConnected,
    NotListening,
    WouldBlock,
    ConnRefused,
}

/// 16-byte Darwin `struct sockaddr_in` (`sin_len = 16`, `sin_family = 2`, `sin_port` BE, `sin_addr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SockAddrIn {
    pub ip: [u8; 4],
    pub port: u16,
}

impl SockAddrIn {
    pub const SIZE: usize = 16;

    pub fn decode_darwin(b: &[u8]) -> Result<Self, NetError> {
        if b.len() < Self::SIZE {
            return Err(NetError::BadPacket);
        }
        let fam = if b[1] != 0 { b[1] } else { b[0] };
        if fam != AF_INET {
            return Err(NetError::BadFamily);
        }
        let port = u16::from_be_bytes([b[2], b[3]]);
        let ip = [b[4], b[5], b[6], b[7]];
        Ok(Self { ip, port })
    }

    pub fn encode_darwin(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0] = 16;
        out[1] = AF_INET;
        out[2..4].copy_from_slice(&self.port.to_be_bytes());
        out[4..8].copy_from_slice(&self.ip);
        out
    }
}

/// RFC 1071 16-bit one's complement Internet checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn raw_transport_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + segment.len());
    pseudo.extend_from_slice(&src_ip);
    pseudo.extend_from_slice(&dst_ip);
    pseudo.push(0);
    pseudo.push(proto);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(segment);
    internet_checksum(&pseudo)
}

pub fn transport_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, segment: &[u8]) -> u16 {
    let csum = raw_transport_checksum(src_ip, dst_ip, proto, segment);
    if csum == 0 && proto == IPPROTO_UDP {
        0xFFFF
    } else {
        csum
    }
}

/// Builds a 42-byte Ethernet II + ARP Request (`Who has target_ip? Tell sender_ip`).
pub fn build_ethernet_arp_request(
    sender_mac: [u8; 6],
    sender_ip: [u8; 4],
    target_ip: [u8; 4],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(42);
    pkt.extend_from_slice(&[0xFF; 6]); // Broadcast dst MAC
    pkt.extend_from_slice(&sender_mac);
    pkt.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    // ARP payload (28 bytes)
    pkt.extend_from_slice(&1u16.to_be_bytes()); // HTYPE = Ethernet (1)
    pkt.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes()); // PTYPE = IPv4
    pkt.push(6); // HLEN
    pkt.push(4); // PLEN
    pkt.extend_from_slice(&1u16.to_be_bytes()); // OPER = Request (1)
    pkt.extend_from_slice(&sender_mac);
    pkt.extend_from_slice(&sender_ip);
    pkt.extend_from_slice(&[0u8; 6]);
    pkt.extend_from_slice(&target_ip);
    pkt
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedEthEvent {
    ArpReply {
        sender_mac: [u8; 6],
        sender_ip: [u8; 4],
    },
    ArpRequest {
        sender_mac: [u8; 6],
        sender_ip: [u8; 4],
        target_ip: [u8; 4],
    },
    IcmpEchoReply {
        src_ip: [u8; 4],
        id: u16,
        seq: u16,
        payload: Vec<u8>,
    },
    Ipv4Packet {
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        proto: u8,
        l4_payload: Vec<u8>,
    },
}

/// Parses an Ethernet II frame (`ARP` or `IPv4` + `ICMP`/`UDP`/`TCP`) and validates IPv4 header checksum.
pub fn parse_ethernet_frame(frame: &[u8]) -> Result<ParsedEthEvent, NetError> {
    if frame.len() < 14 {
        return Err(NetError::BadPacket);
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let body = &frame[14..];

    match ethertype {
        ETHERTYPE_ARP => {
            if body.len() < 28 {
                return Err(NetError::BadPacket);
            }
            let oper = u16::from_be_bytes([body[6], body[7]]);
            let mut smac = [0u8; 6];
            smac.copy_from_slice(&body[8..14]);
            let mut sip = [0u8; 4];
            sip.copy_from_slice(&body[14..18]);
            let mut tip = [0u8; 4];
            tip.copy_from_slice(&body[24..28]);
            match oper {
                1 => Ok(ParsedEthEvent::ArpRequest {
                    sender_mac: smac,
                    sender_ip: sip,
                    target_ip: tip,
                }),
                2 => Ok(ParsedEthEvent::ArpReply {
                    sender_mac: smac,
                    sender_ip: sip,
                }),
                _ => Err(NetError::BadPacket),
            }
        }
        ETHERTYPE_IPV4 => {
            if body.len() < 20 || (body[0] >> 4) != 4 {
                return Err(NetError::BadPacket);
            }
            let ihl = ((body[0] & 0x0F) as usize) * 4;
            let total_len = u16::from_be_bytes([body[2], body[3]]) as usize;
            if ihl < 20 || total_len < ihl || total_len > body.len() {
                return Err(NetError::BadPacket);
            }
            if internet_checksum(&body[..ihl]) != 0 {
                return Err(NetError::BadPacket);
            }
            let proto = body[9];
            let src_ip = [body[12], body[13], body[14], body[15]];
            let dst_ip = [body[16], body[17], body[18], body[19]];
            let l4 = &body[ihl..total_len];
            if proto == IPPROTO_ICMP && l4.len() >= 8 && l4[0] == 0 {
                let id = u16::from_be_bytes([l4[4], l4[5]]);
                let seq = u16::from_be_bytes([l4[6], l4[7]]);
                return Ok(ParsedEthEvent::IcmpEchoReply {
                    src_ip,
                    id,
                    seq,
                    payload: l4[8..].to_vec(),
                });
            }
            Ok(ParsedEthEvent::Ipv4Packet {
                src_ip,
                dst_ip,
                proto,
                l4_payload: l4.to_vec(),
            })
        }
        _ => Err(NetError::BadPacket),
    }
}

pub fn build_ipv4_packet(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    proto: u8,
    id: u16,
    l4_payload: &[u8],
) -> Vec<u8> {
    let total_len = (20 + l4_payload.len()) as u16;
    let mut ip = vec![0u8; 20 + l4_payload.len()];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[4..6].copy_from_slice(&id.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    ip[8] = 64;
    ip[9] = proto;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let csum = internet_checksum(&ip[0..20]);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    ip[20..].copy_from_slice(l4_payload);
    ip
}

pub fn build_ethernet_ipv4_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    proto: u8,
    id: u16,
    l4_payload: &[u8],
) -> Vec<u8> {
    let ip = build_ipv4_packet(src_ip, dst_ip, proto, id, l4_payload);
    let mut eth = Vec::with_capacity(14 + ip.len());
    eth.extend_from_slice(&dst_mac);
    eth.extend_from_slice(&src_mac);
    eth.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    eth.extend_from_slice(&ip);
    eth
}

pub fn build_udp_segment(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let len = (8 + payload.len()) as u16;
    let mut seg = vec![0u8; 8 + payload.len()];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..6].copy_from_slice(&len.to_be_bytes());
    seg[8..].copy_from_slice(payload);
    let csum = transport_checksum(src_ip, dst_ip, IPPROTO_UDP, &seg);
    seg[6..8].copy_from_slice(&csum.to_be_bytes());
    seg
}

#[allow(clippy::too_many_arguments)]
pub fn build_tcp_segment(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut seg = vec![0u8; 20 + payload.len()];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..8].copy_from_slice(&seq.to_be_bytes());
    seg[8..12].copy_from_slice(&ack.to_be_bytes());
    seg[12] = 5 << 4; // data offset = 5 * 4 = 20 bytes
    seg[13] = flags;
    seg[14..16].copy_from_slice(&window.to_be_bytes());
    seg[20..].copy_from_slice(payload);
    let csum = transport_checksum(src_ip, dst_ip, IPPROTO_TCP, &seg);
    seg[16..18].copy_from_slice(&csum.to_be_bytes());
    seg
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

#[derive(Debug)]
struct SocketEntry {
    sock_type: i32,
    local: Option<SockAddrIn>,
    remote: Option<SockAddrIn>,
    tcp_state: TcpState,
    snd_nxt: u32,
    rcv_nxt: u32,
    accept_queue: VecDeque<u32>,
    rx_stream: VecDeque<u8>,
    rx_dgrams: VecDeque<(SockAddrIn, Vec<u8>)>,
    eof: bool,
}

struct NetStackInner {
    next_sock_id: u32,
    ephemeral_port: u16,
    ip_ident: u16,
    local_mac: [u8; 6],
    local_ip: [u8; 4],
    arp_cache: BTreeMap<[u8; 4], [u8; 6]>,
    sockets: BTreeMap<u32, SocketEntry>,
    nic_tx_queue: VecDeque<Vec<u8>>,
    packets_routed: u64,
    tcp_handshakes_completed: u64,
}

/// Thread-safe Network Stack + BSD Socket Table (`AF_INET` TCP & UDP + ARP cache + NIC TX/RX queues).
pub struct NetStack {
    inner: IrqSpinLock<NetStackInner>,
}

impl NetStack {
    pub fn new(local_mac: [u8; 6], local_ip: [u8; 4]) -> Self {
        let mut arp = BTreeMap::new();
        arp.insert([127, 0, 0, 1], [0, 0, 0, 0, 0, 1]);
        Self {
            inner: IrqSpinLock::new(NetStackInner {
                next_sock_id: 1,
                ephemeral_port: 49152,
                ip_ident: 1,
                local_mac,
                local_ip,
                arp_cache: arp,
                sockets: BTreeMap::new(),
                nic_tx_queue: VecDeque::new(),
                packets_routed: 0,
                tcp_handshakes_completed: 0,
            }),
        }
    }

    pub fn set_local_mac(&self, mac: [u8; 6]) {
        self.inner.lock().local_mac = mac;
    }

    pub fn lookup_arp(&self, ip: [u8; 4]) -> Option<[u8; 6]> {
        self.inner.lock().arp_cache.get(&ip).copied()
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

    pub fn ingest_ethernet_frame(&self, frame: &[u8]) -> Result<ParsedEthEvent, NetError> {
        let ev = parse_ethernet_frame(frame)?;
        let mut g = self.inner.lock();
        match ev {
            ParsedEthEvent::ArpReply {
                sender_mac,
                sender_ip,
            } => {
                g.arp_cache.insert(sender_ip, sender_mac);
            }
            ParsedEthEvent::Ipv4Packet {
                src_ip,
                dst_ip,
                proto,
                ref l4_payload,
            } => {
                Self::deliver_ipv4_locked(&mut g, src_ip, dst_ip, proto, l4_payload)?;
            }
            _ => {}
        }
        Ok(ev)
    }

    pub fn stats(&self) -> (u64, u64) {
        let g = self.inner.lock();
        (g.packets_routed, g.tcp_handshakes_completed)
    }

    pub fn socket(&self, domain: u8, sock_type: i32) -> Result<u32, NetError> {
        if domain != AF_INET {
            return Err(NetError::BadFamily);
        }
        if sock_type != SOCK_STREAM && sock_type != SOCK_DGRAM {
            return Err(NetError::BadSockType);
        }
        let mut g = self.inner.lock();
        let id = g.next_sock_id;
        g.next_sock_id += 1;
        g.sockets.insert(
            id,
            SocketEntry {
                sock_type,
                local: None,
                remote: None,
                tcp_state: TcpState::Closed,
                snd_nxt: 0x1000_0000 + id * 0x10000,
                rcv_nxt: 0,
                accept_queue: VecDeque::new(),
                rx_stream: VecDeque::new(),
                rx_dgrams: VecDeque::new(),
                eof: false,
            },
        );
        Ok(id)
    }

    pub fn bind(&self, sid: u32, mut addr: SockAddrIn) -> Result<(), NetError> {
        let mut g = self.inner.lock();
        if addr.ip == [0, 0, 0, 0] {
            addr.ip = [127, 0, 0, 1];
        }
        if addr.port == 0 {
            addr.port = g.ephemeral_port;
            g.ephemeral_port = g.ephemeral_port.wrapping_add(1);
        }
        let conflict = g.sockets.values().any(|s| {
            s.local == Some(addr) && s.tcp_state == TcpState::Listen
        });
        if conflict {
            return Err(NetError::AddrInUse);
        }
        let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
        sock.local = Some(addr);
        Ok(())
    }

    pub fn listen(&self, sid: u32) -> Result<(), NetError> {
        let mut g = self.inner.lock();
        let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
        if sock.sock_type != SOCK_STREAM || sock.local.is_none() {
            return Err(NetError::NotBound);
        }
        sock.tcp_state = TcpState::Listen;
        Ok(())
    }

    pub fn connect(&self, sid: u32, dst: SockAddrIn) -> Result<(), NetError> {
        let mut g = self.inner.lock();
        let eph = g.ephemeral_port;
        let default_ip = if dst.ip[0] == 127 {
            [127, 0, 0, 1]
        } else {
            g.local_ip
        };
        let (sock_type, local_addr, syn_seq) = {
            let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
            if sock.local.is_none() {
                sock.local = Some(SockAddrIn {
                    ip: default_ip,
                    port: eph,
                });
            }
            sock.remote = Some(dst);
            let st = sock.sock_type;
            let la = sock.local.unwrap();
            let seq = sock.snd_nxt;
            if st == SOCK_STREAM {
                sock.tcp_state = TcpState::SynSent;
                sock.snd_nxt = sock.snd_nxt.wrapping_add(1);
            }
            (st, la, seq)
        };
        if local_addr.port == eph {
            g.ephemeral_port = g.ephemeral_port.wrapping_add(1);
        }
        if sock_type == SOCK_DGRAM {
            return Ok(());
        }

        // Transmit real RFC 793 `SYN` TCP segment through IPv4 router!
        let syn_seg = build_tcp_segment(
            local_addr.ip,
            dst.ip,
            local_addr.port,
            dst.port,
            syn_seq,
            0,
            TCP_SYN,
            65535,
            &[],
        );
        Self::route_ipv4_locked(&mut g, local_addr.ip, dst.ip, IPPROTO_TCP, &syn_seg)?;

        let state = g.sockets.get(&sid).unwrap().tcp_state;
        if dst.ip[0] == 127 && state != TcpState::Established {
            return Err(NetError::ConnRefused);
        }
        Ok(())
    }

    pub fn accept(&self, listen_sid: u32) -> Result<(u32, SockAddrIn), NetError> {
        let mut g = self.inner.lock();
        let peer_sid = {
            let ls = g
                .sockets
                .get_mut(&listen_sid)
                .ok_or(NetError::BadDescriptor)?;
            if ls.tcp_state != TcpState::Listen {
                return Err(NetError::NotListening);
            }
            ls.accept_queue.pop_front().ok_or(NetError::WouldBlock)?
        };
        let remote = g
            .sockets
            .get(&peer_sid)
            .and_then(|s| s.remote)
            .ok_or(NetError::BadDescriptor)?;
        Ok((peer_sid, remote))
    }

    pub fn sendto(
        &self,
        sid: u32,
        payload: &[u8],
        dst_override: Option<SockAddrIn>,
    ) -> Result<usize, NetError> {
        let mut g = self.inner.lock();
        let eph = g.ephemeral_port;
        let def_ip = g.local_ip;
        let (sock_type, local_addr, dst_addr, seq, ack) = {
            let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
            let dst = dst_override.or(sock.remote).ok_or(NetError::NotConnected)?;
            if sock.local.is_none() {
                let ip = if dst.ip[0] == 127 {
                    [127, 0, 0, 1]
                } else {
                    def_ip
                };
                sock.local = Some(SockAddrIn { ip, port: eph });
            }
            let la = sock.local.unwrap();
            if sock.sock_type == SOCK_STREAM && sock.tcp_state != TcpState::Established {
                return Err(NetError::NotConnected);
            }
            let sq = sock.snd_nxt;
            if sock.sock_type == SOCK_STREAM {
                sock.snd_nxt = sock.snd_nxt.wrapping_add(payload.len() as u32);
            }
            (sock.sock_type, la, dst, sq, sock.rcv_nxt)
        };
        if local_addr.port == eph {
            g.ephemeral_port = g.ephemeral_port.wrapping_add(1);
        }

        if sock_type == SOCK_DGRAM {
            let udp = build_udp_segment(
                local_addr.ip,
                dst_addr.ip,
                local_addr.port,
                dst_addr.port,
                payload,
            );
            Self::route_ipv4_locked(&mut g, local_addr.ip, dst_addr.ip, IPPROTO_UDP, &udp)?;
        } else {
            let tcp = build_tcp_segment(
                local_addr.ip,
                dst_addr.ip,
                local_addr.port,
                dst_addr.port,
                seq,
                ack,
                TCP_PSH | TCP_ACK,
                65535,
                payload,
            );
            Self::route_ipv4_locked(&mut g, local_addr.ip, dst_addr.ip, IPPROTO_TCP, &tcp)?;
        }
        Ok(payload.len())
    }

    pub fn recvfrom(
        &self,
        sid: u32,
        dst: &mut [u8],
    ) -> Result<(usize, Option<SockAddrIn>), NetError> {
        let mut g = self.inner.lock();
        let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
        if sock.sock_type == SOCK_DGRAM {
            let (peer, dgram) = sock.rx_dgrams.pop_front().ok_or(NetError::WouldBlock)?;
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
            let n = sock.rx_stream.len().min(dst.len());
            for slot in dst.iter_mut().take(n) {
                *slot = sock.rx_stream.pop_front().unwrap();
            }
            Ok((n, sock.remote))
        }
    }

    pub fn shutdown_or_close(&self, sid: u32, remove_entry: bool) -> Result<(), NetError> {
        let mut g = self.inner.lock();
        let fin_info = {
            let Some(sock) = g.sockets.get_mut(&sid) else {
                return Ok(());
            };
            if sock.sock_type == SOCK_STREAM && sock.tcp_state == TcpState::Established {
                sock.tcp_state = TcpState::FinWait1;
                let seq = sock.snd_nxt;
                sock.snd_nxt = sock.snd_nxt.wrapping_add(1);
                Some((sock.local.unwrap(), sock.remote.unwrap(), seq, sock.rcv_nxt))
            } else {
                None
            }
        };
        if let Some((la, ra, seq, ack)) = fin_info {
            let fin = build_tcp_segment(
                la.ip,
                ra.ip,
                la.port,
                ra.port,
                seq,
                ack,
                TCP_FIN | TCP_ACK,
                65535,
                &[],
            );
            let _ = Self::route_ipv4_locked(&mut g, la.ip, ra.ip, IPPROTO_TCP, &fin);
        }
        if remove_entry {
            g.sockets.remove(&sid);
        }
        Ok(())
    }

    /// Returns `(readable_items_or_bytes, is_writable)` for `kqueue` `EVFILT_READ` / `EVFILT_WRITE`!
    pub fn poll_readiness(&self, sid: u32) -> (usize, bool) {
        let g = self.inner.lock();
        let Some(sock) = g.sockets.get(&sid) else {
            return (0, false);
        };
        if sock.sock_type == SOCK_DGRAM {
            let r = sock.rx_dgrams.front().map(|(_, b)| b.len()).unwrap_or(0);
            (r, true)
        } else if sock.tcp_state == TcpState::Listen {
            (sock.accept_queue.len(), false)
        } else {
            let r = if !sock.rx_stream.is_empty() {
                sock.rx_stream.len()
            } else {
                usize::from(sock.eof)
            };
            let w = sock.tcp_state == TcpState::Established;
            (r, w)
        }
    }

    fn route_ipv4_locked(
        g: &mut NetStackInner,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        proto: u8,
        l4: &[u8],
    ) -> Result<(), NetError> {
        g.packets_routed += 1;
        if dst_ip[0] == 127 || dst_ip == g.local_ip {
            // Verify full IPv4 wire serialization + header checksum even on loopback!
            let id = g.ip_ident;
            g.ip_ident = g.ip_ident.wrapping_add(1);
            let eth = build_ethernet_ipv4_frame(
                g.local_mac,
                g.local_mac,
                src_ip,
                dst_ip,
                proto,
                id,
                l4,
            );
            let ParsedEthEvent::Ipv4Packet {
                src_ip: sip,
                dst_ip: dip,
                proto: pr,
                l4_payload,
            } = parse_ethernet_frame(&eth)?
            else {
                return Err(NetError::BadPacket);
            };
            Self::deliver_ipv4_locked(g, sip, dip, pr, &l4_payload)
        } else {
            let next_hop = if dst_ip[0] == g.local_ip[0]
                && dst_ip[1] == g.local_ip[1]
                && dst_ip[2] == g.local_ip[2]
            {
                dst_ip
            } else {
                [10, 0, 2, 2]
            };
            let dst_mac = g
                .arp_cache
                .get(&next_hop)
                .copied()
                .unwrap_or([0xFF; 6]);
            let id = g.ip_ident;
            g.ip_ident = g.ip_ident.wrapping_add(1);
            let eth = build_ethernet_ipv4_frame(
                g.local_mac,
                dst_mac,
                src_ip,
                dst_ip,
                proto,
                id,
                l4,
            );
            g.nic_tx_queue.push_back(eth);
            Ok(())
        }
    }

    fn deliver_ipv4_locked(
        g: &mut NetStackInner,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        proto: u8,
        l4: &[u8],
    ) -> Result<(), NetError> {
        match proto {
            IPPROTO_UDP => {
                if l4.len() < 8 {
                    return Err(NetError::BadPacket);
                }
                if raw_transport_checksum(src_ip, dst_ip, IPPROTO_UDP, l4) != 0
                    && u16::from_be_bytes([l4[6], l4[7]]) != 0
                {
                    return Err(NetError::BadPacket);
                }
                let sport = u16::from_be_bytes([l4[0], l4[1]]);
                let dport = u16::from_be_bytes([l4[2], l4[3]]);
                let ulen = (u16::from_be_bytes([l4[4], l4[5]]) as usize).min(l4.len());
                if ulen < 8 {
                    return Err(NetError::BadPacket);
                }
                let src_sa = SockAddrIn {
                    ip: src_ip,
                    port: sport,
                };
                for sock in g.sockets.values_mut() {
                    if sock.sock_type == SOCK_DGRAM {
                        if let Some(la) = sock.local {
                            if la.port == dport && (la.ip == dst_ip || la.ip == [127, 0, 0, 1]) {
                                sock.rx_dgrams.push_back((src_sa, l4[8..ulen].to_vec()));
                                break;
                            }
                        }
                    }
                }
                Ok(())
            }
            IPPROTO_TCP => {
                if l4.len() < 20 || raw_transport_checksum(src_ip, dst_ip, IPPROTO_TCP, l4) != 0 {
                    return Err(NetError::BadPacket);
                }
                let sport = u16::from_be_bytes([l4[0], l4[1]]);
                let dport = u16::from_be_bytes([l4[2], l4[3]]);
                let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                let ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
                let doff = ((l4[12] >> 4) as usize) * 4;
                let flags = l4[13];
                if doff < 20 || doff > l4.len() {
                    return Err(NetError::BadPacket);
                }
                let data = &l4[doff..];
                let peer_sa = SockAddrIn {
                    ip: src_ip,
                    port: sport,
                };
                let dst_sa = SockAddrIn {
                    ip: dst_ip,
                    port: dport,
                };

                // 1. Exact connected 4-tuple match first (`SynSent`, `SynReceived`, `Established`, `FinWait1`)
                let connected_sid = g
                    .sockets
                    .iter()
                    .find(|(_, s)| {
                        s.sock_type == SOCK_STREAM
                            && s.tcp_state != TcpState::Listen
                            && s.local == Some(dst_sa)
                            && s.remote == Some(peer_sa)
                    })
                    .map(|(&id, _)| id);

                if let Some(cid) = connected_sid {
                    let mut reply_seg: Option<Vec<u8>> = None;
                    let mut completed_accept_for_listener = false;
                    {
                        let sock = g.sockets.get_mut(&cid).unwrap();
                        match sock.tcp_state {
                            TcpState::SynSent if (flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) => {
                                sock.rcv_nxt = seq.wrapping_add(1);
                                sock.tcp_state = TcpState::Established;
                                reply_seg = Some(build_tcp_segment(
                                    dst_ip,
                                    src_ip,
                                    dport,
                                    sport,
                                    sock.snd_nxt,
                                    sock.rcv_nxt,
                                    TCP_ACK,
                                    65535,
                                    &[],
                                ));
                            }
                            TcpState::SynReceived if (flags & TCP_ACK) != 0 && ack == sock.snd_nxt => {
                                sock.tcp_state = TcpState::Established;
                                completed_accept_for_listener = true;
                            }
                            TcpState::Established | TcpState::FinWait1 => {
                                if !data.is_empty() && seq == sock.rcv_nxt {
                                    sock.rx_stream.extend(data.iter().copied());
                                    sock.rcv_nxt = sock.rcv_nxt.wrapping_add(data.len() as u32);
                                    reply_seg = Some(build_tcp_segment(
                                        dst_ip,
                                        src_ip,
                                        dport,
                                        sport,
                                        sock.snd_nxt,
                                        sock.rcv_nxt,
                                        TCP_ACK,
                                        65535,
                                        &[],
                                    ));
                                }
                                if (flags & TCP_FIN) != 0 {
                                    sock.eof = true;
                                    sock.rcv_nxt = sock.rcv_nxt.wrapping_add(1);
                                    sock.tcp_state = if sock.tcp_state == TcpState::FinWait1 {
                                        TcpState::Closed
                                    } else {
                                        TcpState::CloseWait
                                    };
                                    reply_seg = Some(build_tcp_segment(
                                        dst_ip,
                                        src_ip,
                                        dport,
                                        sport,
                                        sock.snd_nxt,
                                        sock.rcv_nxt,
                                        TCP_ACK,
                                        65535,
                                        &[],
                                    ));
                                }
                            }
                            _ => {}
                        }
                    }
                    if completed_accept_for_listener {
                        g.tcp_handshakes_completed += 1;
                        if let Some(ls) = g.sockets.values_mut().find(|s| {
                            s.sock_type == SOCK_STREAM
                                && s.tcp_state == TcpState::Listen
                                && s.local == Some(dst_sa)
                        }) {
                            ls.accept_queue.push_back(cid);
                        }
                    }
                    if let Some(seg) = reply_seg {
                        Self::route_ipv4_locked(g, dst_ip, src_ip, IPPROTO_TCP, &seg)?;
                    }
                    return Ok(());
                }

                // 2. Fallback to `Listen` socket on `(dst_sa)` when `SYN` arrives!
                if (flags & TCP_SYN) != 0 && (flags & TCP_ACK) == 0 {
                    let has_listener = g.sockets.values().any(|s| {
                        s.sock_type == SOCK_STREAM
                            && s.tcp_state == TcpState::Listen
                            && s.local == Some(dst_sa)
                    });
                    if has_listener {
                        let new_id = g.next_sock_id;
                        g.next_sock_id += 1;
                        let iss = 0x2000_0000 + new_id * 0x10000;
                        let rcv_nxt = seq.wrapping_add(1);
                        g.sockets.insert(
                            new_id,
                            SocketEntry {
                                sock_type: SOCK_STREAM,
                                local: Some(dst_sa),
                                remote: Some(peer_sa),
                                tcp_state: TcpState::SynReceived,
                                snd_nxt: iss.wrapping_add(1),
                                rcv_nxt,
                                accept_queue: VecDeque::new(),
                                rx_stream: VecDeque::new(),
                                rx_dgrams: VecDeque::new(),
                                eof: false,
                            },
                        );
                        let syn_ack = build_tcp_segment(
                            dst_ip,
                            src_ip,
                            dport,
                            sport,
                            iss,
                            rcv_nxt,
                            TCP_SYN | TCP_ACK,
                            65535,
                            &[],
                        );
                        Self::route_ipv4_locked(g, dst_ip, src_ip, IPPROTO_TCP, &syn_ack)?;
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_arp_icmp_udp_checksums_and_wire_codec() {
        let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let arp_req = build_ethernet_arp_request(mac, [10, 0, 2, 15], [10, 0, 2, 2]);
        assert_eq!(arp_req.len(), 42);
        assert_eq!(
            parse_ethernet_frame(&arp_req).unwrap(),
            ParsedEthEvent::ArpRequest {
                sender_mac: mac,
                sender_ip: [10, 0, 2, 15],
                target_ip: [10, 0, 2, 2],
            }
        );

        let stack = NetStack::new(mac, [10, 0, 2, 15]);
        let s_rx = stack.socket(AF_INET, SOCK_DGRAM).unwrap();
        stack
            .bind(
                s_rx,
                SockAddrIn {
                    ip: [127, 0, 0, 1],
                    port: 5353,
                },
            )
            .unwrap();
        let s_tx = stack.socket(AF_INET, SOCK_DGRAM).unwrap();
        stack
            .sendto(
                s_tx,
                b"MDNS_PING",
                Some(SockAddrIn {
                    ip: [127, 0, 0, 1],
                    port: 5353,
                }),
            )
            .unwrap();

        assert_eq!(stack.poll_readiness(s_rx), (9, true));
        let mut buf = [0u8; 32];
        let (n, from) = stack.recvfrom(s_rx, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"MDNS_PING");
        assert!(from.is_some());
    }

    #[test]
    fn test_tcp_three_way_handshake_and_bidirectional_stream() {
        let stack = NetStack::new([0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC], [10, 0, 2, 15]);
        let srv = stack.socket(AF_INET, SOCK_STREAM).unwrap();
        let srv_addr = SockAddrIn {
            ip: [127, 0, 0, 1],
            port: 8080,
        };
        stack.bind(srv, srv_addr).unwrap();
        stack.listen(srv).unwrap();

        let cli = stack.socket(AF_INET, SOCK_STREAM).unwrap();
        stack.connect(cli, srv_addr).unwrap();

        assert_eq!(stack.poll_readiness(srv), (1, false));
        let (accepted, peer) = stack.accept(srv).unwrap();
        assert_eq!(peer.ip, [127, 0, 0, 1]);

        // Client -> Server stream
        stack.sendto(cli, b"GET / HTTP/1.0\r\n\r\n", None).unwrap();
        assert_eq!(stack.poll_readiness(accepted), (18, true));
        let mut req = [0u8; 64];
        let (rn, _) = stack.recvfrom(accepted, &mut req).unwrap();
        assert_eq!(&req[..rn], b"GET / HTTP/1.0\r\n\r\n");

        // Server -> Client stream + FIN close
        stack.sendto(accepted, b"HTTP/1.0 200 OK", None).unwrap();
        stack.shutdown_or_close(accepted, true).unwrap();

        let mut resp = [0u8; 64];
        let ( cn, _) = stack.recvfrom(cli, &mut resp).unwrap();
        assert_eq!(&resp[..cn], b"HTTP/1.0 200 OK");
        // Next read observes clean TCP FIN EOF (`0` bytes)!
        let (eof_n, _) = stack.recvfrom(cli, &mut resp).unwrap();
        assert_eq!(eof_n, 0);

        let (routed, handshakes) = stack.stats();
        assert!(routed >= 7 && handshakes == 1);
    }
}
