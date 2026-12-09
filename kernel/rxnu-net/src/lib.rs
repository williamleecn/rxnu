#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-net` (v2.0.0) — 100% `#![forbid(unsafe_code)]` Production-Grade Pure-Rust Network Stack:
//! - `Ethernet II` + `ARP` + `IPv4` + `ICMPv4` + `UDP`
//! - `TCP` 3-way handshake, Sliding Window (`snd_una`/`snd_wnd`/`rcv_wnd`), Out-of-Order Reassembly
//!   (`BTreeMap<u32, Vec<u8>>`), and RFC 6298 Jacobson/Karels Adaptive `RTO` Retransmission Queue
//! - RFC 1035 UDP `DNS` Query/Response Wire Codec (with `0xC0` label compression pointers)
//! - Darwin `AF_INET` BSD Socket engine (`SOCK_STREAM` / `SOCK_DGRAM`, `O_NONBLOCK` `EAGAIN`, `poll`/`kqueue`).

extern crate alloc;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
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

pub const DEFAULT_TCP_WINDOW: usize = 65535;
pub const TCP_DEFAULT_MSS: u32 = 1460;
pub const DHCP_MSG_DISCOVER: u8 = 1;
pub const DHCP_MSG_OFFER: u8 = 2;
pub const DHCP_MSG_REQUEST: u8 = 3;
pub const DHCP_MSG_ACK: u8 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhcpLease {
    pub yiaddr: [u8; 4],
    pub server_ip: [u8; 4],
    pub subnet_mask: [u8; 4],
    pub router_ip: [u8; 4],
    pub dns_ip: [u8; 4],
    pub lease_secs: u32,
}

/// Builds an RFC 792 ICMPv4 Echo Request (`Type = 8, Code = 0`) L4 payload.
pub fn build_icmp_echo_request(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0u8; 8 + payload.len()];
    pkt[0] = 8; // Echo Request
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..].copy_from_slice(payload);
    let csum = internet_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// Builds an RFC 792 ICMPv4 Echo Reply (`Type = 0, Code = 0`) L4 payload.
pub fn build_icmp_echo_reply(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0u8; 8 + payload.len()];
    pkt[0] = 0; // Echo Reply
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..].copy_from_slice(payload);
    let csum = internet_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// Builds a complete Ethernet II + IPv4 + ICMPv4 Echo Request frame (`ping`).
pub fn build_ethernet_icmp_echo_request(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    id: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let icmp = build_icmp_echo_request(id, seq, payload);
    build_ethernet_ipv4_frame(src_mac, dst_mac, src_ip, dst_ip, IPPROTO_ICMP, seq.wrapping_add(0x200), &icmp)
}

fn build_dhcp_bootp_frame(client_mac: [u8; 6], xid: u32, options_tlv: &[u8]) -> Vec<u8> {
    let mut bootp = vec![0u8; 240 + options_tlv.len()];
    bootp[0] = 1; // BOOTREQUEST
    bootp[1] = 1; // Ethernet
    bootp[2] = 6; // MAC length
    bootp[4..8].copy_from_slice(&xid.to_be_bytes());
    bootp[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // Broadcast flag
    bootp[28..34].copy_from_slice(&client_mac);
    bootp[236..240].copy_from_slice(&[99, 130, 83, 99]); // RFC 2131 Magic Cookie
    bootp[240..].copy_from_slice(options_tlv);

    let udp = build_udp_segment([0, 0, 0, 0], [255, 255, 255, 255], 68, 67, &bootp);
    build_ethernet_ipv4_frame(
        client_mac,
        [0xFF; 6],
        [0, 0, 0, 0],
        [255, 255, 255, 255],
        IPPROTO_UDP,
        (xid & 0xFFFF) as u16,
        &udp,
    )
}

/// Builds a broadcast RFC 2131 `DHCPDISCOVER` Ethernet frame (`UDP 68 -> 67`).
pub fn build_dhcp_discover_frame(client_mac: [u8; 6], xid: u32) -> Vec<u8> {
    let opts = [
        53, 1, DHCP_MSG_DISCOVER,
        55, 4, 1, 3, 6, 51,
        255,
    ];
    build_dhcp_bootp_frame(client_mac, xid, &opts)
}

/// Builds a broadcast RFC 2131 `DHCPREQUEST` Ethernet frame (`UDP 68 -> 67`).
pub fn build_dhcp_request_frame(
    client_mac: [u8; 6],
    xid: u32,
    requested_ip: [u8; 4],
    server_ip: [u8; 4],
) -> Vec<u8> {
    let mut opts = Vec::with_capacity(20);
    opts.extend_from_slice(&[53, 1, DHCP_MSG_REQUEST]);
    opts.extend_from_slice(&[50, 4]);
    opts.extend_from_slice(&requested_ip);
    opts.extend_from_slice(&[54, 4]);
    opts.extend_from_slice(&server_ip);
    opts.push(255);
    build_dhcp_bootp_frame(client_mac, xid, &opts)
}

/// Parses an RFC 2131 BOOTP/DHCP UDP payload (or full UDP segment if `udp_or_bootp` starts with port 67->68)
/// and returns `(dhcp_msg_type, DhcpLease)`.
pub fn parse_dhcp_packet(raw: &[u8], expected_xid: u32) -> Result<(u8, DhcpLease), NetError> {
    let bootp = if raw.len() >= 248 && u16::from_be_bytes([raw[0], raw[1]]) == 67 && u16::from_be_bytes([raw[2], raw[3]]) == 68 {
        &raw[8..]
    } else {
        raw
    };
    if bootp.len() < 240 || bootp[0] != 2 {
        return Err(NetError::BadPacket);
    }
    let xid = u32::from_be_bytes([bootp[4], bootp[5], bootp[6], bootp[7]]);
    if xid != expected_xid || &bootp[236..240] != &[99, 130, 83, 99] {
        return Err(NetError::BadPacket);
    }
    let yiaddr = [bootp[16], bootp[17], bootp[18], bootp[19]];
    let mut server_ip = [bootp[20], bootp[21], bootp[22], bootp[23]];
    let mut subnet_mask = [255, 255, 255, 0];
    let mut router_ip = [0, 0, 0, 0];
    let mut dns_ip = [0, 0, 0, 0];
    let mut lease_secs = 3600u32;
    let mut msg_type = 0u8;

    let mut pos = 240usize;
    while pos < bootp.len() {
        let code = bootp[pos];
        if code == 255 {
            break;
        }
        if code == 0 {
            pos += 1;
            continue;
        }
        if pos + 1 >= bootp.len() {
            break;
        }
        let olen = bootp[pos + 1] as usize;
        if pos + 2 + olen > bootp.len() {
            break;
        }
        let val = &bootp[pos + 2..pos + 2 + olen];
        match code {
            53 if olen >= 1 => msg_type = val[0],
            1 if olen >= 4 => subnet_mask.copy_from_slice(&val[0..4]),
            3 if olen >= 4 => router_ip.copy_from_slice(&val[0..4]),
            6 if olen >= 4 => dns_ip.copy_from_slice(&val[0..4]),
            51 if olen >= 4 => lease_secs = u32::from_be_bytes([val[0], val[1], val[2], val[3]]),
            54 if olen >= 4 => server_ip.copy_from_slice(&val[0..4]),
            _ => {}
        }
        pos += 2 + olen;
    }
    if msg_type == 0 {
        return Err(NetError::BadPacket);
    }
    Ok((
        msg_type,
        DhcpLease {
            yiaddr,
            server_ip,
            subnet_mask,
            router_ip,
            dns_ip,
            lease_secs,
        },
    ))
}

pub const INITIAL_RTO_US: u64 = 200_000; // 200 ms initial RFC 6298 RTO
pub const MIN_RTO_US: u64 = 50_000;      // 50 ms floor
pub const MAX_RTO_US: u64 = 3_000_000;   // 3 s ceiling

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
    AlreadyConnecting,
    AlreadyConnected,
    ConnReset,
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

/// Encodes an RFC 1035 DNS `A` (`QTYPE=1, QCLASS=1`) standard recursive query packet!
pub fn build_dns_a_query(tx_id: u16, hostname: &str) -> Result<Vec<u8>, NetError> {
    if hostname.is_empty() || hostname.len() > 253 {
        return Err(NetError::BadPacket);
    }
    let mut pkt = Vec::with_capacity(32 + hostname.len());
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // Flags: RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes());      // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes());      // ANCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes());      // NSCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes());      // ARCOUNT = 0
    for label in hostname.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(NetError::BadPacket);
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A (1)
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN (1)
    Ok(pkt)
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Result<(String, usize), NetError> {
    let mut name = String::new();
    let mut jumped = false;
    let mut end_pos = 0usize;
    let mut hops = 0usize;

    loop {
        if pos >= pkt.len() || hops > 32 {
            return Err(NetError::BadPacket);
        }
        let len_or_ptr = pkt[pos];
        if len_or_ptr == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }
        if (len_or_ptr & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return Err(NetError::BadPacket);
            }
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            pos = (((len_or_ptr & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            hops += 1;
            continue;
        }
        let l = len_or_ptr as usize;
        if pos + 1 + l > pkt.len() {
            return Err(NetError::BadPacket);
        }
        let s = core::str::from_utf8(&pkt[pos + 1..pos + 1 + l]).map_err(|_| NetError::BadPacket)?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(s);
        pos += 1 + l;
        hops += 1;
    }
    Ok((name, end_pos))
}

/// Parses an RFC 1035 DNS `A` query, returning `(tx_id, qname)`.
pub fn parse_dns_a_query(pkt: &[u8]) -> Result<(u16, String), NetError> {
    if pkt.len() < 17 {
        return Err(NetError::BadPacket);
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount < 1 {
        return Err(NetError::BadPacket);
    }
    let (qname, after_name) = skip_dns_name(pkt, 12)?;
    if after_name + 4 > pkt.len() {
        return Err(NetError::BadPacket);
    }
    let qtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
    if qtype != 1 {
        return Err(NetError::BadPacket);
    }
    Ok((tx_id, qname))
}

/// Builds a compressed RFC 1035 DNS `A` response (`0xC00C` name pointer) for `hostname -> ipv4`!
pub fn build_dns_a_response(
    tx_id: u16,
    hostname: &str,
    ipv4: [u8; 4],
    ttl_secs: u32,
) -> Result<Vec<u8>, NetError> {
    let mut pkt = build_dns_a_query(tx_id, hostname)?;
    pkt[2..4].copy_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, RCODE=0
    pkt[6..8].copy_from_slice(&1u16.to_be_bytes());      // ANCOUNT = 1
    // Answer RR using RFC 1035 `0xC00C` label compression pointer to Question @ +12!
    pkt.extend_from_slice(&0xC00Cu16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // TYPE = A (1)
    pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS = IN (1)
    pkt.extend_from_slice(&ttl_secs.to_be_bytes());
    pkt.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH = 4
    pkt.extend_from_slice(&ipv4);
    Ok(pkt)
}

/// Parses an RFC 1035 DNS response packet (including `0xC0` compressed names) and extracts `(tx_id, ipv4)`!
pub fn parse_dns_a_response(pkt: &[u8]) -> Result<(u16, [u8; 4]), NetError> {
    if pkt.len() < 12 {
        return Err(NetError::BadPacket);
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return Err(NetError::BadPacket);
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next) = skip_dns_name(pkt, pos)?;
        if next + 4 > pkt.len() {
            return Err(NetError::BadPacket);
        }
        pos = next + 4;
    }
    for _ in 0..ancount {
        let (_, next) = skip_dns_name(pkt, pos)?;
        if next + 10 > pkt.len() {
            return Err(NetError::BadPacket);
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_off = next + 10;
        if rdata_off + rdlen > pkt.len() {
            return Err(NetError::BadPacket);
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            return Ok((
                tx_id,
                [
                    pkt[rdata_off],
                    pkt[rdata_off + 1],
                    pkt[rdata_off + 2],
                    pkt[rdata_off + 3],
                ],
            ));
        }
        pos = rdata_off + rdlen;
    }
    Err(NetError::BadPacket)
}

/// Builds a 42-byte Ethernet II + ARP Request (`Who has target_ip? Tell sender_ip`).
/// Builds a 42-byte Ethernet II + ARP Reply (`sender_ip is-at sender_mac`).
pub fn build_ethernet_arp_reply(
    sender_mac: [u8; 6],
    sender_ip: [u8; 4],
    target_mac: [u8; 6],
    target_ip: [u8; 4],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(42);
    pkt.extend_from_slice(&target_mac);
    pkt.extend_from_slice(&sender_mac);
    pkt.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    pkt.push(6);
    pkt.push(4);
    pkt.extend_from_slice(&2u16.to_be_bytes());
    pkt.extend_from_slice(&sender_mac);
    pkt.extend_from_slice(&sender_ip);
    pkt.extend_from_slice(&target_mac);
    pkt.extend_from_slice(&target_ip);
    pkt
}

pub fn build_ethernet_arp_request(
    sender_mac: [u8; 6],
    sender_ip: [u8; 4],
    target_ip: [u8; 4],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(42);
    pkt.extend_from_slice(&[0xFF; 6]);
    pkt.extend_from_slice(&sender_mac);
    pkt.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    pkt.push(6);
    pkt.push(4);
    pkt.extend_from_slice(&1u16.to_be_bytes());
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
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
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
    seg[12] = 5 << 4;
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

#[derive(Debug, Clone)]
struct UnackedTcpSegment {
    seq_end: u32,
    sent_ts_us: u64,
    deadline_us: u64,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    raw_tcp: Vec<u8>,
}

#[derive(Debug)]
struct SocketEntry {
    sock_type: i32,
    local: Option<SockAddrIn>,
    remote: Option<SockAddrIn>,
    tcp_state: TcpState,
    snd_una: u32,
    snd_nxt: u32,
    snd_wnd: u16,
    cwnd: u32,
    ssthresh: u32,
    rcv_nxt: u32,
    rcv_wnd: u16,
    srtt_us: u64,
    rttvar_us: u64,
    rto_us: u64,
    unacked_queue: VecDeque<UnackedTcpSegment>,
    ooo_segments: BTreeMap<u32, Vec<u8>>,
    accept_queue: VecDeque<u32>,
    rx_stream: VecDeque<u8>,
    rx_dgrams: VecDeque<(SockAddrIn, Vec<u8>)>,
    eof: bool,
    last_error: i32,
}

impl SocketEntry {
    fn new(id: u32, sock_type: i32) -> Self {
        let iss = 0x1000_0000u32.wrapping_add(id.wrapping_mul(0x1_0000));
        Self {
            sock_type,
            local: None,
            remote: None,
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
            eof: false,
            last_error: 0,
        }
    }

    fn update_rcv_wnd(&mut self) {
        self.rcv_wnd = DEFAULT_TCP_WINDOW.saturating_sub(self.rx_stream.len()) as u16;
    }

    /// RFC 6298 Jacobson/Karels adaptive RTO estimator!
    fn record_ack_and_update_rto(&mut self, ack: u32, now_us: u64) {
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
                // RFC 5681 Slow-Start: exponential growth by up to SMSS per ACK!
                self.cwnd = self.cwnd.saturating_add(acked.min(TCP_DEFAULT_MSS));
            } else {
                // RFC 5681 Congestion Avoidance (AIMD): additive increase `SMSS * SMSS / cwnd`!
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

struct NetStackInner {
    next_sock_id: u32,
    ephemeral_port: u16,
    ip_ident: u16,
    clock_us: u64,
    drop_next_tx_once: bool,
    local_mac: [u8; 6],
    local_ip: [u8; 4],
    gateway_ip: [u8; 4],
    arp_cache: BTreeMap<[u8; 4], [u8; 6]>,
    sockets: BTreeMap<u32, SocketEntry>,
    nic_tx_queue: VecDeque<Vec<u8>>,
    packets_routed: u64,
    tcp_handshakes_completed: u64,
    tcp_metrics: TcpTransportMetrics,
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

    pub fn ingest_ethernet_frame(&self, frame: &[u8]) -> Result<ParsedEthEvent, NetError> {
        let ev = parse_ethernet_frame(frame)?;
        let mut g = self.inner.lock();
        g.clock_us += 250;
        match ev {
            ParsedEthEvent::ArpReply {
                sender_mac,
                sender_ip,
            } => {
                g.arp_cache.insert(sender_ip, sender_mac);
            }
            ParsedEthEvent::ArpRequest {
                sender_mac,
                sender_ip,
                target_ip,
            } => {
                g.arp_cache.insert(sender_ip, sender_mac);
                if target_ip == g.local_ip {
                    let reply =
                        build_ethernet_arp_reply(g.local_mac, g.local_ip, sender_mac, sender_ip);
                    g.nic_tx_queue.push_back(reply);
                }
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

    /// Injects a raw TCP segment directly into the IPv4/TCP state machine (used for out-of-order segment tests!).
    pub fn inject_tcp_segment(
        &self,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        tcp_seg: &[u8],
    ) -> Result<(), NetError> {
        let mut g = self.inner.lock();
        g.clock_us += 250;
        Self::deliver_ipv4_locked(&mut g, src_ip, dst_ip, IPPROTO_TCP, tcp_seg)
    }

    /// Arms a deterministic single-packet loss fault on the next outgoing TCP data segment to test RTO retransmission!
    pub fn set_drop_next_tx_once(&self) {
        self.inner.lock().drop_next_tx_once = true;
    }

    /// Advances the TCP retransmission clock to `now_us`, retransmitting any unacknowledged segments
    /// whose adaptive `RTO` deadline has expired with exponential backoff!
    pub fn poll_retransmit_timers(&self, now_us: u64) -> usize {
        let mut g = self.inner.lock();
        if now_us > g.clock_us {
            g.clock_us = now_us;
        }
        let cur_us = g.clock_us;
        let mut due_list: Vec<([u8; 4], [u8; 4], Vec<u8>)> = Vec::new();

        for sock in g.sockets.values_mut() {
            if sock.unacked_queue.is_empty() {
                continue;
            }
            let next_rto = (sock.rto_us * 2).min(MAX_RTO_US);
            let mut fired_on_sock = false;
            for seg in &mut sock.unacked_queue {
                if cur_us >= seg.deadline_us {
                    seg.deadline_us = cur_us + next_rto;
                    due_list.push((seg.src_ip, seg.dst_ip, seg.raw_tcp.clone()));
                    fired_on_sock = true;
                }
            }
            if fired_on_sock {
                let flight = sock.snd_nxt.wrapping_sub(sock.snd_una);
                sock.ssthresh = (flight / 2).max(2 * TCP_DEFAULT_MSS);
                sock.cwnd = TCP_DEFAULT_MSS;
                sock.rto_us = next_rto;
            }
        }

        let count = due_list.len();
        g.tcp_metrics.retransmissions += count as u64;
        for (sip, dip, raw_tcp) in due_list {
            let _ = Self::route_ipv4_locked(&mut g, sip, dip, IPPROTO_TCP, &raw_tcp);
        }
        count
    }

    /// Returns `(cwnd, ssthresh)` congestion control state for socket `sid`.
    pub fn socket_congestion_info(&self, sid: u32) -> Option<(u32, u32)> {
        let g = self.inner.lock();
        let s = g.sockets.get(&sid)?;
        Some((s.cwnd, s.ssthresh))
    }

    /// Overrides `(cwnd, ssthresh)` on `sid` (for deterministic Slow-Start -> AIMD boundary tests).
    pub fn set_socket_ssthresh(&self, sid: u32, ssthresh: u32) -> Result<(), NetError> {
        let mut g = self.inner.lock();
        let s = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
        s.ssthresh = ssthresh;
        Ok(())
    }

    pub fn configure_dhcp_lease(&self, lease: &DhcpLease) {
        let mut g = self.inner.lock();
        g.local_ip = lease.yiaddr;
        if lease.router_ip != [0, 0, 0, 0] {
            g.gateway_ip = lease.router_ip;
        }
    }

    pub fn local_ipv4(&self) -> [u8; 4] {
        self.inner.lock().local_ip
    }

    pub fn socket_tcp_info(&self, sid: u32) -> Option<(u16, u16, u64, u64, usize)> {
        let g = self.inner.lock();
        let s = g.sockets.get(&sid)?;
        Some((
            s.snd_wnd,
            s.rcv_wnd,
            s.srtt_us,
            s.rto_us,
            s.unacked_queue.len(),
        ))
    }

    pub fn tcp_transport_metrics(&self) -> TcpTransportMetrics {
        self.inner.lock().tcp_metrics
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
        g.sockets.insert(id, SocketEntry::new(id, sock_type));
        Ok(id)
    }

    /// Creates a pre-connected full-duplex loopback socket pair (`bsd/kern/uipc_syscalls.c` `socketpair` `#135`).
    pub fn socketpair(&self, sock_type: i32) -> Result<(u32, u32), NetError> {
        let eff_type = if (sock_type & 0xFF) == SOCK_DGRAM {
            SOCK_DGRAM
        } else {
            SOCK_STREAM
        };
        let mut g = self.inner.lock();
        let id_a = g.next_sock_id;
        let id_b = id_a + 1;
        g.next_sock_id += 2;
        let port_a = g.ephemeral_port;
        let port_b = port_a.wrapping_add(1);
        g.ephemeral_port = port_a.wrapping_add(2);

        let addr_a = SockAddrIn {
            ip: [127, 0, 0, 1],
            port: port_a,
        };
        let addr_b = SockAddrIn {
            ip: [127, 0, 0, 1],
            port: port_b,
        };
        let mut sa = SocketEntry::new(id_a, eff_type);
        let mut sb = SocketEntry::new(id_b, eff_type);
        sa.local = Some(addr_a);
        sa.remote = Some(addr_b);
        sb.local = Some(addr_b);
        sb.remote = Some(addr_a);
        if eff_type == SOCK_STREAM {
            sa.tcp_state = TcpState::Established;
            sb.tcp_state = TcpState::Established;
            sa.rcv_nxt = sb.snd_nxt;
            sb.rcv_nxt = sa.snd_nxt;
        }
        g.sockets.insert(id_a, sa);
        g.sockets.insert(id_b, sb);
        Ok((id_a, id_b))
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
        let conflict = g
            .sockets
            .values()
            .any(|s| s.local == Some(addr) && s.tcp_state == TcpState::Listen);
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
        g.clock_us += 250;
        let now_us = g.clock_us;
        let eph = g.ephemeral_port;
        let default_ip = if dst.ip[0] == 127 {
            [127, 0, 0, 1]
        } else {
            g.local_ip
        };
        let (sock_type, local_addr, syn_seq, rcv_wnd, rto_us) = {
            let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
            if sock.sock_type == SOCK_STREAM {
                if sock.tcp_state == TcpState::SynSent {
                    return Err(NetError::AlreadyConnecting);
                }
                if sock.tcp_state == TcpState::Established {
                    return Err(NetError::AlreadyConnected);
                }
                if sock.last_error == 61 {
                    return Err(NetError::ConnRefused);
                }
            }
            match sock.local {
                None => {
                    sock.local = Some(SockAddrIn {
                        ip: default_ip,
                        port: eph,
                    });
                }
                Some(ref mut la) if dst.ip[0] != 127 && (la.ip == [0, 0, 0, 0] || la.ip == [127, 0, 0, 1]) => {
                    la.ip = default_ip;
                }
                _ => {}
            }
            sock.remote = Some(dst);
            let st = sock.sock_type;
            let la = sock.local.unwrap();
            let seq = sock.snd_nxt;
            if st == SOCK_STREAM {
                sock.tcp_state = TcpState::SynSent;
                sock.snd_nxt = sock.snd_nxt.wrapping_add(1);
            }
            (st, la, seq, sock.rcv_wnd, sock.rto_us)
        };
        if local_addr.port == eph {
            g.ephemeral_port = g.ephemeral_port.wrapping_add(1);
        }
        if sock_type == SOCK_DGRAM {
            return Ok(());
        }

        let syn_seg = build_tcp_segment(
            local_addr.ip,
            dst.ip,
            local_addr.port,
            dst.port,
            syn_seq,
            0,
            TCP_SYN,
            rcv_wnd,
            &[],
        );
        if dst.ip[0] != 127 {
            if let Some(sock) = g.sockets.get_mut(&sid) {
                sock.unacked_queue.push_back(UnackedTcpSegment {
                    seq_end: syn_seq.wrapping_add(1),
                    sent_ts_us: now_us,
                    deadline_us: now_us + rto_us,
                    src_ip: local_addr.ip,
                    dst_ip: dst.ip,
                    raw_tcp: syn_seg.clone(),
                });
            }
        }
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
        const MAX_TCP_WIRE_CHUNK: usize = 1400;
        let mut g = self.inner.lock();
        g.clock_us += 500;
        let now_us = g.clock_us;
        let eph = g.ephemeral_port;
        let def_ip = g.local_ip;

        let (sock_type, mut local_addr, dst_addr, mut seq, ack, rcv_wnd, rto_us, send_len) = {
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
            let mut actual_len = payload.len();
            if sock.sock_type == SOCK_STREAM {
                if sock.last_error == 54 {
                    return Err(NetError::ConnReset);
                }
                if sock.tcp_state != TcpState::Established && sock.tcp_state != TcpState::CloseWait {
                    return Err(NetError::NotConnected);
                }
                let in_flight = sock.snd_nxt.wrapping_sub(sock.snd_una) as usize;
                let eff_wnd = (sock.snd_wnd as usize).min(sock.cwnd as usize).max(1);
                let avail_wnd = eff_wnd.saturating_sub(in_flight);
                if avail_wnd == 0 && !payload.is_empty() {
                    return Err(NetError::WouldBlock);
                }
                actual_len = payload.len().min(avail_wnd);
            }
            let sq = sock.snd_nxt;
            if sock.sock_type == SOCK_STREAM {
                sock.snd_nxt = sock.snd_nxt.wrapping_add(actual_len as u32);
            }
            (
                sock.sock_type,
                la,
                dst,
                sq,
                sock.rcv_nxt,
                sock.rcv_wnd,
                sock.rto_us,
                actual_len,
            )
        };
        if local_addr.port == eph {
            g.ephemeral_port = g.ephemeral_port.wrapping_add(1);
        }
        if dst_addr.ip[0] != 127 && (local_addr.ip == [0, 0, 0, 0] || local_addr.ip == [127, 0, 0, 1]) {
            local_addr.ip = def_ip;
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
            return Ok(payload.len());
        }

        if send_len == 0 {
            let tcp = build_tcp_segment(
                local_addr.ip,
                dst_addr.ip,
                local_addr.port,
                dst_addr.port,
                seq,
                ack,
                TCP_PSH | TCP_ACK,
                rcv_wnd,
                &[],
            );
            if g.drop_next_tx_once {
                g.drop_next_tx_once = false;
            } else {
                Self::route_ipv4_locked(&mut g, local_addr.ip, dst_addr.ip, IPPROTO_TCP, &tcp)?;
            }
            return Ok(0);
        }

        for chunk in payload[..send_len].chunks(MAX_TCP_WIRE_CHUNK) {
            let tcp = build_tcp_segment(
                local_addr.ip,
                dst_addr.ip,
                local_addr.port,
                dst_addr.port,
                seq,
                ack,
                TCP_PSH | TCP_ACK,
                rcv_wnd,
                chunk,
            );
            if let Some(sock) = g.sockets.get_mut(&sid) {
                sock.unacked_queue.push_back(UnackedTcpSegment {
                    seq_end: seq.wrapping_add(chunk.len() as u32),
                    sent_ts_us: now_us,
                    deadline_us: now_us + rto_us,
                    src_ip: local_addr.ip,
                    dst_ip: dst_addr.ip,
                    raw_tcp: tcp.clone(),
                });
            }
            seq = seq.wrapping_add(chunk.len() as u32);
            if g.drop_next_tx_once {
                g.drop_next_tx_once = false;
            } else {
                Self::route_ipv4_locked(&mut g, local_addr.ip, dst_addr.ip, IPPROTO_TCP, &tcp)?;
            }
        }
        Ok(send_len)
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
            let prev_wnd = sock.rcv_wnd;
            let n = sock.rx_stream.len().min(dst.len());
            for slot in dst.iter_mut().take(n) {
                *slot = sock.rx_stream.pop_front().unwrap();
            }
            sock.update_rcv_wnd();
            let new_wnd = sock.rcv_wnd;
            let remote = sock.remote;
            let win_update = if prev_wnd < 16384
                && new_wnd >= 32768
                && sock.tcp_state == TcpState::Established
            {
                match (sock.local, sock.remote) {
                    (Some(la), Some(ra)) if ra.ip[0] != 127 => Some((
                        la,
                        ra,
                        sock.snd_nxt,
                        sock.rcv_nxt,
                        new_wnd,
                    )),
                    _ => None,
                }
            } else {
                None
            };
            if let Some((la, ra, sq, ak, wnd)) = win_update {
                let ack_seg = build_tcp_segment(
                    la.ip, ra.ip, la.port, ra.port, sq, ak, TCP_ACK, wnd, &[],
                );
                let _ = Self::route_ipv4_locked(&mut g, la.ip, ra.ip, IPPROTO_TCP, &ack_seg);
            }
            Ok((n, remote))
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
                Some((
                    sock.local.unwrap(),
                    sock.remote.unwrap(),
                    seq,
                    sock.rcv_nxt,
                    sock.rcv_wnd,
                ))
            } else {
                None
            }
        };
        if let Some((la, ra, seq, ack, wnd)) = fin_info {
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
            let _ = Self::route_ipv4_locked(&mut g, la.ip, ra.ip, IPPROTO_TCP, &fin);
        }
        if remove_entry {
            g.sockets.remove(&sid);
        }
        Ok(())
    }

    /// Returns `(readable_items_or_bytes, is_writable)` for `poll` and `kqueue` `EVFILT_READ` / `EVFILT_WRITE`!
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
            if sock.last_error != 0 {
                return (1, true);
            }
            let r = if !sock.rx_stream.is_empty() {
                sock.rx_stream.len()
            } else {
                usize::from(sock.eof)
            };
            let in_flight = sock.snd_nxt.wrapping_sub(sock.snd_una) as usize;
            let eff_wnd = (sock.snd_wnd as usize).min(sock.cwnd as usize).max(1);
            let w = (sock.tcp_state == TcpState::Established || sock.tcp_state == TcpState::CloseWait)
                && in_flight < eff_wnd;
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
                g.gateway_ip
            };
            let dst_mac = if let Some(&m) = g.arp_cache.get(&next_hop) {
                m
            } else {
                let arp_q = build_ethernet_arp_request(g.local_mac, g.local_ip, next_hop);
                g.nic_tx_queue.push_back(arp_q);
                g.arp_cache
                    .get(&g.gateway_ip)
                    .copied()
                    .unwrap_or([0xFF; 6])
            };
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
                            if la.port == dport && (la.ip == dst_ip || la.ip == [0, 0, 0, 0] || la.ip == [127, 0, 0, 1]) {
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
                let peer_wnd = u16::from_be_bytes([l4[14], l4[15]]);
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
                    g.clock_us += 150;
                    let now_us = g.clock_us;
                    let mut reply_seg: Option<Vec<u8>> = None;
                    let mut completed_accept_for_listener = false;
                    let mut ooo_buf_inc = 0u64;
                    let mut ooo_reasm_inc = 0u64;
                    {
                        let sock = g.sockets.get_mut(&cid).unwrap();
                        if (flags & TCP_RST) != 0 {
                            sock.last_error = if sock.tcp_state == TcpState::SynSent { 61 } else { 54 };
                            sock.eof = true;
                            sock.tcp_state = TcpState::Closed;
                            sock.unacked_queue.clear();
                            return Ok(());
                        }
                        sock.snd_wnd = peer_wnd;
                        if (flags & TCP_ACK) != 0 {
                            sock.record_ack_and_update_rto(ack, now_us);
                        }

                        match sock.tcp_state {
                            TcpState::SynSent
                                if (flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) =>
                            {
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
                                    sock.rcv_wnd,
                                    &[],
                                ));
                            }
                            TcpState::SynReceived
                                if (flags & TCP_ACK) != 0 && ack == sock.snd_nxt =>
                            {
                                sock.tcp_state = TcpState::Established;
                                completed_accept_for_listener = true;
                            }
                            TcpState::Established | TcpState::FinWait1 => {
                                if !data.is_empty() {
                                    let seq_delta = seq.wrapping_sub(sock.rcv_nxt) as i32;
                                    if seq_delta <= 0 && ((-seq_delta) as usize) < data.len() {
                                        let trim = (-seq_delta) as usize;
                                        let fresh = &data[trim..];
                                        sock.rx_stream.extend(fresh.iter().copied());
                                        sock.rcv_nxt = sock.rcv_nxt.wrapping_add(fresh.len() as u32);
                                        // Drain contiguous Out-of-Order segments!
                                        while let Some(contig) =
                                            sock.ooo_segments.remove(&sock.rcv_nxt)
                                        {
                                            sock.rcv_nxt =
                                                sock.rcv_nxt.wrapping_add(contig.len() as u32);
                                            sock.rx_stream.extend(contig);
                                            ooo_reasm_inc += 1;
                                        }
                                        sock.update_rcv_wnd();
                                    } else if seq_delta > 0
                                        && (seq_delta as usize) < (sock.rcv_wnd as usize)
                                    {
                                        // Out-of-order segment: buffer in `ooo_segments` & emit duplicate ACK!
                                        sock.ooo_segments.entry(seq).or_insert_with(|| {
                                            ooo_buf_inc += 1;
                                            data.to_vec()
                                        });
                                    }
                                    reply_seg = Some(build_tcp_segment(
                                        dst_ip,
                                        src_ip,
                                        dport,
                                        sport,
                                        sock.snd_nxt,
                                        sock.rcv_nxt,
                                        TCP_ACK,
                                        sock.rcv_wnd,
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
                                        sock.rcv_wnd,
                                        &[],
                                    ));
                                }
                            }
                            _ => {}
                        }
                    }
                    g.tcp_metrics.ooo_buffered += ooo_buf_inc;
                    g.tcp_metrics.ooo_reassembled += ooo_reasm_inc;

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

                if (flags & TCP_SYN) != 0 && (flags & TCP_ACK) == 0 {
                    let has_listener = g.sockets.values().any(|s| {
                        s.sock_type == SOCK_STREAM
                            && s.tcp_state == TcpState::Listen
                            && s.local == Some(dst_sa)
                    });
                    if has_listener {
                        let new_id = g.next_sock_id;
                        g.next_sock_id += 1;
                        let iss = 0x2000_0000u32.wrapping_add(new_id.wrapping_mul(0x1_0000));
                        let rcv_nxt = seq.wrapping_add(1);
                        let mut srv_sock = SocketEntry::new(new_id, SOCK_STREAM);
                        srv_sock.local = Some(dst_sa);
                        srv_sock.remote = Some(peer_sa);
                        srv_sock.tcp_state = TcpState::SynReceived;
                        srv_sock.snd_una = iss;
                        srv_sock.snd_nxt = iss.wrapping_add(1);
                        srv_sock.snd_wnd = peer_wnd;
                        srv_sock.rcv_nxt = rcv_nxt;
                        g.sockets.insert(new_id, srv_sock);

                        let syn_ack = build_tcp_segment(
                            dst_ip,
                            src_ip,
                            dport,
                            sport,
                            iss,
                            rcv_nxt,
                            TCP_SYN | TCP_ACK,
                            DEFAULT_TCP_WINDOW as u16,
                            &[],
                        );
                        Self::route_ipv4_locked(g, dst_ip, src_ip, IPPROTO_TCP, &syn_ack)?;
                    }
                }
                Ok(())
            }
            IPPROTO_ICMP => {
                if l4.len() >= 8 && l4[0] == 8 && internet_checksum(l4) == 0 {
                    let id = u16::from_be_bytes([l4[4], l4[5]]);
                    let seq = u16::from_be_bytes([l4[6], l4[7]]);
                    let reply = build_icmp_echo_reply(id, seq, &l4[8..]);
                    let _ = Self::route_ipv4_locked(g, dst_ip, src_ip, IPPROTO_ICMP, &reply);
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

        stack.sendto(cli, b"GET / HTTP/1.0\r\n\r\n", None).unwrap();
        assert_eq!(stack.poll_readiness(accepted), (18, true));
        let mut req = [0u8; 64];
        let (rn, _) = stack.recvfrom(accepted, &mut req).unwrap();
        assert_eq!(&req[..rn], b"GET / HTTP/1.0\r\n\r\n");

        stack.sendto(accepted, b"HTTP/1.0 200 OK", None).unwrap();
        stack.shutdown_or_close(accepted, true).unwrap();

        let mut resp = [0u8; 64];
        let (cn, _) = stack.recvfrom(cli, &mut resp).unwrap();
        assert_eq!(&resp[..cn], b"HTTP/1.0 200 OK");
        let (eof_n, _) = stack.recvfrom(cli, &mut resp).unwrap();
        assert_eq!(eof_n, 0);

        let (routed, handshakes) = stack.stats();
        assert!(routed >= 7 && handshakes == 1);
    }

    #[test]
    fn test_tcp_sliding_window_ooo_reassembly_and_rto_retransmit() {
        let stack = NetStack::new([0x52, 0x54, 0x00, 0x14, 0x20, 0x00], [10, 0, 2, 15]);
        let srv = stack.socket(AF_INET, SOCK_STREAM).unwrap();
        let srv_addr = SockAddrIn {
            ip: [127, 0, 0, 1],
            port: 2222,
        };
        stack.bind(srv, srv_addr).unwrap();
        stack.listen(srv).unwrap();

        let cli = stack.socket(AF_INET, SOCK_STREAM).unwrap();
        stack.connect(cli, srv_addr).unwrap();
        let (acc, cli_peer) = stack.accept(srv).unwrap();

        // 1. Test Adaptive RTO Retransmission on packet loss!
        stack.set_drop_next_tx_once();
        stack.sendto(cli, b"PART0_", None).unwrap();
        let (_, _, _, _, unacked_before) = stack.socket_tcp_info(cli).unwrap();
        assert_eq!(unacked_before, 1);
        assert_eq!(stack.poll_readiness(acc).0, 0);

        let retrans_cnt = stack.poll_retransmit_timers(500_000);
        assert_eq!(retrans_cnt, 1);
        let (_, _, srtt, _, unacked_after) = stack.socket_tcp_info(cli).unwrap();
        assert_eq!(unacked_after, 0);
        assert!(srtt > 0);

        // 2. Test Out-of-Order TCP Segment Reassembly (`seq+12`, then `seq+6`, then `seq+0`)!
        let rcv_base = stack.inner.lock().sockets.get(&acc).unwrap().rcv_nxt;
        let seg_c = build_tcp_segment(
            cli_peer.ip,
            srv_addr.ip,
            cli_peer.port,
            srv_addr.port,
            rcv_base + 12,
            0,
            TCP_PSH | TCP_ACK,
            65535,
            b"PART3!",
        );
        let seg_b = build_tcp_segment(
            cli_peer.ip,
            srv_addr.ip,
            cli_peer.port,
            srv_addr.port,
            rcv_base + 6,
            0,
            TCP_PSH | TCP_ACK,
            65535,
            b"PART2_",
        );
        let seg_a = build_tcp_segment(
            cli_peer.ip,
            srv_addr.ip,
            cli_peer.port,
            srv_addr.port,
            rcv_base,
            0,
            TCP_PSH | TCP_ACK,
            65535,
            b"PART1_",
        );
        stack.inject_tcp_segment(cli_peer.ip, srv_addr.ip, &seg_c).unwrap();
        stack.inject_tcp_segment(cli_peer.ip, srv_addr.ip, &seg_b).unwrap();
        // Before `seg_a` arrives, only `"PART0_"` (6 bytes) is readable!
        assert_eq!(stack.poll_readiness(acc).0, 6);

        stack.inject_tcp_segment(cli_peer.ip, srv_addr.ip, &seg_a).unwrap();
        // Now all 4 segments (`24` bytes) are contiguously reassembled!
        assert_eq!(stack.poll_readiness(acc).0, 24);
        let mut out = [0u8; 32];
        let (n, _) = stack.recvfrom(acc, &mut out).unwrap();
        assert_eq!(&out[..n], b"PART0_PART1_PART2_PART3!");

        let m = stack.tcp_transport_metrics();
        assert_eq!(m.ooo_buffered, 2);
        assert_eq!(m.ooo_reassembled, 2);
        assert_eq!(m.retransmissions, 1);
    }

    #[test]
    fn test_rfc1035_dns_wire_query_and_compressed_response() {
        let q = build_dns_a_query(0x4D14, "rxnu-q35.local").unwrap();
        let (qid, qname) = parse_dns_a_query(&q).unwrap();
        assert_eq!(qid, 0x4D14);
        assert_eq!(qname, "rxnu-q35.local");

        let resp = build_dns_a_response(qid, &qname, [10, 0, 2, 15], 300).unwrap();
        let (rid, ip) = parse_dns_a_response(&resp).unwrap();
        assert_eq!(rid, 0x4D14);
        assert_eq!(ip, [10, 0, 2, 15]);
    }

    #[test]
    fn test_dhcpv4_codec_icmp_ping_and_tcp_cwnd_aimd() {
        let mac = [0x52, 0x54, 0x00, 0xE1, 0x00, 0x0E];
        let disc = build_dhcp_discover_frame(mac, 0x1723_0001);
        assert!(disc.len() >= 282);
        let req = build_dhcp_request_frame(mac, 0x1723_0001, [10, 0, 3, 15], [10, 0, 3, 2]);
        assert!(req.len() >= 290);

        let echo = build_ethernet_icmp_echo_request(
            mac,
            [0x52, 0x55, 0x0A, 0x00, 0x03, 0x02],
            [10, 0, 3, 15],
            [10, 0, 3, 2],
            0xABCD,
            1,
            b"PING_PAYLOAD",
        );
        assert!(matches!(parse_ethernet_frame(&echo).unwrap(), ParsedEthEvent::Ipv4Packet { proto: IPPROTO_ICMP, .. }));

        // Verify TCP Slow-Start -> AIMD -> RTO Multiplicative Decrease!
        let stack = NetStack::new(mac, [10, 0, 3, 15]);
        let srv = stack.socket(AF_INET, SOCK_STREAM).unwrap();
        let addr = SockAddrIn { ip: [127, 0, 0, 1], port: 9170 };
        stack.bind(srv, addr).unwrap();
        stack.listen(srv).unwrap();
        let cli = stack.socket(AF_INET, SOCK_STREAM).unwrap();
        stack.connect(cli, addr).unwrap();
        let _ = stack.accept(srv).unwrap();

        let (cwnd0, _) = stack.socket_congestion_info(cli).unwrap();
        assert_eq!(cwnd0, 2 * TCP_DEFAULT_MSS + 1);
        stack.set_socket_ssthresh(cli, 3000).unwrap();
        stack.sendto(cli, &[0x41; 1000], None).unwrap();
        let (cwnd1, _) = stack.socket_congestion_info(cli).unwrap();
        assert!(cwnd1 >= 3921); // Crossed ssthresh=3000 in Slow-Start
        stack.sendto(cli, &[0x42; 1000], None).unwrap();
        let (cwnd2, _) = stack.socket_congestion_info(cli).unwrap();
        // In Congestion Avoidance (AIMD), increment < MSS!
        assert!(cwnd2 > cwnd1 && (cwnd2 - cwnd1) < TCP_DEFAULT_MSS);

        // Trigger RTO loss -> Multiplicative Decrease (`cwnd = MSS = 1460`)!
        stack.set_drop_next_tx_once();
        stack.sendto(cli, b"LOSS", None).unwrap();
        let _ = stack.poll_retransmit_timers(900_000);
        // Note: loopback retransmit immediately ACKs `"LOSS"`, so cwnd grows from 1460 -> 1464!
        let (cwnd_post_rto, ssthresh_post_rto) = stack.socket_congestion_info(cli).unwrap();
        assert_eq!(ssthresh_post_rto, 2 * TCP_DEFAULT_MSS);
        assert_eq!(cwnd_post_rto, TCP_DEFAULT_MSS + 4);
    }

    #[test]
    fn test_m26_multi_mss_segmentation_arp_reply_and_gateway_routing() {
        let mac = [0x52, 0x54, 0x00, 0xE1, 0x00, 0x0E];
        let gw_mac = [0x52, 0x55, 0x0A, 0x00, 0x03, 0x02];
        let stack = NetStack::new(mac, [10, 0, 3, 15]);
        stack.configure_dhcp_lease(&DhcpLease {
            yiaddr: [10, 0, 3, 15],
            server_ip: [10, 0, 3, 2],
            subnet_mask: [255, 255, 255, 0],
            router_ip: [10, 0, 3, 2],
            dns_ip: [10, 0, 3, 3],
            lease_secs: 3600,
        });
        stack.insert_arp_entry([10, 0, 3, 2], gw_mac);

        // Verify incoming ARP request for 10.0.3.15 generates an outgoing 42-byte ARP reply!
        let who_has = build_ethernet_arp_request(gw_mac, [10, 0, 3, 2], [10, 0, 3, 15]);
        stack.ingest_ethernet_frame(&who_has).unwrap();
        let arp_tx = stack.drain_nic_tx_frames();
        assert_eq!(arp_tx.len(), 1);
        assert_eq!(
            parse_ethernet_frame(&arp_tx[0]).unwrap(),
            ParsedEthEvent::ArpReply {
                sender_mac: mac,
                sender_ip: [10, 0, 3, 15],
            }
        );

        // Connect external TCP socket -> SYN frame -> simulate SYN-ACK -> send 3200B TLS flight -> 3 <=1454B Ethernet frames!
        let cli = stack.socket(AF_INET, SOCK_STREAM).unwrap();
        let peer = SockAddrIn {
            ip: [10, 0, 3, 2],
            port: 18443,
        };
        stack.connect(cli, peer).unwrap();
        assert_eq!(stack.connect(cli, peer), Err(NetError::AlreadyConnecting));
        let syn_frames = stack.drain_nic_tx_frames();
        assert_eq!(syn_frames.len(), 1);
        let local_port = stack.getsockname(cli).unwrap().port;

        let syn_ack = build_ethernet_ipv4_frame(
            gw_mac,
            mac,
            [10, 0, 3, 2],
            [10, 0, 3, 15],
            IPPROTO_TCP,
            1,
            &build_tcp_segment(
                [10, 0, 3, 2],
                [10, 0, 3, 15],
                18443,
                local_port,
                0x5000_0000,
                0x1001_0001,
                TCP_SYN | TCP_ACK,
                65535,
                &[],
            ),
        );
        stack.ingest_ethernet_frame(&syn_ack).unwrap();
        let _ = stack.drain_nic_tx_frames();
        assert_eq!(stack.connect(cli, peer), Err(NetError::AlreadyConnected));
        assert_eq!(stack.getpeername(cli).unwrap(), peer);

        // Raise cwnd so all 3200 bytes fit in one sendto call and segment into 1400 + 1400 + 400!
        stack.inner.lock().sockets.get_mut(&cli).unwrap().cwnd = 16384;
        let sent = stack.sendto(cli, &[0xAB; 3200], None).unwrap();
        assert_eq!(sent, 3200);
        let seg_frames = stack.drain_nic_tx_frames();
        assert_eq!(seg_frames.len(), 3);
        assert!(seg_frames.iter().all(|f| f.len() <= 1454));
    }

    #[test]
    fn test_m26_full_duplex_socketpair_stream_and_dgram() {
        let stack = NetStack::new([0x52, 0x54, 0, 0, 0, 1], [10, 0, 3, 15]);
        let (a, b) = stack.socketpair(SOCK_STREAM).unwrap();
        assert_eq!(stack.socket_type(a).unwrap(), SOCK_STREAM);
        assert_eq!(stack.sendto(a, b"PING_AB", None).unwrap(), 7);
        assert_eq!(stack.sendto(b, b"PONG_BA", None).unwrap(), 7);
        let mut buf = [0u8; 16];
        let (nb, _) = stack.recvfrom(b, &mut buf).unwrap();
        assert_eq!(&buf[..nb], b"PING_AB");
        let (na, _) = stack.recvfrom(a, &mut buf).unwrap();
        assert_eq!(&buf[..na], b"PONG_BA");
    }
}
