//! Ethernet II, ARP, IPv4, ICMPv4, DHCP, RFC 1035 DNS, UDP & TCP Wire Packet Codecs.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use crate::consts::*;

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
    PacketFiltered,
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
