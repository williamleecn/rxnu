#![forbid(unsafe_code)]

//! RFC 1035 DNS (`0xC0` Label Compression) & Ethernet II / ARP / IPv4 / UDP / TCP Wire Packet Codecs.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use crate::consts::*;
use super::{internet_checksum, transport_checksum, NetError};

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
    let add_mss_opt = (flags & TCP_SYN) != 0 && payload.is_empty();
    let hdr_len = if add_mss_opt { 24 } else { 20 };
    let mut seg = vec![0u8; hdr_len + payload.len()];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..8].copy_from_slice(&seq.to_be_bytes());
    seg[8..12].copy_from_slice(&ack.to_be_bytes());
    seg[12] = ((hdr_len / 4) as u8) << 4;
    seg[13] = flags;
    seg[14..16].copy_from_slice(&window.to_be_bytes());
    if add_mss_opt {
        // RFC 793 Kind=2 (MSS), Len=4, MSS=1460 (0x05B4) so peers never fall back to 536B MSS.
        let mss = (TCP_DEFAULT_MSS as u16).to_be_bytes();
        seg[20] = 2;
        seg[21] = 4;
        seg[22] = mss[0];
        seg[23] = mss[1];
    }
    seg[hdr_len..].copy_from_slice(payload);
    let csum = transport_checksum(src_ip, dst_ip, IPPROTO_TCP, &seg);
    seg[16..18].copy_from_slice(&csum.to_be_bytes());
    seg
}
