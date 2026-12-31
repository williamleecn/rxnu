#![forbid(unsafe_code)]

//! ICMPv4, RFC 2131 BOOTP/DHCP, Darwin `SockAddrIn`, `NetError` & RFC 1071 Checksum Codecs
//! (re-exporting RFC 1035 DNS, Ethernet II, ARP, IPv4, UDP & TCP Wire Packet Codecs).

#[path = "wire_proto_dns_eth.rs"]
mod wire_proto_dns_eth;
pub use wire_proto_dns_eth::*;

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
    AddrNotAvail,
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
