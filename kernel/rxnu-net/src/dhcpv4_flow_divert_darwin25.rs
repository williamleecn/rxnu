#![forbid(unsafe_code)]

//! Authoritative Apple XNU Darwin 25 (`xnu-12377.121.6`) parity module for:
//! - `bsd/netinet/{bootp,dhcp,dhcp_options}.h`: RFC 2131/2132 `BOOTP`/`DHCPv4`
//!   236-byte fixed header, option TLV iterator/builder, and RFC 3442 classless static routes
//! - `bsd/netinet/flow_divert_proto.h`: `FLOW_DIVERT_PKT_*`, `FLOW_DIVERT_TLV_*`,
//!   packet header, and bounds-checked TLV codec
//! - `bsd/net/{flowadv,flowhash}.h`: `FADV_*` codes and deterministic non-zero
//!   symmetric/directional 32-bit 5-tuple flow hashes.
//!
//! Exposed strictly as `rxnu_net::dhcpv4_flow_divert_darwin25` (no crate-root glob re-export).

use alloc::vec::Vec;

// 1. bsd/netinet/{bootp,dhcp,dhcp_options}.h — RFC 2131/2132 BOOTP/DHCPv4
pub const BOOTREQUEST: u8 = 1; // bootp.h:53
pub const BOOTREPLY: u8 = 2; // bootp.h:54
pub const HTYPE_ETHER: u8 = 1;
pub const DHCP_SERVER_PORT: u16 = 67; // IPPORT_BOOTPS, bootp.h:74
pub const DHCP_CLIENT_PORT: u16 = 68; // IPPORT_BOOTPC, bootp.h:75
pub const DHCP_FLAGS_BROADCAST: u16 = 0x8000; // dhcp.h:104
pub const DHCP_OPTIONS_MIN: usize = 312; // dhcp.h:66
pub const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99]; // dhcp_options.h:64

// DHCP message types (dhcp.h:71-78)
pub const DHCPDISCOVER: u8 = 1;
pub const DHCPOFFER: u8 = 2;
pub const DHCPREQUEST: u8 = 3;
pub const DHCPDECLINE: u8 = 4;
pub const DHCPACK: u8 = 5;
pub const DHCPNAK: u8 = 6;
pub const DHCPRELEASE: u8 = 7;
pub const DHCPINFORM: u8 = 8;

// DHCP option tags (dhcp_options.h:69-164 + RFC 3442)
pub const DHCPOPT_PAD: u8 = 0;
pub const DHCPOPT_SUBNET_MASK: u8 = 1;
pub const DHCPOPT_ROUTER: u8 = 3;
pub const DHCPOPT_DNS_SERVERS: u8 = 6;
pub const DHCPOPT_HOST_NAME: u8 = 12;
pub const DHCPOPT_DOMAIN_NAME: u8 = 15;
pub const DHCPOPT_INTERFACE_MTU: u8 = 26;
pub const DHCPOPT_REQUESTED_IP: u8 = 50;
pub const DHCPOPT_IP_LEASE_TIME: u8 = 51;
pub const DHCPOPT_OVERLOAD: u8 = 52;
pub const DHCPOPT_MSG_TYPE: u8 = 53;
pub const DHCPOPT_SERVER_ID: u8 = 54;
pub const DHCPOPT_PARAM_REQ_LIST: u8 = 55;
pub const DHCPOPT_CLASSLESS_STATIC_ROUTE: u8 = 121; // RFC 3442
pub const DHCPOPT_END: u8 = 255;

/// 236-byte fixed BOOTP/DHCPv4 header (`struct dhcp`, `bsd/netinet/dhcp.h:42-58`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootpFixedHeaderWire {
    pub op: u8,
    pub htype: u8,
    pub hlen: u8,
    pub hops: u8,
    pub xid: u32,
    pub secs: u16,
    pub flags: u16,
    pub ciaddr: [u8; 4],
    pub yiaddr: [u8; 4],
    pub siaddr: [u8; 4],
    pub giaddr: [u8; 4],
    pub chaddr: [u8; 16],
    pub sname: [u8; 64],
    pub file: [u8; 128],
}

impl BootpFixedHeaderWire {
    pub const WIRE_LEN: usize = 236;

    pub fn new_request(xid: u32, mac: [u8; 6], broadcast: bool) -> Self {
        let mut chaddr = [0u8; 16];
        chaddr[..6].copy_from_slice(&mac);
        Self {
            op: BOOTREQUEST,
            htype: HTYPE_ETHER,
            hlen: 6,
            hops: 0,
            xid,
            secs: 0,
            flags: if broadcast { DHCP_FLAGS_BROADCAST } else { 0 },
            ciaddr: [0; 4],
            yiaddr: [0; 4],
            siaddr: [0; 4],
            giaddr: [0; 4],
            chaddr,
            sname: [0; 64],
            file: [0; 128],
        }
    }

    pub fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let mut out = [0u8; Self::WIRE_LEN];
        out[0] = self.op;
        out[1] = self.htype;
        out[2] = self.hlen;
        out[3] = self.hops;
        out[4..8].copy_from_slice(&self.xid.to_be_bytes());
        out[8..10].copy_from_slice(&self.secs.to_be_bytes());
        out[10..12].copy_from_slice(&self.flags.to_be_bytes());
        out[12..16].copy_from_slice(&self.ciaddr);
        out[16..20].copy_from_slice(&self.yiaddr);
        out[20..24].copy_from_slice(&self.siaddr);
        out[24..28].copy_from_slice(&self.giaddr);
        out[28..44].copy_from_slice(&self.chaddr);
        out[44..108].copy_from_slice(&self.sname);
        out[108..236].copy_from_slice(&self.file);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::WIRE_LEN {
            return None;
        }
        let mut chaddr = [0u8; 16];
        let mut sname = [0u8; 64];
        let mut file = [0u8; 128];
        chaddr.copy_from_slice(&bytes[28..44]);
        sname.copy_from_slice(&bytes[44..108]);
        file.copy_from_slice(&bytes[108..236]);
        Some(Self {
            op: bytes[0],
            htype: bytes[1],
            hlen: bytes[2],
            hops: bytes[3],
            xid: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            secs: u16::from_be_bytes([bytes[8], bytes[9]]),
            flags: u16::from_be_bytes([bytes[10], bytes[11]]),
            ciaddr: [bytes[12], bytes[13], bytes[14], bytes[15]],
            yiaddr: [bytes[16], bytes[17], bytes[18], bytes[19]],
            siaddr: [bytes[20], bytes[21], bytes[22], bytes[23]],
            giaddr: [bytes[24], bytes[25], bytes[26], bytes[27]],
            chaddr,
            sname,
            file,
        })
    }
}

/// Zero-allocation iterator over DHCPv4 options after the 4-byte magic cookie.
pub struct DhcpOptionIter<'a> {
    buf: &'a [u8],
    pos: usize,
    done: bool,
}

impl<'a> DhcpOptionIter<'a> {
    /// Creates an iterator from the slice starting at the 4-byte `DHCP_MAGIC_COOKIE`.
    pub fn from_options_with_cookie(opts: &'a [u8]) -> Option<Self> {
        if opts.len() < 4 || opts[..4] != DHCP_MAGIC_COOKIE {
            return None;
        }
        Some(Self {
            buf: &opts[4..],
            pos: 0,
            done: false,
        })
    }
}

impl<'a> Iterator for DhcpOptionIter<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        while !self.done && self.pos < self.buf.len() {
            let tag = self.buf[self.pos];
            if tag == DHCPOPT_PAD {
                self.pos += 1;
                continue;
            }
            if tag == DHCPOPT_END {
                self.done = true;
                return None;
            }
            if self.pos + 2 > self.buf.len() {
                self.done = true;
                return None;
            }
            let len = self.buf[self.pos + 1] as usize;
            let start = self.pos + 2;
            let end = start.checked_add(len)?;
            if end > self.buf.len() {
                self.done = true;
                return None;
            }
            self.pos = end;
            return Some((tag, &self.buf[start..end]));
        }
        None
    }
}

/// Builder for BOOTP header + magic cookie + DHCPv4 TLV options + `DHCPOPT_END`.
pub struct DhcpPacketBuilder {
    buf: Vec<u8>,
}

impl DhcpPacketBuilder {
    pub fn new(hdr: &BootpFixedHeaderWire) -> Self {
        let mut buf = Vec::with_capacity(BootpFixedHeaderWire::WIRE_LEN + 64);
        buf.extend_from_slice(&hdr.encode());
        buf.extend_from_slice(&DHCP_MAGIC_COOKIE);
        Self { buf }
    }

    pub fn push_option(&mut self, tag: u8, value: &[u8]) -> bool {
        if tag == DHCPOPT_PAD || tag == DHCPOPT_END || value.len() > u8::MAX as usize {
            return false;
        }
        self.buf.push(tag);
        self.buf.push(value.len() as u8);
        self.buf.extend_from_slice(value);
        true
    }

    pub fn push_msg_type(&mut self, msg_type: u8) {
        let _ = self.push_option(DHCPOPT_MSG_TYPE, &[msg_type]);
    }

    pub fn finish(mut self) -> Vec<u8> {
        self.buf.push(DHCPOPT_END);
        self.buf
    }
}

/// RFC 3442 classless static route entry (`prefix_len`, `network`, `gateway`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClasslessStaticRoute {
    pub prefix_len: u8,
    pub network: [u8; 4],
    pub gateway: [u8; 4],
}

/// Encodes RFC 3442 option 121 compact prefix routes.
pub fn encode_classless_static_routes(routes: &[ClasslessStaticRoute]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for r in routes {
        if r.prefix_len > 32 {
            return None;
        }
        let sig_bytes = ((r.prefix_len as usize) + 7) / 8;
        out.push(r.prefix_len);
        out.extend_from_slice(&r.network[..sig_bytes]);
        out.extend_from_slice(&r.gateway);
    }
    Some(out)
}

/// Decodes RFC 3442 option 121 compact prefix routes.
pub fn decode_classless_static_routes(bytes: &[u8]) -> Option<Vec<ClasslessStaticRoute>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let prefix_len = bytes[pos];
        if prefix_len > 32 {
            return None;
        }
        pos += 1;
        let sig_bytes = ((prefix_len as usize) + 7) / 8;
        if pos + sig_bytes + 4 > bytes.len() {
            return None;
        }
        let mut network = [0u8; 4];
        network[..sig_bytes].copy_from_slice(&bytes[pos..pos + sig_bytes]);
        pos += sig_bytes;
        let gateway = [bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]];
        pos += 4;
        out.push(ClasslessStaticRoute {
            prefix_len,
            network,
            gateway,
        });
    }
    Some(out)
}

// 2. bsd/netinet/flow_divert_proto.h — Packet types, TLVs & wire codecs
pub const FLOW_DIVERT_CONTROL_NAME: &str = "com.apple.flow-divert";
pub const FLOW_DIVERT_TLV_LENGTH_UINT32: u32 = 1;

pub const FLOW_DIVERT_PKT_CONNECT: u8 = 1;
pub const FLOW_DIVERT_PKT_CONNECT_RESULT: u8 = 2;
pub const FLOW_DIVERT_PKT_DATA: u8 = 3;
pub const FLOW_DIVERT_PKT_CLOSE: u8 = 4;
pub const FLOW_DIVERT_PKT_READ_NOTIFY: u8 = 5;
pub const FLOW_DIVERT_PKT_GROUP_INIT: u8 = 6;
pub const FLOW_DIVERT_PKT_PROPERTIES_UPDATE: u8 = 7;
pub const FLOW_DIVERT_PKT_APP_MAP_CREATE: u8 = 9;
pub const FLOW_DIVERT_PKT_FLOW_STATES_REQUEST: u8 = 10;
pub const FLOW_DIVERT_PKT_FLOW_STATES: u8 = 11;
pub const FLOW_DIVERT_PKT_CFIL_VERDICT: u8 = 12;

pub const FLOW_DIVERT_TLV_NIL: u8 = 0;
pub const FLOW_DIVERT_TLV_ERROR_CODE: u8 = 5;
pub const FLOW_DIVERT_TLV_HOW: u8 = 7;
pub const FLOW_DIVERT_TLV_READ_COUNT: u8 = 8;
pub const FLOW_DIVERT_TLV_SPACE_AVAILABLE: u8 = 9;
pub const FLOW_DIVERT_TLV_CTL_UNIT: u8 = 10;
pub const FLOW_DIVERT_TLV_LOCAL_ADDR: u8 = 11;
pub const FLOW_DIVERT_TLV_REMOTE_ADDR: u8 = 12;
pub const FLOW_DIVERT_TLV_OUT_IF_INDEX: u8 = 13;
pub const FLOW_DIVERT_TLV_TRAFFIC_CLASS: u8 = 14;
pub const FLOW_DIVERT_TLV_NO_CELLULAR: u8 = 15;
pub const FLOW_DIVERT_TLV_FLOW_ID: u8 = 16;
pub const FLOW_DIVERT_TLV_TOKEN_KEY: u8 = 17;
pub const FLOW_DIVERT_TLV_HMAC: u8 = 18;
pub const FLOW_DIVERT_TLV_KEY_UNIT: u8 = 19;
pub const FLOW_DIVERT_TLV_LOG_LEVEL: u8 = 20;
pub const FLOW_DIVERT_TLV_TARGET_HOSTNAME: u8 = 21;
pub const FLOW_DIVERT_TLV_TARGET_ADDRESS: u8 = 22;
pub const FLOW_DIVERT_TLV_TARGET_PORT: u8 = 23;
pub const FLOW_DIVERT_TLV_CDHASH: u8 = 24;
pub const FLOW_DIVERT_TLV_SIGNING_ID: u8 = 25;
pub const FLOW_DIVERT_TLV_AGGREGATE_UNIT: u8 = 26;
pub const FLOW_DIVERT_TLV_IS_FRAGMENT: u8 = 27;
pub const FLOW_DIVERT_TLV_PREFIX_COUNT: u8 = 28;
pub const FLOW_DIVERT_TLV_FLAGS: u8 = 29;
pub const FLOW_DIVERT_TLV_FLOW_TYPE: u8 = 30;
pub const FLOW_DIVERT_TLV_APP_DATA: u8 = 31;
pub const FLOW_DIVERT_TLV_APP_AUDIT_TOKEN: u8 = 32;
pub const FLOW_DIVERT_TLV_APP_REAL_SIGNING_ID: u8 = 33;
pub const FLOW_DIVERT_TLV_APP_REAL_CDHASH: u8 = 34;
pub const FLOW_DIVERT_TLV_APP_REAL_AUDIT_TOKEN: u8 = 35;
pub const FLOW_DIVERT_TLV_CFIL_ID: u8 = 36;
pub const FLOW_DIVERT_TLV_DATAGRAM_SIZE: u8 = 37;
pub const FLOW_DIVERT_TLV_ORDER: u8 = 38;
pub const FLOW_DIVERT_TLV_FLOW_STATE: u8 = 39;
pub const FLOW_DIVERT_TLV_GUARD_PROXY_CTL_UNIT: u8 = 40;
pub const FLOW_DIVERT_TLV_CFIL_VERDICT: u8 = 41;

pub const FLOW_DIVERT_FLOW_TYPE_TCP: u32 = 1;
pub const FLOW_DIVERT_FLOW_TYPE_UDP: u32 = 3;
pub const FLOW_DIVERT_CHUNK_SIZE: usize = 65_600;

/// Packed wire representation of `struct flow_divert_packet_header` (`packet_type: u8`, `conn_id: u32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowDivertPacketHeader {
    pub packet_type: u8,
    pub conn_id: u32,
}

impl FlowDivertPacketHeader {
    pub const WIRE_LEN: usize = 5;

    #[inline]
    pub const fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let c = self.conn_id.to_be_bytes();
        [self.packet_type, c[0], c[1], c[2], c[3]]
    }

    #[inline]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::WIRE_LEN {
            return None;
        }
        Some(Self {
            packet_type: bytes[0],
            conn_id: u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]),
        })
    }
}

/// Appends a flow_divert TLV (`u8` tag + `u32` BE length + value).
pub fn flow_divert_append_tlv(out: &mut Vec<u8>, tag: u8, value: &[u8]) -> bool {
    let Ok(len) = u32::try_from(value.len()) else {
        return false;
    };
    out.push(tag);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
    true
}

/// Decodes a single flow_divert TLV (`u8` tag + `u32` BE length + value), returning `(tag, value, next_offset)`.
pub fn flow_divert_decode_tlv(bytes: &[u8]) -> Option<(u8, &[u8], usize)> {
    if bytes.len() < 5 {
        return None;
    }
    let tag = bytes[0];
    let len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    let end = 5usize.checked_add(len)?;
    if end > bytes.len() {
        return None;
    }
    Some((tag, &bytes[5..end], end))
}

// 3. bsd/net/flowadv.h & bsd/net/flowhash.h
pub const FADV_SUCCESS: i32 = 0; // flowadv.h:40
pub const FADV_FLOW_CONTROLLED: i32 = 1; // flowadv.h:41
pub const FADV_SUSPENDED: i32 = 2; // flowadv.h:42
pub const FADV_CONGESTED: i32 = 3; // flowadv.h:43

#[inline]
fn mix32(mut h: u32, byte: u8) -> u32 {
    h ^= byte as u32;
    h = h.wrapping_mul(0x0100_0193);
    h
}

#[inline]
fn finalize_nonzero(mut h: u32) -> u32 {
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    if h == 0 { 1 } else { h }
}

/// Deterministic non-zero 32-bit IPv4 5-tuple flow hash (`symmetric = true` sorts endpoints).
pub fn net_flowhash_v4(
    proto: u8,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    symmetric: bool,
) -> u32 {
    let (a_ip, a_pt, b_ip, b_pt) = if symmetric && (src_ip, src_port) > (dst_ip, dst_port) {
        (dst_ip, dst_port, src_ip, src_port)
    } else {
        (src_ip, src_port, dst_ip, dst_port)
    };
    let mut h = 0x811c_9dc5u32;
    h = mix32(h, proto);
    for b in a_ip {
        h = mix32(h, b);
    }
    for b in b_ip {
        h = mix32(h, b);
    }
    for b in a_pt.to_be_bytes() {
        h = mix32(h, b);
    }
    for b in b_pt.to_be_bytes() {
        h = mix32(h, b);
    }
    finalize_nonzero(h)
}

/// Deterministic non-zero 32-bit IPv6 5-tuple flow hash (`symmetric = true` sorts endpoints).
pub fn net_flowhash_v6(
    proto: u8,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
    dst_port: u16,
    symmetric: bool,
) -> u32 {
    let (a_ip, a_pt, b_ip, b_pt) = if symmetric && (src_ip, src_port) > (dst_ip, dst_port) {
        (dst_ip, dst_port, src_ip, src_port)
    } else {
        (src_ip, src_port, dst_ip, dst_port)
    };
    let mut h = 0x811c_9dc5u32;
    h = mix32(h, proto);
    for b in a_ip {
        h = mix32(h, b);
    }
    for b in b_ip {
        h = mix32(h, b);
    }
    for b in a_pt.to_be_bytes() {
        h = mix32(h, b);
    }
    for b in b_pt.to_be_bytes() {
        h = mix32(h, b);
    }
    finalize_nonzero(h)
}
