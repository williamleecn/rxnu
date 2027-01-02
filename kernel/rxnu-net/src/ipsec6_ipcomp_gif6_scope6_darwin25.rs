#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) parity for:
//! - RFC 4007 IPv6 scoped zone-ID embedding (`bsd/netinet6/scope6_var.h`)
//! - RFC 3173 / RFC 2393 `IPComp` header/CPI framing (`bsd/netinet6/ipcomp.h`)
//! - `gif` generic IP-in-IPv6 tunnel encap/decap (`bsd/netinet6/in6_gif.h`)
//! - IPsec SPD 5-tuple policy engine & AES-CBC/GCM sizing (`bsd/netinet6/{ipsec,esp_rijndael}.h`)

use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// 1. RFC 4007 IPv6 Scoped Zone-ID Embedding (bsd/netinet6/scope6_var.h)
// ---------------------------------------------------------------------------

pub const SCOPE6_ID_MAX: usize = 16;

pub const IPV6_ADDR_SCOPE_NODELOCAL: u8 = 0x01;
pub const IPV6_ADDR_SCOPE_INTFACELOCAL: u8 = 0x01;
pub const IPV6_ADDR_SCOPE_LINKLOCAL: u8 = 0x02;
pub const IPV6_ADDR_SCOPE_SITELOCAL: u8 = 0x05;
pub const IPV6_ADDR_SCOPE_ORGLOCAL: u8 = 0x08;
pub const IPV6_ADDR_SCOPE_GLOBAL: u8 = 0x0e;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Scope6IdTable {
    pub ids: [u32; SCOPE6_ID_MAX],
}

impl Scope6IdTable {
    pub const fn new() -> Self {
        Self { ids: [0u32; SCOPE6_ID_MAX] }
    }

    pub fn set_default(&mut self, scope: u8, zone_id: u32) {
        let idx = (scope & 0x0f) as usize;
        self.ids[idx] = zone_id;
    }

    pub const fn get_default(&self, scope: u8) -> u32 {
        self.ids[(scope & 0x0f) as usize]
    }
}

/// Determines RFC 4007 scope of an IPv6 address.
pub const fn in6_addr_scope(addr: [u8; 16]) -> u8 {
    if addr[0] == 0xff {
        return addr[1] & 0x0f;
    }
    if addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80 {
        return IPV6_ADDR_SCOPE_LINKLOCAL;
    }
    if addr[0] == 0xfe && (addr[1] & 0xc0) == 0xc0 {
        return IPV6_ADDR_SCOPE_SITELOCAL;
    }
    // Loopback ::1 is node-local.
    let mut i = 0;
    let mut is_lo = addr[15] == 1;
    while i < 15 {
        if addr[i] != 0 {
            is_lo = false;
        }
        i += 1;
    }
    if is_lo {
        return IPV6_ADDR_SCOPE_NODELOCAL;
    }
    IPV6_ADDR_SCOPE_GLOBAL
}

/// Returns true if KAME embeds a 16-bit `zone_id` into `s6_addr[2..4]`.
pub const fn in6_uses_embedded_scope(addr: [u8; 16]) -> bool {
    let is_ll_unicast = addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80;
    let is_intface_mcast = addr[0] == 0xff && (addr[1] & 0x0f) == IPV6_ADDR_SCOPE_INTFACELOCAL;
    let is_ll_mcast = addr[0] == 0xff && (addr[1] & 0x0f) == IPV6_ADDR_SCOPE_LINKLOCAL;
    is_ll_unicast || is_intface_mcast || is_ll_mcast
}

/// KAME `in6_embedscope`: embeds `zone_id` into `s6_addr16[1]` (bytes `2..4`, BE)
/// for link-local unicast (`fe80::/10`) and interface/link-local multicast (`ff01::/16`, `ff02::/16`).
pub fn in6_embedscope(mut addr: [u8; 16], zone_id: u16) -> [u8; 16] {
    if in6_uses_embedded_scope(addr) {
        addr[2..4].copy_from_slice(&zone_id.to_be_bytes());
    }
    addr
}

/// KAME `in6_recoverscope`: extracts embedded `zone_id` and returns cleared on-wire address.
pub fn in6_recoverscope(mut addr: [u8; 16]) -> ([u8; 16], u16) {
    if in6_uses_embedded_scope(addr) {
        let zone = u16::from_be_bytes([addr[2], addr[3]]);
        addr[2] = 0;
        addr[3] = 0;
        (addr, zone)
    } else {
        (addr, 0)
    }
}

/// KAME `in6_clearscope`: zeros `s6_addr16[1]` if address uses embedded scope.
pub fn in6_clearscope(addr: [u8; 16]) -> [u8; 16] {
    in6_recoverscope(addr).0
}

// ---------------------------------------------------------------------------
// 2. RFC 3173 / RFC 2393 IPComp Framing (bsd/netinet6/ipcomp.h)
// ---------------------------------------------------------------------------

pub const IPPROTO_IPCOMP: u8 = 108;
pub const IPCOMP_HDR_LEN: usize = 4;

pub const IPCOMP_OUI: u16 = 1;
pub const IPCOMP_DEFLATE: u16 = 2;
pub const IPCOMP_LZS: u16 = 3;
pub const IPCOMP_MAX: u16 = 4;
pub const IPCOMP_CPI_NEGOTIATE_MIN: u16 = 256;

/// Minimum payload size threshold before attempting IPComp framing.
pub const IPCOMP_MIN_PAYLOAD_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcompHeaderWire {
    pub next_header: u8,
    pub flags: u8,
    pub cpi: u16,
}

impl IpcompHeaderWire {
    pub fn encode(&self) -> [u8; IPCOMP_HDR_LEN] {
        let cpi_be = self.cpi.to_be_bytes();
        [self.next_header, self.flags, cpi_be[0], cpi_be[1]]
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < IPCOMP_HDR_LEN || b[1] != 0 {
            return None;
        }
        Some(Self {
            next_header: b[0],
            flags: b[1],
            cpi: u16::from_be_bytes([b[2], b[3]]),
        })
    }
}

/// Encapsulates a compressed payload behind an `IPComp` header only when
/// `raw_len >= IPCOMP_MIN_PAYLOAD_LEN` and `4 + compressed.len() < raw_len`
/// (RFC 3173 non-expansion guard). Returns `None` if IPComp should be bypassed.
pub fn ipcomp_wrap_if_smaller(
    next_header: u8,
    cpi: u16,
    raw_len: usize,
    compressed: &[u8],
) -> Option<Vec<u8>> {
    if raw_len < IPCOMP_MIN_PAYLOAD_LEN || IPCOMP_HDR_LEN + compressed.len() >= raw_len {
        return None;
    }
    let hdr = IpcompHeaderWire {
        next_header,
        flags: 0,
        cpi,
    };
    let mut out = Vec::with_capacity(IPCOMP_HDR_LEN + compressed.len());
    out.extend_from_slice(&hdr.encode());
    out.extend_from_slice(compressed);
    Some(out)
}

// ---------------------------------------------------------------------------
// 3. in6_gif IP-in-IPv6 Tunnel Encap/Decap (bsd/netinet6/in6_gif.h)
// ---------------------------------------------------------------------------

pub const GIF_HLIM: u8 = 30;
pub const IPPROTO_IPV4: u8 = 4;
pub const IPPROTO_IPV6: u8 = 41;
pub const IPV6_HDR_LEN: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gif6Error {
    Truncated,
    InvalidVersion,
    UnsupportedInnerProto,
    SourceSpoofed,
    HopLimitExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gif6DecapPacket {
    pub inner_proto: u8,
    pub outer_src: [u8; 16],
    pub outer_dst: [u8; 16],
    pub inner_ecn: u8,
    pub payload: Vec<u8>,
}

/// Encapsulates an inner IPv4 (`proto = 4`) or IPv6 (`proto = 41`) packet
/// in an outer IPv6 header with `GIF_HLIM` and ECN propagation (RFC 6040 normal mode).
pub fn in6_gif_encap(
    outer_src: [u8; 16],
    outer_dst: [u8; 16],
    inner_pkt: &[u8],
    hlim: u8,
) -> Result<Vec<u8>, Gif6Error> {
    if inner_pkt.is_empty() {
        return Err(Gif6Error::Truncated);
    }
    let (next_hdr, inner_ecn) = match inner_pkt[0] >> 4 {
        4 => {
            if inner_pkt.len() < 20 { return Err(Gif6Error::Truncated); }
            (IPPROTO_IPV4, inner_pkt[1] & 0x03)
        }
        6 => {
            if inner_pkt.len() < IPV6_HDR_LEN { return Err(Gif6Error::Truncated); }
            let tc = ((inner_pkt[0] & 0x0f) << 4) | (inner_pkt[1] >> 4);
            (IPPROTO_IPV6, tc & 0x03)
        }
        _ => return Err(Gif6Error::UnsupportedInnerProto),
    };
    let effective_hlim = if hlim == 0 { GIF_HLIM } else { hlim };
    let vtcfl = (6u32 << 28) | ((inner_ecn as u32) << 20);
    let mut out = Vec::with_capacity(IPV6_HDR_LEN + inner_pkt.len());
    out.extend_from_slice(&vtcfl.to_be_bytes());
    out.extend_from_slice(&(inner_pkt.len() as u16).to_be_bytes());
    out.push(next_hdr);
    out.push(effective_hlim);
    out.extend_from_slice(&outer_src);
    out.extend_from_slice(&outer_dst);
    out.extend_from_slice(inner_pkt);
    Ok(out)
}

/// Decapsulates an IP-in-IPv6 `gif` packet with tunnel source-pair anti-spoof check
/// and RFC 6040 ECN CE propagation into the inner packet's TOS/TC field.
pub fn in6_gif_decap(
    pkt: &[u8],
    expected_src: [u8; 16],
    expected_dst: [u8; 16],
) -> Result<Gif6DecapPacket, Gif6Error> {
    if pkt.len() < IPV6_HDR_LEN {
        return Err(Gif6Error::Truncated);
    }
    if (pkt[0] >> 4) != 6 {
        return Err(Gif6Error::InvalidVersion);
    }
    let outer_tc = ((pkt[0] & 0x0f) << 4) | (pkt[1] >> 4);
    let outer_ecn = outer_tc & 0x03;
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let next_hdr = pkt[6];
    let hlim = pkt[7];
    if hlim == 0 {
        return Err(Gif6Error::HopLimitExceeded);
    }
    if IPV6_HDR_LEN + payload_len > pkt.len() {
        return Err(Gif6Error::Truncated);
    }
    let mut outer_src = [0u8; 16];
    let mut outer_dst = [0u8; 16];
    outer_src.copy_from_slice(&pkt[8..24]);
    outer_dst.copy_from_slice(&pkt[24..40]);
    if outer_src != expected_src || outer_dst != expected_dst {
        return Err(Gif6Error::SourceSpoofed);
    }
    let mut payload = pkt[IPV6_HDR_LEN..IPV6_HDR_LEN + payload_len].to_vec();
    match next_hdr {
        IPPROTO_IPV4 => {
            if payload.len() < 20 { return Err(Gif6Error::Truncated); }
            let inner_ecn = payload[1] & 0x03;
            // RFC 6040: if outer is CE (0b11) and inner is ECT(0)/ECT(1), mark inner CE.
            if outer_ecn == 0x03 && inner_ecn != 0 {
                payload[1] |= 0x03;
            }
            let final_ecn = payload[1] & 0x03;
            Ok(Gif6DecapPacket { inner_proto: next_hdr, outer_src, outer_dst, inner_ecn: final_ecn, payload })
        }
        IPPROTO_IPV6 => {
            if payload.len() < IPV6_HDR_LEN { return Err(Gif6Error::Truncated); }
            let inner_tc = ((payload[0] & 0x0f) << 4) | (payload[1] >> 4);
            let inner_ecn = inner_tc & 0x03;
            let final_ecn = if outer_ecn == 0x03 && inner_ecn != 0 {
                let new_tc = (inner_tc & 0xfc) | 0x03;
                payload[0] = (payload[0] & 0xf0) | (new_tc >> 4);
                payload[1] = (payload[1] & 0x0f) | (new_tc << 4);
                0x03
            } else {
                inner_ecn
            };
            Ok(Gif6DecapPacket { inner_proto: next_hdr, outer_src, outer_dst, inner_ecn: final_ecn, payload })
        }
        _ => Err(Gif6Error::UnsupportedInnerProto),
    }
}

// ---------------------------------------------------------------------------
// 4. IPsec SPD 5-Tuple Policy Engine & AES Sizing (ipsec.h / esp_rijndael.h)
// ---------------------------------------------------------------------------

pub const IPSEC_MODE_ANY: u8 = 0;
pub const IPSEC_MODE_TRANSPORT: u8 = 1;
pub const IPSEC_MODE_TUNNEL: u8 = 2;

pub const IPSEC_DIR_ANY: u8 = 0;
pub const IPSEC_DIR_INBOUND: u8 = 1;
pub const IPSEC_DIR_OUTBOUND: u8 = 2;
pub const IPSEC_DIR_MAX: u8 = 3;
pub const IPSEC_DIR_INVALID: u8 = 4;

pub const IPSEC_POLICY_DISCARD: u16 = 0;
pub const IPSEC_POLICY_NONE: u16 = 1;
pub const IPSEC_POLICY_IPSEC: u16 = 2;
pub const IPSEC_POLICY_ENTRUST: u16 = 3;
pub const IPSEC_POLICY_BYPASS: u16 = 4;
pub const IPSEC_POLICY_GENERATE: u16 = 5;

pub const IPSEC_LEVEL_DEFAULT: u8 = 0;
pub const IPSEC_LEVEL_USE: u8 = 1;
pub const IPSEC_LEVEL_REQUIRE: u8 = 2;
pub const IPSEC_LEVEL_UNIQUE: u8 = 3;

pub const ESP_AES_BLOCK_SIZE: usize = 16;
pub const ESP_AES_CBC_IV_SIZE: usize = 16;
pub const ESP_AES_GCM_IV_SIZE: usize = 8;
pub const ESP_AES_GCM_ICV_SIZE: usize = 16;
pub const ESP_AES_KEY_128_BITS: u16 = 128;
pub const ESP_AES_KEY_192_BITS: u16 = 192;
pub const ESP_AES_KEY_256_BITS: u16 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpdPacketKey {
    pub dir: u8,
    pub proto: u8,
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpdRule {
    pub priority: u32, // higher wins
    pub dir: u8,
    pub proto: u8, // 0 = wildcard
    pub src_prefix: [u8; 4],
    pub src_prefix_len: u8,
    pub dst_prefix: [u8; 4],
    pub dst_prefix_len: u8,
    pub src_port: u16, // 0 = wildcard
    pub dst_port: u16, // 0 = wildcard
    pub policy: u16,
    pub mode: u8,
    pub level: u8,
}

fn ipv4_prefix_match(prefix: [u8; 4], plen: u8, ip: [u8; 4]) -> bool {
    if plen == 0 {
        return true;
    }
    let p = u32::from_be_bytes(prefix);
    let a = u32::from_be_bytes(ip);
    let mask = if plen >= 32 { u32::MAX } else { u32::MAX << (32 - plen) };
    (p & mask) == (a & mask)
}

impl SpdRule {
    pub fn matches(&self, pkt: &SpdPacketKey) -> bool {
        if self.dir != IPSEC_DIR_ANY && self.dir != pkt.dir {
            return false;
        }
        if self.proto != 0 && self.proto != pkt.proto {
            return false;
        }
        if self.src_port != 0 && self.src_port != pkt.src_port {
            return false;
        }
        if self.dst_port != 0 && self.dst_port != pkt.dst_port {
            return false;
        }
        ipv4_prefix_match(self.src_prefix, self.src_prefix_len, pkt.src_ip)
            && ipv4_prefix_match(self.dst_prefix, self.dst_prefix_len, pkt.dst_ip)
    }
}

/// Evaluates an IPsec SPD rule list, returning the highest-priority matching rule.
pub fn spd_evaluate<'a>(rules: &'a [SpdRule], pkt: &SpdPacketKey) -> Option<&'a SpdRule> {
    rules
        .iter()
        .filter(|r| r.matches(pkt))
        .max_by_key(|r| r.priority)
}
