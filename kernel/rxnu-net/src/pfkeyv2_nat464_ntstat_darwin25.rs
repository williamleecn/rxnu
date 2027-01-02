#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) parity codecs for:
//! - RFC 2367 `PF_KEY` v2 (`bsd/net/pfkeyv2.h`)
//! - RFC 6052/6145 `CLAT46`/`NAT64` (`bsd/net/nat464_utils.h`)
//! - `AF_SYSTEM` `com.apple.network.statistics` (`bsd/net/ntstat.h`, rev 9)

use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// 1. PF_KEY v2 (bsd/net/pfkeyv2.h)
// ---------------------------------------------------------------------------

pub const PF_KEY_V2: u8 = 2;
pub const PFKEYV2_REVISION: u32 = 199806;

pub const SADB_RESERVED: u8 = 0;
pub const SADB_GETSPI: u8 = 1;
pub const SADB_UPDATE: u8 = 2;
pub const SADB_ADD: u8 = 3;
pub const SADB_DELETE: u8 = 4;
pub const SADB_GET: u8 = 5;
pub const SADB_ACQUIRE: u8 = 6;
pub const SADB_REGISTER: u8 = 7;
pub const SADB_EXPIRE: u8 = 8;
pub const SADB_FLUSH: u8 = 9;
pub const SADB_DUMP: u8 = 10;
pub const SADB_X_PROMISC: u8 = 11;
pub const SADB_X_PCHANGE: u8 = 12;
pub const SADB_X_SPDUPDATE: u8 = 13;
pub const SADB_X_SPDADD: u8 = 14;
pub const SADB_X_SPDDELETE: u8 = 15;
pub const SADB_X_SPDGET: u8 = 16;
pub const SADB_X_SPDACQUIRE: u8 = 17;
pub const SADB_X_SPDDUMP: u8 = 18;
pub const SADB_X_SPDFLUSH: u8 = 19;
pub const SADB_X_SPDSETIDX: u8 = 20;
pub const SADB_X_SPDEXPIRE: u8 = 21;
pub const SADB_X_SPDDELETE2: u8 = 22;
pub const SADB_GETSASTAT: u8 = 23;
pub const SADB_X_SPDENABLE: u8 = 24;
pub const SADB_X_SPDDISABLE: u8 = 25;
pub const SADB_MIGRATE: u8 = 26;
pub const SADB_MAX: u8 = 26;

pub const SADB_SATYPE_UNSPEC: u8 = 0;
pub const SADB_SATYPE_AH: u8 = 2;
pub const SADB_SATYPE_ESP: u8 = 3;
pub const SADB_SATYPE_RSVP: u8 = 5;
pub const SADB_SATYPE_OSPFV2: u8 = 6;
pub const SADB_SATYPE_RIPV2: u8 = 7;
pub const SADB_SATYPE_MIP: u8 = 8;
pub const SADB_X_SATYPE_IPCOMP: u8 = 9;
pub const SADB_X_SATYPE_POLICY: u8 = 10;
pub const SADB_SATYPE_MAX: u8 = 11;

pub const SADB_SASTATE_LARVAL: u8 = 0;
pub const SADB_SASTATE_MATURE: u8 = 1;
pub const SADB_SASTATE_DYING: u8 = 2;
pub const SADB_SASTATE_DEAD: u8 = 3;
pub const SADB_SASTATE_MAX: u8 = 3;
pub const SADB_SAFLAGS_PFS: u32 = 1;

pub const SADB_AALG_NONE: u8 = 0;
pub const SADB_AALG_MD5HMAC: u8 = 1;
pub const SADB_AALG_SHA1HMAC: u8 = 2;
pub const SADB_X_AALG_NULL: u8 = 5;
pub const SADB_X_AALG_SHA2_256: u8 = 6;
pub const SADB_X_AALG_SHA2_384: u8 = 7;
pub const SADB_X_AALG_SHA2_512: u8 = 8;
pub const SADB_AALG_MAX: u8 = 8;

pub const SADB_EALG_NONE: u8 = 0;
pub const SADB_EALG_DESCBC: u8 = 1;
pub const SADB_EALG_3DESCBC: u8 = 2;
pub const SADB_EALG_NULL: u8 = 3;
pub const SADB_X_EALG_BLOWFISHCBC: u8 = 4;
pub const SADB_X_EALG_CAST128CBC: u8 = 5;
pub const SADB_X_EALG_AESCBC: u8 = 12;
pub const SADB_X_EALG_AES_GCM: u8 = 13;
pub const SADB_X_EALG_CHACHA20POLY1305: u8 = 14;
pub const SADB_X_EALG_AES_GMAC: u8 = 15;
pub const SADB_EALG_MAX: u8 = 12;

pub const SADB_EXT_RESERVED: u16 = 0;
pub const SADB_EXT_SA: u16 = 1;
pub const SADB_EXT_LIFETIME_CURRENT: u16 = 2;
pub const SADB_EXT_LIFETIME_HARD: u16 = 3;
pub const SADB_EXT_LIFETIME_SOFT: u16 = 4;
pub const SADB_EXT_ADDRESS_SRC: u16 = 5;
pub const SADB_EXT_ADDRESS_DST: u16 = 6;
pub const SADB_EXT_ADDRESS_PROXY: u16 = 7;
pub const SADB_EXT_KEY_AUTH: u16 = 8;
pub const SADB_EXT_KEY_ENCRYPT: u16 = 9;
pub const SADB_EXT_IDENTITY_SRC: u16 = 10;
pub const SADB_EXT_IDENTITY_DST: u16 = 11;
pub const SADB_EXT_SENSITIVITY: u16 = 12;
pub const SADB_EXT_PROPOSAL: u16 = 13;
pub const SADB_EXT_SUPPORTED_AUTH: u16 = 14;
pub const SADB_EXT_SUPPORTED_ENCRYPT: u16 = 15;
pub const SADB_EXT_SPIRANGE: u16 = 16;
pub const SADB_X_EXT_KMPRIVATE: u16 = 17;
pub const SADB_X_EXT_POLICY: u16 = 18;
pub const SADB_X_EXT_SA2: u16 = 19;
pub const SADB_EXT_SESSION_ID: u16 = 20;
pub const SADB_EXT_SASTAT: u16 = 21;
pub const SADB_X_EXT_IPSECIF: u16 = 22;
pub const SADB_EXT_MAX: u16 = 29;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wave37WireError {
    Truncated, InvalidVersion, InvalidLength, InvalidAlignment, UnsupportedProto, BadChecksum,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SadbMsgWire {
    pub version: u8, pub msg_type: u8, pub errno: u8, pub satype: u8,
    pub reserved: u16, pub seq: u32, pub pid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SadbExtWire {
    Sa { spi: u32, replay: u8, state: u8, auth: u8, encrypt: u8, flags: u32 },
    Lifetime { ext_type: u16, allocations: u32, bytes: u64, addtime: u64, usetime: u64 },
    Address { ext_type: u16, proto: u8, prefixlen: u8, sockaddr: Vec<u8> },
    Key { ext_type: u16, bits: u16, material: Vec<u8> },
    SpiRange { min: u32, max: u32 },
    XPolicy { policy_type: u16, dir: u8, id: u32, requests: Vec<u8> },
    XSa2 { mode: u8, alwaysexpire: u8, flags: u16, sequence: u32, reqid: u32 },
    Raw { ext_type: u16, payload: Vec<u8> },
}

#[inline]
fn pad8(len: usize) -> usize { (len + 7) & !7 }

fn push_ext_hdr(out: &mut Vec<u8>, total_bytes: usize, ext_type: u16) {
    out.extend_from_slice(&((total_bytes / 8) as u16).to_ne_bytes());
    out.extend_from_slice(&ext_type.to_ne_bytes());
}

#[inline]
fn rd_u16_ne(b: &[u8], i: usize) -> u16 { u16::from_ne_bytes([b[i], b[i + 1]]) }
#[inline]
fn rd_u32_ne(b: &[u8], i: usize) -> u32 { u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) }
#[inline]
fn rd_u64_ne(b: &[u8], i: usize) -> u64 {
    u64::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3], b[i + 4], b[i + 5], b[i + 6], b[i + 7]])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SadbPacketWire {
    pub msg: SadbMsgWire,
    pub exts: Vec<SadbExtWire>,
}

impl SadbPacketWire {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&[self.msg.version, self.msg.msg_type, self.msg.errno, self.msg.satype]);
        out.extend_from_slice(&0u16.to_ne_bytes());
        out.extend_from_slice(&self.msg.reserved.to_ne_bytes());
        out.extend_from_slice(&self.msg.seq.to_ne_bytes());
        out.extend_from_slice(&self.msg.pid.to_ne_bytes());

        for ext in &self.exts {
            match ext {
                SadbExtWire::Sa { spi, replay, state, auth, encrypt, flags } => {
                    push_ext_hdr(&mut out, 16, SADB_EXT_SA);
                    out.extend_from_slice(&spi.to_be_bytes());
                    out.extend_from_slice(&[*replay, *state, *auth, *encrypt]);
                    out.extend_from_slice(&flags.to_ne_bytes());
                }
                SadbExtWire::Lifetime { ext_type, allocations, bytes, addtime, usetime } => {
                    push_ext_hdr(&mut out, 32, *ext_type);
                    out.extend_from_slice(&allocations.to_ne_bytes());
                    out.extend_from_slice(&bytes.to_ne_bytes());
                    out.extend_from_slice(&addtime.to_ne_bytes());
                    out.extend_from_slice(&usetime.to_ne_bytes());
                }
                SadbExtWire::Address { ext_type, proto, prefixlen, sockaddr } => {
                    let total = pad8(8 + sockaddr.len());
                    push_ext_hdr(&mut out, total, *ext_type);
                    out.extend_from_slice(&[*proto, *prefixlen, 0, 0]);
                    out.extend_from_slice(sockaddr);
                    out.resize(out.len() + (total - 8 - sockaddr.len()), 0);
                }
                SadbExtWire::Key { ext_type, bits, material } => {
                    let total = pad8(8 + material.len());
                    push_ext_hdr(&mut out, total, *ext_type);
                    out.extend_from_slice(&bits.to_ne_bytes());
                    out.extend_from_slice(&0u16.to_ne_bytes());
                    out.extend_from_slice(material);
                    out.resize(out.len() + (total - 8 - material.len()), 0);
                }
                SadbExtWire::SpiRange { min, max } => {
                    push_ext_hdr(&mut out, 16, SADB_EXT_SPIRANGE);
                    out.extend_from_slice(&min.to_ne_bytes());
                    out.extend_from_slice(&max.to_ne_bytes());
                    out.extend_from_slice(&0u32.to_ne_bytes());
                }
                SadbExtWire::XPolicy { policy_type, dir, id, requests } => {
                    let total = pad8(16 + requests.len());
                    push_ext_hdr(&mut out, total, SADB_X_EXT_POLICY);
                    out.extend_from_slice(&policy_type.to_ne_bytes());
                    out.extend_from_slice(&[*dir, 0]);
                    out.extend_from_slice(&id.to_ne_bytes());
                    out.extend_from_slice(&0u32.to_ne_bytes());
                    out.extend_from_slice(requests);
                    out.resize(out.len() + (total - 16 - requests.len()), 0);
                }
                SadbExtWire::XSa2 { mode, alwaysexpire, flags, sequence, reqid } => {
                    push_ext_hdr(&mut out, 16, SADB_X_EXT_SA2);
                    out.extend_from_slice(&[*mode, *alwaysexpire]);
                    out.extend_from_slice(&flags.to_ne_bytes());
                    out.extend_from_slice(&sequence.to_ne_bytes());
                    out.extend_from_slice(&reqid.to_ne_bytes());
                }
                SadbExtWire::Raw { ext_type, payload } => {
                    let total = pad8(4 + payload.len());
                    push_ext_hdr(&mut out, total, *ext_type);
                    out.extend_from_slice(payload);
                    out.resize(out.len() + (total - 4 - payload.len()), 0);
                }
            }
        }
        let words = (out.len() / 8) as u16;
        out[4..6].copy_from_slice(&words.to_ne_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, Wave37WireError> {
        if buf.len() < 16 { return Err(Wave37WireError::Truncated); }
        if buf[0] != PF_KEY_V2 { return Err(Wave37WireError::InvalidVersion); }
        let msg_len = (rd_u16_ne(buf, 4) as usize) * 8;
        if msg_len < 16 || msg_len > buf.len() { return Err(Wave37WireError::InvalidLength); }
        let msg = SadbMsgWire {
            version: buf[0], msg_type: buf[1], errno: buf[2], satype: buf[3],
            reserved: rd_u16_ne(buf, 6), seq: rd_u32_ne(buf, 8), pid: rd_u32_ne(buf, 12),
        };
        let (mut exts, mut pos) = (Vec::new(), 16usize);
        while pos < msg_len {
            if pos + 4 > msg_len { return Err(Wave37WireError::Truncated); }
            let ext_len = (rd_u16_ne(buf, pos) as usize) * 8;
            let ext_type = rd_u16_ne(buf, pos + 2);
            if ext_len < 8 || pos + ext_len > msg_len { return Err(Wave37WireError::InvalidLength); }
            let e = &buf[pos..pos + ext_len];
            let parsed = match ext_type {
                SADB_EXT_SA => {
                    if ext_len < 16 { return Err(Wave37WireError::InvalidLength); }
                    SadbExtWire::Sa {
                        spi: u32::from_be_bytes([e[4], e[5], e[6], e[7]]),
                        replay: e[8], state: e[9], auth: e[10], encrypt: e[11], flags: rd_u32_ne(e, 12),
                    }
                }
                SADB_EXT_LIFETIME_CURRENT | SADB_EXT_LIFETIME_HARD | SADB_EXT_LIFETIME_SOFT => {
                    if ext_len < 32 { return Err(Wave37WireError::InvalidLength); }
                    SadbExtWire::Lifetime {
                        ext_type, allocations: rd_u32_ne(e, 4),
                        bytes: rd_u64_ne(e, 8), addtime: rd_u64_ne(e, 16), usetime: rd_u64_ne(e, 24),
                    }
                }
                SADB_EXT_ADDRESS_SRC | SADB_EXT_ADDRESS_DST | SADB_EXT_ADDRESS_PROXY => {
                    SadbExtWire::Address { ext_type, proto: e[4], prefixlen: e[5], sockaddr: e[8..].to_vec() }
                }
                SADB_EXT_KEY_AUTH | SADB_EXT_KEY_ENCRYPT => {
                    let bits = rd_u16_ne(e, 4);
                    let end = (8 + (bits as usize).div_ceil(8)).min(ext_len);
                    SadbExtWire::Key { ext_type, bits, material: e[8..end].to_vec() }
                }
                SADB_EXT_SPIRANGE => {
                    if ext_len < 16 { return Err(Wave37WireError::InvalidLength); }
                    SadbExtWire::SpiRange { min: rd_u32_ne(e, 4), max: rd_u32_ne(e, 8) }
                }
                SADB_X_EXT_POLICY => {
                    if ext_len < 16 { return Err(Wave37WireError::InvalidLength); }
                    SadbExtWire::XPolicy {
                        policy_type: rd_u16_ne(e, 4), dir: e[6], id: rd_u32_ne(e, 8), requests: e[16..].to_vec(),
                    }
                }
                SADB_X_EXT_SA2 => {
                    if ext_len < 16 { return Err(Wave37WireError::InvalidLength); }
                    SadbExtWire::XSa2 {
                        mode: e[4], alwaysexpire: e[5], flags: rd_u16_ne(e, 6),
                        sequence: rd_u32_ne(e, 8), reqid: rd_u32_ne(e, 12),
                    }
                }
                _ => SadbExtWire::Raw { ext_type, payload: e[4..].to_vec() },
            };
            exts.push(parsed);
            pos += ext_len;
        }
        Ok(Self { msg, exts })
    }
}

// ---------------------------------------------------------------------------
// 2. RFC 6052 / RFC 6145 NAT464 / CLAT46 (bsd/net/nat464_utils.h)
// ---------------------------------------------------------------------------

pub const NAT64_WKP: [u8; 12] = [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nat64PrefixLen { L32, L40, L48, L56, L64, L96 }

/// XNU `CLAT46_NEEDED(x)` predicate.
pub const fn clat46_needed(ip: [u8; 4]) -> bool {
    ip[0] != 127
        && !(ip[0] == 169 && ip[1] == 254)
        && (ip[0] & 0xF0) != 0xE0
        && !(ip[0] == 255 && ip[1] == 255 && ip[2] == 255 && ip[3] == 255)
}

/// XNU `CLAT64_NEEDED(x)` predicate.
pub const fn clat64_needed(ip: [u8; 16]) -> bool {
    let is_lo = ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 && ip[4] == 0 && ip[5] == 0
        && ip[6] == 0 && ip[7] == 0 && ip[8] == 0 && ip[9] == 0 && ip[10] == 0 && ip[11] == 0
        && ip[12] == 0 && ip[13] == 0 && ip[14] == 0 && ip[15] == 1;
    !is_lo && !(ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80) && ip[0] != 0xff
}

/// RFC 6052 Section 2.2 IPv4-embedded IPv6 address synthesis (zero `u`-octet at byte 8).
pub fn rfc6052_synthesize_ipv6(prefix: [u8; 12], plen: Nat64PrefixLen, v4: [u8; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    match plen {
        Nat64PrefixLen::L32 => { out[0..4].copy_from_slice(&prefix[0..4]); out[4..8].copy_from_slice(&v4); }
        Nat64PrefixLen::L40 => { out[0..5].copy_from_slice(&prefix[0..5]); out[5..8].copy_from_slice(&v4[0..3]); out[9] = v4[3]; }
        Nat64PrefixLen::L48 => { out[0..6].copy_from_slice(&prefix[0..6]); out[6..8].copy_from_slice(&v4[0..2]); out[9..11].copy_from_slice(&v4[2..4]); }
        Nat64PrefixLen::L56 => { out[0..7].copy_from_slice(&prefix[0..7]); out[7] = v4[0]; out[9..12].copy_from_slice(&v4[1..4]); }
        Nat64PrefixLen::L64 => { out[0..8].copy_from_slice(&prefix[0..8]); out[9..13].copy_from_slice(&v4); }
        Nat64PrefixLen::L96 => { out[0..12].copy_from_slice(&prefix[0..12]); out[12..16].copy_from_slice(&v4); }
    }
    out
}

/// RFC 6052 Section 2.2 IPv4 extraction from an IPv4-embedded IPv6 address.
pub fn rfc6052_extract_ipv4(v6: [u8; 16], plen: Nat64PrefixLen) -> [u8; 4] {
    match plen {
        Nat64PrefixLen::L32 => [v6[4], v6[5], v6[6], v6[7]],
        Nat64PrefixLen::L40 => [v6[5], v6[6], v6[7], v6[9]],
        Nat64PrefixLen::L48 => [v6[6], v6[7], v6[9], v6[10]],
        Nat64PrefixLen::L56 => [v6[7], v6[9], v6[10], v6[11]],
        Nat64PrefixLen::L64 => [v6[9], v6[10], v6[11], v6[12]],
        Nat64PrefixLen::L96 => [v6[12], v6[13], v6[14], v6[15]],
    }
}

pub fn internet_checksum_rfc1071(data: &[u8]) -> u16 {
    let (mut sum, mut i) = (0u32, 0usize);
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() { sum += (data[i] as u32) << 8; }
    while (sum >> 16) != 0 { sum = (sum & 0xFFFF) + (sum >> 16); }
    !(sum as u16)
}

fn l4_cksum_v6(src: [u8; 16], dst: [u8; 16], nh: u8, l4: &[u8]) -> u16 {
    let mut p = Vec::with_capacity(40 + l4.len());
    p.extend_from_slice(&src); p.extend_from_slice(&dst);
    p.extend_from_slice(&(l4.len() as u32).to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, nh]); p.extend_from_slice(l4);
    internet_checksum_rfc1071(&p)
}

fn l4_cksum_v4(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> u16 {
    let mut p = Vec::with_capacity(12 + l4.len());
    p.extend_from_slice(&src); p.extend_from_slice(&dst);
    p.extend_from_slice(&[0, proto]); p.extend_from_slice(&(l4.len() as u16).to_be_bytes());
    p.extend_from_slice(l4);
    internet_checksum_rfc1071(&p)
}

/// RFC 6145 stateless IPv4 -> IPv6 translator for ICMPv4, TCP (6), and UDP (17).
pub fn translate_ipv4_to_ipv6(pkt: &[u8], src6: [u8; 16], dst6: [u8; 16]) -> Result<Vec<u8>, Wave37WireError> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 { return Err(Wave37WireError::Truncated); }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if ihl < 20 || ihl > total_len || total_len > pkt.len() { return Err(Wave37WireError::InvalidLength); }
    let (tos, ttl, proto) = (pkt[1], pkt[8], pkt[9]);
    let mut l4 = pkt[ihl..total_len].to_vec();
    let nh = match proto {
        1 => {
            if l4.len() < 8 { return Err(Wave37WireError::Truncated); }
            match (l4[0], l4[1]) {
                (8, 0) => l4[0] = 128, (0, 0) => l4[0] = 129,
                (11, _) => l4[0] = 3, (3, _) => l4[0] = 1,
                _ => return Err(Wave37WireError::UnsupportedProto),
            }
            l4[2..4].copy_from_slice(&[0, 0]);
            let ck = l4_cksum_v6(src6, dst6, 58, &l4);
            l4[2..4].copy_from_slice(&ck.to_be_bytes());
            58
        }
        6 => {
            if l4.len() < 20 { return Err(Wave37WireError::Truncated); }
            l4[16..18].copy_from_slice(&[0, 0]);
            let ck = l4_cksum_v6(src6, dst6, 6, &l4);
            l4[16..18].copy_from_slice(&ck.to_be_bytes());
            6
        }
        17 => {
            if l4.len() < 8 { return Err(Wave37WireError::Truncated); }
            l4[6..8].copy_from_slice(&[0, 0]);
            let mut ck = l4_cksum_v6(src6, dst6, 17, &l4);
            if ck == 0 { ck = 0xFFFF; }
            l4[6..8].copy_from_slice(&ck.to_be_bytes());
            17
        }
        _ => return Err(Wave37WireError::UnsupportedProto),
    };
    let mut out = Vec::with_capacity(40 + l4.len());
    out.extend_from_slice(&((6u32 << 28) | ((tos as u32) << 20)).to_be_bytes());
    out.extend_from_slice(&(l4.len() as u16).to_be_bytes());
    out.extend_from_slice(&[nh, ttl]);
    out.extend_from_slice(&src6); out.extend_from_slice(&dst6); out.extend_from_slice(&l4);
    Ok(out)
}

/// RFC 6145 stateless IPv6 -> IPv4 translator for ICMPv6 (58), TCP (6), and UDP (17).
pub fn translate_ipv6_to_ipv4(pkt: &[u8], src4: [u8; 4], dst4: [u8; 4]) -> Result<Vec<u8>, Wave37WireError> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 6 { return Err(Wave37WireError::Truncated); }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    if 40 + payload_len > pkt.len() { return Err(Wave37WireError::InvalidLength); }
    let (tc, nh, hop) = (((pkt[0] & 0x0F) << 4) | (pkt[1] >> 4), pkt[6], pkt[7]);
    let mut l4 = pkt[40..40 + payload_len].to_vec();
    let proto = match nh {
        58 => {
            if l4.len() < 8 { return Err(Wave37WireError::Truncated); }
            match (l4[0], l4[1]) {
                (128, 0) => l4[0] = 8, (129, 0) => l4[0] = 0,
                (3, _) => l4[0] = 11, (1, _) => l4[0] = 3,
                _ => return Err(Wave37WireError::UnsupportedProto),
            }
            l4[2..4].copy_from_slice(&[0, 0]);
            let ck = internet_checksum_rfc1071(&l4);
            l4[2..4].copy_from_slice(&ck.to_be_bytes());
            1
        }
        6 => {
            if l4.len() < 20 { return Err(Wave37WireError::Truncated); }
            l4[16..18].copy_from_slice(&[0, 0]);
            let ck = l4_cksum_v4(src4, dst4, 6, &l4);
            l4[16..18].copy_from_slice(&ck.to_be_bytes());
            6
        }
        17 => {
            if l4.len() < 8 { return Err(Wave37WireError::Truncated); }
            l4[6..8].copy_from_slice(&[0, 0]);
            let ck = l4_cksum_v4(src4, dst4, 17, &l4);
            l4[6..8].copy_from_slice(&ck.to_be_bytes());
            17
        }
        _ => return Err(Wave37WireError::UnsupportedProto),
    };
    let mut hdr = [0u8; 20];
    let total = (20 + l4.len()) as u16;
    hdr[0] = 0x45; hdr[1] = tc; hdr[2..4].copy_from_slice(&total.to_be_bytes());
    hdr[6] = 0x40; hdr[8] = hop; hdr[9] = proto;
    hdr[12..16].copy_from_slice(&src4); hdr[16..20].copy_from_slice(&dst4);
    let ip_ck = internet_checksum_rfc1071(&hdr);
    hdr[10..12].copy_from_slice(&ip_ck.to_be_bytes());
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&hdr); out.extend_from_slice(&l4);
    Ok(out)
}

// ---------------------------------------------------------------------------
// 3. ntstat.h (com.apple.network.statistics, revision 9)
// ---------------------------------------------------------------------------

pub const NET_STAT_CONTROL_NAME: &str = "com.apple.network.statistics";
pub const NSTAT_REVISION: u32 = 9;
pub const NSTAT_MSG_HDR_SIZE: usize = 16;
/// Verbatim `sizeof(struct nstat_counts)` in `xnu-12377.121.6/bsd/net/ntstat.h:72-96`
/// (10 x u64 = 80B + 8 x u32 = 32B = 112B).
pub const NSTAT_COUNTS_SIZE: usize = 112;

pub const NSTAT_PROVIDER_NONE: u32 = 0;
pub const NSTAT_PROVIDER_ROUTE: u32 = 1;
pub const NSTAT_PROVIDER_TCP_KERNEL: u32 = 2;
pub const NSTAT_PROVIDER_TCP_USERLAND: u32 = 3;
pub const NSTAT_PROVIDER_UDP_KERNEL: u32 = 4;
pub const NSTAT_PROVIDER_UDP_USERLAND: u32 = 5;
pub const NSTAT_PROVIDER_IFNET: u32 = 6;
pub const NSTAT_PROVIDER_SYSINFO: u32 = 7;
pub const NSTAT_PROVIDER_QUIC_USERLAND: u32 = 8;
pub const NSTAT_PROVIDER_CONN_USERLAND: u32 = 9;
pub const NSTAT_PROVIDER_UDP_SUBFLOW: u32 = 10;

pub const NSTAT_MSG_TYPE_SUCCESS: u32 = 0;
pub const NSTAT_MSG_TYPE_ERROR: u32 = 1;
pub const NSTAT_MSG_TYPE_ADD_SRC: u32 = 1001;
pub const NSTAT_MSG_TYPE_ADD_ALL_SRCS: u32 = 1002;
pub const NSTAT_MSG_TYPE_REM_SRC: u32 = 1003;
pub const NSTAT_MSG_TYPE_QUERY_SRC: u32 = 1004;
pub const NSTAT_MSG_TYPE_GET_SRC_DESC: u32 = 1005;
pub const NSTAT_MSG_TYPE_GET_UPDATE: u32 = 1007;
pub const NSTAT_MSG_TYPE_SUBSCRIBE_SYSINFO: u32 = 1008;
pub const NSTAT_MSG_TYPE_GET_DETAILS: u32 = 1009;
pub const NSTAT_MSG_TYPE_SRC_ADDED: u32 = 10001;
pub const NSTAT_MSG_TYPE_SRC_REMOVED: u32 = 10002;
pub const NSTAT_MSG_TYPE_SRC_DESC: u32 = 10003;
pub const NSTAT_MSG_TYPE_SRC_COUNTS: u32 = 10004;
pub const NSTAT_MSG_TYPE_SYSINFO_COUNTS: u32 = 10005;
pub const NSTAT_MSG_TYPE_SRC_UPDATE: u32 = 10006;
pub const NSTAT_MSG_TYPE_SRC_EXTENDED_UPDATE: u32 = 10007;
pub const NSTAT_MSG_TYPE_SRC_DETAILS: u32 = 10008;
pub const NSTAT_MSG_TYPE_SRC_EXTENDED_DETAILS: u32 = 10009;

pub const NSTAT_EVENT_SRC_ADDED: u64 = 0x0000_0001;
pub const NSTAT_EVENT_SRC_REMOVED: u64 = 0x0000_0002;
pub const NSTAT_EVENT_SRC_QUERIED: u64 = 0x0000_0004;
pub const NSTAT_EVENT_SRC_QUERIED_ALL: u64 = 0x0000_0008;
pub const NSTAT_EVENT_SRC_WILL_CHANGE_STATE: u64 = 0x0000_0010;
pub const NSTAT_EVENT_SRC_DID_CHANGE_STATE: u64 = 0x0000_0020;
pub const NSTAT_EVENT_SRC_ENTER_CELLFALLBACK: u64 = 0x0000_0400;
pub const NSTAT_EVENT_SRC_EXIT_CELLFALLBACK: u64 = 0x0000_0800;
pub const NSTAT_EVENT_SRC_PREV_EVENT_DISCARDED: u64 = 0x8000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NstatMsgHdrWire { pub context: u64, pub msg_type: u32, pub length: u16, pub flags: u16 }

impl NstatMsgHdrWire {
    pub fn encode(&self) -> [u8; NSTAT_MSG_HDR_SIZE] {
        let mut b = [0u8; NSTAT_MSG_HDR_SIZE];
        b[0..8].copy_from_slice(&self.context.to_le_bytes());
        b[8..12].copy_from_slice(&self.msg_type.to_le_bytes());
        b[12..14].copy_from_slice(&self.length.to_le_bytes());
        b[14..16].copy_from_slice(&self.flags.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self, Wave37WireError> {
        if b.len() < NSTAT_MSG_HDR_SIZE { return Err(Wave37WireError::Truncated); }
        Ok(Self {
            context: rd_u64_ne(b, 0), msg_type: rd_u32_ne(b, 8),
            length: rd_u16_ne(b, 12), flags: rd_u16_ne(b, 14),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NstatCountsWire {
    pub rxpackets: u64, pub rxbytes: u64, pub txpackets: u64, pub txbytes: u64,
    pub cell_rxbytes: u64, pub cell_txbytes: u64, pub wifi_rxbytes: u64, pub wifi_txbytes: u64,
    pub wired_rxbytes: u64, pub wired_txbytes: u64,
    pub rxduplicatebytes: u32, pub rxoutoforderbytes: u32, pub txretransmit: u32,
    pub connectattempts: u32, pub connectsuccesses: u32,
    pub min_rtt: u32, pub avg_rtt: u32, pub var_rtt: u32,
}

impl NstatCountsWire {
    pub fn encode(&self) -> [u8; NSTAT_COUNTS_SIZE] {
        let mut b = [0u8; NSTAT_COUNTS_SIZE];
        let u64s = [
            self.rxpackets, self.rxbytes, self.txpackets, self.txbytes,
            self.cell_rxbytes, self.cell_txbytes, self.wifi_rxbytes, self.wifi_txbytes,
            self.wired_rxbytes, self.wired_txbytes,
        ];
        for (i, v) in u64s.iter().enumerate() { b[i * 8..(i + 1) * 8].copy_from_slice(&v.to_le_bytes()); }
        let u32s = [
            self.rxduplicatebytes, self.rxoutoforderbytes, self.txretransmit,
            self.connectattempts, self.connectsuccesses, self.min_rtt, self.avg_rtt, self.var_rtt,
        ];
        for (i, v) in u32s.iter().enumerate() { b[80 + i * 4..80 + (i + 1) * 4].copy_from_slice(&v.to_le_bytes()); }
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self, Wave37WireError> {
        if b.len() < NSTAT_COUNTS_SIZE { return Err(Wave37WireError::Truncated); }
        Ok(Self {
            rxpackets: rd_u64_ne(b, 0), rxbytes: rd_u64_ne(b, 8),
            txpackets: rd_u64_ne(b, 16), txbytes: rd_u64_ne(b, 24),
            cell_rxbytes: rd_u64_ne(b, 32), cell_txbytes: rd_u64_ne(b, 40),
            wifi_rxbytes: rd_u64_ne(b, 48), wifi_txbytes: rd_u64_ne(b, 56),
            wired_rxbytes: rd_u64_ne(b, 64), wired_txbytes: rd_u64_ne(b, 72),
            rxduplicatebytes: rd_u32_ne(b, 80), rxoutoforderbytes: rd_u32_ne(b, 84),
            txretransmit: rd_u32_ne(b, 88), connectattempts: rd_u32_ne(b, 92),
            connectsuccesses: rd_u32_ne(b, 96), min_rtt: rd_u32_ne(b, 100),
            avg_rtt: rd_u32_ne(b, 104), var_rtt: rd_u32_ne(b, 108),
        })
    }
}
