#![forbid(unsafe_code)]

//! Authoritative Apple XNU Darwin 25 (`xnu-12377.121.6`) parity module for:
//! - `bsd/netinet/{mptcp,mptcp_opt}.h`: RFC 6824/8684 MPTCP option codecs (`MP_CAPABLE`, `DSS`)
//!   and self-contained RFC 8684 SHA-256 `(token_be32, idsn_be64)` derivation
//! - `bsd/netinet/isakmp.h`: ISAKMP / IKEv2 28B header and 4B generic payload chain iterator
//! - `bsd/netinet/ip_ecn.h`: RFC 6040 ECN tunnel ingress/egress matrix
//! - `bsd/netinet/in_tclass.h` & `sys/socket_private.h`: Darwin `SO_TC_*` <-> DiffServ `DSCP`
//! - `bsd/netinet/tcp_cc.h`: `TCP_CC_ALGO_*` constants
//! - `bsd/net/if_pflog.h`: 64-byte `PflogHeaderWire` codec.
//!
//! Exposed strictly as `rxnu_net::mptcp_isakmp_ecn_pflog_darwin25` (no crate-root glob re-export).

use alloc::vec::Vec;

// 1. bsd/netinet/{mptcp,mptcp_opt}.h — RFC 6824 / RFC 8684 MPTCP
pub const TCPOPT_MULTIPATH: u8 = 30;
pub const MPTCP_VERSION_0: u8 = 0;
pub const MPTCP_VERSION_1: u8 = 1;

pub const MPO_CAPABLE: u8 = 0x0;
pub const MPO_JOIN: u8 = 0x1;
pub const MPO_DSS: u8 = 0x2;
pub const MPO_ADD_ADDR: u8 = 0x3;
pub const MPO_REMOVE_ADDR: u8 = 0x4;
pub const MPO_PRIO: u8 = 0x5;
pub const MPO_FAIL: u8 = 0x6;
pub const MPO_FASTCLOSE: u8 = 0x7;

pub const MPCAP_PROPOSAL_SBIT: u8 = 0x01;
pub const MPCAP_UNICAST_IPBIT: u8 = 0x20;
pub const MPCAP_CHECKSUM_CBIT: u8 = 0x80;

pub const MDSS_A: u8 = 0x01;
pub const MDSS_A64: u8 = 0x02;
pub const MDSS_M: u8 = 0x04;
pub const MDSS_M64: u8 = 0x08;
pub const MDSS_F: u8 = 0x10;

/// Compact FIPS 180-4 SHA-256 for single-block inputs (`<= 55` bytes, sufficient for RFC 8684 8B keys).
const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

fn sha256_short(data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..data.len()].copy_from_slice(data);
    block[data.len()] = 0x80;
    let bit_len = (data.len() as u64) * 8;
    block[56..64].copy_from_slice(&bit_len.to_be_bytes());
    let mut w = [0u32; 64];
    for (i, word) in w.iter_mut().take(16).enumerate() {
        let j = i * 4;
        *word = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let mut h: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
        0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
    ];
    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
        (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        hh = g; g = f; f = e; e = d.wrapping_add(t1);
        d = c; c = b; b = a; a = t1.wrapping_add(t2);
    }
    h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b); h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f); h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    let mut out = [0u8; 32];
    for (i, val) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&val.to_be_bytes());
    }
    out
}

/// RFC 8684 §3.1: derives `(token_be32, idsn_be64)` from an 8-byte MPTCPv1 key via SHA-256.
pub fn mptcp_v1_token_and_idsn(key_be64: u64) -> (u32, u64) {
    let d = sha256_short(&key_be64.to_be_bytes());
    let token = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
    let idsn = u64::from_be_bytes([d[24], d[25], d[26], d[27], d[28], d[29], d[30], d[31]]);
    (token, idsn)
}

/// Parsed MPTCP `MP_CAPABLE` TCP option (`kind = 30`, `subtype = 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MpCapableOpt {
    pub version: u8,
    pub flags: u8,
    pub sender_key: Option<u64>,
    pub receiver_key: Option<u64>,
}

impl MpCapableOpt {
    pub fn encode(&self) -> Option<Vec<u8>> {
        let ver_sub = (MPO_CAPABLE << 4) | (self.version & 0x0f);
        let mut out = Vec::with_capacity(20);
        out.push(TCPOPT_MULTIPATH);
        match (self.sender_key, self.receiver_key) {
            (None, None) => {
                out.push(4);
                out.push(ver_sub);
                out.push(self.flags);
            }
            (Some(sk), None) => {
                out.push(12);
                out.push(ver_sub);
                out.push(self.flags);
                out.extend_from_slice(&sk.to_be_bytes());
            }
            (Some(sk), Some(rk)) => {
                out.push(20);
                out.push(ver_sub);
                out.push(self.flags);
                out.extend_from_slice(&sk.to_be_bytes());
                out.extend_from_slice(&rk.to_be_bytes());
            }
            (None, Some(_)) => return None,
        }
        Some(out)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 4 || bytes[0] != TCPOPT_MULTIPATH {
            return None;
        }
        let opt_len = bytes[1] as usize;
        if opt_len != bytes.len() || (bytes[2] >> 4) != MPO_CAPABLE {
            return None;
        }
        let version = bytes[2] & 0x0f;
        let flags = bytes[3];
        match opt_len {
            4 => Some(Self { version, flags, sender_key: None, receiver_key: None }),
            12 => Some(Self {
                version,
                flags,
                sender_key: Some(u64::from_be_bytes(bytes[4..12].try_into().ok()?)),
                receiver_key: None,
            }),
            20 => Some(Self {
                version,
                flags,
                sender_key: Some(u64::from_be_bytes(bytes[4..12].try_into().ok()?)),
                receiver_key: Some(u64::from_be_bytes(bytes[12..20].try_into().ok()?)),
            }),
            _ => None,
        }
    }
}

/// Parsed MPTCP `DSS` (Data Sequence Signal) mapping option (`kind = 30`, `subtype = 2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MpDssOpt {
    pub flags: u8,
    pub data_ack: Option<u64>,
    pub dsn: Option<u64>,
    pub subflow_seq: Option<u32>,
    pub data_len: Option<u16>,
    pub checksum: Option<u16>,
}

impl MpDssOpt {
    pub fn encode(&self) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(28);
        out.push(TCPOPT_MULTIPATH);
        out.push(0); // patched below
        out.push(MPO_DSS << 4);
        out.push(self.flags);
        if (self.flags & MDSS_A) != 0 {
            let ack = self.data_ack?;
            if (self.flags & MDSS_A64) != 0 {
                out.extend_from_slice(&ack.to_be_bytes());
            } else {
                out.extend_from_slice(&(ack as u32).to_be_bytes());
            }
        }
        if (self.flags & MDSS_M) != 0 {
            let dsn = self.dsn?;
            let sseq = self.subflow_seq?;
            let dlen = self.data_len?;
            if (self.flags & MDSS_M64) != 0 {
                out.extend_from_slice(&dsn.to_be_bytes());
            } else {
                out.extend_from_slice(&(dsn as u32).to_be_bytes());
            }
            out.extend_from_slice(&sseq.to_be_bytes());
            out.extend_from_slice(&dlen.to_be_bytes());
            if let Some(csum) = self.checksum {
                out.extend_from_slice(&csum.to_be_bytes());
            }
        }
        if out.len() > 40 {
            return None;
        }
        out[1] = out.len() as u8;
        Some(out)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 4 || bytes[0] != TCPOPT_MULTIPATH || (bytes[2] >> 4) != MPO_DSS {
            return None;
        }
        let opt_len = bytes[1] as usize;
        if opt_len != bytes.len() {
            return None;
        }
        let flags = bytes[3];
        let mut pos = 4usize;
        let data_ack = if (flags & MDSS_A) != 0 {
            if (flags & MDSS_A64) != 0 {
                let v = u64::from_be_bytes(bytes.get(pos..pos + 8)?.try_into().ok()?);
                pos += 8;
                Some(v)
            } else {
                let v = u32::from_be_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as u64;
                pos += 4;
                Some(v)
            }
        } else {
            None
        };
        let (dsn, subflow_seq, data_len, checksum) = if (flags & MDSS_M) != 0 {
            let dsn_v = if (flags & MDSS_M64) != 0 {
                let v = u64::from_be_bytes(bytes.get(pos..pos + 8)?.try_into().ok()?);
                pos += 8;
                v
            } else {
                let v = u32::from_be_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as u64;
                pos += 4;
                v
            };
            let sseq = u32::from_be_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?);
            pos += 4;
            let dlen = u16::from_be_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?);
            pos += 2;
            let csum = if pos + 2 == opt_len {
                let v = u16::from_be_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?);
                pos += 2;
                Some(v)
            } else {
                None
            };
            (Some(dsn_v), Some(sseq), Some(dlen), csum)
        } else {
            (None, None, None, None)
        };
        if pos != opt_len {
            return None;
        }
        Some(Self { flags, data_ack, dsn, subflow_seq, data_len, checksum })
    }
}

// 2. bsd/netinet/isakmp.h — ISAKMP / IKEv2 28-byte header & payload chain iterator
pub const ISAKMP_VERS_MAJOR_MASK: u8 = 0xf0;
pub const ISAKMP_VERS_MAJOR_SHIFT: u8 = 4;
pub const ISAKMP_VERS_MINOR_MASK: u8 = 0x0f;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsakmpHeaderWire {
    pub initiator_cookie: [u8; 8],
    pub responder_cookie: [u8; 8],
    pub next_payload: u8,
    pub version: u8,
    pub exchange_type: u8,
    pub flags: u8,
    pub message_id: u32,
    pub length: u32,
}

impl IsakmpHeaderWire {
    pub const WIRE_LEN: usize = 28;

    #[inline]
    pub fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let mut out = [0u8; Self::WIRE_LEN];
        out[0..8].copy_from_slice(&self.initiator_cookie);
        out[8..16].copy_from_slice(&self.responder_cookie);
        out[16] = self.next_payload;
        out[17] = self.version;
        out[18] = self.exchange_type;
        out[19] = self.flags;
        out[20..24].copy_from_slice(&self.message_id.to_be_bytes());
        out[24..28].copy_from_slice(&self.length.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::WIRE_LEN {
            return None;
        }
        let mut i_ck = [0u8; 8];
        let mut r_ck = [0u8; 8];
        i_ck.copy_from_slice(&bytes[0..8]);
        r_ck.copy_from_slice(&bytes[8..16]);
        let length = u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if (length as usize) < Self::WIRE_LEN {
            return None;
        }
        Some(Self {
            initiator_cookie: i_ck,
            responder_cookie: r_ck,
            next_payload: bytes[16],
            version: bytes[17],
            exchange_type: bytes[18],
            flags: bytes[19],
            message_id: u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
            length,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsakmpGenHeader {
    pub next_payload: u8,
    pub critical: u8,
    pub length: u16,
}

pub struct IsakmpPayloadIter<'a> {
    buf: &'a [u8],
    pos: usize,
    cur_type: u8,
}

impl<'a> IsakmpPayloadIter<'a> {
    pub fn from_packet(pkt: &'a [u8]) -> Option<Self> {
        let hdr = IsakmpHeaderWire::decode(pkt)?;
        let total = hdr.length as usize;
        if pkt.len() < total {
            return None;
        }
        Some(Self {
            buf: &pkt[..total],
            pos: IsakmpHeaderWire::WIRE_LEN,
            cur_type: hdr.next_payload,
        })
    }
}

impl<'a> Iterator for IsakmpPayloadIter<'a> {
    type Item = (u8, IsakmpGenHeader, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.cur_type == 0 || self.pos + 4 > self.buf.len() {
            return None;
        }
        let next_payload = self.buf[self.pos];
        let critical = self.buf[self.pos + 1];
        let len = u16::from_be_bytes([self.buf[self.pos + 2], self.buf[self.pos + 3]]);
        let len_usize = len as usize;
        if len_usize < 4 || self.pos + len_usize > self.buf.len() {
            self.cur_type = 0;
            return None;
        }
        let this_type = self.cur_type;
        let body = &self.buf[self.pos + 4..self.pos + len_usize];
        self.pos += len_usize;
        self.cur_type = next_payload;
        Some((this_type, IsakmpGenHeader { next_payload, critical, length: len }, body))
    }
}

// 3. bsd/netinet/ip_ecn.h — RFC 6040 ECN tunnel ingress/egress matrix
pub const IPTOS_ECN_NOTECT: u8 = 0x00;
pub const IPTOS_ECN_ECT1: u8 = 0x01;
pub const IPTOS_ECN_ECT0: u8 = 0x02;
pub const IPTOS_ECN_CE: u8 = 0x03;
pub const IPTOS_ECN_MASK: u8 = 0x03;

pub const ECN_NORMAL: i32 = 1; // ip_ecn.h:64
pub const ECN_COMPATIBILITY: i32 = 0; // ip_ecn.h:65
pub const ECN_NOCARE: i32 = -1; // ip_ecn.h:66

/// RFC 6040 §4.1 tunnel encapsulation: copies inner ECN bits to outer header in `ECN_NORMAL`.
#[inline]
pub const fn ip_ecn_ingress(mode: i32, outer_tos: u8, inner_tos: u8) -> u8 {
    match mode {
        ECN_NORMAL => (outer_tos & !IPTOS_ECN_MASK) | (inner_tos & IPTOS_ECN_MASK),
        ECN_COMPATIBILITY => outer_tos & !IPTOS_ECN_MASK,
        _ => outer_tos,
    }
}

/// RFC 6040 §4.2 tunnel decapsulation: returns `Some(new_inner_tos)` or `None` (drop alarm)
/// when outer header carries `CE` and inner header is `Not-ECT` in `ECN_NORMAL` mode.
#[inline]
pub const fn ip_ecn_egress(mode: i32, outer_tos: u8, inner_tos: u8) -> Option<u8> {
    if mode != ECN_NORMAL {
        return Some(inner_tos);
    }
    let outer = outer_tos & IPTOS_ECN_MASK;
    let inner = inner_tos & IPTOS_ECN_MASK;
    let out_ecn = match (outer, inner) {
        (IPTOS_ECN_CE, IPTOS_ECN_NOTECT) => return None, // RFC 6040 drop alarm
        (IPTOS_ECN_CE, _) => IPTOS_ECN_CE,
        (IPTOS_ECN_ECT1, IPTOS_ECN_ECT0) => IPTOS_ECN_ECT1,
        _ => inner,
    };
    Some((inner_tos & !IPTOS_ECN_MASK) | out_ecn)
}

// 4. bsd/netinet/in_tclass.h, sys/socket_private.h & bsd/netinet/tcp_cc.h
pub const SO_TC_BE: i32 = 0;
pub const SO_TC_BK_SYS: i32 = 100;
pub const SO_TC_BK: i32 = 200;
pub const SO_TC_RD: i32 = 300;
pub const SO_TC_OAM: i32 = 400;
pub const SO_TC_AV: i32 = 500;
pub const SO_TC_RV: i32 = 600;
pub const SO_TC_VI: i32 = 700;
pub const SO_TC_VO: i32 = 800;
pub const SO_TC_CTL: i32 = 900;

/// Maps Darwin `SO_TC_*` traffic class to RFC 4594 DiffServ `DSCP` (6-bit codepoint).
#[inline]
pub const fn tclass_to_dscp(tc: i32) -> u8 {
    match tc {
        SO_TC_BK_SYS => 8,  // CS1
        SO_TC_BK => 10,     // AF11
        SO_TC_BE => 0,      // DF
        SO_TC_RD => 18,     // AF21
        SO_TC_OAM => 16,    // CS2
        SO_TC_AV => 26,     // AF31
        SO_TC_RV => 34,     // AF41
        SO_TC_VI => 32,     // CS4
        SO_TC_VO => 46,     // EF
        SO_TC_CTL => 48,    // CS6
        _ => 0,
    }
}

/// Maps RFC 4594 DiffServ `DSCP` (6-bit codepoint) back to Darwin `SO_TC_*`.
#[inline]
pub const fn dscp_to_tclass(dscp: u8) -> i32 {
    match dscp & 0x3f {
        8 => SO_TC_BK_SYS,
        10 | 12 | 14 => SO_TC_BK,
        16 => SO_TC_OAM,
        18 | 20 | 22 => SO_TC_RD,
        24 | 26 | 28 | 30 => SO_TC_AV,
        34 | 36 | 38 => SO_TC_RV,
        32 => SO_TC_VI,
        44 | 46 => SO_TC_VO,
        48 | 56 => SO_TC_CTL,
        _ => SO_TC_BE,
    }
}

pub const TCP_CC_ALGO_NONE: u8 = 0; // tcp_cc.h:108
pub const TCP_CC_ALGO_NEWRENO_INDEX: u8 = 1; // tcp_cc.h:109
pub const TCP_CC_ALGO_BACKGROUND_INDEX: u8 = 2; // tcp_cc.h:110
pub const TCP_CC_ALGO_CUBIC_INDEX: u8 = 3; // tcp_cc.h:111
pub const TCP_CC_ALGO_PRAGUE_INDEX: u8 = 4; // tcp_cc.h:112
pub const TCP_CC_ALGO_COUNT: u8 = 5; // tcp_cc.h:113

// 5. bsd/net/if_pflog.h — 64-byte `struct pfloghdr` wire codec
pub const PFLOGIFS_MAX: usize = 16; // if_pflog.h:65
pub const PFLOG_RULESET_NAME_SIZE: usize = 16; // if_pflog.h:78
pub const PFLOG_HDRLEN: usize = 64; // sizeof(struct pfloghdr)
pub const PFLOG_REAL_HDRLEN: usize = 61; // offsetof(struct pfloghdr, pad)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PflogHeaderWire {
    pub length: u8,
    pub af: u8,
    pub action: u8,
    pub reason: u8,
    pub ifname: [u8; 16],
    pub ruleset: [u8; PFLOG_RULESET_NAME_SIZE],
    pub rulenr: u32,
    pub subrulenr: u32,
    pub uid: u32,
    pub pid: i32,
    pub rule_uid: u32,
    pub rule_pid: i32,
    pub dir: u8,
}

impl PflogHeaderWire {
    pub fn encode(&self) -> [u8; PFLOG_HDRLEN] {
        let mut out = [0u8; PFLOG_HDRLEN];
        out[0] = self.length;
        out[1] = self.af;
        out[2] = self.action;
        out[3] = self.reason;
        out[4..20].copy_from_slice(&self.ifname);
        out[20..36].copy_from_slice(&self.ruleset);
        out[36..40].copy_from_slice(&self.rulenr.to_be_bytes());
        out[40..44].copy_from_slice(&self.subrulenr.to_be_bytes());
        out[44..48].copy_from_slice(&self.uid.to_be_bytes());
        out[48..52].copy_from_slice(&self.pid.to_be_bytes());
        out[52..56].copy_from_slice(&self.rule_uid.to_be_bytes());
        out[56..60].copy_from_slice(&self.rule_pid.to_be_bytes());
        out[60] = self.dir;
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < PFLOG_HDRLEN {
            return None;
        }
        let mut ifname = [0u8; 16];
        let mut ruleset = [0u8; PFLOG_RULESET_NAME_SIZE];
        ifname.copy_from_slice(&bytes[4..20]);
        ruleset.copy_from_slice(&bytes[20..36]);
        Some(Self {
            length: bytes[0],
            af: bytes[1],
            action: bytes[2],
            reason: bytes[3],
            ifname,
            ruleset,
            rulenr: u32::from_be_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]),
            subrulenr: u32::from_be_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]),
            uid: u32::from_be_bytes([bytes[44], bytes[45], bytes[46], bytes[47]]),
            pid: i32::from_be_bytes([bytes[48], bytes[49], bytes[50], bytes[51]]),
            rule_uid: u32::from_be_bytes([bytes[52], bytes[53], bytes[54], bytes[55]]),
            rule_pid: i32::from_be_bytes([bytes[56], bytes[57], bytes[58], bytes[59]]),
            dir: bytes[60],
        })
    }
}
