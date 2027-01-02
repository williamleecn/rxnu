#![forbid(unsafe_code)]

//! Authoritative Apple XNU Darwin 25 (`xnu-12377.121.6`) parity module for:
//! - `bsd/netinet6/in6_var.h`: `IN6_IFF_*`, CGA limits, `PR_ORIG_*`
//! - `bsd/netinet6/nd6.h` & `bsd/netinet/icmp6.h`: NUD states, `ND6_IFF_*`, timers, `ND_OPT_*`
//! - `bsd/netinet6/mld6.h`: MLDv1/v2 constants, RFC 3810 `max_resp_code`, wire codecs
//! - `bsd/netinet/igmp.h` & `bsd/netinet/ip_var.h`: IGMPv1/v2/v3 constants, RFC 3376
//!   `max_resp_code`, RFC 1071 checksum, and `IgmpHeaderWire` codec.
//!
//! Exposed strictly as `rxnu_net::nd6_mld6_igmp_darwin25` (no crate-root glob re-export).

// 1. bsd/netinet6/in6_var.h — IPv6 address flags, CGA limits, prefix origins
pub const IN6_CGA_MODIFIER_LENGTH: usize = 16; // in6_var.h:412
pub const IN6_CGA_KEY_MAXSIZE: usize = 2048; // in6_var.h:424

pub const PR_ORIG_RA: u8 = 0; // in6_var.h:516
pub const PR_ORIG_RR: u8 = 1; // in6_var.h:517
pub const PR_ORIG_STATIC: u8 = 2; // in6_var.h:518
pub const PR_ORIG_KERNEL: u8 = 3; // in6_var.h:519

pub const IN6_IFF_ANYCAST: u32 = 0x0001; // in6_var.h:814
pub const IN6_IFF_TENTATIVE: u32 = 0x0002; // in6_var.h:815
pub const IN6_IFF_DUPLICATED: u32 = 0x0004; // in6_var.h:816
pub const IN6_IFF_DETACHED: u32 = 0x0008; // in6_var.h:817 (obsolete)
pub const IN6_IFF_DEPRECATED: u32 = 0x0010; // in6_var.h:818
pub const IN6_IFF_NODAD: u32 = 0x0020; // in6_var.h:821
pub const IN6_IFF_AUTOCONF: u32 = 0x0040; // in6_var.h:823
pub const IN6_IFF_TEMPORARY: u32 = 0x0080; // in6_var.h:824
pub const IN6_IFF_DYNAMIC: u32 = 0x0100; // in6_var.h:825
pub const IN6_IFF_OPTIMISTIC: u32 = 0x0200; // in6_var.h:826
pub const IN6_IFF_SECURED: u32 = 0x0400; // in6_var.h:827
pub const IN6_IFF_SWIFTDAD: u32 = 0x0800; // in6_var.h:829 (DAD with no delay)
pub const IN6_IFF_CLAT46: u32 = 0x1000; // in6_var.h:831
pub const IN6_IFF_NOPFX: u32 = 0x8000; // in6_var.h:832 (deprecated)

pub const IN6_IFF_DADPROGRESS: u32 = IN6_IFF_TENTATIVE | IN6_IFF_OPTIMISTIC; // in6_var.h:835
pub const IN6_IFF_NOTREADY: u32 = IN6_IFF_TENTATIVE | IN6_IFF_DUPLICATED; // in6_var.h:838
pub const IN6_IFF_NOTMANUAL: u32 = IN6_IFF_AUTOCONF | IN6_IFF_DYNAMIC; // in6_var.h:841

/// Returns `true` if `flags` has neither `IN6_IFF_TENTATIVE` nor `IN6_IFF_DUPLICATED` set.
#[inline]
pub const fn in6_iff_is_ready(flags: u32) -> bool {
    (flags & IN6_IFF_NOTREADY) == 0
}

// 2. bsd/netinet6/nd6.h & bsd/netinet/icmp6.h — NUD, ND6_IFF_*, timers, ND_OPT
pub const ND6_LLINFO_PURGE: i16 = -3; // nd6.h:110
pub const ND6_LLINFO_NOSTATE: i16 = -2; // nd6.h:111
pub const ND6_LLINFO_INCOMPLETE: i16 = 0; // nd6.h:120
pub const ND6_LLINFO_REACHABLE: i16 = 1; // nd6.h:121
pub const ND6_LLINFO_STALE: i16 = 2; // nd6.h:122
pub const ND6_LLINFO_DELAY: i16 = 3; // nd6.h:123
pub const ND6_LLINFO_PROBE: i16 = 4; // nd6.h:124

pub const ND6_IFF_PERFORMNUD: u32 = 0x0001; // nd6.h:192
pub const ND6_IFF_ACCEPT_RTADV: u32 = 0x0002; // nd6.h:199
pub const ND6_IFF_PREFER_SOURCE: u32 = 0x0004; // nd6.h:202
pub const ND6_IFF_IFDISABLED: u32 = 0x0008; // nd6.h:205
pub const ND6_IFF_DONT_SET_IFROUTE: u32 = 0x0010; // nd6.h:207 (not used)
pub const ND6_IFF_PROXY_PREFIXES: u32 = 0x0020; // nd6.h:209
pub const ND6_IFF_IGNORE_NA: u32 = 0x0040; // nd6.h:210
pub const ND6_IFF_INSECURE: u32 = 0x0080; // nd6.h:212
pub const ND6_IFF_REPLICATED: u32 = 0x0100; // nd6.h:214
pub const ND6_IFF_DAD: u32 = 0x0200; // nd6.h:215

pub const REACHABLE_TIME: u32 = 30_000; // msec, nd6.h:471
pub const RETRANS_TIMER: u32 = 1_000; // msec, nd6.h:472
pub const MIN_RANDOM_FACTOR: u32 = 512; // 1024 * 0.5, nd6.h:474
pub const MAX_RANDOM_FACTOR: u32 = 1536; // 1024 * 1.5, nd6.h:475
pub const MAX_RTR_SOLICITATION_DELAY: u32 = 1; // sec, nd6.h:380,434
pub const RTR_SOLICITATION_INTERVAL: u32 = 4; // sec, nd6.h:381,435
pub const MAX_RTR_SOLICITATIONS: u32 = 3; // nd6.h:436
pub const ND6_INFINITE_LIFETIME: u32 = 0xffff_ffff; // nd6.h:438
pub const ND_INFINITE_LIFETIME: u32 = ND6_INFINITE_LIFETIME;

pub const ND_OPT_SOURCE_LINKADDR: u8 = 1; // icmp6.h:334
pub const ND_OPT_TARGET_LINKADDR: u8 = 2; // icmp6.h:335
pub const ND_OPT_PREFIX_INFORMATION: u8 = 3; // icmp6.h:336
pub const ND_OPT_REDIRECTED_HEADER: u8 = 4; // icmp6.h:337
pub const ND_OPT_MTU: u8 = 5; // icmp6.h:338
pub const ND_OPT_NONCE: u8 = 14; // icmp6.h:339 (RFC 3971)
pub const ND_OPT_PVD: u8 = 21; // icmp6.h:340 (RFC 8801)
pub const ND_OPT_ROUTE_INFO: u8 = 24; // icmp6.h:341 (RFC 4191)
pub const ND_OPT_RDNSS: u8 = 25; // icmp6.h:342 (RFC 6106)
pub const ND_OPT_DNSSL: u8 = 31; // icmp6.h:343 (RFC 6106)
pub const ND_OPT_CAPTIVE_PORTAL: u8 = 37; // icmp6.h:344 (RFC 7710)
pub const ND_OPT_PREF64: u8 = 38; // icmp6.h:345 (RFC 8781)
pub const ND_OPT_DNR: u8 = 144; // icmp6.h:346 (RFC 9463)
pub const ND_OPT_PI_FLAG_ONLINK: u8 = 0x80; // icmp6.h:359
pub const ND_OPT_PI_FLAG_AUTO: u8 = 0x40; // icmp6.h:360

// 3. bsd/netinet6/mld6.h — MLDv1/v2 constants, RFC 3810 decoder & wire codecs
/// Full MLDv1 message length (`icmp6_hdr` 8 + `in6_addr` 16 = 24 bytes).
/// Note: XNU's `MLD_MINLEN` macro in `mld6.h:66` evaluates to `sizeof(struct icmp6_hdr)` (8).
pub const MLD_MINLEN: usize = 24;
pub const MLD_V2_QUERY_MINLEN: usize = 28; // mld6.h:81
pub const MLD_V2_REPORT_MAXRECS: u16 = 65535; // mld6.h:108

pub const MLD_LISTENER_QUERY: u8 = 130; // icmp6.h:134
pub const MLD_LISTENER_REPORT: u8 = 131; // icmp6.h:135
pub const MLD_LISTENER_DONE: u8 = 132; // icmp6.h:136
pub const MLD_LISTENER_REDUCTION: u8 = MLD_LISTENER_DONE; // icmp6.h:137
pub const MLDV2_LISTENER_REPORT: u8 = 143; // icmp6.h:165

pub const MLD_DO_NOTHING: u8 = 0; // mld6.h:113
pub const MLD_MODE_IS_INCLUDE: u8 = 1; // mld6.h:114
pub const MLD_MODE_IS_EXCLUDE: u8 = 2; // mld6.h:115
pub const MLD_CHANGE_TO_INCLUDE_MODE: u8 = 3; // mld6.h:116
pub const MLD_CHANGE_TO_EXCLUDE_MODE: u8 = 4; // mld6.h:117
pub const MLD_ALLOW_NEW_SOURCES: u8 = 5; // mld6.h:118
pub const MLD_BLOCK_OLD_SOURCES: u8 = 6; // mld6.h:119

pub const MLD_V2_GENERAL_QUERY: u8 = 1; // mld6.h:124
pub const MLD_V2_GROUP_QUERY: u8 = 2; // mld6.h:125
pub const MLD_V2_GROUP_SOURCE_QUERY: u8 = 3; // mld6.h:126
pub const MLD_V1_MAX_RI: u32 = 10; // sec, mld6.h:131
pub const MLD_TIMER_SCALE: u32 = 1000; // msec/sec, mld6.h:137

/// Decodes an RFC 3810 §5.1.3 MLDv2 Maximum Response Code into milliseconds.
#[inline]
pub const fn mldv2_decode_max_resp_code(code: u16) -> u32 {
    if code < 32_768 {
        code as u32
    } else {
        let exp = ((code >> 12) & 0x07) as u32;
        let mant = (code & 0x0fff) as u32;
        (mant | 0x1000) << (exp + 3)
    }
}

/// Decodes an RFC 3810 §5.1.9 QQIC (Querier's Query Interval Code) in seconds.
#[inline]
pub const fn mldv2_decode_qqic(qqic: u8) -> u32 {
    if qqic < 128 {
        qqic as u32
    } else {
        let exp = ((qqic >> 4) & 0x07) as u32;
        let mant = (qqic & 0x0f) as u32;
        (mant | 0x10) << (exp + 3)
    }
}

/// 24-byte MLDv1 header wire codec (big-endian network byte order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MldV1HeaderWire {
    pub mld_type: u8,
    pub mld_code: u8,
    pub mld_cksum: u16,
    pub mld_maxdelay: u16,
    pub mld_reserved: u16,
    pub mld_addr: [u8; 16],
}

impl MldV1HeaderWire {
    pub fn encode(&self) -> [u8; MLD_MINLEN] {
        let mut out = [0u8; MLD_MINLEN];
        out[0] = self.mld_type;
        out[1] = self.mld_code;
        out[2..4].copy_from_slice(&self.mld_cksum.to_be_bytes());
        out[4..6].copy_from_slice(&self.mld_maxdelay.to_be_bytes());
        out[6..8].copy_from_slice(&self.mld_reserved.to_be_bytes());
        out[8..24].copy_from_slice(&self.mld_addr);
        out
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < MLD_MINLEN {
            return None;
        }
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&buf[8..24]);
        Some(Self {
            mld_type: buf[0],
            mld_code: buf[1],
            mld_cksum: u16::from_be_bytes([buf[2], buf[3]]),
            mld_maxdelay: u16::from_be_bytes([buf[4], buf[5]]),
            mld_reserved: u16::from_be_bytes([buf[6], buf[7]]),
            mld_addr: addr,
        })
    }
}

/// 28-byte MLDv2 Query header wire codec (big-endian network byte order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MldV2QueryHeaderWire {
    pub mld_type: u8,
    pub mld_code: u8,
    pub mld_cksum: u16,
    pub mld_maxdelay: u16,
    pub mld_reserved: u16,
    pub mld_addr: [u8; 16],
    pub mld_misc: u8,
    pub mld_qqi: u8,
    pub mld_numsrc: u16,
}

impl MldV2QueryHeaderWire {
    pub fn encode(&self) -> [u8; MLD_V2_QUERY_MINLEN] {
        let mut out = [0u8; MLD_V2_QUERY_MINLEN];
        out[0] = self.mld_type;
        out[1] = self.mld_code;
        out[2..4].copy_from_slice(&self.mld_cksum.to_be_bytes());
        out[4..6].copy_from_slice(&self.mld_maxdelay.to_be_bytes());
        out[6..8].copy_from_slice(&self.mld_reserved.to_be_bytes());
        out[8..24].copy_from_slice(&self.mld_addr);
        out[24] = self.mld_misc;
        out[25] = self.mld_qqi;
        out[26..28].copy_from_slice(&self.mld_numsrc.to_be_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < MLD_V2_QUERY_MINLEN {
            return None;
        }
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&buf[8..24]);
        Some(Self {
            mld_type: buf[0],
            mld_code: buf[1],
            mld_cksum: u16::from_be_bytes([buf[2], buf[3]]),
            mld_maxdelay: u16::from_be_bytes([buf[4], buf[5]]),
            mld_reserved: u16::from_be_bytes([buf[6], buf[7]]),
            mld_addr: addr,
            mld_misc: buf[24],
            mld_qqi: buf[25],
            mld_numsrc: u16::from_be_bytes([buf[26], buf[27]]),
        })
    }

    #[inline]
    pub const fn suppress_router_processing(&self) -> bool {
        ((self.mld_misc >> 3) & 0x01) != 0
    }

    #[inline]
    pub const fn robustness_var(&self) -> u8 {
        self.mld_misc & 0x07
    }

    #[inline]
    pub const fn max_resp_delay_ms(&self) -> u32 {
        mldv2_decode_max_resp_code(self.mld_maxdelay)
    }
}

// 4. bsd/netinet/igmp.h & ip_var.h — IGMPv1/v2/v3, RFC 3376 & RFC 1071 codec
pub const IP_FORWARDING: u32 = 0x1; // ip_var.h:286
pub const IP_RAWOUTPUT: u32 = 0x2; // ip_var.h:287
pub const IP_NOIPSEC: u32 = 0x4; // ip_var.h:288
pub const IP_DEFAULT_MULTICAST_TTL: u8 = 1; // in.h:497
pub const IP_DEFAULT_MULTICAST_LOOP: u8 = 1; // in.h:498
pub const IP_MAX_MEMBERSHIPS: usize = 4095; // in.h:506

pub const IGMP_MINLEN: usize = 8; // igmp.h:84
pub const IGMP_V3_QUERY_MINLEN: usize = 12; // igmp.h:110
pub const IGMP_V3_QUERY_MAX_SRCS: usize = 366; // igmp.h:111
pub const IGMP_GRPREC_HDRLEN: usize = 8; // igmp.h:125
pub const IGMP_V3_REPORT_MINLEN: usize = 8; // igmp.h:138
pub const IGMP_V3_REPORT_MAXRECS: u16 = 65535; // igmp.h:139

pub const IGMP_HOST_MEMBERSHIP_QUERY: u8 = 0x11; // igmp.h:144
pub const IGMP_V1_HOST_MEMBERSHIP_REPORT: u8 = 0x12; // igmp.h:145
pub const IGMP_DVMRP: u8 = 0x13; // igmp.h:146
pub const IGMP_PIM: u8 = 0x14; // igmp.h:147
pub const IGMP_V2_HOST_MEMBERSHIP_REPORT: u8 = 0x16; // igmp.h:148
pub const IGMP_HOST_LEAVE_MESSAGE: u8 = 0x17; // igmp.h:149
pub const IGMP_MTRACE_REPLY: u8 = 0x1e; // igmp.h:150
pub const IGMP_MTRACE_QUERY: u8 = 0x1f; // igmp.h:151
pub const IGMP_V3_HOST_MEMBERSHIP_REPORT: u8 = 0x22; // igmp.h:152

pub const IGMP_DO_NOTHING: u8 = 0; // igmp.h:157
pub const IGMP_MODE_IS_INCLUDE: u8 = 1; // igmp.h:158
pub const IGMP_MODE_IS_EXCLUDE: u8 = 2; // igmp.h:159
pub const IGMP_CHANGE_TO_INCLUDE_MODE: u8 = 3; // igmp.h:160
pub const IGMP_CHANGE_TO_EXCLUDE_MODE: u8 = 4; // igmp.h:161
pub const IGMP_ALLOW_NEW_SOURCES: u8 = 5; // igmp.h:162
pub const IGMP_BLOCK_OLD_SOURCES: u8 = 6; // igmp.h:163

pub const IGMP_V3_GENERAL_QUERY: u8 = 1; // igmp.h:168
pub const IGMP_V3_GROUP_QUERY: u8 = 2; // igmp.h:169
pub const IGMP_V3_GROUP_SOURCE_QUERY: u8 = 3; // igmp.h:170
pub const IGMP_V1V2_MAX_RI: u32 = 10; // sec, igmp.h:175
pub const IGMP_MAX_HOST_REPORT_DELAY: u32 = IGMP_V1V2_MAX_RI; // igmp.h:176
pub const IGMP_TIMER_SCALE: u32 = 10; // igmp.h:182

/// Decodes an RFC 3376 §4.1.1 IGMPv3 Maximum Response Code (in 1/10 second units).
#[inline]
pub const fn igmpv3_decode_max_resp_code(code: u8) -> u32 {
    if code < 128 {
        code as u32
    } else {
        let exp = ((code >> 4) & 0x07) as u32;
        let mant = (code & 0x0f) as u32;
        (mant | 0x10) << (exp + 3)
    }
}

/// Computes the RFC 1071 ones'-complement Internet checksum over `data`.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// 8-byte IGMPv1/v2 header wire codec with RFC 1071 checksum computation & verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IgmpHeaderWire {
    pub igmp_type: u8,
    pub igmp_code: u8,
    pub igmp_cksum: u16,
    pub igmp_group: [u8; 4],
}

impl IgmpHeaderWire {
    pub fn encode(&self) -> [u8; IGMP_MINLEN] {
        let mut out = [0u8; IGMP_MINLEN];
        out[0] = self.igmp_type;
        out[1] = self.igmp_code;
        out[2..4].copy_from_slice(&self.igmp_cksum.to_be_bytes());
        out[4..8].copy_from_slice(&self.igmp_group);
        out
    }

    pub fn encode_with_checksum(&self) -> [u8; IGMP_MINLEN] {
        let mut out = self.encode();
        out[2] = 0;
        out[3] = 0;
        let cksum = internet_checksum(&out);
        out[2..4].copy_from_slice(&cksum.to_be_bytes());
        out
    }

    pub fn verify_checksum(buf: &[u8]) -> bool {
        buf.len() >= IGMP_MINLEN && internet_checksum(buf) == 0
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < IGMP_MINLEN {
            return None;
        }
        Some(Self {
            igmp_type: buf[0],
            igmp_code: buf[1],
            igmp_cksum: u16::from_be_bytes([buf[2], buf[3]]),
            igmp_group: [buf[4], buf[5], buf[6], buf[7]],
        })
    }

    pub fn decode_verified(buf: &[u8]) -> Option<Self> {
        if !Self::verify_checksum(buf) {
            return None;
        }
        Self::decode(buf)
    }
}
