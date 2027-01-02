#![forbid(unsafe_code)]

//! Authoritative Apple XNU Darwin 25 (`xnu-12377.121.6`) parity module for:
//! - `bsd/netinet/tcp_fsm.h` & `bsd/netinet/tcp.h`: TCP 11-state FSM, `TCPS_*`, `tcp_outflags`, `TH_*`
//! - `bsd/netinet/tcp_seq.h`: modular 32-bit sequence, timestamp (RFC 7323), and CC arithmetic
//! - `bsd/netinet/tcp_timer.h` & `tcp_timer.c`: timer indices, `TCP_MAXRXTSHIFT`, `tcp_backoff`
//! - `bsd/netinet/ip_icmp.h` & `bsd/netinet/icmp_var.h`: ICMPv4 types/codes, `ICMPCTL_*`,
//!   RFC 1071 checksum, and 8-byte `IcmpHdrWire` codec
//! - `bsd/net/if_llreach.h`, `bsd/net/if_gif.h`, `bsd/net/dlil.h`: link-layer reachability,
//!   GIF tunnel MTU/flags, and DLIL registration/output flags.
//!
//! Note: `bsd/net/if_stf.h` is not present in `xnu-12377.121.6/bsd/net/`.
//! Exposed strictly as `rxnu_net::tcp_fsm_icmp_dlil_darwin25` (no crate-root glob re-export).

// 1. bsd/netinet/tcp.h — TCP header control flags
pub const TH_FIN: u8 = 0x01; // tcp.h:107
pub const TH_SYN: u8 = 0x02; // tcp.h:108
pub const TH_RST: u8 = 0x04; // tcp.h:109
pub const TH_PUSH: u8 = 0x08; // tcp.h:110
pub const TH_ACK: u8 = 0x10; // tcp.h:111
pub const TH_URG: u8 = 0x20; // tcp.h:112
pub const TH_ECE: u8 = 0x40; // tcp.h:113
pub const TH_CWR: u8 = 0x80; // tcp.h:114
pub const TH_FLAGS: u8 = TH_FIN | TH_SYN | TH_RST | TH_ACK | TH_URG | TH_ECE | TH_CWR;
pub const TH_FLAGS_ALL: u8 = TH_FLAGS | TH_PUSH;
pub const TH_ACCEPT: u8 = TH_FIN | TH_SYN | TH_RST | TH_ACK;

// 2. bsd/netinet/tcp_fsm.h — 11-state TCP FSM & tcp_outflags
pub const TCP_NSTATES: usize = 11; // tcp_fsm.h:73

pub const TCPS_CLOSED: i32 = 0; // tcp_fsm.h:75
pub const TCPS_LISTEN: i32 = 1; // tcp_fsm.h:76
pub const TCPS_SYN_SENT: i32 = 2; // tcp_fsm.h:77
pub const TCPS_SYN_RECEIVED: i32 = 3; // tcp_fsm.h:78
pub const TCPS_ESTABLISHED: i32 = 4; // tcp_fsm.h:80
pub const TCPS_CLOSE_WAIT: i32 = 5; // tcp_fsm.h:81
pub const TCPS_FIN_WAIT_1: i32 = 6; // tcp_fsm.h:83
pub const TCPS_CLOSING: i32 = 7; // tcp_fsm.h:84
pub const TCPS_LAST_ACK: i32 = 8; // tcp_fsm.h:85
pub const TCPS_FIN_WAIT_2: i32 = 9; // tcp_fsm.h:87
pub const TCPS_TIME_WAIT: i32 = 10; // tcp_fsm.h:88

pub const TCP6_NSTATES: usize = TCP_NSTATES; // tcp_fsm.h:91
pub const TCP6S_CLOSED: i32 = TCPS_CLOSED;
pub const TCP6S_LISTEN: i32 = TCPS_LISTEN;
pub const TCP6S_SYN_SENT: i32 = TCPS_SYN_SENT;
pub const TCP6S_SYN_RECEIVED: i32 = TCPS_SYN_RECEIVED;
pub const TCP6S_ESTABLISHED: i32 = TCPS_ESTABLISHED;
pub const TCP6S_CLOSE_WAIT: i32 = TCPS_CLOSE_WAIT;
pub const TCP6S_FIN_WAIT_1: i32 = TCPS_FIN_WAIT_1;
pub const TCP6S_CLOSING: i32 = TCPS_CLOSING;
pub const TCP6S_LAST_ACK: i32 = TCPS_LAST_ACK;
pub const TCP6S_FIN_WAIT_2: i32 = TCPS_FIN_WAIT_2;
pub const TCP6S_TIME_WAIT: i32 = TCPS_TIME_WAIT;

/// XNU `tcp_outflags[TCP_NSTATES]` (`bsd/netinet/tcp_fsm.h:120-132`).
pub const TCP_OUTFLAGS: [u8; TCP_NSTATES] = [
    TH_RST | TH_ACK, // 0, CLOSED
    0,               // 1, LISTEN
    TH_SYN,          // 2, SYN_SENT
    TH_SYN | TH_ACK, // 3, SYN_RECEIVED
    TH_ACK,          // 4, ESTABLISHED
    TH_ACK,          // 5, CLOSE_WAIT
    TH_FIN | TH_ACK, // 6, FIN_WAIT_1
    TH_FIN | TH_ACK, // 7, CLOSING
    TH_FIN | TH_ACK, // 8, LAST_ACK
    TH_ACK,          // 9, FIN_WAIT_2
    TH_ACK,          // 10, TIME_WAIT
];

/// Returns the base TCP output flags for a Darwin `TCPS_*` state, or `None` if out of range.
#[inline]
pub const fn tcp_outflags_for_state(state: i32) -> Option<u8> {
    if state < 0 || state as usize >= TCP_NSTATES {
        None
    } else {
        Some(TCP_OUTFLAGS[state as usize])
    }
}

/// XNU `TCPS_HAVERCVDSYN(s)` (`tcp_fsm.h:104`).
#[inline]
pub const fn tcps_havercvdsyn(state: i32) -> bool {
    state >= TCPS_SYN_RECEIVED
}

/// XNU `TCPS_HAVEESTABLISHED(s)` (`tcp_fsm.h:105`).
#[inline]
pub const fn tcps_haveestablished(state: i32) -> bool {
    state >= TCPS_ESTABLISHED
}

/// XNU `TCPS_HAVERCVDFIN(s)` (`tcp_fsm.h:106`).
#[inline]
pub const fn tcps_havercvdfin(state: i32) -> bool {
    state >= TCPS_TIME_WAIT
}

/// XNU `TCPS_HAVERCVDFIN2(s)` (`tcp_fsm.h:107-110`).
#[inline]
pub const fn tcps_havercvdfin2(state: i32) -> bool {
    state == TCPS_CLOSE_WAIT
        || state == TCPS_CLOSING
        || state == TCPS_LAST_ACK
        || state == TCPS_TIME_WAIT
}

/// Human-readable name matching XNU `tcpstates[]` (`tcp_fsm.h:142-146`).
#[inline]
pub const fn tcp_state_name(state: i32) -> Option<&'static str> {
    match state {
        TCPS_CLOSED => Some("CLOSED"),
        TCPS_LISTEN => Some("LISTEN"),
        TCPS_SYN_SENT => Some("SYN_SENT"),
        TCPS_SYN_RECEIVED => Some("SYN_RCVD"),
        TCPS_ESTABLISHED => Some("ESTABLISHED"),
        TCPS_CLOSE_WAIT => Some("CLOSE_WAIT"),
        TCPS_FIN_WAIT_1 => Some("FIN_WAIT_1"),
        TCPS_CLOSING => Some("CLOSING"),
        TCPS_LAST_ACK => Some("LAST_ACK"),
        TCPS_FIN_WAIT_2 => Some("FIN_WAIT_2"),
        TCPS_TIME_WAIT => Some("TIME_WAIT"),
        _ => None,
    }
}

// 3. bsd/netinet/tcp_seq.h — Modular 32-bit sequence, timestamp & CC arithmetic
#[inline]
pub const fn tcp_seq_sub(a: u32, b: u32) -> i32 {
    a.wrapping_sub(b) as i32
}

#[inline]
pub const fn tcp_seq_lt(a: u32, b: u32) -> bool {
    tcp_seq_sub(a, b) < 0
}

#[inline]
pub const fn tcp_seq_leq(a: u32, b: u32) -> bool {
    tcp_seq_sub(a, b) <= 0
}

#[inline]
pub const fn tcp_seq_gt(a: u32, b: u32) -> bool {
    tcp_seq_sub(a, b) > 0
}

#[inline]
pub const fn tcp_seq_geq(a: u32, b: u32) -> bool {
    tcp_seq_sub(a, b) >= 0
}

#[inline]
pub const fn tcp_seq_min(a: u32, b: u32) -> u32 {
    if tcp_seq_lt(a, b) {
        a
    } else {
        b
    }
}

#[inline]
pub const fn tcp_seq_max(a: u32, b: u32) -> u32 {
    if tcp_seq_gt(a, b) {
        a
    } else {
        b
    }
}

// RFC 7323 timestamp modulo comparisons (`TSTMP_*`, tcp_seq.h:81-84)
#[inline]
pub const fn tstmp_lt(a: u32, b: u32) -> bool {
    tcp_seq_lt(a, b)
}

#[inline]
pub const fn tstmp_gt(a: u32, b: u32) -> bool {
    tcp_seq_gt(a, b)
}

#[inline]
pub const fn tstmp_leq(a: u32, b: u32) -> bool {
    tcp_seq_leq(a, b)
}

#[inline]
pub const fn tstmp_geq(a: u32, b: u32) -> bool {
    tcp_seq_geq(a, b)
}

/// XNU `CC_INC(c)` (`tcp_seq.h:97`): increments 32-bit connection count, skipping `0`.
#[inline]
pub const fn cc_inc(c: u32) -> u32 {
    let next = c.wrapping_add(1);
    if next == 0 {
        1
    } else {
        next
    }
}

// 4. bsd/netinet/tcp_timer.h & tcp_timer.c — Timer indices & retransmit backoff
pub const TCPT_NTIMERS_EXT: usize = 4; // tcp_timer.h:73

// Public (`!BSD_KERNEL_PRIVATE`) timer indices (tcp_timer.h:155-167)
pub const TCPT_REXMT: usize = 0;
pub const TCPT_PERSIST: usize = 1;
pub const TCPT_KEEP: usize = 2;
pub const TCPT_2MSL: usize = 3;
pub const TCPT_DELACK: usize = 4;
pub const TCPT_MAX_NO_MPTCP: usize = 4;
pub const TCPT_NTIMERS: usize = TCPT_MAX_NO_MPTCP + 1;

// Internal (`BSD_KERNEL_PRIVATE`) timer indices (tcp_timer.h:128-145)
pub const TCPT_PTO: usize = 0;
pub const TCPT_DELAYFR: usize = 1;
pub const TCPT_REORDER: usize = 2;
pub const TCPT_REXMT_KERN: usize = 3;
pub const TCPT_DELACK_KERN: usize = 4;
pub const TCPT_PERSIST_KERN: usize = 5;
pub const TCPT_KEEP_KERN: usize = 6;
pub const TCPT_2MSL_KERN: usize = 7;
pub const TCPT_JACK_RXMT_KERN: usize = 8;
pub const TCPT_CELLICON_KERN: usize = 9;

pub const TCP_TIMERLIST_10MS_MODE: u32 = 0x1; // tcp_timer.h:245
pub const TCP_TIMERLIST_100MS_MODE: u32 = 0x2; // tcp_timer.h:246
pub const TCP_TIMERLIST_500MS_MODE: u32 = 0x4; // tcp_timer.h:247
pub const TCP_FASTMODE_IDLERUN_MAX: u32 = 10; // tcp_timer.h:257

pub const TCPTV_TWTRUNC: u32 = 8; // tcp_timer.h:194
pub const TCP_LINGERTIME: u32 = 120; // sec, tcp_timer.h:196
pub const TCP_MAXRXTSHIFT: usize = 12; // tcp_timer.h:198

/// XNU `tcp_backoff[TCP_MAXRXTSHIFT + 1]` (`bsd/netinet/tcp_timer.c:878-879`).
pub const TCP_BACKOFF: [u32; TCP_MAXRXTSHIFT + 1] =
    [1, 2, 4, 8, 16, 32, 64, 64, 64, 64, 64, 64, 64];

/// XNU `tcp_syn_backoff[TCP_MAXRXTSHIFT + 1]` (`bsd/netinet/tcp_timer.c:875-876`).
pub const TCP_SYN_BACKOFF: [u32; TCP_MAXRXTSHIFT + 1] =
    [1, 1, 1, 1, 1, 2, 4, 8, 16, 32, 64, 64, 64];

/// Sum of `TCP_BACKOFF[]` (`bsd/netinet/tcp_timer.c:881`).
pub const TCP_TOTBACKOFF: u32 = 511;

/// Returns the retransmit backoff multiplier for `shift`, clamped to `TCP_MAXRXTSHIFT`.
#[inline]
pub const fn tcp_rexmt_backoff_multiplier(shift: usize) -> u32 {
    if shift > TCP_MAXRXTSHIFT {
        TCP_BACKOFF[TCP_MAXRXTSHIFT]
    } else {
        TCP_BACKOFF[shift]
    }
}

/// Returns the SYN retransmit backoff multiplier for `shift`, clamped to `TCP_MAXRXTSHIFT`.
#[inline]
pub const fn tcp_syn_backoff_multiplier(shift: usize) -> u32 {
    if shift > TCP_MAXRXTSHIFT {
        TCP_SYN_BACKOFF[TCP_MAXRXTSHIFT]
    } else {
        TCP_SYN_BACKOFF[shift]
    }
}

// 5. bsd/netinet/ip_icmp.h & icmp_var.h — ICMPv4 constants, checksum & wire codec
pub const ICMP_MINLEN: usize = 8; // ip_icmp.h:155
pub const ICMP_TSLEN: usize = 20; // ip_icmp.h:156 (8 + 3 * 4)
pub const ICMP_MASKLEN: usize = 12; // ip_icmp.h:157
pub const ICMP_ADVLENMIN: usize = 36; // ip_icmp.h:158 (8 + 20 + 8)

pub const ICMP_ECHOREPLY: u8 = 0;
pub const ICMP_UNREACH: u8 = 3;
pub const ICMP_UNREACH_NET: u8 = 0;
pub const ICMP_UNREACH_HOST: u8 = 1;
pub const ICMP_UNREACH_PROTOCOL: u8 = 2;
pub const ICMP_UNREACH_PORT: u8 = 3;
pub const ICMP_UNREACH_NEEDFRAG: u8 = 4;
pub const ICMP_UNREACH_SRCFAIL: u8 = 5;
pub const ICMP_UNREACH_NET_UNKNOWN: u8 = 6;
pub const ICMP_UNREACH_HOST_UNKNOWN: u8 = 7;
pub const ICMP_UNREACH_ISOLATED: u8 = 8;
pub const ICMP_UNREACH_NET_PROHIB: u8 = 9;
pub const ICMP_UNREACH_HOST_PROHIB: u8 = 10;
pub const ICMP_UNREACH_TOSNET: u8 = 11;
pub const ICMP_UNREACH_TOSHOST: u8 = 12;
pub const ICMP_UNREACH_FILTER_PROHIB: u8 = 13;
pub const ICMP_UNREACH_HOST_PRECEDENCE: u8 = 14;
pub const ICMP_UNREACH_PRECEDENCE_CUTOFF: u8 = 15;

pub const ICMP_SOURCEQUENCH: u8 = 4;
pub const ICMP_REDIRECT: u8 = 5;
pub const ICMP_REDIRECT_NET: u8 = 0;
pub const ICMP_REDIRECT_HOST: u8 = 1;
pub const ICMP_REDIRECT_TOSNET: u8 = 2;
pub const ICMP_REDIRECT_TOSHOST: u8 = 3;
pub const ICMP_ALTHOSTADDR: u8 = 6;
pub const ICMP_ECHO: u8 = 8;
pub const ICMP_ROUTERADVERT: u8 = 9;
pub const ICMP_ROUTERADVERT_NORMAL: u8 = 0;
pub const ICMP_ROUTERADVERT_NOROUTE_COMMON: u8 = 16;
pub const ICMP_ROUTERSOLICIT: u8 = 10;
pub const ICMP_TIMXCEED: u8 = 11;
pub const ICMP_TIMXCEED_INTRANS: u8 = 0;
pub const ICMP_TIMXCEED_REASS: u8 = 1;
pub const ICMP_PARAMPROB: u8 = 12;
pub const ICMP_PARAMPROB_ERRATPTR: u8 = 0;
pub const ICMP_PARAMPROB_OPTABSENT: u8 = 1;
pub const ICMP_PARAMPROB_LENGTH: u8 = 2;
pub const ICMP_TSTAMP: u8 = 13;
pub const ICMP_TSTAMPREPLY: u8 = 14;
pub const ICMP_IREQ: u8 = 15;
pub const ICMP_IREQREPLY: u8 = 16;
pub const ICMP_MASKREQ: u8 = 17;
pub const ICMP_MASKREPLY: u8 = 18;
pub const ICMP_TRACEROUTE: u8 = 30;
pub const ICMP_MAXTYPE: u8 = 40;

// bsd/netinet/icmp_var.h — sysctl identifiers
pub const ICMPCTL_MASKREPL: i32 = 1;
pub const ICMPCTL_STATS: i32 = 2;
pub const ICMPCTL_ICMPLIM: i32 = 3;
pub const ICMPCTL_TIMESTAMP: i32 = 4;
pub const ICMPCTL_ICMPLIM_INCR: i32 = 5;
pub const ICMPCTL_MAXID: i32 = 6;

/// XNU `ICMP_INFOTYPE(type)` (`ip_icmp.h:228-233`).
#[inline]
pub const fn icmp_is_infotype(icmp_type: u8) -> bool {
    matches!(
        icmp_type,
        ICMP_ECHOREPLY
            | ICMP_ECHO
            | ICMP_ROUTERADVERT
            | ICMP_ROUTERSOLICIT
            | ICMP_TSTAMP
            | ICMP_TSTAMPREPLY
            | ICMP_IREQ
            | ICMP_IREQREPLY
            | ICMP_MASKREQ
            | ICMP_MASKREPLY
    )
}

/// XNU `ICMP_ERRORTYPE(type)` (`ip_icmp.h:235-238`).
#[inline]
pub const fn icmp_is_errortype(icmp_type: u8) -> bool {
    matches!(
        icmp_type,
        ICMP_UNREACH | ICMP_SOURCEQUENCH | ICMP_REDIRECT | ICMP_TIMXCEED | ICMP_PARAMPROB
    )
}

/// RFC 1071 ones'-complement internet checksum over `bytes` (big-endian wire format).
pub fn icmpv4_checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < bytes.len() {
        let word = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as u32;
        sum = sum.wrapping_add(word);
        i += 2;
    }
    if i < bytes.len() {
        sum = sum.wrapping_add((bytes[i] as u32) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Returns `true` if the ICMPv4 message passes RFC 1071 checksum verification.
#[inline]
pub fn icmpv4_checksum_valid(bytes: &[u8]) -> bool {
    bytes.len() >= ICMP_MINLEN && icmpv4_checksum(bytes) == 0
}

/// 8-byte ICMPv4 wire header (`struct icmp` common prefix + `icmp_hun`, `ip_icmp.h:89-123`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IcmpHdrWire {
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub icmp_cksum: u16,
    pub icmp_hun: [u8; 4],
}

impl IcmpHdrWire {
    pub const WIRE_LEN: usize = ICMP_MINLEN;

    #[inline]
    pub const fn new_echo(icmp_type: u8, id: u16, seq: u16) -> Self {
        let id_b = id.to_be_bytes();
        let seq_b = seq.to_be_bytes();
        Self {
            icmp_type,
            icmp_code: 0,
            icmp_cksum: 0,
            icmp_hun: [id_b[0], id_b[1], seq_b[0], seq_b[1]],
        }
    }

    #[inline]
    pub const fn new_unreach_needfrag(next_mtu: u16) -> Self {
        let m = next_mtu.to_be_bytes();
        Self {
            icmp_type: ICMP_UNREACH,
            icmp_code: ICMP_UNREACH_NEEDFRAG,
            icmp_cksum: 0,
            icmp_hun: [0, 0, m[0], m[1]],
        }
    }

    #[inline]
    pub const fn echo_id(&self) -> u16 {
        u16::from_be_bytes([self.icmp_hun[0], self.icmp_hun[1]])
    }

    #[inline]
    pub const fn echo_seq(&self) -> u16 {
        u16::from_be_bytes([self.icmp_hun[2], self.icmp_hun[3]])
    }

    #[inline]
    pub const fn next_mtu(&self) -> u16 {
        u16::from_be_bytes([self.icmp_hun[2], self.icmp_hun[3]])
    }

    #[inline]
    pub const fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let c = self.icmp_cksum.to_be_bytes();
        [
            self.icmp_type,
            self.icmp_code,
            c[0],
            c[1],
            self.icmp_hun[0],
            self.icmp_hun[1],
            self.icmp_hun[2],
            self.icmp_hun[3],
        ]
    }

    /// Encodes the header with RFC 1071 checksum computed over header + optional `payload`.
    pub fn encode_with_checksum(&mut self, payload: &[u8]) -> [u8; Self::WIRE_LEN] {
        let mut hdr = self.encode();
        hdr[2] = 0;
        hdr[3] = 0;
        let mut sum: u32 = 0;
        for pair in hdr.chunks_exact(2) {
            sum = sum.wrapping_add(u16::from_be_bytes([pair[0], pair[1]]) as u32);
        }
        let mut i = 0;
        while i + 1 < payload.len() {
            sum = sum.wrapping_add(u16::from_be_bytes([payload[i], payload[i + 1]]) as u32);
            i += 2;
        }
        if i < payload.len() {
            sum = sum.wrapping_add((payload[i] as u32) << 8);
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let cksum = !(sum as u16);
        self.icmp_cksum = cksum;
        let cb = cksum.to_be_bytes();
        hdr[2] = cb[0];
        hdr[3] = cb[1];
        hdr
    }

    #[inline]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::WIRE_LEN {
            return None;
        }
        Some(Self {
            icmp_type: bytes[0],
            icmp_code: bytes[1],
            icmp_cksum: u16::from_be_bytes([bytes[2], bytes[3]]),
            icmp_hun: [bytes[4], bytes[5], bytes[6], bytes[7]],
        })
    }

    #[inline]
    pub fn decode_and_verify(bytes: &[u8]) -> Option<Self> {
        if !icmpv4_checksum_valid(bytes) {
            return None;
        }
        Self::decode(bytes)
    }
}

// 6. bsd/net/if_llreach.h, if_gif.h & dlil.h
pub const IF_LLREACHINFO_ADDRLEN: usize = 64; // if_llreach.h:42
pub const IF_LLREACHINFO_RESERVED2: usize = 16; // if_llreach.h:43
pub const IF_LLREACH_MAXLEN: usize = 6; // ETHER_ADDR_LEN, if_llreach.h:70

/// Evaluates whether a link-layer reachability entry is still valid at `now_sec`.
#[inline]
pub const fn ifnet_llreach_is_reachable(lastrcvd_sec: u64, reachable_sec: u32, now_sec: u64) -> bool {
    if reachable_sec == 0 || now_sec < lastrcvd_sec {
        return false;
    }
    now_sec.saturating_sub(lastrcvd_sec) < reachable_sec as u64
}

pub const GIF_MTU: u32 = 1280; // if_gif.h:109
pub const GIF_MTU_MIN: u32 = 1280; // if_gif.h:110
pub const GIF_MTU_MAX: u32 = 8192; // if_gif.h:111
pub const IFGIF_DETACHING: i32 = 0x1; // if_gif.h:88

pub const DLIL_DESC_ETYPE2: u32 = 4; // dlil.h:58
pub const DLIL_DESC_SAP: u32 = 5; // dlil.h:59
pub const DLIL_DESC_SNAP: u32 = 6; // dlil.h:60
pub const DLIL_THREADNAME_LEN: usize = 32; // dlil.h:152
pub const DLIL_INPUT_RUNNING: u32 = 0x8000_0000; // dlil.h:211
pub const DLIL_INPUT_WAITING: u32 = 0x4000_0000; // dlil.h:212
pub const DLIL_PROTO_REGISTER: u32 = 0x2000_0000; // dlil.h:213
pub const DLIL_PROTO_WAITING: u32 = 0x1000_0000; // dlil.h:214
pub const DLIL_INPUT_TERMINATE: u32 = 0x0800_0000; // dlil.h:215
pub const DLIL_INPUT_TERMINATE_COMPLETE: u32 = 0x0400_0000; // dlil.h:216
pub const DLIL_INPUT_EMBRYONIC: u32 = 0x0000_0001; // dlil.h:217
pub const DLIL_IFF_TSO: u32 = 0x01; // dlil.h:222
pub const DLIL_IFF_INTERNAL: u32 = 0x02; // dlil.h:223
pub const DLIL_IFF_BRIDGE: u32 = 0x04; // dlil.h:224
pub const DLIL_OUTPUT_FLAGS_NONE: u32 = 0x0; // dlil.h:313
pub const DLIL_OUTPUT_FLAGS_RAW: u32 = 0x1; // dlil.h:314
pub const DLIL_OUTPUT_FLAGS_SKIP_IF_FILTERS: u32 = 0x2; // dlil.h:315
