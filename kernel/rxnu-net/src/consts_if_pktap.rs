#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) `bsd/netinet/udp.h`, `bsd/net/if_utun.h`,
//! `bsd/net/if_ipsec.h`, `bsd/net/pktap.h`, `bsd/net/if_types.h`, and
//! `bsd/net/dlil.h` protocol & interface constants (`Wave 26 Track 3 / Phase 156`).
//!
//! Note: `IFT_ETHER` (`0x06`) and `IFT_LOOP` (`0x18`) are defined in `consts_route.rs`
//! and re-exported at the crate root; they are imported here to avoid duplicate exports.

use crate::consts_route::{IFT_ETHER, IFT_LOOP};

// ---------------------------------------------------------------------------
// `xnu-12377.121.6/bsd/netinet/udp.h`
// ---------------------------------------------------------------------------

pub const UDP_NOCKSUM: i32 = 0x01;
pub const UDP_KEEPALIVE_OFFLOAD: i32 = 0x02;
pub const UDP_KEEPALIVE_OFFLOAD_DATA_SIZE: usize = 32;
pub const UDP_KEEPALIVE_INTERVAL_MAX_SECONDS: u32 = 65_536;
pub const UDP_KEEPALIVE_OFFLOAD_TYPE_AIRPLAY: u8 = 0x1;
pub const UDP_HEADER_LEN: usize = 8;

/// Decoded RFC 768 / Darwin `struct udphdr` wire header (8 bytes, host byte order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpWireHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub ulen: u16,
    pub checksum: u16,
}

/// Parses an 8-byte big-endian UDP wire header (`struct udphdr`).
/// Returns `None` if fewer than `UDP_HEADER_LEN` (8) bytes are provided or `ulen < 8`.
#[inline]
pub fn parse_udp_wire_header(bytes: &[u8]) -> Option<UdpWireHeader> {
    if bytes.len() < UDP_HEADER_LEN {
        return None;
    }
    let src_port = u16::from_be_bytes([bytes[0], bytes[1]]);
    let dst_port = u16::from_be_bytes([bytes[2], bytes[3]]);
    let ulen = u16::from_be_bytes([bytes[4], bytes[5]]);
    if (ulen as usize) < UDP_HEADER_LEN {
        return None;
    }
    let checksum = u16::from_be_bytes([bytes[6], bytes[7]]);
    Some(UdpWireHeader {
        src_port,
        dst_port,
        ulen,
        checksum,
    })
}

// ---------------------------------------------------------------------------
// `xnu-12377.121.6/bsd/net/if_utun.h`
// ---------------------------------------------------------------------------

pub const UTUN_CONTROL_NAME: &str = "com.apple.net.utun_control";

pub const UTUN_OPT_FLAGS: i32 = 1;
pub const UTUN_OPT_IFNAME: i32 = 2;
pub const UTUN_OPT_EXT_IFDATA_STATS: i32 = 3;
pub const UTUN_OPT_INC_IFDATA_STATS_IN: i32 = 4;
pub const UTUN_OPT_INC_IFDATA_STATS_OUT: i32 = 5;

pub const UTUN_OPT_SET_DELEGATE_INTERFACE: i32 = 15;
pub const UTUN_OPT_MAX_PENDING_PACKETS: i32 = 16;
pub const UTUN_OPT_ENABLE_CHANNEL: i32 = 17;
pub const UTUN_OPT_GET_CHANNEL_UUID: i32 = 18;
pub const UTUN_OPT_ENABLE_FLOWSWITCH: i32 = 19;

// Options 20..=30 must be set before connecting.
pub const UTUN_OPT_ENABLE_NETIF: i32 = 20;
pub const UTUN_OPT_SLOT_SIZE: i32 = 21;
pub const UTUN_OPT_NETIF_RING_SIZE: i32 = 22;
pub const UTUN_OPT_TX_FSW_RING_SIZE: i32 = 23;
pub const UTUN_OPT_RX_FSW_RING_SIZE: i32 = 24;
pub const UTUN_OPT_KPIPE_TX_RING_SIZE: i32 = 25;
pub const UTUN_OPT_KPIPE_RX_RING_SIZE: i32 = 26;
pub const UTUN_OPT_ATTACH_FLOWSWITCH: i32 = 27;
pub const UTUN_OPT_CHANNEL_BIND_UUID: i32 = 28;
pub const UTUN_OPT_CHANNEL_BIND_PID: i32 = 29;
pub const UTUN_OPT_USER_PACKET_POOL: i32 = 30;

pub const UTUN_FLAGS_NO_OUTPUT: u32 = 0x0001;
pub const UTUN_FLAGS_NO_INPUT: u32 = 0x0002;
pub const UTUN_FLAGS_ENABLE_PROC_UUID: u32 = 0x0004;

/// Returns `true` if `opt` is a `UTUN_OPT_*` option that must be set before connecting.
#[inline]
pub const fn utun_opt_requires_pre_connect(opt: i32) -> bool {
    opt >= UTUN_OPT_ENABLE_NETIF && opt <= UTUN_OPT_USER_PACKET_POOL
}

// ---------------------------------------------------------------------------
// `xnu-12377.121.6/bsd/net/if_ipsec.h`
// ---------------------------------------------------------------------------

pub const IPSEC_CONTROL_NAME: &str = "com.apple.net.ipsec_control";

pub const IPSEC_OPT_FLAGS: i32 = 1;
pub const IPSEC_OPT_IFNAME: i32 = 2;
pub const IPSEC_OPT_EXT_IFDATA_STATS: i32 = 3;
pub const IPSEC_OPT_INC_IFDATA_STATS_IN: i32 = 4;
pub const IPSEC_OPT_INC_IFDATA_STATS_OUT: i32 = 5;
pub const IPSEC_OPT_SET_DELEGATE_INTERFACE: i32 = 6;
pub const IPSEC_OPT_OUTPUT_TRAFFIC_CLASS: i32 = 7;
pub const IPSEC_OPT_ENABLE_CHANNEL: i32 = 8; // Must be set before connecting
pub const IPSEC_OPT_GET_CHANNEL_UUID: i32 = 9;
pub const IPSEC_OPT_ENABLE_FLOWSWITCH: i32 = 10;
pub const IPSEC_OPT_INPUT_FRAG_SIZE: i32 = 11;

// Options 12..=21 must be set before connecting.
pub const IPSEC_OPT_ENABLE_NETIF: i32 = 12;
pub const IPSEC_OPT_SLOT_SIZE: i32 = 13;
pub const IPSEC_OPT_NETIF_RING_SIZE: i32 = 14;
pub const IPSEC_OPT_TX_FSW_RING_SIZE: i32 = 15;
pub const IPSEC_OPT_RX_FSW_RING_SIZE: i32 = 16;
pub const IPSEC_OPT_CHANNEL_BIND_PID: i32 = 17;
pub const IPSEC_OPT_KPIPE_TX_RING_SIZE: i32 = 18;
pub const IPSEC_OPT_KPIPE_RX_RING_SIZE: i32 = 19;
pub const IPSEC_OPT_CHANNEL_BIND_UUID: i32 = 20;
pub const IPSEC_OPT_OUTPUT_DSCP_MAPPING: i32 = 21;

pub const IPSEC_DSCP_MAPPING_COPY: u32 = 0;
pub const IPSEC_DSCP_MAPPING_LEGACY: u32 = 1;

/// Returns `true` if `opt` is an `IPSEC_OPT_*` option that must be set before connecting.
#[inline]
pub const fn ipsec_opt_requires_pre_connect(opt: i32) -> bool {
    opt == IPSEC_OPT_ENABLE_CHANNEL
        || (opt >= IPSEC_OPT_ENABLE_NETIF && opt <= IPSEC_OPT_OUTPUT_DSCP_MAPPING)
}

// ---------------------------------------------------------------------------
// `xnu-12377.121.6/bsd/net/pktap.h`
// ---------------------------------------------------------------------------

pub const PKTAP_IFNAME: &str = "pktap";

pub const PKTP_CMD_FILTER_GET: u32 = 1;
pub const PKTP_CMD_FILTER_SET: u32 = 3;
pub const PKTP_CMD_TAP_COUNT: u32 = 4;

pub const PKTAP_FILTER_OP_NONE: u32 = 0;
pub const PKTAP_FILTER_OP_PASS: u32 = 1;
pub const PKTAP_FILTER_OP_SKIP: u32 = 2;

pub const PKTAP_FILTER_PARAM_NONE: u32 = 0;
pub const PKTAP_FILTER_PARAM_IF_TYPE: u32 = 1;
pub const PKTAP_FILTER_PARAM_IF_NAME: u32 = 2;

pub const PKTAP_MAX_FILTERS: usize = 8;

pub const PKTAP_HAS_TRACE_TAG: u32 = 1;
pub const PKTAP_HAS_COMP_GENCNT: u32 = 1;

pub const PTH_TYPE_NONE: u32 = 0;
pub const PTH_TYPE_PACKET: u32 = 1;
pub const PTH_TYPE_DROP: u32 = 2;

pub const PTH_FLAG_DIR_IN: u32 = 0x0000_0001;
pub const PTH_FLAG_DIR_OUT: u32 = 0x0000_0002;
pub const PTH_FLAG_PROC_DELEGATED: u32 = 0x0000_0004;
pub const PTH_FLAG_IF_DELEGATED: u32 = 0x0000_0008;
pub const PTH_FLAG_DELAY_PKTAP: u32 = 0x0000_1000;
pub const PTH_FLAG_TSTAMP: u32 = 0x0000_2000;
pub const PTH_FLAG_NEW_FLOW: u32 = 0x0000_4000;
pub const PTH_FLAG_REXMIT: u32 = 0x0000_8000;
pub const PTH_FLAG_KEEP_ALIVE: u32 = 0x0001_0000;
pub const PTH_FLAG_SOCKET: u32 = 0x0002_0000;
pub const PTH_FLAG_NEXUS_CHAN: u32 = 0x0004_0000;
pub const PTH_FLAG_V2_HDR: u32 = 0x0008_0000;
pub const PTH_FLAG_WAKE_PKT: u32 = 0x0010_0000;
pub const PTH_FLAG_ULPN: u32 = 0x0020_0000;
pub const PTH_FLAG_LPW: u32 = 0x0040_0000;

// ---------------------------------------------------------------------------
// `xnu-12377.121.6/bsd/net/if_types.h` (complete parity; `IFT_ETHER`/`IFT_LOOP` in `consts_route.rs`)
// ---------------------------------------------------------------------------

pub const IFT_OTHER: u8 = 0x01;
pub const IFT_1822: u8 = 0x02;
pub const IFT_HDH1822: u8 = 0x03;
pub const IFT_X25DDN: u8 = 0x04;
pub const IFT_X25: u8 = 0x05;
pub const IFT_ISO88023: u8 = 0x07;
pub const IFT_ISO88024: u8 = 0x08;
pub const IFT_ISO88025: u8 = 0x09;
pub const IFT_ISO88026: u8 = 0x0A;
pub const IFT_STARLAN: u8 = 0x0B;
pub const IFT_P10: u8 = 0x0C;
pub const IFT_P80: u8 = 0x0D;
pub const IFT_HY: u8 = 0x0E;
pub const IFT_FDDI: u8 = 0x0F;
pub const IFT_LAPB: u8 = 0x10;
pub const IFT_SDLC: u8 = 0x11;
pub const IFT_T1: u8 = 0x12;
pub const IFT_CEPT: u8 = 0x13;
pub const IFT_ISDNBASIC: u8 = 0x14;
pub const IFT_ISDNPRIMARY: u8 = 0x15;
pub const IFT_PTPSERIAL: u8 = 0x16;
pub const IFT_PPP: u8 = 0x17;
pub const IFT_EON: u8 = 0x19;
pub const IFT_XETHER: u8 = 0x1A;
pub const IFT_NSIP: u8 = 0x1B;
pub const IFT_SLIP: u8 = 0x1C;
pub const IFT_ULTRA: u8 = 0x1D;
pub const IFT_DS3: u8 = 0x1E;
pub const IFT_SIP: u8 = 0x1F;
pub const IFT_FRELAY: u8 = 0x20;
pub const IFT_RS232: u8 = 0x21;
pub const IFT_PARA: u8 = 0x22;
pub const IFT_ARCNET: u8 = 0x23;
pub const IFT_ARCNETPLUS: u8 = 0x24;
pub const IFT_ATM: u8 = 0x25;
pub const IFT_MIOX25: u8 = 0x26;
pub const IFT_SONET: u8 = 0x27;
pub const IFT_X25PLE: u8 = 0x28;
pub const IFT_ISO88022LLC: u8 = 0x29;
pub const IFT_LOCALTALK: u8 = 0x2A;
pub const IFT_SMDSDXI: u8 = 0x2B;
pub const IFT_FRELAYDCE: u8 = 0x2C;
pub const IFT_V35: u8 = 0x2D;
pub const IFT_HSSI: u8 = 0x2E;
pub const IFT_HIPPI: u8 = 0x2F;
pub const IFT_MODEM: u8 = 0x30;
pub const IFT_AAL5: u8 = 0x31;
pub const IFT_SONETPATH: u8 = 0x32;
pub const IFT_SONETVT: u8 = 0x33;
pub const IFT_SMDSICIP: u8 = 0x34;
pub const IFT_PROPVIRTUAL: u8 = 0x35;
pub const IFT_PROPMUX: u8 = 0x36;
pub const IFT_GIF: u8 = 0x37;
pub const IFT_FAITH: u8 = 0x38;
pub const IFT_STF: u8 = 0x39;
pub const IFT_6LOWPAN: u8 = 0x40;
pub const IFT_L2VLAN: u8 = 0x87;
pub const IFT_IEEE8023ADLAG: u8 = 0x88;
pub const IFT_IEEE1394: u8 = 0x90;
pub const IFT_BRIDGE: u8 = 0xD1;
pub const IFT_ENC: u8 = 0xF4;
pub const IFT_PFLOG: u8 = 0xF5;
pub const IFT_PFSYNC: u8 = 0xF6;
pub const IFT_CARP: u8 = 0xF8;
pub const IFT_PKTAP: u8 = 0xFE;
pub const IFT_CELLULAR: u8 = 0xFF;
pub const IFT_PDP: u8 = IFT_CELLULAR;

/// Returns the canonical Darwin 25 `IFT_*` symbol name for `ift`, or `None` if unassigned.
pub const fn darwin_ift_name(ift: u8) -> Option<&'static str> {
    match ift {
        IFT_OTHER => Some("IFT_OTHER"),
        IFT_1822 => Some("IFT_1822"),
        IFT_HDH1822 => Some("IFT_HDH1822"),
        IFT_X25DDN => Some("IFT_X25DDN"),
        IFT_X25 => Some("IFT_X25"),
        IFT_ETHER => Some("IFT_ETHER"),
        IFT_ISO88023 => Some("IFT_ISO88023"),
        IFT_ISO88024 => Some("IFT_ISO88024"),
        IFT_ISO88025 => Some("IFT_ISO88025"),
        IFT_ISO88026 => Some("IFT_ISO88026"),
        IFT_STARLAN => Some("IFT_STARLAN"),
        IFT_P10 => Some("IFT_P10"),
        IFT_P80 => Some("IFT_P80"),
        IFT_HY => Some("IFT_HY"),
        IFT_FDDI => Some("IFT_FDDI"),
        IFT_LAPB => Some("IFT_LAPB"),
        IFT_SDLC => Some("IFT_SDLC"),
        IFT_T1 => Some("IFT_T1"),
        IFT_CEPT => Some("IFT_CEPT"),
        IFT_ISDNBASIC => Some("IFT_ISDNBASIC"),
        IFT_ISDNPRIMARY => Some("IFT_ISDNPRIMARY"),
        IFT_PTPSERIAL => Some("IFT_PTPSERIAL"),
        IFT_PPP => Some("IFT_PPP"),
        IFT_LOOP => Some("IFT_LOOP"),
        IFT_EON => Some("IFT_EON"),
        IFT_XETHER => Some("IFT_XETHER"),
        IFT_NSIP => Some("IFT_NSIP"),
        IFT_SLIP => Some("IFT_SLIP"),
        IFT_ULTRA => Some("IFT_ULTRA"),
        IFT_DS3 => Some("IFT_DS3"),
        IFT_SIP => Some("IFT_SIP"),
        IFT_FRELAY => Some("IFT_FRELAY"),
        IFT_RS232 => Some("IFT_RS232"),
        IFT_PARA => Some("IFT_PARA"),
        IFT_ARCNET => Some("IFT_ARCNET"),
        IFT_ARCNETPLUS => Some("IFT_ARCNETPLUS"),
        IFT_ATM => Some("IFT_ATM"),
        IFT_MIOX25 => Some("IFT_MIOX25"),
        IFT_SONET => Some("IFT_SONET"),
        IFT_X25PLE => Some("IFT_X25PLE"),
        IFT_ISO88022LLC => Some("IFT_ISO88022LLC"),
        IFT_LOCALTALK => Some("IFT_LOCALTALK"),
        IFT_SMDSDXI => Some("IFT_SMDSDXI"),
        IFT_FRELAYDCE => Some("IFT_FRELAYDCE"),
        IFT_V35 => Some("IFT_V35"),
        IFT_HSSI => Some("IFT_HSSI"),
        IFT_HIPPI => Some("IFT_HIPPI"),
        IFT_MODEM => Some("IFT_MODEM"),
        IFT_AAL5 => Some("IFT_AAL5"),
        IFT_SONETPATH => Some("IFT_SONETPATH"),
        IFT_SONETVT => Some("IFT_SONETVT"),
        IFT_SMDSICIP => Some("IFT_SMDSICIP"),
        IFT_PROPVIRTUAL => Some("IFT_PROPVIRTUAL"),
        IFT_PROPMUX => Some("IFT_PROPMUX"),
        IFT_GIF => Some("IFT_GIF"),
        IFT_FAITH => Some("IFT_FAITH"),
        IFT_STF => Some("IFT_STF"),
        IFT_6LOWPAN => Some("IFT_6LOWPAN"),
        IFT_L2VLAN => Some("IFT_L2VLAN"),
        IFT_IEEE8023ADLAG => Some("IFT_IEEE8023ADLAG"),
        IFT_IEEE1394 => Some("IFT_IEEE1394"),
        IFT_BRIDGE => Some("IFT_BRIDGE"),
        IFT_ENC => Some("IFT_ENC"),
        IFT_PFLOG => Some("IFT_PFLOG"),
        IFT_PFSYNC => Some("IFT_PFSYNC"),
        IFT_CARP => Some("IFT_CARP"),
        IFT_PKTAP => Some("IFT_PKTAP"),
        IFT_CELLULAR => Some("IFT_CELLULAR"),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// `xnu-12377.121.6/bsd/net/dlil.h`
// ---------------------------------------------------------------------------

pub const BPF_TAP_DISABLE: u32 = 0;
pub const BPF_TAP_INPUT: u32 = 1;
pub const BPF_TAP_OUTPUT: u32 = 2;
pub const BPF_TAP_INPUT_OUTPUT: u32 = 3;

pub const DLIL_DESC_ETYPE2: u32 = 4;
pub const DLIL_DESC_SAP: u32 = 5;
pub const DLIL_DESC_SNAP: u32 = 6;

pub const DLIL_THREADNAME_LEN: usize = 32;

pub const DLIL_INPUT_RUNNING: u32 = 0x8000_0000;
pub const DLIL_INPUT_WAITING: u32 = 0x4000_0000;
pub const DLIL_PROTO_REGISTER: u32 = 0x2000_0000;
pub const DLIL_PROTO_WAITING: u32 = 0x1000_0000;
pub const DLIL_INPUT_TERMINATE: u32 = 0x0800_0000;
pub const DLIL_INPUT_TERMINATE_COMPLETE: u32 = 0x0400_0000;
pub const DLIL_INPUT_EMBRYONIC: u32 = 0x0000_0001;

pub const DLIL_IFF_TSO: u32 = 0x01;
pub const DLIL_IFF_INTERNAL: u32 = 0x02;
pub const DLIL_IFF_BRIDGE: u32 = 0x04;

pub const NET_THREAD_HELD_PF: u32 = 0x1;
pub const NET_THREAD_HELD_DOMAIN: u32 = 0x2;
pub const NET_THREAD_CKREQ_LLADDR: u32 = 0x4;
pub const NET_THREAD_CHANNEL_SYNC: u32 = 0x0001_0000;
pub const NET_THREAD_CACHE_UPDATE: u32 = 0x0002_0000;
pub const NET_THREAD_REGION_UPDATE: u32 = 0x0004_0000;
pub const NET_THREAD_RX_NOTIFY: u32 = 0x0008_0000;
pub const NET_THREAD_TX_NOTIFY: u32 = 0x0010_0000;
pub const NET_THREAD_AYSYNC_TX: u32 = 0x0020_0000;
pub const NET_THREAD_SYNC_RX: u32 = 0x0040_0000;

pub const DLIL_OUTPUT_FLAGS_NONE: i32 = 0x0;
pub const DLIL_OUTPUT_FLAGS_RAW: i32 = 0x1;
pub const DLIL_OUTPUT_FLAGS_SKIP_IF_FILTERS: i32 = 0x2;

pub const PROTO_HASH_SLOTS: usize = 4;
