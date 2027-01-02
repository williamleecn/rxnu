#![forbid(unsafe_code)]

//! Phase 167 (Wave 27 Track 7) — Darwin 25 (`xnu-12377.121.6`) Skywalk
//! Nexus/Channel/Channel-Event/Packet & `/dev/pf` (`bsd/net/pfvar.h`) Constants.
//!
//! No `pub const` names duplicate `skywalk_consts.rs` or `skywalk_consts_p64.rs`.

// ---------------------------------------------------------------------------
// bsd/skywalk/nexus/os_nexus.h
// ---------------------------------------------------------------------------

/// Darwin 25 `nexus_type_t` values (`os_nexus.h:78-87`).
/// Note: legacy M72 `skywalk_consts.rs` defines `NEXUS_TYPE_USER_PIPE = 0`,
/// `NEXUS_TYPE_FLOW_SWITCH = 1`, `NEXUS_TYPE_NET_IF = 2`. The `DARWIN25_*`
/// aliases preserve the exact XNU 12377.121.6 enum discriminants without
/// colliding with existing M72 exports.
pub const DARWIN25_NEXUS_TYPE_USER_PIPE: u32 = 0;
pub const DARWIN25_NEXUS_TYPE_KERNEL_PIPE: u32 = 1;
pub const DARWIN25_NEXUS_TYPE_NET_IF: u32 = 2;
pub const DARWIN25_NEXUS_TYPE_FLOW_SWITCH: u32 = 3;
pub const NEXUS_TYPE_KERNEL_PIPE: u32 = 1;
pub const NEXUS_TYPE_MAX: u32 = 4;
pub const NEXUS_TYPE_UNDEFINED: i32 = -1;

/// Nexus instance port constants (`os_nexus.h:102-125`).
pub const NEXUS_PORT_USER_PIPE_CLIENT: u16 = 0;
pub const NEXUS_PORT_USER_PIPE_SERVER: u16 = 1;
pub const NEXUS_PORT_KERNEL_PIPE_CLIENT: u16 = 0;
pub const NEXUS_PORT_NET_IF_DEV: u16 = 0;
pub const NEXUS_PORT_NET_IF_HOST: u16 = 1;
pub const NEXUS_PORT_NET_IF_CLIENT: u16 = 2;
pub const NEXUS_PORT_FLOW_SWITCH_CLIENT: u16 = 2;
pub const NEXUS_PORT_ANY: u16 = 0xffff;

/// Nexus attribute types (`nexus_attr_type_t`, `os_nexus.h:139-166`).
pub const NEXUS_ATTR_TX_RINGS: u32 = 0;
pub const NEXUS_ATTR_RX_RINGS: u32 = 1;
pub const NEXUS_ATTR_TX_SLOTS: u32 = 2;
pub const NEXUS_ATTR_RX_SLOTS: u32 = 3;
pub const NEXUS_ATTR_SLOT_BUF_SIZE: u32 = 4;
pub const NEXUS_ATTR_SLOT_META_SIZE: u32 = 5;
pub const NEXUS_ATTR_ANONYMOUS: u32 = 6;
pub const NEXUS_ATTR_MHINTS: u32 = 7;
pub const NEXUS_ATTR_PIPES: u32 = 8;
pub const NEXUS_ATTR_EXTENSIONS: u32 = 9;
pub const NEXUS_ATTR_IFINDEX: u32 = 10;
pub const NEXUS_ATTR_STATS_SIZE: u32 = 11;
pub const NEXUS_ATTR_FLOWADV_MAX: u32 = 12;
pub const NEXUS_ATTR_QMAP: u32 = 13;
pub const NEXUS_ATTR_CHECKSUM_OFFLOAD: u32 = 14;
pub const NEXUS_ATTR_USER_PACKET_POOL: u32 = 15;
pub const NEXUS_ATTR_ADV_SIZE: u32 = 16;
pub const NEXUS_ATTR_USER_CHANNEL: u32 = 17;
pub const NEXUS_ATTR_MAX_FRAGS: u32 = 18;
pub const NEXUS_ATTR_REJECT_ON_CLOSE: u32 = 19;
pub const NEXUS_ATTR_LARGE_BUF_SIZE: u32 = 20;

/// Nexus bind flags and maximum key length (`os_nexus.h:232-239`).
pub const NEXUS_BIND_PID: u32 = 0x1;
pub const NEXUS_BIND_EXEC_UUID: u32 = 0x2;
pub const NEXUS_BIND_KEY: u32 = 0x4;
pub const NEXUS_MAX_KEY_LEN: usize = 1024;

// ---------------------------------------------------------------------------
// bsd/skywalk/channel/os_channel.h
// ---------------------------------------------------------------------------

/// Channel ring directions (`channel_dir_t`, `os_channel.h:61-65`).
pub const CHANNEL_DIR_TX_RX: u32 = 0;
pub const CHANNEL_DIR_TX: u32 = 1;
pub const CHANNEL_DIR_RX: u32 = 2;

/// Wildcard ring ID (`os_channel.h:71`).
pub const CHANNEL_RING_ID_ANY: i32 = -1;

/// Channel attributes (`channel_attr_type_t`, `os_channel.h:127-161`).
pub const CHANNEL_ATTR_TX_RINGS: u32 = 0;
pub const CHANNEL_ATTR_RX_RINGS: u32 = 1;
pub const CHANNEL_ATTR_TX_SLOTS: u32 = 2;
pub const CHANNEL_ATTR_RX_SLOTS: u32 = 3;
pub const CHANNEL_ATTR_SLOT_BUF_SIZE: u32 = 4;
pub const CHANNEL_ATTR_SLOT_META_SIZE: u32 = 5;
pub const CHANNEL_ATTR_EXCLUSIVE: u32 = 6;
pub const CHANNEL_ATTR_NO_AUTO_SYNC: u32 = 7;
pub const CHANNEL_ATTR_UNUSED_1: u32 = 8;
pub const CHANNEL_ATTR_TX_LOWAT_UNIT: u32 = 9;
pub const CHANNEL_ATTR_TX_LOWAT_VALUE: u32 = 10;
pub const CHANNEL_ATTR_RX_LOWAT_UNIT: u32 = 11;
pub const CHANNEL_ATTR_RX_LOWAT_VALUE: u32 = 12;
pub const CHANNEL_ATTR_NEXUS_TYPE: u32 = 13;
pub const CHANNEL_ATTR_NEXUS_EXTENSIONS: u32 = 14;
pub const CHANNEL_ATTR_NEXUS_MHINTS: u32 = 15;
pub const CHANNEL_ATTR_TX_HOST_RINGS: u32 = 16;
pub const CHANNEL_ATTR_RX_HOST_RINGS: u32 = 17;
pub const CHANNEL_ATTR_NEXUS_IFINDEX: u32 = 18;
pub const CHANNEL_ATTR_NEXUS_STATS_SIZE: u32 = 19;
pub const CHANNEL_ATTR_NEXUS_FLOWADV_MAX: u32 = 20;
pub const CHANNEL_ATTR_NEXUS_META_TYPE: u32 = 21;
pub const CHANNEL_ATTR_NEXUS_META_SUBTYPE: u32 = 22;
pub const CHANNEL_ATTR_NEXUS_CHECKSUM_OFFLOAD: u32 = 23;
pub const CHANNEL_ATTR_USER_PACKET_POOL: u32 = 24;
pub const CHANNEL_ATTR_NEXUS_ADV_SIZE: u32 = 25;
pub const CHANNEL_ATTR_NEXUS_DEFUNCT_OK: u32 = 26;
pub const CHANNEL_ATTR_FILTER: u32 = 27;
pub const CHANNEL_ATTR_EVENT_RING: u32 = 28;
pub const CHANNEL_ATTR_MAX_FRAGS: u32 = 29;
pub const CHANNEL_ATTR_NUM_BUFFERS: u32 = 30;
pub const CHANNEL_ATTR_LOW_LATENCY: u32 = 31;
pub const CHANNEL_ATTR_LARGE_BUF_SIZE: u32 = 32;

/// Valid values for `CHANNEL_ATTR_NEXUS_CHECKSUM_OFFLOAD` (`os_channel.h:184`).
pub const CHANNEL_NEXUS_CHECKSUM_PARTIAL: u32 = 0x1;

/// Channel statistics IDs (`channel_stats_id_t`, `os_channel.h:189-195`).
pub const CHANNEL_STATS_ID_IP: u32 = 0;
pub const CHANNEL_STATS_ID_IP6: u32 = 1;
pub const CHANNEL_STATS_ID_TCP: u32 = 2;
pub const CHANNEL_STATS_ID_UDP: u32 = 3;
pub const CHANNEL_STATS_ID_QUIC: u32 = 4;

// ---------------------------------------------------------------------------
// bsd/skywalk/channel/os_channel_event.h
// ---------------------------------------------------------------------------

pub const OS_CHANNEL_EVENT_HAS_PACKET_EXPIRY_STATUS: u32 = 1;
pub const OS_CHANNEL_EVENT_MAX_SUBEVENT_COUNT: usize = 3;
pub const CHANNEL_EVENT_FLAG_MORE_EVENT: u32 = 0x1;

/// Channel event types (`os_channel_event_type_t`, `os_channel_event.h:40-46`).
pub const CHANNEL_EVENT_PACKET_TRANSMIT_STATUS: u32 = 1;
pub const CHANNEL_EVENT_PACKET_TRANSMIT_EXPIRED: u32 = 2;
pub const CHANNEL_EVENT_MIN: u32 = CHANNEL_EVENT_PACKET_TRANSMIT_STATUS;
pub const CHANNEL_EVENT_MAX: u32 = CHANNEL_EVENT_PACKET_TRANSMIT_EXPIRED;

/// Packet transmit status error codes (`os_channel_event.h:57-61`).
pub const CHANNEL_EVENT_SUCCESS: i32 = 0;
pub const CHANNEL_EVENT_PKT_TRANSMIT_STATUS_ERR_FLUSH: i32 = 1;
pub const CHANNEL_EVENT_PKT_TRANSMIT_STATUS_ERR_RETRY_FAILED: i32 = 2;

/// Packet transmit expiry error codes (`os_channel_event.h:75-79`).
pub const CHANNEL_EVENT_PKT_TRANSMIT_EXPIRED_ERR_NOT_EXPIRED: u16 = 0;
pub const CHANNEL_EVENT_PKT_TRANSMIT_EXPIRED_ERR_EXPIRED_DROPPED: u16 = 1;
pub const CHANNEL_EVENT_PKT_TRANSMIT_EXPIRED_ERR_EXPIRED_NOT_DROPPED: u16 = 2;

/// Packet transmit expiry origin codes (`os_channel_event.h:81-91`).
pub const CHANNEL_EVENT_PKT_TRANSMIT_EXPIRED_ORIGIN_NONE: u16 = 0;
pub const CHANNEL_EVENT_PKT_TRANSMIT_EXPIRED_ORIGIN_HW: u16 = 1;
pub const CHANNEL_EVENT_PKT_TRANSMIT_EXPIRED_ORIGIN_DRIVER: u16 = 2;
pub const CHANNEL_EVENT_PKT_TRANSMIT_EXPIRED_ORIGIN_NETIF: u16 = 3;
pub const CHANNEL_EVENT_PKT_TRANSMIT_EXPIRED_ORIGIN_FSW: u16 = 4;
pub const CHANNEL_EVENT_PKT_TRANSMIT_EXPIRED_ORIGIN_AQM: u16 = 5;
pub const CHANNEL_EVENT_PKT_TRANSMIT_EXPIRED_ORIGIN_CHANNEL: u16 = 6;
pub const CHANNEL_EVENT_PKT_TRANSMIT_EXPIRED_ORIGIN_PROTO_1: u16 = 7;
pub const CHANNEL_EVENT_PKT_TRANSMIT_EXPIRED_ORIGIN_PROTO_2: u16 = 8;

// ---------------------------------------------------------------------------
// bsd/skywalk/packet/os_packet.h
// ---------------------------------------------------------------------------

/// Packet service classes (`packet_svc_class_t`, `os_packet.h:86-99`).
pub const PKT_SC_BK_SYS: u32 = 0x0008_0090;
pub const PKT_SC_BK: u32 = 0x0010_0080;
pub const PKT_SC_BE: u32 = 0x0000_0000;
pub const PKT_SC_RD: u32 = 0x0018_0010;
pub const PKT_SC_OAM: u32 = 0x0020_0020;
pub const PKT_SC_AV: u32 = 0x0028_0120;
pub const PKT_SC_RV: u32 = 0x0030_0110;
pub const PKT_SC_VI: u32 = 0x0038_0100;
pub const PKT_SC_SIG: u32 = 0x0038_0130;
pub const PKT_SC_VO: u32 = 0x0040_0180;
pub const PKT_SC_CTL: u32 = 0x0048_0190;

/// Kernel packet service class aliases (`os_packet.h:612-631`).
pub const KPKT_SC_UNSPEC: i32 = -1;
pub const KPKT_SC_BK_SYS: u32 = PKT_SC_BK_SYS;
pub const KPKT_SC_BK: u32 = PKT_SC_BK;
pub const KPKT_SC_BE: u32 = PKT_SC_BE;
pub const KPKT_SC_RD: u32 = PKT_SC_RD;
pub const KPKT_SC_OAM: u32 = PKT_SC_OAM;
pub const KPKT_SC_AV: u32 = PKT_SC_AV;
pub const KPKT_SC_RV: u32 = PKT_SC_RV;
pub const KPKT_SC_VI: u32 = PKT_SC_VI;
pub const KPKT_SC_SIG: u32 = PKT_SC_SIG;
pub const KPKT_SC_VO: u32 = PKT_SC_VO;
pub const KPKT_SC_CTL: u32 = PKT_SC_CTL;
pub const KPKT_SC_MAX_CLASSES: usize = 10;

/// Packet checksum offload & TSO flags (`os_packet.h:186-236`).
pub const PACKET_CSUM_PARTIAL: u32 = 0x0000_0001;
pub const PACKET_CSUM_ZERO_INVERT: u32 = 0x0000_0002;
pub const PACKET_CSUM_IP: u32 = 0x0000_0004;
pub const PACKET_CSUM_TCP: u32 = 0x0000_0008;
pub const PACKET_CSUM_UDP: u32 = 0x0000_0010;
pub const PACKET_CSUM_TCPIPV6: u32 = 0x0000_0020;
pub const PACKET_CSUM_UDPIPV6: u32 = 0x0000_0040;
pub const PACKET_CSUM_IP_CHECKED: u32 = 0x0000_0100;
pub const PACKET_CSUM_IP_VALID: u32 = 0x0000_0200;
pub const PACKET_CSUM_DATA_VALID: u32 = 0x0000_0400;
pub const PACKET_CSUM_PSEUDO_HDR: u32 = 0x0000_0800;
pub const PACKET_CSUM_TSO_IPV4: u32 = 0x0010_0000;
pub const PACKET_CSUM_TSO_IPV6: u32 = 0x0020_0000;
pub const PACKET_CSUM_RX_FULL_FLAGS: u32 =
    PACKET_CSUM_IP_CHECKED | PACKET_CSUM_IP_VALID | PACKET_CSUM_DATA_VALID | PACKET_CSUM_PSEUDO_HDR;
pub const PACKET_CSUM_RX_FLAGS: u32 = PACKET_CSUM_RX_FULL_FLAGS | PACKET_CSUM_PARTIAL;
pub const PACKET_CSUM_TSO_FLAGS: u32 = PACKET_CSUM_TSO_IPV4 | PACKET_CSUM_TSO_IPV6;
pub const PACKET_TX_CSUM_OFFLOAD_FLAGS: u32 = PACKET_CSUM_IP
    | PACKET_CSUM_TCP
    | PACKET_CSUM_UDP
    | PACKET_CSUM_TCPIPV6
    | PACKET_CSUM_UDPIPV6
    | PACKET_CSUM_ZERO_INVERT;
pub const PACKET_CSUM_FLAGS: u32 =
    PACKET_TX_CSUM_OFFLOAD_FLAGS | PACKET_CSUM_RX_FLAGS | PACKET_CSUM_TSO_FLAGS;

// ---------------------------------------------------------------------------
// bsd/net/pfvar.h — /dev/pf Packet Filter
// ---------------------------------------------------------------------------

/// PF packet direction enum (`pfvar.h:173`).
pub const PF_INOUT: u32 = 0;
pub const PF_IN: u32 = 1;
pub const PF_OUT: u32 = 2;

/// PF rule action enum (`pfvar.h:174-176`).
pub const PF_PASS: u32 = 0;
pub const PF_DROP: u32 = 1;
pub const PF_SCRUB: u32 = 2;
pub const PF_NOSCRUB: u32 = 3;
pub const PF_NAT: u32 = 4;
pub const PF_NONAT: u32 = 5;
pub const PF_BINAT: u32 = 6;
pub const PF_NOBINAT: u32 = 7;
pub const PF_RDR: u32 = 8;
pub const PF_NORDR: u32 = 9;
pub const PF_SYNPROXY_DROP: u32 = 10;
pub const PF_DUMMYNET: u32 = 11;
pub const PF_NODUMMYNET: u32 = 12;
pub const PF_NAT64: u32 = 13;
pub const PF_NONAT64: u32 = 14;

/// PF debug levels (`pfvar.h:182`).
pub const PF_DEBUG_NONE: u32 = 0;
pub const PF_DEBUG_URGENT: u32 = 1;
pub const PF_DEBUG_MISC: u32 = 2;
pub const PF_DEBUG_NOISY: u32 = 3;

/// PF rule change operations (`pfvar.h:183-185`).
pub const PF_CHANGE_NONE: u32 = 0;
pub const PF_CHANGE_ADD_HEAD: u32 = 1;
pub const PF_CHANGE_ADD_TAIL: u32 = 2;
pub const PF_CHANGE_ADD_BEFORE: u32 = 3;
pub const PF_CHANGE_ADD_AFTER: u32 = 4;
pub const PF_CHANGE_REMOVE: u32 = 5;
pub const PF_CHANGE_GET_TICKET: u32 = 6;

/// PF get operations (`pfvar.h:186`).
pub const PF_GET_NONE: u32 = 0;
pub const PF_GET_CLR_CNTR: u32 = 1;

/// PF address wrapper types (`pfvar.h:237-239`).
pub const PF_ADDR_ADDRMASK: u32 = 0;
pub const PF_ADDR_NOROUTE: u32 = 1;
pub const PF_ADDR_DYNIFTL: u32 = 2;
pub const PF_ADDR_TABLE: u32 = 3;
pub const PF_ADDR_RTLABEL: u32 = 4;
pub const PF_ADDR_URPFFAILED: u32 = 5;
pub const PF_ADDR_RANGE: u32 = 6;

/// PF rule flags (`pfvar.h:834-857`).
pub const PFRULE_DROP: u32 = 0x0000;
pub const PFRULE_RETURNRST: u32 = 0x0001;
pub const PFRULE_FRAGMENT: u32 = 0x0002;
pub const PFRULE_RETURNICMP: u32 = 0x0004;
pub const PFRULE_RETURN: u32 = 0x0008;
pub const PFRULE_NOSYNC: u32 = 0x0010;
pub const PFRULE_SRCTRACK: u32 = 0x0020;
pub const PFRULE_RULESRCTRACK: u32 = 0x0040;
pub const PFRULE_NODF: u32 = 0x0100;
pub const PFRULE_FRAGCROP: u32 = 0x0200;
pub const PFRULE_FRAGDROP: u32 = 0x0400;
pub const PFRULE_RANDOMID: u32 = 0x0800;
pub const PFRULE_REASSEMBLE_TCP: u32 = 0x1000;
pub const PFRULE_TOS: u32 = 0x2000;
pub const PFRULE_DSCP: u32 = 0x4000;
pub const PFRULE_SC: u32 = 0x8000;
pub const PFRULE_IFBOUND: u32 = 0x0001_0000;
pub const PFRULE_PFM: u32 = 0x0002_0000;

/// PF match/drop reason counter indices (`pfvar.h:1537-1554`).
pub const PFRES_MATCH: usize = 0;
pub const PFRES_BADOFF: usize = 1;
pub const PFRES_FRAG: usize = 2;
pub const PFRES_SHORT: usize = 3;
pub const PFRES_NORM: usize = 4;
pub const PFRES_MEMORY: usize = 5;
pub const PFRES_TS: usize = 6;
pub const PFRES_CONGEST: usize = 7;
pub const PFRES_IPOPTIONS: usize = 8;
pub const PFRES_PROTCKSUM: usize = 9;
pub const PFRES_BADSTATE: usize = 10;
pub const PFRES_STATEINS: usize = 11;
pub const PFRES_MAXSTATES: usize = 12;
pub const PFRES_SRCLIMIT: usize = 13;
pub const PFRES_SYNPROXY: usize = 14;
pub const PFRES_DUMMYNET: usize = 15;
pub const PFRES_INVPORT: usize = 16;
pub const PFRES_MAX: usize = 17;

/// PF limit indices (`pfvar.h:230-233`).
pub const PF_LIMIT_STATES: usize = 0;
pub const PF_LIMIT_APP_STATES: usize = 1;
pub const PF_LIMIT_SRC_NODES: usize = 2;
pub const PF_LIMIT_FRAGS: usize = 3;
pub const PF_LIMIT_TABLES: usize = 4;
pub const PF_LIMIT_TABLE_ENTRIES: usize = 5;
pub const PF_LIMIT_MAX: usize = 6;

/// PF timeout indices (`pfvar.h:192-201`).
pub const PFTM_TCP_FIRST_PACKET: usize = 0;
pub const PFTM_TCP_OPENING: usize = 1;
pub const PFTM_TCP_ESTABLISHED: usize = 2;
pub const PFTM_TCP_CLOSING: usize = 3;
pub const PFTM_TCP_FIN_WAIT: usize = 4;
pub const PFTM_TCP_CLOSED: usize = 5;
pub const PFTM_UDP_FIRST_PACKET: usize = 6;
pub const PFTM_UDP_SINGLE: usize = 7;
pub const PFTM_UDP_MULTIPLE: usize = 8;
pub const PFTM_ICMP_FIRST_PACKET: usize = 9;
pub const PFTM_ICMP_ERROR_REPLY: usize = 10;
pub const PFTM_GREV1_FIRST_PACKET: usize = 11;
pub const PFTM_GREV1_INITIATING: usize = 12;
pub const PFTM_GREV1_ESTABLISHED: usize = 13;
pub const PFTM_ESP_FIRST_PACKET: usize = 14;
pub const PFTM_ESP_INITIATING: usize = 15;
pub const PFTM_ESP_ESTABLISHED: usize = 16;
pub const PFTM_OTHER_FIRST_PACKET: usize = 17;
pub const PFTM_OTHER_SINGLE: usize = 18;
pub const PFTM_OTHER_MULTIPLE: usize = 19;
pub const PFTM_FRAG: usize = 20;
pub const PFTM_INTERVAL: usize = 21;
pub const PFTM_ADAPTIVE_START: usize = 22;
pub const PFTM_ADAPTIVE_END: usize = 23;
pub const PFTM_SRC_NODE: usize = 24;
pub const PFTM_TS_DIFF: usize = 25;
pub const PFTM_MAX: usize = 26;
pub const PFTM_PURGE: usize = 27;
pub const PFTM_UNLINKED: usize = 28;

/// `/dev/pf` `'D'` (`0x44`) ioctl group and command numbers (`pfvar.h:2148-2174`).
/// Darwin `_IO(g, n) = 0x2000_0000 | ((g as u64) << 8) | n`.
pub const PF_IOC_GROUP: u8 = b'D';
pub const PF_IOC_VOID: u32 = 0x2000_0000;
pub const PF_IOC_OUT: u32 = 0x4000_0000;
pub const PF_IOC_IN: u32 = 0x8000_0000;
pub const PF_IOC_INOUT: u32 = PF_IOC_IN | PF_IOC_OUT;

#[inline]
pub const fn pf_io(nr: u32) -> u32 {
    PF_IOC_VOID | ((PF_IOC_GROUP as u32) << 8) | (nr & 0xff)
}

pub const DIOCSTART: u32 = pf_io(1);
pub const DIOCSTOP: u32 = pf_io(2);
pub const DIOCADDRULE_NR: u32 = 4;
pub const DIOCGETRULES_NR: u32 = 6;
pub const DIOCGETRULE_NR: u32 = 7;
pub const DIOCCLRSTATES_NR: u32 = 18;
pub const DIOCGETSTATE_NR: u32 = 19;
pub const DIOCGETSTATUS_NR: u32 = 21;
pub const DIOCCLRSTATUS: u32 = pf_io(22);
pub const DIOCNATLOOK_NR: u32 = 23;
pub const DIOCSETDEBUG_NR: u32 = 24;
pub const DIOCGETSTATES_NR: u32 = 25;
pub const DIOCCHANGERULE_NR: u32 = 26;
pub const DIOCSETTIMEOUT_NR: u32 = 29;
pub const DIOCGETTIMEOUT_NR: u32 = 30;
pub const DIOCCLRRULECTRS: u32 = pf_io(38);
pub const DIOCGETLIMIT_NR: u32 = 39;
pub const DIOCSETLIMIT_NR: u32 = 40;
pub const DIOCKILLSTATES_NR: u32 = 41;

/// Exact `PFRES_NAMES` table from `bsd/net/pfvar.h:1556-1575`.
pub const PFRES_NAMES: [&str; PFRES_MAX] = [
    "match",
    "bad-offset",
    "fragment",
    "short",
    "normalize",
    "memory",
    "bad-timestamp",
    "congestion",
    "ip-option",
    "proto-cksum",
    "state-mismatch",
    "state-insert",
    "state-limit",
    "src-limit",
    "synproxy",
    "dummynet",
    "invalid-port",
];

#[inline]
pub const fn pfres_reason_name(idx: usize) -> Option<&'static str> {
    if idx < PFRES_MAX {
        Some(PFRES_NAMES[idx])
    } else {
        None
    }
}

#[inline]
pub const fn is_valid_skywalk_nexus_type(ty: u32) -> bool {
    ty < NEXUS_TYPE_MAX
}

#[inline]
pub const fn is_valid_pf_action(action: u32) -> bool {
    action <= PF_NONAT64
}

#[inline]
pub const fn is_valid_pkt_sc(sc: u32) -> bool {
    matches!(
        sc,
        PKT_SC_BK_SYS
            | PKT_SC_BK
            | PKT_SC_BE
            | PKT_SC_RD
            | PKT_SC_OAM
            | PKT_SC_AV
            | PKT_SC_RV
            | PKT_SC_VI
            | PKT_SC_SIG
            | PKT_SC_VO
            | PKT_SC_CTL
    )
}
