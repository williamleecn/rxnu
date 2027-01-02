#![forbid(unsafe_code)]

//! Stage M83 (`v15.3.0`) — Darwin `#546 tracker_action` (`xnu/bsd/sys/socketvar.h` Network
//! Privacy Domain Tracker Filter TLV Table), `#525 net_qos_guideline` DSCP / Traffic-Class
//! Guideline Engine, & `SO_TIMESTAMP_MONOTONIC` (`0x0800`) Control-Message Protocol Constants.

#[path = "net_tracker_qos_consts_p63.rs"]
mod net_tracker_qos_consts_p63;
pub use self::net_tracker_qos_consts_p63::*;

/// XNU BSD syscall numbers (`xnu/bsd/kern/syscalls.master`).
pub const SYS_NET_QOS_GUIDELINE_NUM: u32 = 525;
pub const SYS_TRACKER_ACTION_NUM: u32 = 546;

/// RXNU `CTL_KERN` sysctl OID for `kern.net_tracker_qos_summary` (`[1, 164]`).
pub const KERN_NET_TRACKER_QOS_SUMMARY_OID: i32 = 164;

/// Official XNU `so_tracker_action` opcodes (`xnu/bsd/sys/socketvar.h`).
pub const SO_TRACKER_ACTION_INVALID: i32 = 0;
pub const SO_TRACKER_ACTION_ADD: i32 = 1;
pub const SO_TRACKER_ACTION_DUMP_BY_APP: i32 = 2;
pub const SO_TRACKER_ACTION_DUMP_ALL: i32 = 3;
pub const SO_TRACKER_ACTION_CLEAR_ALL: i32 = 4;

/// Official XNU `so_tracker_attribute` TLV types (`1B type + 2B LE len + value`).
pub const SO_TRACKER_ATTRIBUTE_ADDRESS_FAMILY: u8 = 1;
pub const SO_TRACKER_ATTRIBUTE_ADDRESS: u8 = 2;
pub const SO_TRACKER_ATTRIBUTE_APP_UUID: u8 = 3;
pub const SO_TRACKER_ATTRIBUTE_DOMAIN: u8 = 4;
pub const SO_TRACKER_ATTRIBUTE_DOMAIN_OWNER: u8 = 5;
pub const SO_TRACKER_ATTRIBUTE_FLAGS: u8 = 6;
pub const SO_TRACKER_ATTRIBUTE_DUMP_ENTRY: u8 = 7;

/// Darwin BSD socket address families used in `SO_TRACKER_ATTRIBUTE_ADDRESS_FAMILY`.
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 30;

/// Official XNU tracker attribute flags (`SO_TRACKER_ATTRIBUTE_FLAGS`, `u32` LE).
pub const TRACKER_FLAG_KNOWN_TRACKER: u32 = 0x1;
pub const TRACKER_FLAG_BLOCKED: u32 = 0x2;

/// Tracker TLV wire sizes & table bounds (`xnu/bsd/sys/socketvar.h`).
pub const SO_TRACKER_TLV_HEADER_BYTES: usize = 3;
pub const TRACKER_IPV4_BYTES: usize = 4;
pub const TRACKER_IPV6_BYTES: usize = 16;
pub const TRACKER_UUID_BYTES: usize = 16;
pub const TRACKER_FLAGS_BYTES: usize = 4;
pub const TRACKER_MAX_DOMAIN_BYTES: usize = 256;
pub const TRACKER_MAX_OWNER_BYTES: usize = 256;
pub const TRACKER_MAX_ENTRIES: usize = 256;
pub const TRACKER_MAX_TLV_BUF_BYTES: usize = 65_536;

/// Darwin socket level, options, & control-message constants (`xnu/bsd/sys/socket.h`).
pub const SOL_SOCKET: i32 = 0xFFFF;
pub const SO_TRAFFIC_CLASS: i32 = 0x1086;
pub const SO_TIMESTAMP_MONOTONIC: i32 = 0x0800;
pub const SCM_TIMESTAMP_MONOTONIC: i32 = 0x04;

/// Darwin LP64 `cmsghdr` wire sizes for `SCM_TIMESTAMP_MONOTONIC` (`12B hdr + 8B u64 + 4B pad`).
pub const DARWIN_CMSGHDR_BYTES: usize = 12;
pub const SCM_TIMESTAMP_MONOTONIC_CMSG_LEN: u32 = 20;
pub const SCM_TIMESTAMP_MONOTONIC_CMSG_SPACE: usize = 24;

/// Darwin `SO_TRAFFIC_CLASS` identifiers (`xnu/bsd/sys/socket.h`).
pub const SO_TC_BE: u32 = 0;
pub const SO_TC_BK_SYS: u32 = 100;
pub const SO_TC_BK: u32 = 200;
pub const SO_TC_RD: u32 = 300;
pub const SO_TC_OAM: u32 = 400;
pub const SO_TC_AV: u32 = 500;
pub const SO_TC_RV: u32 = 600;
pub const SO_TC_VI: u32 = 700;
pub const SO_TC_VO: u32 = 800;
pub const SO_TC_CTL: u32 = 900;

/// RFC 2474 / RFC 4594 Differentiated Services Code Point (`DSCP`, `0..=63`) values.
pub const DSCP_DF: u8 = 0;
pub const DSCP_CS1: u8 = 8;
pub const DSCP_AF11: u8 = 10;
pub const DSCP_CS2: u8 = 16;
pub const DSCP_AF21: u8 = 18;
pub const DSCP_AF31: u8 = 26;
pub const DSCP_CS4: u8 = 32;
pub const DSCP_AF41: u8 = 34;
pub const DSCP_EF: u8 = 46;
pub const DSCP_CS6: u8 = 48;
pub const DSCP_MAX: u8 = 63;

/// Per-traffic-class baseline pacing guidelines (`kbps`) for `#525 net_qos_guideline`.
pub const NET_QOS_PACING_BK_SYS_KBPS: u32 = 1_000;
pub const NET_QOS_PACING_BK_KBPS: u32 = 2_500;
pub const NET_QOS_PACING_OAM_KBPS: u32 = 10_000;
pub const NET_QOS_PACING_BE_KBPS: u32 = 25_000;
pub const NET_QOS_PACING_AV_KBPS: u32 = 40_000;
pub const NET_QOS_PACING_RV_KBPS: u32 = 45_000;
pub const NET_QOS_PACING_RD_KBPS: u32 = 50_000;
pub const NET_QOS_PACING_VI_KBPS: u32 = 60_000;
pub const NET_QOS_PACING_VO_KBPS: u32 = 80_000;
pub const NET_QOS_PACING_CTL_KBPS: u32 = 100_000;
pub const NET_QOS_MIN_PACING_KBPS: u32 = 256;

/// Input flags & wire size for `#525 net_qos_guideline(param_uptr, param_len)`.
pub const NET_QOS_FLAG_LOW_LATENCY: u32 = 0x1;
pub const NET_QOS_FLAG_CELLULAR_EXPENSIVE: u32 = 0x2;
pub const NET_QOS_VALID_FLAGS_MASK: u32 =
    NET_QOS_FLAG_LOW_LATENCY | NET_QOS_FLAG_CELLULAR_EXPENSIVE;
pub const NET_QOS_PARAM_WIRE_BYTES: usize = 24;

/// 24-byte `NetQosParamWire` payload for `#525 net_qos_guideline(param_uptr, param_len)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetQosParamWire {
    pub traffic_class: u32,
    pub flags: u32,
    pub out_dscp: u32,
    pub out_pacing_kbps: u32,
    pub out_monotonic_ts_ns: u64,
}

impl NetQosParamWire {
    pub const fn to_bytes(&self) -> [u8; NET_QOS_PARAM_WIRE_BYTES] {
        let tc = self.traffic_class.to_le_bytes();
        let fl = self.flags.to_le_bytes();
        let ds = self.out_dscp.to_le_bytes();
        let pk = self.out_pacing_kbps.to_le_bytes();
        let ts = self.out_monotonic_ts_ns.to_le_bytes();
        [
            tc[0], tc[1], tc[2], tc[3], fl[0], fl[1], fl[2], fl[3], ds[0], ds[1], ds[2], ds[3],
            pk[0], pk[1], pk[2], pk[3], ts[0], ts[1], ts[2], ts[3], ts[4], ts[5], ts[6], ts[7],
        ]
    }

    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < NET_QOS_PARAM_WIRE_BYTES {
            return None;
        }
        Some(Self {
            traffic_class: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            flags: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            out_dscp: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            out_pacing_kbps: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            out_monotonic_ts_ns: u64::from_le_bytes([
                buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
            ]),
        })
    }
}

/// Pure Darwin `SO_TC_*` -> `(DSCP, baseline_pacing_kbps)` lookup table.
#[inline]
pub const fn lookup_traffic_class_dscp(tc: u32) -> Option<(u8, u32)> {
    match tc {
        SO_TC_BE => Some((DSCP_DF, NET_QOS_PACING_BE_KBPS)),
        SO_TC_BK_SYS => Some((DSCP_CS1, NET_QOS_PACING_BK_SYS_KBPS)),
        SO_TC_BK => Some((DSCP_AF11, NET_QOS_PACING_BK_KBPS)),
        SO_TC_RD => Some((DSCP_AF21, NET_QOS_PACING_RD_KBPS)),
        SO_TC_OAM => Some((DSCP_CS2, NET_QOS_PACING_OAM_KBPS)),
        SO_TC_AV => Some((DSCP_AF31, NET_QOS_PACING_AV_KBPS)),
        SO_TC_RV => Some((DSCP_CS4, NET_QOS_PACING_RV_KBPS)),
        SO_TC_VI => Some((DSCP_AF41, NET_QOS_PACING_VI_KBPS)),
        SO_TC_VO => Some((DSCP_EF, NET_QOS_PACING_VO_KBPS)),
        SO_TC_CTL => Some((DSCP_CS6, NET_QOS_PACING_CTL_KBPS)),
        _ => None,
    }
}

/// Decodes a 24-byte Darwin LP64 `SCM_TIMESTAMP_MONOTONIC` control message back into `ts_ns`.
pub fn decode_scm_timestamp_monotonic_cmsg(buf: &[u8]) -> Option<u64> {
    if buf.len() < (SCM_TIMESTAMP_MONOTONIC_CMSG_LEN as usize) {
        return None;
    }
    let cmsg_len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let cmsg_level = i32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let cmsg_type = i32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    if cmsg_len != SCM_TIMESTAMP_MONOTONIC_CMSG_LEN
        || cmsg_level != SOL_SOCKET
        || cmsg_type != SCM_TIMESTAMP_MONOTONIC
    {
        return None;
    }
    Some(u64::from_le_bytes([
        buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19],
    ]))
}

// ============================================================================
// Darwin 25 `bsd/sys/socket_private.h` (`xnu-12377.121.6`) `SOL_SOCKET` Options
// ============================================================================

/// High-bit private `SOL_SOCKET` option flags (`xnu-12377.121.6/bsd/sys/socket_private.h`).
pub const SO_NOWAKEFROMSLEEP: i32 = 0x10000;
pub const SO_NOAPNFALLBK: i32 = 0x20000;
pub const SO_TIMESTAMP_CONTINUOUS: i32 = 0x40000;

/// `SO_RESTRICTIONS` (`0x1081`) and trapdoor deny flag bits (`SO_RESTRICT_DENY_*`).
pub const SO_RESTRICTIONS: i32 = 0x1081;
pub const SO_RESTRICT_DENY_IN: u32 = 0x1;
pub const SO_RESTRICT_DENY_OUT: u32 = 0x2;
pub const SO_RESTRICT_DENY_CELLULAR: u32 = 0x4;
pub const SO_RESTRICT_DENY_EXPENSIVE: u32 = 0x8;
pub const SO_RESTRICT_DENY_CONSTRAINED: u32 = 0x10;
pub const SO_RESTRICT_VALID_MASK: u32 = SO_RESTRICT_DENY_IN
    | SO_RESTRICT_DENY_OUT
    | SO_RESTRICT_DENY_CELLULAR
    | SO_RESTRICT_DENY_EXPENSIVE
    | SO_RESTRICT_DENY_CONSTRAINED;

/// Private `SOL_SOCKET` options (`0x1085..=0x1137`, `xnu-12377.121.6/bsd/sys/socket_private.h`).
pub const SO_EXECPATH: i32 = 0x1085;
pub const SO_RECV_TRAFFIC_CLASS: i32 = 0x1087;
pub const SO_TRAFFIC_CLASS_DBG: i32 = 0x1088;
pub const SO_OPTION_UNUSED_0: i32 = 0x1089;
pub const SO_PRIVILEGED_TRAFFIC_CLASS: i32 = 0x1090;
pub const SO_DEFUNCTIT: i32 = 0x1091;
pub const SO_DEFUNCTOK: i32 = 0x1100;
pub const SO_ISDEFUNCT: i32 = 0x1101;
pub const SO_OPPORTUNISTIC: i32 = 0x1102;
pub const SO_FLUSH: i32 = 0x1103;
pub const SO_RECV_ANYIF: i32 = 0x1104;
pub const SO_TRAFFIC_MGT_BACKGROUND: i32 = 0x1105;
pub const SO_FLOW_DIVERT_TOKEN: i32 = 0x1106;
pub const SO_DELEGATED: i32 = 0x1107;
pub const SO_DELEGATED_UUID: i32 = 0x1108;
pub const SO_NECP_ATTRIBUTES: i32 = 0x1109;
pub const SO_CFIL_SOCK_ID: i32 = 0x1110;
pub const SO_NECP_CLIENTUUID: i32 = 0x1111;
pub const SO_AWDL_UNRESTRICTED: i32 = 0x1113;
pub const SO_EXTENDED_BK_IDLE: i32 = 0x1114;
pub const SO_MARK_CELLFALLBACK: i32 = 0x1115;
pub const SO_NET_SERVICE_TYPE: i32 = 0x1116;
pub const SO_QOSMARKING_POLICY_OVERRIDE: i32 = 0x1117;
pub const SO_QOS_MARKING_POLICY_OVERRIDE: i32 = SO_QOSMARKING_POLICY_OVERRIDE;
pub const SO_INTCOPROC_ALLOW: i32 = 0x1118;
pub const SO_NECP_LISTENUUID: i32 = 0x1120;
pub const SO_MPKL_SEND_INFO: i32 = 0x1122;
pub const SO_STATISTICS_EVENT: i32 = 0x1123;
pub const SO_WANT_KEV_SOCKET_CLOSED: i32 = 0x1124;
pub const SO_MARK_KNOWN_TRACKER: i32 = 0x1125;
pub const SO_MARK_KNOWN_TRACKER_NON_APP_INITIATED: i32 = 0x1126;
pub const SO_MARK_WAKE_PKT: i32 = 0x1127;
pub const SO_RECV_WAKE_PKT: i32 = 0x1128;
pub const SO_MARK_APPROVED_APP_DOMAIN: i32 = 0x1129;
pub const SO_FALLBACK_MODE: i32 = 0x1130;
pub const SO_MARK_CELLFALLBACK_UUID: i32 = 0x1132;
pub const SO_APPLICATION_ID: i32 = 0x1133;
pub const SO_MARK_DOMAIN_INFO_SILENT: i32 = 0x1135;
pub const SO_MAX_PACING_RATE: i32 = 0x1136;
pub const SO_CONNECTION_IDLE: i32 = 0x1137;

/// Traffic-class bounds and sentinels (`xnu-12377.121.6/bsd/sys/socket_private.h`).
pub const SO_TC_MAX: i32 = 10;
pub const SO_TC_UNSPEC: i32 = -1;
pub const SO_TC_ALL: i32 = -1;

/// Internal bit flags for [`SocketPrivateState`].
pub const SO_PRIV_FLAG_NOWAKEFROMSLEEP: u32 = 1 << 0;
pub const SO_PRIV_FLAG_NOAPNFALLBK: u32 = 1 << 1;
pub const SO_PRIV_FLAG_TIMESTAMP_CONTINUOUS: u32 = 1 << 2;
pub const SO_PRIV_FLAG_RECV_TRAFFIC_CLASS: u32 = 1 << 3;
pub const SO_PRIV_FLAG_PRIVILEGED_TC: u32 = 1 << 4;
pub const SO_PRIV_FLAG_DEFUNCT: u32 = 1 << 5;
/// Inverted from `SO_DEFUNCTOK` so `SocketPrivateState::default()` reports `SO_DEFUNCTOK == 1`.
pub const SO_PRIV_FLAG_NODEFUNCT: u32 = 1 << 6;
pub const SO_PRIV_FLAG_RECV_ANYIF: u32 = 1 << 7;
pub const SO_PRIV_FLAG_TRAFFIC_MGT_BG: u32 = 1 << 8;
pub const SO_PRIV_FLAG_AWDL_UNRESTRICTED: u32 = 1 << 9;
pub const SO_PRIV_FLAG_EXTENDED_BK_IDLE: u32 = 1 << 10;
pub const SO_PRIV_FLAG_MARK_CELLFALLBACK: u32 = 1 << 11;
pub const SO_PRIV_FLAG_INTCOPROC_ALLOW: u32 = 1 << 12;

/// Per-socket state backing Darwin 25 `bsd/sys/socket_private.h` `SOL_SOCKET` options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SocketPrivateState {
    pub flags: u32,
    pub restrictions: u32,
    pub delegated_pid: i32,
    pub delegated_uuid: [u8; 16],
    pub flush_count: u32,
    pub last_flushed_tc: i32,
}

impl SocketPrivateState {
    #[inline]
    pub const fn set_flag(&mut self, bit: u32, enabled: bool) {
        if enabled {
            self.flags |= bit;
        } else {
            self.flags &= !bit;
        }
    }

    #[inline]
    pub const fn has_flag(&self, bit: u32) -> bool {
        (self.flags & bit) != 0
    }
}

/// Validates a `SO_FLUSH` traffic-class argument (`SO_TC_ALL`, `0..SO_TC_MAX`, or `SO_TC_*`).
#[inline]
pub const fn is_valid_flush_tc(tc: i32) -> bool {
    if tc == SO_TC_ALL {
        return true;
    }
    if tc >= 0 && tc < SO_TC_MAX {
        return true;
    }
    tc >= 0 && lookup_traffic_class_dscp(tc as u32).is_some()
}

/// Maps a boolean/flag private `SOL_SOCKET` option name to its [`SocketPrivateState`] bit.
#[inline]
pub const fn private_bool_opt_flag(optname: i32) -> Option<u32> {
    match optname {
        SO_NOWAKEFROMSLEEP => Some(SO_PRIV_FLAG_NOWAKEFROMSLEEP),
        SO_NOAPNFALLBK => Some(SO_PRIV_FLAG_NOAPNFALLBK),
        SO_TIMESTAMP_CONTINUOUS => Some(SO_PRIV_FLAG_TIMESTAMP_CONTINUOUS),
        SO_RECV_TRAFFIC_CLASS => Some(SO_PRIV_FLAG_RECV_TRAFFIC_CLASS),
        SO_PRIVILEGED_TRAFFIC_CLASS => Some(SO_PRIV_FLAG_PRIVILEGED_TC),
        SO_RECV_ANYIF => Some(SO_PRIV_FLAG_RECV_ANYIF),
        SO_TRAFFIC_MGT_BACKGROUND => Some(SO_PRIV_FLAG_TRAFFIC_MGT_BG),
        SO_AWDL_UNRESTRICTED => Some(SO_PRIV_FLAG_AWDL_UNRESTRICTED),
        SO_EXTENDED_BK_IDLE => Some(SO_PRIV_FLAG_EXTENDED_BK_IDLE),
        SO_MARK_CELLFALLBACK => Some(SO_PRIV_FLAG_MARK_CELLFALLBACK),
        SO_INTCOPROC_ALLOW => Some(SO_PRIV_FLAG_INTCOPROC_ALLOW),
        _ => None,
    }
}

/// Returns `true` if `optname` is a Darwin 25 private `SOL_SOCKET` option dispatched through
/// `NetTrackerQosSubsystem`.
#[inline]
pub const fn is_darwin_private_sockopt(optname: i32) -> bool {
    matches!(
        optname,
        SO_NOWAKEFROMSLEEP
            | SO_NOAPNFALLBK
            | SO_TIMESTAMP_CONTINUOUS
            | SO_RESTRICTIONS
            | SO_RECV_TRAFFIC_CLASS
            | SO_PRIVILEGED_TRAFFIC_CLASS
            | SO_DEFUNCTIT
            | SO_DEFUNCTOK
            | SO_ISDEFUNCT
            | SO_FLUSH
            | SO_RECV_ANYIF
            | SO_TRAFFIC_MGT_BACKGROUND
            | SO_DELEGATED
            | SO_DELEGATED_UUID
            | SO_AWDL_UNRESTRICTED
            | SO_EXTENDED_BK_IDLE
            | SO_MARK_CELLFALLBACK
            | SO_INTCOPROC_ALLOW
    )
}

