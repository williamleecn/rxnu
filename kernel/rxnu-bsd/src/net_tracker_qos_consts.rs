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
