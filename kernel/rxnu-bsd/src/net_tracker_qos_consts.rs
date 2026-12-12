//! Stage M83 (`v15.3.0`) — Darwin `#546 tracker_action` (`xnu/bsd/sys/socketvar.h` Network
//! Privacy Domain Tracker Filter TLV Table), `#525 net_qos_guideline` DSCP / Traffic-Class
//! Guideline Engine, & `SO_TIMESTAMP_MONOTONIC` (`0x0800`) Control-Message Protocol Constants.

use alloc::string::String;
use alloc::vec::Vec;

use crate::errno::{BsdResult, Errno};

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

/// Kernel Network Privacy Domain Tracker Filter entry (`#546 tracker_action`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackerDomainRecord {
    pub address_family: u8,
    pub ipv4: Option<[u8; TRACKER_IPV4_BYTES]>,
    pub ipv6: Option<[u8; TRACKER_IPV6_BYTES]>,
    pub app_uuid: Option<[u8; TRACKER_UUID_BYTES]>,
    pub domain: String,
    pub domain_owner: String,
    pub flags: u32,
}

impl TrackerDomainRecord {
    pub fn from_tlvs(buf: &[u8]) -> BsdResult<Self> {
        let tlvs = parse_tracker_tlvs(buf)?;
        if tlvs.is_empty() {
            return Err(Errno::Einval);
        }
        let mut explicit_af: Option<u8> = None;
        let mut ipv4: Option<[u8; TRACKER_IPV4_BYTES]> = None;
        let mut ipv6: Option<[u8; TRACKER_IPV6_BYTES]> = None;
        let mut app_uuid: Option<[u8; TRACKER_UUID_BYTES]> = None;
        let mut domain: Option<String> = None;
        let mut domain_owner: Option<String> = None;
        let mut flags: Option<u32> = None;

        Self::apply_tlvs(
            &tlvs,
            &mut explicit_af,
            &mut ipv4,
            &mut ipv6,
            &mut app_uuid,
            &mut domain,
            &mut domain_owner,
            &mut flags,
        )?;

        if ipv4.is_some() && ipv6.is_some() {
            return Err(Errno::Einval);
        }
        let address_family = if ipv4.is_some() {
            if let Some(af) = explicit_af {
                if af != AF_INET {
                    return Err(Errno::Einval);
                }
            }
            AF_INET
        } else if ipv6.is_some() {
            if let Some(af) = explicit_af {
                if af != AF_INET6 {
                    return Err(Errno::Einval);
                }
            }
            AF_INET6
        } else {
            explicit_af.unwrap_or(0)
        };

        let dom = domain.unwrap_or_default();
        if dom.is_empty() && ipv4.is_none() && ipv6.is_none() {
            return Err(Errno::Einval);
        }

        Ok(Self {
            address_family,
            ipv4,
            ipv6,
            app_uuid,
            domain: dom,
            domain_owner: domain_owner.unwrap_or_default(),
            flags: flags.unwrap_or(TRACKER_FLAG_KNOWN_TRACKER),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_tlvs(
        tlvs: &[(u8, &[u8])],
        explicit_af: &mut Option<u8>,
        ipv4: &mut Option<[u8; TRACKER_IPV4_BYTES]>,
        ipv6: &mut Option<[u8; TRACKER_IPV6_BYTES]>,
        app_uuid: &mut Option<[u8; TRACKER_UUID_BYTES]>,
        domain: &mut Option<String>,
        domain_owner: &mut Option<String>,
        flags: &mut Option<u32>,
    ) -> BsdResult<()> {
        for &(attr, val) in tlvs {
            match attr {
                SO_TRACKER_ATTRIBUTE_ADDRESS_FAMILY => {
                    let af = match val.len() {
                        1 => val[0],
                        2 => {
                            let v = u16::from_le_bytes([val[0], val[1]]);
                            u8::try_from(v).map_err(|_| Errno::Einval)?
                        }
                        4 => {
                            let v = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                            u8::try_from(v).map_err(|_| Errno::Einval)?
                        }
                        _ => return Err(Errno::Einval),
                    };
                    if af != AF_INET && af != AF_INET6 {
                        return Err(Errno::Einval);
                    }
                    *explicit_af = Some(af);
                }
                SO_TRACKER_ATTRIBUTE_ADDRESS => {
                    if val.len() == TRACKER_IPV4_BYTES {
                        let mut ip = [0u8; TRACKER_IPV4_BYTES];
                        ip.copy_from_slice(val);
                        *ipv4 = Some(ip);
                    } else if val.len() == TRACKER_IPV6_BYTES {
                        let mut ip = [0u8; TRACKER_IPV6_BYTES];
                        ip.copy_from_slice(val);
                        *ipv6 = Some(ip);
                    } else {
                        return Err(Errno::Einval);
                    }
                }
                SO_TRACKER_ATTRIBUTE_APP_UUID => {
                    if val.len() != TRACKER_UUID_BYTES {
                        return Err(Errno::Einval);
                    }
                    let mut u = [0u8; TRACKER_UUID_BYTES];
                    u.copy_from_slice(val);
                    *app_uuid = Some(u);
                }
                SO_TRACKER_ATTRIBUTE_DOMAIN => {
                    let s = core::str::from_utf8(val)
                        .map_err(|_| Errno::Einval)?
                        .trim_end_matches('\0');
                    if s.is_empty() || s.len() > TRACKER_MAX_DOMAIN_BYTES {
                        return Err(Errno::Einval);
                    }
                    *domain = Some(String::from(s));
                }
                SO_TRACKER_ATTRIBUTE_DOMAIN_OWNER => {
                    let s = core::str::from_utf8(val)
                        .map_err(|_| Errno::Einval)?
                        .trim_end_matches('\0');
                    if s.len() > TRACKER_MAX_OWNER_BYTES {
                        return Err(Errno::Einval);
                    }
                    *domain_owner = Some(String::from(s));
                }
                SO_TRACKER_ATTRIBUTE_FLAGS => {
                    if val.len() != TRACKER_FLAGS_BYTES {
                        return Err(Errno::Einval);
                    }
                    *flags = Some(u32::from_le_bytes([val[0], val[1], val[2], val[3]]));
                }
                SO_TRACKER_ATTRIBUTE_DUMP_ENTRY => {
                    let nested = parse_tracker_tlvs(val)?;
                    Self::apply_tlvs(
                        &nested,
                        explicit_af,
                        ipv4,
                        ipv6,
                        app_uuid,
                        domain,
                        domain_owner,
                        flags,
                    )?;
                }
                _ => return Err(Errno::Einval),
            }
        }
        Ok(())
    }

    pub fn encode_inner_tlvs(&self) -> Vec<u8> {
        let mut inner = Vec::with_capacity(96);
        if self.address_family != 0 {
            append_tracker_tlv(
                &mut inner,
                SO_TRACKER_ATTRIBUTE_ADDRESS_FAMILY,
                &[self.address_family],
            );
        }
        if let Some(ip4) = &self.ipv4 {
            append_tracker_tlv(&mut inner, SO_TRACKER_ATTRIBUTE_ADDRESS, ip4);
        } else if let Some(ip6) = &self.ipv6 {
            append_tracker_tlv(&mut inner, SO_TRACKER_ATTRIBUTE_ADDRESS, ip6);
        }
        if let Some(uuid) = &self.app_uuid {
            append_tracker_tlv(&mut inner, SO_TRACKER_ATTRIBUTE_APP_UUID, uuid);
        }
        if !self.domain.is_empty() {
            append_tracker_tlv(
                &mut inner,
                SO_TRACKER_ATTRIBUTE_DOMAIN,
                self.domain.as_bytes(),
            );
        }
        if !self.domain_owner.is_empty() {
            append_tracker_tlv(
                &mut inner,
                SO_TRACKER_ATTRIBUTE_DOMAIN_OWNER,
                self.domain_owner.as_bytes(),
            );
        }
        append_tracker_tlv(
            &mut inner,
            SO_TRACKER_ATTRIBUTE_FLAGS,
            &self.flags.to_le_bytes(),
        );
        inner
    }

    pub fn encode_dump_entry(&self, out: &mut Vec<u8>) {
        let inner = self.encode_inner_tlvs();
        append_tracker_tlv(out, SO_TRACKER_ATTRIBUTE_DUMP_ENTRY, &inner);
    }
}

/// Appends an XNU `so_tracker_attribute` TLV (`1B type + 2B LE len + value`) into `out`.
pub fn append_tracker_tlv(out: &mut Vec<u8>, tlv_type: u8, value: &[u8]) {
    let take = value.len().min(u16::MAX as usize);
    let len_bytes = (take as u16).to_le_bytes();
    out.reserve(SO_TRACKER_TLV_HEADER_BYTES + take);
    out.push(tlv_type);
    out.extend_from_slice(&len_bytes);
    out.extend_from_slice(&value[..take]);
}

/// Encodes a single XNU `so_tracker_attribute` TLV (`1B type + 2B LE len + value`).
pub fn encode_tracker_tlv(tlv_type: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SO_TRACKER_TLV_HEADER_BYTES + value.len());
    append_tracker_tlv(&mut out, tlv_type, value);
    out
}

/// Parses a contiguous buffer of XNU `so_tracker_attribute` TLVs (`1B type + 2B LE len + value`).
pub fn parse_tracker_tlvs(buf: &[u8]) -> BsdResult<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        if pos + SO_TRACKER_TLV_HEADER_BYTES > buf.len() {
            return Err(Errno::Einval);
        }
        let tlv_type = buf[pos];
        if tlv_type == 0 {
            return Err(Errno::Einval);
        }
        let len = u16::from_le_bytes([buf[pos + 1], buf[pos + 2]]) as usize;
        let val_start = pos + SO_TRACKER_TLV_HEADER_BYTES;
        let val_end = val_start.checked_add(len).ok_or(Errno::Einval)?;
        if val_end > buf.len() {
            return Err(Errno::Einval);
        }
        out.push((tlv_type, &buf[val_start..val_end]));
        pos = val_end;
    }
    Ok(out)
}

/// Decodes serialized `SO_TRACKER_ATTRIBUTE_DUMP_ENTRY` records produced by `DUMP_ALL` / `DUMP_BY_APP`.
pub fn decode_tracker_dump_entries(buf: &[u8]) -> BsdResult<Vec<TrackerDomainRecord>> {
    if buf.is_empty() {
        return Ok(Vec::new());
    }
    let outer = parse_tracker_tlvs(buf)?;
    let mut records = Vec::with_capacity(outer.len());
    for (t, val) in outer {
        if t != SO_TRACKER_ATTRIBUTE_DUMP_ENTRY {
            return Err(Errno::Einval);
        }
        records.push(TrackerDomainRecord::from_tlvs(val)?);
    }
    Ok(records)
}

/// Extracts the 16-byte target `app_uuid` from an in/out `SO_TRACKER_ACTION_DUMP_BY_APP` buffer
/// (accepts either a `SO_TRACKER_ATTRIBUTE_APP_UUID` TLV prefix with optional zero padding or a
/// raw 16-byte non-zero UUID prefix).
pub fn extract_dump_by_app_uuid(buf: &[u8]) -> BsdResult<[u8; TRACKER_UUID_BYTES]> {
    let mut pos = 0usize;
    while pos + SO_TRACKER_TLV_HEADER_BYTES <= buf.len() {
        let t = buf[pos];
        if t == 0 {
            break;
        }
        let len = u16::from_le_bytes([buf[pos + 1], buf[pos + 2]]) as usize;
        let val_start = pos + SO_TRACKER_TLV_HEADER_BYTES;
        let Some(val_end) = val_start.checked_add(len) else {
            break;
        };
        if val_end > buf.len() || t > SO_TRACKER_ATTRIBUTE_DUMP_ENTRY {
            break;
        }
        if t == SO_TRACKER_ATTRIBUTE_APP_UUID && len == TRACKER_UUID_BYTES {
            let mut uuid = [0u8; TRACKER_UUID_BYTES];
            uuid.copy_from_slice(&buf[val_start..val_end]);
            return Ok(uuid);
        }
        pos = val_end;
    }
    if buf.len() >= TRACKER_UUID_BYTES && buf[..TRACKER_UUID_BYTES] != [0u8; TRACKER_UUID_BYTES] {
        let mut uuid = [0u8; TRACKER_UUID_BYTES];
        uuid.copy_from_slice(&buf[..TRACKER_UUID_BYTES]);
        return Ok(uuid);
    }
    Err(Errno::Einval)
}

/// Case-insensitive XNU tracker domain & subdomain suffix matcher.
pub fn tracker_domain_matches(tracker_domain: &str, query_domain: &str) -> bool {
    let t = tracker_domain.trim_matches('.').trim_end_matches('\0').as_bytes();
    let q = query_domain.trim_matches('.').trim_end_matches('\0').as_bytes();
    if t.is_empty() || q.is_empty() || q.len() < t.len() {
        return false;
    }
    if q.len() == t.len() {
        return q.eq_ignore_ascii_case(t);
    }
    let split = q.len() - t.len();
    q[split - 1] == b'.' && q[split..].eq_ignore_ascii_case(t)
}
