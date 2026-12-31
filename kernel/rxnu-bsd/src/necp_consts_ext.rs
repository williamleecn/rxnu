#![forbid(unsafe_code)]

//! Pure Darwin NECP TLV codecs, aggregate result wire serializer, condition predicates,
//! interface index resolvers, and domain suffix matching helpers.

use alloc::string::String;
use alloc::vec::Vec;

use crate::errno::{BsdResult, Errno};

use super::{
    NECP_AGGREGATE_RESULT_BYTES, NECP_IFINDEX_EN0, NECP_IFINDEX_EN1, NECP_IFINDEX_LO0,
    NECP_IPV4_BYTES, NECP_POLICY_CONDITION_ACCOUNT, NECP_POLICY_CONDITION_ALL_INTERFACES,
    NECP_POLICY_CONDITION_APPLICATION, NECP_POLICY_CONDITION_BOUND_INTERFACE,
    NECP_POLICY_CONDITION_DEFAULT, NECP_POLICY_CONDITION_DOMAIN, NECP_POLICY_CONDITION_IP_PROTOCOL,
    NECP_POLICY_CONDITION_LOCAL_ADDR, NECP_POLICY_CONDITION_PID, NECP_POLICY_CONDITION_REMOTE_ADDR,
    NECP_POLICY_CONDITION_TRAFFIC_CLASS, NECP_POLICY_CONDITION_UID, NECP_TLV_HEADER_BYTES,
    NECP_TLV_POLICY_CONDITION, NECP_TLV_POLICY_ORDER, NECP_TLV_POLICY_RESULT, NECP_UUID_BYTES,
};

fn extract_necp_addr_bytes(val: &[u8]) -> BsdResult<Vec<u8>> {
    match val.len() {
        NECP_IPV4_BYTES => Ok(val.to_vec()),
        16 => {
            if val[1] == 2 && (val[0] == 16 || (val[0] == 0 && val[8..16] == [0u8; 8])) {
                Ok(val[4..8].to_vec())
            } else {
                Ok(val.to_vec())
            }
        }
        17 if val[2] == 2 => Ok(val[5..9].to_vec()),
        len if len >= 8 && val[1] == 2 => Ok(val[4..8].to_vec()),
        len if len >= 24 && (val[1] == 30 || val[0] == 28 || val[0] == 30) => Ok(val[8..24].to_vec()),
        29 if val[2] == 30 => Ok(val[9..25].to_vec()),
        _ => Err(Errno::Einval),
    }
}

pub(crate) fn extract_necp_addr_bytes_pub(val: &[u8]) -> BsdResult<Vec<u8>> {
    extract_necp_addr_bytes(val)
}

/// Encodes a genuine macOS 26 XNU `NECP_CLIENT_ACTION_COPY_RESULT` TLV stream matching
/// `xnu/bsd/net/necp_client.c` so `libnetwork.dylib` (`nw_path_evaluator` / `SCNetworkReachability` /
/// `mDNSResponder` / `NSURLSession`) evaluates paths as `nw_path_status_satisfied`.
pub fn encode_necp_client_result_tlvs(
    client_id: &[u8; NECP_UUID_BYTES],
    res: &NecpAggregateResult,
    remote_addr: Option<&[u8]>,
    has_active_flow: bool,
) -> Vec<u8> {
    use super::*;
    let ifidx = if res.routed_ifindex == NECP_IFINDEX_NONE {
        NECP_IFINDEX_EN0
    } else {
        res.routed_ifindex
    };
    let is_drop = res.policy_result == NECP_KERNEL_POLICY_RESULT_DROP;
    let is_local = ifidx == NECP_IFINDEX_LO0;
    let is_direct_lan = remote_addr.is_some_and(|a| a.len() == 4 && a[0] == 10 && a[1] == 0 && a[2] == 3);

    let mut flags = 0u32;
    if !is_drop {
        flags |= NECP_CLIENT_RESULT_FLAG_HAS_IPV4 | NECP_CLIENT_RESULT_FLAG_SATISFIED;
        if is_local {
            flags |= NECP_CLIENT_RESULT_FLAG_IS_LOCAL | NECP_CLIENT_RESULT_FLAG_IS_DIRECT;
        } else {
            flags |= NECP_CLIENT_RESULT_FLAG_IS_GLOBAL_INTERNET;
            if is_direct_lan {
                flags |= NECP_CLIENT_RESULT_FLAG_IS_DIRECT;
            }
        }
        if has_active_flow {
            flags |= NECP_CLIENT_RESULT_FLAG_FLOW_ASSIGNED | NECP_CLIENT_RESULT_FLAG_FLOW_VIABLE;
        }
    }

    let mut out = Vec::with_capacity(144);
    append_necp_tlv(&mut out, NECP_CLIENT_RESULT_FLAGS, &flags.to_le_bytes());
    append_necp_tlv(&mut out, NECP_CLIENT_RESULT_CLIENT_ID, client_id);
    let wire_pol = if res.matched_policy_id == 0 && res.policy_result == NECP_KERNEL_POLICY_RESULT_PASS {
        NECP_KERNEL_POLICY_RESULT_NONE
    } else {
        res.policy_result
    };
    append_necp_tlv(&mut out, NECP_CLIENT_RESULT_POLICY_RESULT, &wire_pol.to_le_bytes());
    if res.policy_result_parameter != 0 {
        append_necp_tlv(
            &mut out,
            NECP_CLIENT_RESULT_POLICY_RESULT_PARAMETER,
            &res.policy_result_parameter.to_le_bytes(),
        );
    }
    if res.filter_control_unit != 0 {
        append_necp_tlv(
            &mut out,
            NECP_CLIENT_RESULT_FILTER_CONTROL_UNIT,
            &res.filter_control_unit.to_le_bytes(),
        );
    }
    if !is_drop {
        append_necp_tlv(&mut out, NECP_CLIENT_RESULT_INTERFACE_INDEX, &ifidx.to_le_bytes());
        let mtu = if is_local { NECP_DEFAULT_MTU_LO0 } else { NECP_DEFAULT_MTU_ETHER };
        append_necp_tlv(&mut out, NECP_CLIENT_RESULT_EFFECTIVE_MTU, &mtu.to_le_bytes());
        append_necp_tlv(&mut out, NECP_CLIENT_RESULT_LINK_QUALITY, &[100u8]);
        if !is_local {
            // Gateway endpoint (28-byte `union necp_client_endpoint`: `sockaddr_in` for 10.0.3.2)
            let mut gw = [0u8; 28];
            gw[0] = 16; // sin_len
            gw[1] = 2;  // AF_INET
            gw[4..8].copy_from_slice(&[10, 0, 3, 2]);
            append_necp_tlv(&mut out, NECP_CLIENT_RESULT_GATEWAY, &gw);
        }
        // `struct necp_client_result_interface { u32 generation; u32 index; }`
        let mut iface = [0u8; 8];
        iface[0..4].copy_from_slice(&1u32.to_le_bytes());
        iface[4..8].copy_from_slice(&ifidx.to_le_bytes());
        append_necp_tlv(&mut out, NECP_CLIENT_RESULT_INTERFACE, &iface);
        append_necp_tlv(&mut out, NECP_CLIENT_RESULT_INTERFACE_TIME_DELTA, &60u32.to_le_bytes());
    }
    out
}

/// Encodes macOS 26 XNU `struct necp_interface_details` (`116` bytes) for `COPY_INTERFACE`.
pub fn encode_necp_interface_details(ifindex: u32) -> Option<[u8; super::NECP_INTERFACE_DETAILS_BYTES]> {
    use super::*;
    let (name, ftype, flags, mtu, mask, bcast, has_sig): (&[u8], u32, u32, u32, [u8; 4], [u8; 4], bool) = match ifindex {
        NECP_IFINDEX_LO0 => (
            b"lo0",
            1, // IFRTYPE_FUNCTIONAL_LOOPBACK
            NECP_INTERFACE_FLAG_HAS_NETMASK | NECP_INTERFACE_FLAG_SUPPORTS_MULTICAST | NECP_INTERFACE_FLAG_IPV4_ROUTABLE,
            NECP_DEFAULT_MTU_LO0,
            [255, 0, 0, 0],
            [0, 0, 0, 0],
            false,
        ),
        NECP_IFINDEX_EN0 => (
            b"en0",
            3, // IFRTYPE_FUNCTIONAL_WIRED
            NECP_INTERFACE_FLAG_TXSTART
                | NECP_INTERFACE_FLAG_HAS_NETMASK
                | NECP_INTERFACE_FLAG_HAS_BROADCAST
                | NECP_INTERFACE_FLAG_SUPPORTS_MULTICAST
                | NECP_INTERFACE_FLAG_HAS_DNS
                | NECP_INTERFACE_FLAG_IPV4_ROUTABLE,
            NECP_DEFAULT_MTU_ETHER,
            [255, 255, 255, 0],
            [10, 0, 3, 255],
            true,
        ),
        NECP_IFINDEX_EN1 => (
            b"en1",
            3,
            NECP_INTERFACE_FLAG_TXSTART
                | NECP_INTERFACE_FLAG_HAS_NETMASK
                | NECP_INTERFACE_FLAG_HAS_BROADCAST
                | NECP_INTERFACE_FLAG_SUPPORTS_MULTICAST
                | NECP_INTERFACE_FLAG_IPV4_ROUTABLE,
            NECP_DEFAULT_MTU_ETHER,
            [255, 255, 255, 0],
            [10, 0, 4, 255],
            true,
        ),
        _ => return None,
    };
    let mut out = [0u8; NECP_INTERFACE_DETAILS_BYTES];
    out[..name.len()].copy_from_slice(name);
    out[24..28].copy_from_slice(&ifindex.to_le_bytes());
    out[28..32].copy_from_slice(&1u32.to_le_bytes()); // generation
    out[32..36].copy_from_slice(&ftype.to_le_bytes());
    out[36..40].copy_from_slice(&0u32.to_le_bytes()); // delegate_index
    out[40..44].copy_from_slice(&flags.to_le_bytes());
    out[44..48].copy_from_slice(&mtu.to_le_bytes());
    if has_sig {
        out[48..68].copy_from_slice(b"RXNU-EN0-IPV4-SIG001");
        out[68] = 20;
    }
    out[92..96].copy_from_slice(&mask);
    out[96..100].copy_from_slice(&bcast);
    Some(out)
}

/// 24-byte `necp_aggregate_result` wire payload returned by `#460 necp_match_policy` and
/// `#502 necp_client_action(NECP_CLIENT_ACTION_COPY_RESULT)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NecpAggregateResult {
    pub policy_result: u32,
    pub policy_result_parameter: u32,
    pub routed_ifindex: u32,
    pub matched_policy_id: u32,
    pub filter_control_unit: u32,
    pub flow_divert_unit: u32,
}

impl NecpAggregateResult {
    pub fn to_bytes(&self) -> [u8; NECP_AGGREGATE_RESULT_BYTES] {
        let mut out = [0u8; NECP_AGGREGATE_RESULT_BYTES];
        out[0..4].copy_from_slice(&self.policy_result.to_le_bytes());
        out[4..8].copy_from_slice(&self.policy_result_parameter.to_le_bytes());
        out[8..12].copy_from_slice(&self.routed_ifindex.to_le_bytes());
        out[12..16].copy_from_slice(&self.matched_policy_id.to_le_bytes());
        out[16..20].copy_from_slice(&self.filter_control_unit.to_le_bytes());
        out[20..24].copy_from_slice(&self.flow_divert_unit.to_le_bytes());
        out
    }

    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < NECP_AGGREGATE_RESULT_BYTES {
            return None;
        }
        Some(Self {
            policy_result: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            policy_result_parameter: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            routed_ifindex: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            matched_policy_id: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            filter_control_unit: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
            flow_divert_unit: u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
        })
    }
}

/// Typed `NECP_POLICY_CONDITION_*` match predicate inside a `NecpKernelPolicy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NecpPolicyCondition {
    Default,
    Application([u8; NECP_UUID_BYTES]),
    Domain(String),
    Account(String),
    Pid(u32),
    Uid(u32),
    AllInterfaces,
    BoundInterface(String),
    TrafficClass(u32),
    IpProtocol(u16),
    LocalAddr(Vec<u8>),
    RemoteAddr(Vec<u8>),
}

impl NecpPolicyCondition {
    pub fn from_tlv(cond_type: u8, val: &[u8]) -> BsdResult<Self> {
        match cond_type {
            NECP_POLICY_CONDITION_DEFAULT => Ok(Self::Default),
            NECP_POLICY_CONDITION_APPLICATION => {
                if val.len() != NECP_UUID_BYTES {
                    return Err(Errno::Einval);
                }
                let mut uuid = [0u8; NECP_UUID_BYTES];
                uuid.copy_from_slice(val);
                Ok(Self::Application(uuid))
            }
            NECP_POLICY_CONDITION_DOMAIN => {
                let s = core::str::from_utf8(val).map_err(|_| Errno::Einval)?.trim_end_matches('\0');
                if s.is_empty() {
                    return Err(Errno::Einval);
                }
                Ok(Self::Domain(String::from(s)))
            }
            NECP_POLICY_CONDITION_ACCOUNT => {
                let s = core::str::from_utf8(val).map_err(|_| Errno::Einval)?.trim_end_matches('\0');
                Ok(Self::Account(String::from(s)))
            }
            NECP_POLICY_CONDITION_PID => {
                if val.len() != 4 {
                    return Err(Errno::Einval);
                }
                Ok(Self::Pid(u32::from_le_bytes([val[0], val[1], val[2], val[3]])))
            }
            NECP_POLICY_CONDITION_UID => {
                if val.len() != 4 {
                    return Err(Errno::Einval);
                }
                Ok(Self::Uid(u32::from_le_bytes([val[0], val[1], val[2], val[3]])))
            }
            NECP_POLICY_CONDITION_ALL_INTERFACES => Ok(Self::AllInterfaces),
            NECP_POLICY_CONDITION_BOUND_INTERFACE => {
                let s = core::str::from_utf8(val).map_err(|_| Errno::Einval)?.trim_end_matches('\0');
                if s.is_empty() {
                    return Err(Errno::Einval);
                }
                Ok(Self::BoundInterface(String::from(s)))
            }
            NECP_POLICY_CONDITION_TRAFFIC_CLASS => {
                if val.len() != 4 {
                    return Err(Errno::Einval);
                }
                Ok(Self::TrafficClass(u32::from_le_bytes([val[0], val[1], val[2], val[3]])))
            }
            NECP_POLICY_CONDITION_IP_PROTOCOL => {
                let proto = match val.len() {
                    1 => val[0] as u16,
                    2 => u16::from_le_bytes([val[0], val[1]]),
                    4 => u32::from_le_bytes([val[0], val[1], val[2], val[3]]) as u16,
                    _ => return Err(Errno::Einval),
                };
                Ok(Self::IpProtocol(proto))
            }
            NECP_POLICY_CONDITION_LOCAL_ADDR => Ok(Self::LocalAddr(extract_necp_addr_bytes(val)?)),
            NECP_POLICY_CONDITION_REMOTE_ADDR => Ok(Self::RemoteAddr(extract_necp_addr_bytes(val)?)),
            2 | 5 | 14..=255 => Ok(Self::Default),
        }
    }

    pub fn encode_tlv(&self, out: &mut Vec<u8>) {
        match self {
            Self::Default => append_necp_tlv(out, NECP_POLICY_CONDITION_DEFAULT, &[]),
            Self::Application(u) => append_necp_tlv(out, NECP_POLICY_CONDITION_APPLICATION, u),
            Self::Domain(d) => append_necp_tlv(out, NECP_POLICY_CONDITION_DOMAIN, d.as_bytes()),
            Self::Account(a) => append_necp_tlv(out, NECP_POLICY_CONDITION_ACCOUNT, a.as_bytes()),
            Self::Pid(p) => append_necp_tlv(out, NECP_POLICY_CONDITION_PID, &p.to_le_bytes()),
            Self::Uid(u) => append_necp_tlv(out, NECP_POLICY_CONDITION_UID, &u.to_le_bytes()),
            Self::AllInterfaces => append_necp_tlv(out, NECP_POLICY_CONDITION_ALL_INTERFACES, &[]),
            Self::BoundInterface(i) => append_necp_tlv(out, NECP_POLICY_CONDITION_BOUND_INTERFACE, i.as_bytes()),
            Self::TrafficClass(tc) => append_necp_tlv(out, NECP_POLICY_CONDITION_TRAFFIC_CLASS, &tc.to_le_bytes()),
            Self::IpProtocol(p) => append_necp_tlv(out, NECP_POLICY_CONDITION_IP_PROTOCOL, &p.to_le_bytes()),
            Self::LocalAddr(a) => append_necp_tlv(out, NECP_POLICY_CONDITION_LOCAL_ADDR, a),
            Self::RemoteAddr(a) => append_necp_tlv(out, NECP_POLICY_CONDITION_REMOTE_ADDR, a),
        }
    }
}

/// Maps an RXNU interface name (`"lo0"`, `"en0"`, `"en1"`) to its kernel `ifindex`.
pub fn ifname_to_ifindex(name: &str) -> Option<u32> {
    let clean = name.trim_end_matches('\0');
    if clean.eq_ignore_ascii_case("lo0") {
        Some(NECP_IFINDEX_LO0)
    } else if clean.eq_ignore_ascii_case("en0") {
        Some(NECP_IFINDEX_EN0)
    } else if clean.eq_ignore_ascii_case("en1") {
        Some(NECP_IFINDEX_EN1)
    } else {
        None
    }
}

/// Maps a kernel `ifindex` (`1..=3`) back to its canonical BSD interface name.
pub const fn ifindex_to_ifname(ifindex: u32) -> &'static str {
    match ifindex {
        NECP_IFINDEX_LO0 => "lo0",
        NECP_IFINDEX_EN0 => "en0",
        NECP_IFINDEX_EN1 => "en1",
        _ => "none",
    }
}

/// Case-insensitive XNU domain suffix matcher (`"en1.rxnu.local"` matches `"rxnu.local"` and `"en1.rxnu.local"`).
pub fn domain_suffix_matches(policy_domain: &str, query_domain: &str) -> bool {
    let p = policy_domain.trim_matches('.').trim_end_matches('\0').as_bytes();
    let q = query_domain.trim_matches('.').trim_end_matches('\0').as_bytes();
    if p.is_empty() {
        return true;
    }
    if q.len() < p.len() {
        return false;
    }
    if q.len() == p.len() {
        return q.eq_ignore_ascii_case(p);
    }
    let split = q.len() - p.len();
    q[split - 1] == b'.' && q[split..].eq_ignore_ascii_case(p)
}

/// Appends a single XNU NECP TLV (`1` byte `tlv_type` + `4` byte LE `length` + `value`) into `out`.
pub fn append_necp_tlv(out: &mut Vec<u8>, tlv_type: u8, value: &[u8]) {
    let len = value.len() as u32;
    out.reserve(NECP_TLV_HEADER_BYTES + value.len());
    out.push(tlv_type);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(value);
}

/// Encodes a single XNU NECP TLV (`1` byte `tlv_type` + `4` byte LE `length` + `value`).
pub fn encode_necp_tlv(tlv_type: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(NECP_TLV_HEADER_BYTES + value.len());
    append_necp_tlv(&mut out, tlv_type, value);
    out
}

/// Parses a contiguous buffer of XNU NECP TLVs (`1` byte `type` + `4` byte LE `length` + `value`).
pub fn parse_necp_tlvs(buf: &[u8]) -> BsdResult<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        if pos + NECP_TLV_HEADER_BYTES > buf.len() {
            return Err(Errno::Einval);
        }
        let tlv_type = buf[pos];
        let len = u32::from_le_bytes([buf[pos + 1], buf[pos + 2], buf[pos + 3], buf[pos + 4]]) as usize;
        let val_start = pos + NECP_TLV_HEADER_BYTES;
        let val_end = val_start.checked_add(len).ok_or(Errno::Einval)?;
        if val_end > buf.len() {
            return Err(Errno::Einval);
        }
        out.push((tlv_type, &buf[val_start..val_end]));
        pos = val_end;
    }
    Ok(out)
}

/// Encodes a complete `NECP_SESSION_ACTION_POLICY_ADD` (`1`) TLV payload.
pub fn encode_necp_policy_spec(
    order: u32,
    result: u32,
    scoped_ifname: Option<&str>,
    result_parameter: u32,
    conditions_tlv: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    append_necp_tlv(&mut out, NECP_TLV_POLICY_ORDER, &order.to_le_bytes());
    let resolved_param = scoped_ifname.and_then(ifname_to_ifindex).unwrap_or(result_parameter);
    let mut res_payload = Vec::with_capacity(16);
    res_payload.extend_from_slice(&result.to_le_bytes());
    res_payload.extend_from_slice(&resolved_param.to_le_bytes());
    if let Some(ifn) = scoped_ifname {
        res_payload.extend_from_slice(ifn.trim_end_matches('\0').as_bytes());
    }
    append_necp_tlv(&mut out, NECP_TLV_POLICY_RESULT, &res_payload);
    if !conditions_tlv.is_empty() {
        append_necp_tlv(&mut out, NECP_TLV_POLICY_CONDITION, conditions_tlv);
    }
    out
}
