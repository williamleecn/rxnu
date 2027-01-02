#![forbid(unsafe_code)]

//! Stage M71 (`v13.1.0`) — Darwin `necp` (`xnu/bsd/net/necp.h`) Network Extension Control Policy
//! Engine Protocol Constants, Syscall Numbers, TLV Type Codes, Action IDs, Wire Sizes & Pure TLV Codecs.

#[path = "necp_consts_ext.rs"]
mod necp_consts_ext;
pub use self::necp_consts_ext::*;

#[path = "necp_netagent_darwin25.rs"]
mod necp_netagent_darwin25;
pub use self::necp_netagent_darwin25::*;

use alloc::string::String;
use alloc::vec::Vec;

use crate::errno::{BsdResult, Errno};

/// XNU BSD syscall numbers (`xnu/bsd/kern/syscalls.master`).
pub const SYS_NECP_MATCH_POLICY: u32 = 460;
pub const SYS_NECP_OPEN: u32 = 501;
pub const SYS_NECP_CLIENT_ACTION: u32 = 502;
pub const SYS_NECP_SESSION_OPEN: u32 = 522;
pub const SYS_NECP_SESSION_ACTION: u32 = 523;

/// RXNU `CTL_KERN` sysctl OID for `kern.necp_summary` (`[1, 152]`).
pub const KERN_NECP_SUMMARY_OID: i32 = 152;

/// `necp_open` (`#501`) flags (`xnu/bsd/net/necp.h`).
pub const NECP_OPEN_FLAG_OBSERVER: i32 = 0x01;
pub const NECP_OPEN_FLAG_BACKGROUND: i32 = 0x02;
pub const NECP_OPEN_FLAG_PUSH_OBSERVER: i32 = 0x04;
pub const NECP_OPEN_VALID_FLAGS_MASK: i32 =
    NECP_OPEN_FLAG_OBSERVER | NECP_OPEN_FLAG_BACKGROUND | NECP_OPEN_FLAG_PUSH_OBSERVER;

/// `necp_client_action` (`#502`) action opcodes (`xnu/bsd/net/necp.h`).
pub const NECP_CLIENT_ACTION_ADD: u32 = 1;
pub const NECP_CLIENT_ACTION_REMOVE: u32 = 2;
pub const NECP_CLIENT_ACTION_COPY_PARAMETERS: u32 = 3;
pub const NECP_CLIENT_ACTION_COPY_RESULT: u32 = 4;
pub const NECP_CLIENT_ACTION_COPY_LIST: u32 = 5;
pub const NECP_CLIENT_ACTION_REQUEST_NEXUS_INSTANCE: u32 = 6;
pub const NECP_CLIENT_ACTION_AGENT: u32 = 7;
pub const NECP_CLIENT_ACTION_COPY_AGENT: u32 = 8;
pub const NECP_CLIENT_ACTION_COPY_INTERFACE: u32 = 9;
pub const NECP_CLIENT_ACTION_SET_STATISTICS: u32 = 10;
pub const NECP_CLIENT_ACTION_COPY_ROUTE_STATISTICS: u32 = 11;
pub const NECP_CLIENT_ACTION_AGENT_USE: u32 = 12;
pub const NECP_CLIENT_ACTION_MAP_SYSCTLS: u32 = 13;
pub const NECP_CLIENT_ACTION_UPDATE_CACHE: u32 = 14;
pub const NECP_CLIENT_ACTION_COPY_CLIENT_UPDATE: u32 = 15;
pub const NECP_CLIENT_ACTION_COPY_UPDATED_RESULT: u32 = 16;
pub const NECP_CLIENT_ACTION_ADD_FLOW: u32 = 17;
pub const NECP_CLIENT_ACTION_REMOVE_FLOW: u32 = 18;
pub const NECP_CLIENT_ACTION_CLAIM: u32 = 20;
pub const NECP_CLIENT_ACTION_SIGN: u32 = 21;
/// Real XNU `necp.h` action opcodes `19..=26` used by macOS 26 `libnetwork.dylib`.
pub const NECP_CLIENT_ACTION_XNU_CLAIM: u32 = 19;
pub const NECP_CLIENT_ACTION_GET_INTERFACE_ADDRESS: u32 = 21;
pub const NECP_CLIENT_ACTION_ACQUIRE_AGENT_TOKEN: u32 = 22;
pub const NECP_CLIENT_ACTION_VALIDATE: u32 = 23;
pub const NECP_CLIENT_ACTION_GET_SIGNED_CLIENT_ID: u32 = 24;
pub const NECP_CLIENT_ACTION_SET_SIGNED_CLIENT_ID: u32 = 25;
pub const NECP_CLIENT_ACTION_COPY_UPDATED_RESULT_FINAL: u32 = 26;

/// XNU `NECP_CLIENT_RESULT_*` TLV types returned by `NECP_CLIENT_ACTION_COPY_RESULT`.
pub const NECP_CLIENT_RESULT_CLIENT_ID: u8 = 1;
pub const NECP_CLIENT_RESULT_POLICY_RESULT: u8 = 2;
pub const NECP_CLIENT_RESULT_POLICY_RESULT_PARAMETER: u8 = 3;
pub const NECP_CLIENT_RESULT_FILTER_CONTROL_UNIT: u8 = 4;
pub const NECP_CLIENT_RESULT_INTERFACE_INDEX: u8 = 5;
pub const NECP_CLIENT_RESULT_FLAGS: u8 = 7;
pub const NECP_CLIENT_RESULT_INTERFACE: u8 = 8;
pub const NECP_CLIENT_RESULT_EFFECTIVE_MTU: u8 = 10;
pub const NECP_CLIENT_RESULT_INTERFACE_TIME_DELTA: u8 = 17;
pub const NECP_CLIENT_RESULT_GATEWAY: u8 = 212;
pub const NECP_CLIENT_RESULT_LINK_QUALITY: u8 = 218;

/// XNU `NECP_CLIENT_RESULT_FLAG_*` bitmask (`xnu/bsd/net/necp.h`).
pub const NECP_CLIENT_RESULT_FLAG_IS_LOCAL: u32 = 0x0001;
pub const NECP_CLIENT_RESULT_FLAG_IS_DIRECT: u32 = 0x0002;
pub const NECP_CLIENT_RESULT_FLAG_HAS_IPV4: u32 = 0x0004;
pub const NECP_CLIENT_RESULT_FLAG_SATISFIED: u32 = 0x0020;
pub const NECP_CLIENT_RESULT_FLAG_FLOW_ASSIGNED: u32 = 0x0040;
pub const NECP_CLIENT_RESULT_FLAG_FLOW_VIABLE: u32 = 0x0080;
pub const NECP_CLIENT_RESULT_FLAG_IS_GLOBAL_INTERNET: u32 = 0x0010_0000;

/// XNU `struct necp_interface_details` wire length (`116` bytes on macOS 26 x86_64).
pub const NECP_INTERFACE_DETAILS_BYTES: usize = 116;
pub const NECP_INTERFACE_FLAG_TXSTART: u32 = 0x0002;
pub const NECP_INTERFACE_FLAG_HAS_NETMASK: u32 = 0x0080;
pub const NECP_INTERFACE_FLAG_HAS_BROADCAST: u32 = 0x0100;
pub const NECP_INTERFACE_FLAG_SUPPORTS_MULTICAST: u32 = 0x0200;
pub const NECP_INTERFACE_FLAG_HAS_DNS: u32 = 0x0400;
pub const NECP_INTERFACE_FLAG_IPV4_ROUTABLE: u32 = 0x1000;

/// `necp_session_action` (`#523`) action opcodes (`xnu/bsd/net/necp.h`).
pub const NECP_SESSION_ACTION_POLICY_ADD: u32 = 1;
pub const NECP_SESSION_ACTION_POLICY_GET: u32 = 2;
pub const NECP_SESSION_ACTION_POLICY_DELETE: u32 = 3;
pub const NECP_SESSION_ACTION_POLICY_APPLY_ALL: u32 = 4;
pub const NECP_SESSION_ACTION_POLICY_LIST_ALL: u32 = 5;
pub const NECP_SESSION_ACTION_POLICY_DELETE_ALL: u32 = 6;
pub const NECP_SESSION_ACTION_SET_SESSION_PRIORITY: u32 = 7;
pub const NECP_SESSION_ACTION_LOCK_SESSION_TO_PROC: u32 = 8;

/// Session priority levels (`xnu/bsd/net/necp.h`, lower numeric priority evaluates first).
pub const NECP_SESSION_PRIORITY_UNKNOWN: u32 = 0;
pub const NECP_SESSION_PRIORITY_CONTROL: u32 = 1;
pub const NECP_SESSION_PRIORITY_PRIVILEGED_TUNNEL: u32 = 2;
pub const NECP_SESSION_PRIORITY_HIGH: u32 = 3;
pub const NECP_SESSION_PRIORITY_DEFAULT: u32 = 4;
pub const NECP_SESSION_PRIORITY_LOW: u32 = 5;
pub const NECP_SESSION_MAX_PRIORITY: u32 = 10_000;

/// Top-level `necp_session_action(POLICY_ADD / POLICY_GET)` TLV envelope types (`xnu/bsd/net/necp.h`).
pub const NECP_TLV_NIL: u8 = 0;
pub const NECP_TLV_ERROR: u8 = 1;
pub const NECP_TLV_POLICY_ORDER: u8 = 2;
pub const NECP_TLV_POLICY_CONDITION: u8 = 3;
pub const NECP_TLV_POLICY_RESULT: u8 = 4;
pub const NECP_TLV_POLICY_ID: u8 = 5;

/// `NECP_POLICY_CONDITION_*` & match/client parameter TLV type codes (`1B type + 4B LE len + value`).
pub const NECP_POLICY_CONDITION_DEFAULT: u8 = 0;
pub const NECP_POLICY_CONDITION_APPLICATION: u8 = 1;
pub const NECP_POLICY_CONDITION_DOMAIN: u8 = 3;
pub const NECP_POLICY_CONDITION_ACCOUNT: u8 = 4;
pub const NECP_POLICY_CONDITION_PID: u8 = 6;
pub const NECP_POLICY_CONDITION_UID: u8 = 7;
pub const NECP_POLICY_CONDITION_ALL_INTERFACES: u8 = 8;
pub const NECP_POLICY_CONDITION_BOUND_INTERFACE: u8 = 9;
pub const NECP_POLICY_CONDITION_TRAFFIC_CLASS: u8 = 10;
pub const NECP_POLICY_CONDITION_IP_PROTOCOL: u8 = 11;
pub const NECP_POLICY_CONDITION_LOCAL_ADDR: u8 = 12;
pub const NECP_POLICY_CONDITION_REMOTE_ADDR: u8 = 13;

/// IP protocol numbers used in `NECP_POLICY_CONDITION_IP_PROTOCOL` (`u16` LE).
pub const NECP_IPPROTO_ICMP: u16 = 1;
pub const NECP_IPPROTO_TCP: u16 = 6;
pub const NECP_IPPROTO_UDP: u16 = 17;

/// RXNU canonical network interface indices (`ifindex`).
pub const NECP_IFINDEX_NONE: u32 = 0;
pub const NECP_IFINDEX_LO0: u32 = 1;
pub const NECP_IFINDEX_EN0: u32 = 2;
pub const NECP_IFINDEX_EN1: u32 = 3;

pub const NECP_DEFAULT_MTU_LO0: u32 = 16_384;
pub const NECP_DEFAULT_MTU_ETHER: u32 = 1_500;
pub const NECP_IFF_UP_RUNNING: u32 = 0x43;

/// Kernel policy evaluation result codes (`NECP_KERNEL_POLICY_RESULT_*`).
pub const NECP_KERNEL_POLICY_RESULT_NONE: u32 = 0;
pub const NECP_KERNEL_POLICY_RESULT_PASS: u32 = 1;
pub const NECP_KERNEL_POLICY_RESULT_DROP: u32 = 2;
pub const NECP_KERNEL_POLICY_RESULT_FILTER: u32 = 3;
pub const NECP_KERNEL_POLICY_RESULT_FLOW_DIVERT: u32 = 4;
pub const NECP_KERNEL_POLICY_RESULT_IP_TUNNEL: u32 = 5;
pub const NECP_KERNEL_POLICY_RESULT_SOCKET_SCOPED: u32 = 6;

/// Wire sizes & subsystem bounds (`xnu/bsd/net/necp.h`).
pub const NECP_TLV_HEADER_BYTES: usize = 5;
pub const NECP_UUID_BYTES: usize = 16;
/// XNU `struct necp_client_add_flow` header (`16B agent_uuid + 16B registration_id + 2B flags + 2B stats_request_count`).
pub const NECP_ADD_FLOW_HEADER_BYTES: usize = 36;
pub const NECP_ADD_FLOW_REG_ID_OFFSET: usize = 16;
pub const NECP_IPV4_BYTES: usize = 4;
pub const NECP_IPV6_BYTES: usize = 16;
pub const NECP_POLICY_ID_BYTES: usize = 4;
pub const NECP_AGGREGATE_RESULT_BYTES: usize = 24;
pub const NECP_INTERFACE_INFO_BYTES: usize = 24;
pub const NECP_ROUTE_STATS_BYTES: usize = 32;
pub const NECP_MAX_BUFFER_SIZE: usize = 65_536;
pub const NECP_MAX_POLICIES_PER_SESSION: usize = 1_024;
pub const NECP_MAX_CLIENTS_PER_FD: usize = 4_096;
pub const NECP_MAX_FLOWS_PER_CLIENT: usize = 1_024;

/// Active or staged Darwin NECP kernel policy entry.
#[derive(Debug, Clone)]
pub struct NecpKernelPolicy {
    pub policy_id: u32,
    pub session_id: u64,
    pub session_priority: u32,
    pub order: u32,
    pub result: u32,
    pub result_parameter: u32,
    pub routed_ifindex: u32,
    pub scoped_ifname: Option<String>,
    pub conditions: Vec<NecpPolicyCondition>,
    pub applied: bool,
}

/// Parsed match parameters for `#460 necp_match_policy`, client evaluation, or socket routing.
#[derive(Debug, Clone, Default)]
pub struct NecpMatchQuery {
    pub app_uuid: Option<[u8; NECP_UUID_BYTES]>,
    pub domain: Option<String>,
    pub account: Option<String>,
    pub pid: u32,
    pub uid: u32,
    pub bound_interface: Option<String>,
    pub traffic_class: Option<u32>,
    pub ip_protocol: Option<u16>,
    pub local_addr: Option<Vec<u8>>,
    pub remote_addr: Option<Vec<u8>>,
}

pub(crate) struct NecpMatchQueryRef<'a> {
    pub app_uuid: Option<&'a [u8; NECP_UUID_BYTES]>,
    pub domain: Option<&'a str>,
    pub account: Option<&'a str>,
    pub pid: u32,
    pub uid: u32,
    pub bound_interface: Option<&'a str>,
    pub traffic_class: Option<u32>,
    pub ip_protocol: Option<u16>,
    pub local_addr: Option<&'a [u8]>,
    pub remote_addr: Option<&'a [u8]>,
}

impl NecpMatchQuery {
    pub(crate) fn as_ref(&self) -> NecpMatchQueryRef<'_> {
        NecpMatchQueryRef {
            app_uuid: self.app_uuid.as_ref(),
            domain: self.domain.as_deref(),
            account: self.account.as_deref(),
            pid: self.pid,
            uid: self.uid,
            bound_interface: self.bound_interface.as_deref(),
            traffic_class: self.traffic_class,
            ip_protocol: self.ip_protocol,
            local_addr: self.local_addr.as_deref(),
            remote_addr: self.remote_addr.as_deref(),
        }
    }

    pub fn from_tlvs(default_pid: u32, default_uid: u32, buf: &[u8]) -> BsdResult<Self> {
        let tlvs = parse_necp_tlvs(buf)?;
        let mut q = Self { pid: default_pid, uid: default_uid, ..Self::default() };
        for (t, val) in tlvs {
            if t == NECP_TLV_NIL {
                continue;
            }
            match NecpPolicyCondition::from_tlv(t, val)? {
                NecpPolicyCondition::Default | NecpPolicyCondition::AllInterfaces => {}
                NecpPolicyCondition::Application(u) => q.app_uuid = Some(u),
                NecpPolicyCondition::Domain(d) => q.domain = Some(d),
                NecpPolicyCondition::Account(a) => q.account = Some(a),
                NecpPolicyCondition::Pid(p) => q.pid = p,
                NecpPolicyCondition::Uid(u) => q.uid = u,
                NecpPolicyCondition::BoundInterface(b) => q.bound_interface = Some(b),
                NecpPolicyCondition::TrafficClass(tc) => q.traffic_class = Some(tc),
                NecpPolicyCondition::IpProtocol(p) => q.ip_protocol = Some(p),
                NecpPolicyCondition::LocalAddr(a) => q.local_addr = Some(a),
                NecpPolicyCondition::RemoteAddr(a) => q.remote_addr = Some(a),
            }
        }
        Ok(q)
    }

    /// Forgiving TLV parser for `#502 necp_client_action(NECP_CLIENT_ACTION_ADD)`: extracts
    /// standard query parameters while cleanly ignoring macOS 26 extended `NECP_CLIENT_PARAMETER_*`
    /// TLVs (`100+` prohibit/require/prefer/flags/parent_id/extended_flags).
    pub fn from_client_param_tlvs(default_pid: u32, default_uid: u32, buf: &[u8]) -> BsdResult<Self> {
        let tlvs = parse_necp_tlvs(buf)?;
        let mut q = Self { pid: default_pid, uid: default_uid, ..Self::default() };
        for (t, val) in tlvs {
            match t {
                NECP_TLV_NIL | NECP_POLICY_CONDITION_ALL_INTERFACES => {}
                NECP_POLICY_CONDITION_APPLICATION if val.len() == NECP_UUID_BYTES => {
                    let mut u = [0u8; NECP_UUID_BYTES];
                    u.copy_from_slice(val);
                    q.app_uuid = Some(u);
                }
                NECP_POLICY_CONDITION_DOMAIN => {
                    if let Ok(s) = core::str::from_utf8(val) {
                        let clean = s.trim_end_matches('\0');
                        if !clean.is_empty() {
                            q.domain = Some(String::from(clean));
                        }
                    }
                }
                NECP_POLICY_CONDITION_ACCOUNT => {
                    if let Ok(s) = core::str::from_utf8(val) {
                        q.account = Some(String::from(s.trim_end_matches('\0')));
                    }
                }
                NECP_POLICY_CONDITION_PID if val.len() == 4 => {
                    q.pid = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                }
                NECP_POLICY_CONDITION_UID if val.len() == 4 => {
                    q.uid = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                }
                NECP_POLICY_CONDITION_BOUND_INTERFACE => {
                    if val.len() == 4 {
                        let idx = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                        if idx != 0 {
                            q.bound_interface = Some(String::from(ifindex_to_ifname(idx)));
                        }
                    } else if let Ok(s) = core::str::from_utf8(val) {
                        let clean = s.trim_end_matches('\0');
                        if !clean.is_empty() {
                            q.bound_interface = Some(String::from(clean));
                        }
                    }
                }
                NECP_POLICY_CONDITION_TRAFFIC_CLASS if val.len() == 4 => {
                    q.traffic_class = Some(u32::from_le_bytes([val[0], val[1], val[2], val[3]]));
                }
                NECP_POLICY_CONDITION_IP_PROTOCOL => {
                    let proto = match val.len() {
                        1 => Some(val[0] as u16),
                        2 => Some(u16::from_le_bytes([val[0], val[1]])),
                        4 => Some(u32::from_le_bytes([val[0], val[1], val[2], val[3]]) as u16),
                        _ => None,
                    };
                    if let Some(p) = proto {
                        q.ip_protocol = Some(p);
                    }
                }
                NECP_POLICY_CONDITION_LOCAL_ADDR => {
                    if let Ok(addr) = extract_necp_addr_bytes_pub(val) {
                        q.local_addr = Some(addr);
                    }
                }
                NECP_POLICY_CONDITION_REMOTE_ADDR => {
                    if let Ok(addr) = extract_necp_addr_bytes_pub(val) {
                        q.remote_addr = Some(addr);
                    }
                }
                _ => {}
            }
        }
        Ok(q)
    }
}

impl NecpKernelPolicy {
    pub fn from_spec_tlvs(policy_id: u32, session_id: u64, session_priority: u32, in_bytes: &[u8]) -> BsdResult<Self> {
        let outer = parse_necp_tlvs(in_bytes)?;
        if outer.is_empty() {
            return Err(Errno::Einval);
        }
        let mut order: Option<u32> = None;
        let mut parsed_res: Option<(u32, u32, u32, Option<String>)> = None;
        let mut conditions = Vec::new();
        for (t, val) in outer {
            match t {
                NECP_TLV_NIL => {}
                NECP_TLV_POLICY_ORDER => {
                    if val.len() != 4 {
                        return Err(Errno::Einval);
                    }
                    order = Some(u32::from_le_bytes([val[0], val[1], val[2], val[3]]));
                }
                NECP_TLV_POLICY_RESULT => parsed_res = Some(parse_policy_result_tlv(val)?),
                NECP_TLV_POLICY_CONDITION => {
                    for (ct, cval) in parse_necp_tlvs(val)? {
                        conditions.push(NecpPolicyCondition::from_tlv(ct, cval)?);
                    }
                }
                ct if ct >= NECP_POLICY_CONDITION_PID => conditions.push(NecpPolicyCondition::from_tlv(ct, val)?),
                _ => return Err(Errno::Einval),
            }
        }
        let (result, result_parameter, routed_ifindex, scoped_ifname) = parsed_res.ok_or(Errno::Einval)?;
        Ok(Self {
            policy_id,
            session_id,
            session_priority,
            order: order.unwrap_or(0),
            result,
            result_parameter,
            routed_ifindex,
            scoped_ifname,
            conditions,
            applied: false,
        })
    }

    pub(crate) fn matches_ref(&self, q: &NecpMatchQueryRef<'_>) -> bool {
        for cond in &self.conditions {
            let ok = match cond {
                NecpPolicyCondition::Default | NecpPolicyCondition::AllInterfaces => true,
                NecpPolicyCondition::Application(u) => q.app_uuid == Some(u),
                NecpPolicyCondition::Domain(d) => q.domain.is_some_and(|qd| domain_suffix_matches(d, qd)),
                NecpPolicyCondition::Account(a) => q.account == Some(a.as_str()),
                NecpPolicyCondition::Pid(pid) => q.pid == *pid,
                NecpPolicyCondition::Uid(uid) => q.uid == *uid,
                NecpPolicyCondition::BoundInterface(ifn) => q.bound_interface.is_some_and(|qif| qif.eq_ignore_ascii_case(ifn)),
                NecpPolicyCondition::TrafficClass(tc) => q.traffic_class == Some(*tc),
                NecpPolicyCondition::IpProtocol(proto) => q.ip_protocol == Some(*proto),
                NecpPolicyCondition::LocalAddr(la) => q.local_addr == Some(la.as_slice()),
                NecpPolicyCondition::RemoteAddr(ra) => q.remote_addr == Some(ra.as_slice()),
            };
            if !ok {
                return false;
            }
        }
        true
    }

    pub fn encode_tlv_snapshot(&self) -> Vec<u8> {
        let mut cond_buf = Vec::new();
        for c in &self.conditions {
            c.encode_tlv(&mut cond_buf);
        }
        let mut out = Vec::new();
        append_necp_tlv(&mut out, NECP_TLV_POLICY_ID, &self.policy_id.to_le_bytes());
        out.extend_from_slice(&encode_necp_policy_spec(
            self.order,
            self.result,
            self.scoped_ifname.as_deref(),
            self.result_parameter,
            &cond_buf,
        ));
        out
    }
}

pub(crate) fn default_ifindex_for_query(bound_if: Option<&str>, remote_addr: Option<&[u8]>) -> u32 {
    if let Some(bif) = bound_if {
        return ifname_to_ifindex(bif).unwrap_or(NECP_IFINDEX_EN0);
    }
    if let Some(addr) = remote_addr {
        if addr.len() == NECP_IPV4_BYTES {
            if addr[0] == 127 {
                return NECP_IFINDEX_LO0;
            }
            if addr[0] == 10 && addr[1] == 0 && addr[2] == 4 {
                return NECP_IFINDEX_EN1;
            }
        } else if addr.len() == NECP_IPV6_BYTES && addr[..15] == [0u8; 15] && addr[15] == 1 {
            return NECP_IFINDEX_LO0;
        }
    }
    NECP_IFINDEX_EN0
}

pub(crate) fn parse_policy_result_tlv(val: &[u8]) -> BsdResult<(u32, u32, u32, Option<String>)> {
    if val.is_empty() {
        return Err(Errno::Einval);
    }
    let (result, mut param, tail) = if val.len() == 1 {
        (val[0] as u32, 0u32, &[][..])
    } else if val.len() >= 4 {
        let r32 = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
        if (1..=16).contains(&r32) {
            if val.len() >= 8 {
                (r32, u32::from_le_bytes([val[4], val[5], val[6], val[7]]), &val[8..])
            } else {
                (r32, 0u32, &val[4..])
            }
        } else if (1..=16).contains(&(val[0] as u32)) {
            (val[0] as u32, 0u32, &val[1..])
        } else {
            return Err(Errno::Einval);
        }
    } else if (1..=16).contains(&(val[0] as u32)) {
        (val[0] as u32, 0u32, &val[1..])
    } else {
        return Err(Errno::Einval);
    };

    let mut scoped_ifname = None;
    let mut routed_ifindex = NECP_IFINDEX_NONE;
    if !tail.is_empty() {
        let s = core::str::from_utf8(tail).map_err(|_| Errno::Einval)?.trim_end_matches('\0');
        if !s.is_empty() {
            routed_ifindex = ifname_to_ifindex(s).ok_or(Errno::Einval)?;
            scoped_ifname = Some(String::from(s));
        }
    }
    if result == NECP_KERNEL_POLICY_RESULT_SOCKET_SCOPED {
        if routed_ifindex == NECP_IFINDEX_NONE {
            if (NECP_IFINDEX_LO0..=NECP_IFINDEX_EN1).contains(&param) {
                routed_ifindex = param;
                scoped_ifname = Some(String::from(ifindex_to_ifname(param)));
            } else {
                return Err(Errno::Einval);
            }
        }
        param = routed_ifindex;
    }
    Ok((result, param, routed_ifindex, scoped_ifname))
}
