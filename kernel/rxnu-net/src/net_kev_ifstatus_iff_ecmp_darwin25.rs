#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) parity for:
//! - `bsd/net/net_kev.h` (`KEV_DL_*`, `KEV_INET*`, `KEV_INET6*` wire event codec)
//! - `bsd/net/if_var_status.h` (`if_wifi_status_v1` / `if_cellular_status_v1` link report)
//! - `bsd/net/kpi_interfacefilter.h` & `kpi_protocol.h` (filter chain & protocol demux)
//! - `bsd/net/route_private.h` / `route.h` (`RTF_IFSCOPE`/`ROUTER`/`PROXY`, metrics & ECMP)
//! - `bsd/net/mblist.h` (packet-train batch append/concat/split invariants)

extern crate alloc;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wave42Error {
    BufferTooShort,
    InvalidVersion,
    InvalidLength,
    InvalidEventSubclass,
    ProtocolAlreadyRegistered,
    ProtocolNotFound,
    NoMatchingRoute,
    EmptyAppendList,
}

// --- bsd/net/net_kev.h ---
pub const KEV_INET_SUBCLASS: u32 = 1;
pub const KEV_DL_SUBCLASS: u32 = 2;
pub const KEV_NETPOLICY_SUBCLASS: u32 = 3;
pub const KEV_SOCKET_SUBCLASS: u32 = 4;
pub const KEV_INET6_SUBCLASS: u32 = 6;
pub const KEV_ND6_SUBCLASS: u32 = 7;
pub const KEV_NECP_SUBCLASS: u32 = 8;
pub const KEV_NETAGENT_SUBCLASS: u32 = 9;
pub const KEV_LOG_SUBCLASS: u32 = 10;
pub const KEV_NETEVENT_SUBCLASS: u32 = 11;
pub const KEV_MPTCP_SUBCLASS: u32 = 12;
pub const KEV_IPSEC_SUBCLASS: u32 = 13;
pub const KEV_POWER_SUBCLASS: u32 = 14;

pub const KEV_INET_NEW_ADDR: u32 = 1;
pub const KEV_INET_CHANGED_ADDR: u32 = 2;
pub const KEV_INET_ADDR_DELETED: u32 = 3;
pub const KEV_INET_SIFDSTADDR: u32 = 4;
pub const KEV_INET_SIFBRDADDR: u32 = 5;
pub const KEV_INET_SIFNETMASK: u32 = 6;
pub const KEV_INET_ARPCOLLISION: u32 = 7;
pub const KEV_INET_PORTINUSE: u32 = 8;
pub const KEV_INET_ARPRTRFAILURE: u32 = 9;
pub const KEV_INET_ARPRTRALIVE: u32 = 10;

pub const KEV_DL_SIFFLAGS: u32 = 1;
pub const KEV_DL_SIFMETRICS: u32 = 2;
pub const KEV_DL_SIFMTU: u32 = 3;
pub const KEV_DL_SIFPHYS: u32 = 4;
pub const KEV_DL_SIFMEDIA: u32 = 5;
pub const KEV_DL_SIFGENERIC: u32 = 6;
pub const KEV_DL_ADDMULTI: u32 = 7;
pub const KEV_DL_DELMULTI: u32 = 8;
pub const KEV_DL_IF_ATTACHED: u32 = 9;
pub const KEV_DL_IF_DETACHING: u32 = 10;
pub const KEV_DL_IF_DETACHED: u32 = 11;
pub const KEV_DL_LINK_OFF: u32 = 12;
pub const KEV_DL_LINK_ON: u32 = 13;
pub const KEV_DL_PROTO_ATTACHED: u32 = 14;
pub const KEV_DL_PROTO_DETACHED: u32 = 15;
pub const KEV_DL_LINK_ADDRESS_CHANGED: u32 = 16;
pub const KEV_DL_WAKEFLAGS_CHANGED: u32 = 17;
pub const KEV_DL_IF_IDLE_ROUTE_REFCNT: u32 = 18;
pub const KEV_DL_IFCAP_CHANGED: u32 = 19;
pub const KEV_DL_LINK_QUALITY_METRIC_CHANGED: u32 = 20;
pub const KEV_DL_NODE_PRESENCE: u32 = 21;
pub const KEV_DL_NODE_ABSENCE: u32 = 22;
pub const KEV_DL_PRIMARY_ELECTED: u32 = 23;
pub const KEV_DL_ISSUES: u32 = 24;
pub const KEV_DL_IFDELEGATE_CHANGED: u32 = 25;
pub const KEV_DL_AWDL_RESTRICTED: u32 = 26;
pub const KEV_DL_AWDL_UNRESTRICTED: u32 = 27;
pub const KEV_DL_RRC_STATE_CHANGED: u32 = 28;
pub const KEV_DL_QOS_MODE_CHANGED: u32 = 29;
pub const KEV_DL_LOW_POWER_MODE_CHANGED: u32 = 30;
pub const KEV_DL_LPW_FULL_WAKE: u32 = 31;

pub const KEV_INET6_NEW_USER_ADDR: u32 = 1;
pub const KEV_INET6_CHANGED_ADDR: u32 = 2;
pub const KEV_INET6_ADDR_DELETED: u32 = 3;
pub const KEV_INET6_NEW_LL_ADDR: u32 = 4;
pub const KEV_INET6_NEW_RTADV_ADDR: u32 = 5;
pub const KEV_INET6_DEFROUTER: u32 = 6;
pub const KEV_INET6_REQUEST_NAT64_PREFIX: u32 = 7;

pub const KEV_EVENT_HDR_LEN: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KevEvent {
    pub vendor_code: u32,
    pub kev_class: u32,
    pub kev_subclass: u32,
    pub event_code: u32,
    pub payload: Vec<u8>,
}

impl KevEvent {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(KEV_EVENT_HDR_LEN + self.payload.len());
        out.extend_from_slice(&self.vendor_code.to_le_bytes());
        out.extend_from_slice(&self.kev_class.to_le_bytes());
        out.extend_from_slice(&self.kev_subclass.to_le_bytes());
        out.extend_from_slice(&self.event_code.to_le_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, Wave42Error> {
        if buf.len() < KEV_EVENT_HDR_LEN {
            return Err(Wave42Error::BufferTooShort);
        }
        let rd = |o: usize| u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
        let vendor_code = rd(0);
        let kev_class = rd(4);
        let kev_subclass = rd(8);
        let event_code = rd(12);
        let plen = rd(16) as usize;
        if buf.len() < KEV_EVENT_HDR_LEN + plen {
            return Err(Wave42Error::BufferTooShort);
        }
        Ok(Self {
            vendor_code,
            kev_class,
            kev_subclass,
            event_code,
            payload: buf[KEV_EVENT_HDR_LEN..KEV_EVENT_HDR_LEN + plen].to_vec(),
        })
    }

    pub fn is_valid_net_code(&self) -> bool {
        match self.kev_subclass {
            KEV_INET_SUBCLASS => (1..=10).contains(&self.event_code),
            KEV_DL_SUBCLASS => (1..=31).contains(&self.event_code),
            KEV_INET6_SUBCLASS => (1..=7).contains(&self.event_code),
            _ => false,
        }
    }
}

// --- bsd/net/if_var_status.h ---
pub const IF_CELLULAR_STATUS_REPORT_VERSION_1: u32 = 1;
pub const IF_WIFI_STATUS_REPORT_VERSION_1: u32 = 1;

pub const IF_WIFI_LINK_QUALITY_METRIC_VALID: u32 = 0x1;
pub const IF_WIFI_UL_EFFECTIVE_BANDWIDTH_VALID: u32 = 0x2;
pub const IF_WIFI_UL_MAX_BANDWIDTH_VALID: u32 = 0x4;
pub const IF_WIFI_UL_MIN_LATENCY_VALID: u32 = 0x8;
pub const IF_WIFI_UL_EFFECTIVE_LATENCY_VALID: u32 = 0x10;
pub const IF_WIFI_UL_MAX_LATENCY_VALID: u32 = 0x20;
pub const IF_WIFI_DL_EFFECTIVE_BANDWIDTH_VALID: u32 = 0x200;
pub const IF_WIFI_DL_MAX_BANDWIDTH_VALID: u32 = 0x400;
pub const IF_WIFI_CONFIG_FREQUENCY_VALID: u32 = 0x8000;
pub const IF_WIFI_CONFIG_FREQUENCY_2_4_GHZ: u32 = 1;
pub const IF_WIFI_CONFIG_FREQUENCY_5_0_GHZ: u32 = 2;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IfWifiStatusV1 {
    pub version: u32,
    pub valid_bitmask: u32,
    pub link_quality_metric: u32,
    pub ul_effective_bandwidth: u32,
    pub ul_max_bandwidth: u32,
    pub dl_effective_bandwidth: u32,
    pub dl_max_bandwidth: u32,
    pub ul_effective_latency_ms: u32,
    pub config_frequency: u32,
    pub scan_count: u32,
    pub scan_duration_ms: u32,
}

impl IfWifiStatusV1 {
    pub const WIRE_LEN: usize = 44;

    pub fn validate(&self) -> Result<(), Wave42Error> {
        if self.version != IF_WIFI_STATUS_REPORT_VERSION_1 {
            return Err(Wave42Error::InvalidVersion);
        }
        if (self.valid_bitmask & IF_WIFI_UL_EFFECTIVE_BANDWIDTH_VALID) != 0
            && (self.valid_bitmask & IF_WIFI_UL_MAX_BANDWIDTH_VALID) != 0
            && self.ul_effective_bandwidth > self.ul_max_bandwidth
        {
            return Err(Wave42Error::InvalidLength);
        }
        if (self.valid_bitmask & IF_WIFI_DL_EFFECTIVE_BANDWIDTH_VALID) != 0
            && (self.valid_bitmask & IF_WIFI_DL_MAX_BANDWIDTH_VALID) != 0
            && self.dl_effective_bandwidth > self.dl_max_bandwidth
        {
            return Err(Wave42Error::InvalidLength);
        }
        Ok(())
    }

    pub fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let mut b = [0u8; Self::WIRE_LEN];
        let vals = [
            self.version, self.valid_bitmask, self.link_quality_metric,
            self.ul_effective_bandwidth, self.ul_max_bandwidth,
            self.dl_effective_bandwidth, self.dl_max_bandwidth,
            self.ul_effective_latency_ms, self.config_frequency,
            self.scan_count, self.scan_duration_ms,
        ];
        for (i, v) in vals.iter().enumerate() {
            b[i * 4..(i + 1) * 4].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self, Wave42Error> {
        if b.len() < Self::WIRE_LEN {
            return Err(Wave42Error::BufferTooShort);
        }
        let r = |i: usize| u32::from_le_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
        let s = Self {
            version: r(0), valid_bitmask: r(1), link_quality_metric: r(2),
            ul_effective_bandwidth: r(3), ul_max_bandwidth: r(4),
            dl_effective_bandwidth: r(5), dl_max_bandwidth: r(6),
            ul_effective_latency_ms: r(7), config_frequency: r(8),
            scan_count: r(9), scan_duration_ms: r(10),
        };
        s.validate()?;
        Ok(s)
    }
}

// --- bsd/net/kpi_interfacefilter.h & bsd/net/kpi_protocol.h ---
pub const EJUSTRETURN: i32 = -2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IffVerdict {
    Pass,
    ConsumeJustReturn,
    Drop(i32),
}

pub struct IffFilterEntry {
    pub name: String,
    pub protocol_family: u32, // 0 = all protocols
    pub on_input: fn(protocol: u32, pkt: &mut Vec<u8>) -> i32,
}

#[derive(Default)]
pub struct IffFilterChain {
    filters: Vec<IffFilterEntry>,
}

impl IffFilterChain {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn attach(&mut self, entry: IffFilterEntry) {
        self.filters.push(entry);
    }

    pub fn detach(&mut self, name: &str) -> bool {
        let before = self.filters.len();
        self.filters.retain(|f| f.name != name);
        self.filters.len() != before
    }

    pub fn run_input(&self, protocol: u32, pkt: &mut Vec<u8>) -> IffVerdict {
        for f in &self.filters {
            if f.protocol_family != 0 && f.protocol_family != protocol {
                continue;
            }
            let rc = (f.on_input)(protocol, pkt);
            if rc == EJUSTRETURN {
                return IffVerdict::ConsumeJustReturn;
            }
            if rc != 0 {
                return IffVerdict::Drop(rc);
            }
        }
        IffVerdict::Pass
    }
}

#[derive(Default)]
pub struct ProtoDemuxTable {
    handlers: BTreeMap<u32, fn(u32, Vec<u8>)>,
    pub delivered_count: u64,
}

impl ProtoDemuxTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, proto: u32, h: fn(u32, Vec<u8>)) -> Result<(), Wave42Error> {
        if self.handlers.contains_key(&proto) {
            return Err(Wave42Error::ProtocolAlreadyRegistered);
        }
        self.handlers.insert(proto, h);
        Ok(())
    }

    pub fn unregister(&mut self, proto: u32) -> bool {
        self.handlers.remove(&proto).is_some()
    }

    pub fn input(&mut self, proto: u32, pkt: Vec<u8>) -> Result<(), Wave42Error> {
        let h = *self.handlers.get(&proto).ok_or(Wave42Error::ProtocolNotFound)?;
        h(proto, pkt);
        self.delivered_count = self.delivered_count.saturating_add(1);
        Ok(())
    }
}

// --- bsd/net/route_private.h / route.h ---
pub const RTF_IFSCOPE: u32 = 0x0100_0000;
pub const RTF_PROXY: u32 = 0x0800_0000;
pub const RTF_ROUTER: u32 = 0x1000_0000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RtMetricsLite {
    pub rmx_mtu: u32,
    pub rmx_rtt_us: u32,
    pub rmx_rttvar_us: u32,
    pub rmx_ssthresh: u32,
}

impl RtMetricsLite {
    /// RFC 6298 EWMA RTT/RTTVAR update (alpha=1/8, beta=1/4).
    pub fn update_rtt(&mut self, sample_us: u32) {
        if self.rmx_rtt_us == 0 {
            self.rmx_rtt_us = sample_us;
            self.rmx_rttvar_us = sample_us / 2;
        } else {
            let diff = self.rmx_rtt_us.abs_diff(sample_us);
            self.rmx_rttvar_us = (self.rmx_rttvar_us * 3 + diff) / 4;
            self.rmx_rtt_us = (self.rmx_rtt_us * 7 + sample_us) / 8;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedEcmpRoute {
    pub ifindex: u32,
    pub flags: u32,
    pub next_hop: String,
    pub metrics: RtMetricsLite,
}

pub fn select_ecmp_route<'a>(
    routes: &'a [ScopedEcmpRoute],
    ifscope: Option<u32>,
    flow_hash: u32,
) -> Result<&'a ScopedEcmpRoute, Wave42Error> {
    let mut candidates: Vec<&ScopedEcmpRoute> = Vec::new();
    for r in routes {
        if let Some(scope) = ifscope {
            if (r.flags & RTF_IFSCOPE) != 0 && r.ifindex == scope {
                candidates.push(r);
            }
        } else if (r.flags & RTF_IFSCOPE) == 0 {
            candidates.push(r);
        }
    }
    if candidates.is_empty() {
        return Err(Wave42Error::NoMatchingRoute);
    }
    let idx = (flow_hash as usize) % candidates.len();
    Ok(candidates[idx])
}

// --- bsd/net/mblist.h ---
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MbList {
    pkts: VecDeque<Vec<u8>>,
    pub bytes: u32,
    pub count: u32,
}

impl MbList {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn append(&mut self, pkt: Vec<u8>) {
        let len = pkt.len() as u32;
        self.pkts.push_back(pkt);
        self.count = self.count.saturating_add(1);
        self.bytes = self.bytes.saturating_add(len);
    }

    pub fn append_list(&mut self, mut other: MbList) -> Result<(), Wave42Error> {
        if other.pkts.is_empty() {
            return Err(Wave42Error::EmptyAppendList);
        }
        self.count = self.count.saturating_add(other.count);
        self.bytes = self.bytes.saturating_add(other.bytes);
        while let Some(p) = other.pkts.pop_front() {
            self.pkts.push_back(p);
        }
        Ok(())
    }

    pub fn split_at(&mut self, keep_count: usize) -> MbList {
        let mut tail = MbList::new();
        while self.pkts.len() > keep_count {
            if let Some(p) = self.pkts.pop_back() {
                let len = p.len() as u32;
                self.count = self.count.saturating_sub(1);
                self.bytes = self.bytes.saturating_sub(len);
                tail.pkts.push_front(p);
                tail.count = tail.count.saturating_add(1);
                tail.bytes = tail.bytes.saturating_add(len);
            }
        }
        tail
    }

    pub fn pop_front(&mut self) -> Option<Vec<u8>> {
        let p = self.pkts.pop_front()?;
        self.count = self.count.saturating_sub(1);
        self.bytes = self.bytes.saturating_sub(p.len() as u32);
        Some(p)
    }

    pub fn as_name_hint(&self) -> String {
        "mblist".to_string()
    }
}
