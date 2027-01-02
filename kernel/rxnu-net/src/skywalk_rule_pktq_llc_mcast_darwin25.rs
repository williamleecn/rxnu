#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) parity for:
//! - Skywalk traffic steering rules (`bsd/skywalk/nexus/nexus_traffic_rule.h`,
//!   `bsd/skywalk/nexus/nexus_traffic_rule_inet.h`, `bsd/net/if_var_status.h`)
//! - Skywalk bounded multi-class packet queue (`bsd/skywalk/nexus/nexus_pktq.h`)
//! - IEEE 802.2 LLC & SNAP frame codec (`bsd/net/if_llc.h`)
//! - Link-layer multicast membership diff synchronizer (`bsd/net/multicast_list.h`)
//! - Serialized network workqueue deferred dispatcher (`bsd/net/nwk_wq.h`)

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// 1. Skywalk Traffic Rule & Inet 5-Tuple Classifier
// ---------------------------------------------------------------------------

pub const NTR_FIND_FLAG_EXACT: u32 = 0x0001;
pub const NTR_NOTIFY_FLAG_ADD: u32 = 0x0001;
pub const NTR_NOTIFY_FLAG_REMOVE: u32 = 0x0002;
pub const NTR_FLAG_PERSIST: u32 = 0x0001;
pub const NTR_FLAG_ON_NXCTL_LIST: u32 = 0x0002;
pub const NTR_PROCNAME_SZ: usize = 64;

pub const IFNET_TRAFFIC_DESCRIPTOR_TYPE_ETH: u8 = 1;
pub const IFNET_TRAFFIC_DESCRIPTOR_TYPE_INET: u8 = 2;
pub const IFNET_TRAFFIC_DESCRIPTOR_FLAG_INBOUND: u32 = 0x0001;
pub const IFNET_TRAFFIC_DESCRIPTOR_FLAG_OUTBOUND: u32 = 0x0002;

pub const IFNET_TRAFFIC_DESCRIPTOR_INET_IPVER: u8 = 0x01;
pub const IFNET_TRAFFIC_DESCRIPTOR_INET_PROTO: u8 = 0x02;
pub const IFNET_TRAFFIC_DESCRIPTOR_INET_LADDR: u8 = 0x04;
pub const IFNET_TRAFFIC_DESCRIPTOR_INET_RADDR: u8 = 0x08;
pub const IFNET_TRAFFIC_DESCRIPTOR_INET_LPORT: u8 = 0x10;
pub const IFNET_TRAFFIC_DESCRIPTOR_INET_RPORT: u8 = 0x20;
const INET_MASK_ALL: u8 = 0x3F;
pub const IFNET_TRAFFIC_RULE_ACTION_STEER: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficRuleError {
    InvalidIfName, InvalidDirection, InvalidMask, InvalidIpVersion,
    InvalidProtocol, InvalidAction, DuplicateRule, NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrafficRuleAction {
    pub ra_type: u8,
    pub qset_id: u64,
    pub ring_id: u16,
    pub qos_class: u8,
}

impl TrafficRuleAction {
    pub const fn steer(qset_id: u64, ring_id: u16, qos_class: u8) -> Self {
        Self { ra_type: IFNET_TRAFFIC_RULE_ACTION_STEER, qset_id, ring_id, qos_class }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InetTrafficDescriptor {
    pub flags: u32,
    pub mask: u8,
    pub ipver: u8,
    pub proto: u8,
    pub laddr: [u8; 16],
    pub raddr: [u8; 16],
    pub lport: u16,
    pub rport: u16,
}

impl InetTrafficDescriptor {
    pub fn ipv4(
        flags: u32, mask: u8, proto: u8,
        laddr: [u8; 4], raddr: [u8; 4], lport: u16, rport: u16,
    ) -> Self {
        let (mut l, mut r) = ([0u8; 16], [0u8; 16]);
        l[12..16].copy_from_slice(&laddr);
        r[12..16].copy_from_slice(&raddr);
        Self { flags, mask, ipver: 4, proto, laddr: l, raddr: r, lport, rport }
    }

    pub fn ipv6(
        flags: u32, mask: u8, proto: u8,
        laddr: [u8; 16], raddr: [u8; 16], lport: u16, rport: u16,
    ) -> Self {
        Self { flags, mask, ipver: 6, proto, laddr, raddr, lport, rport }
    }

    /// Weighted specificity score used as tie-breaker for equal rule priority.
    pub fn specificity(&self) -> u32 {
        let m = self.mask;
        let mut score = 0u32;
        if m & IFNET_TRAFFIC_DESCRIPTOR_INET_IPVER != 0 { score += 1; }
        if m & IFNET_TRAFFIC_DESCRIPTOR_INET_PROTO != 0 { score += 2; }
        if m & IFNET_TRAFFIC_DESCRIPTOR_INET_LPORT != 0 { score += 4; }
        if m & IFNET_TRAFFIC_DESCRIPTOR_INET_RPORT != 0 { score += 4; }
        if m & IFNET_TRAFFIC_DESCRIPTOR_INET_LADDR != 0 { score += 8; }
        if m & IFNET_TRAFFIC_DESCRIPTOR_INET_RADDR != 0 { score += 8; }
        score
    }

    pub fn matches(&self, pkt: &InetTrafficDescriptor) -> bool {
        let m = self.mask;
        if self.flags != 0 && (self.flags & pkt.flags) != self.flags { return false; }
        if m & IFNET_TRAFFIC_DESCRIPTOR_INET_IPVER != 0 && self.ipver != pkt.ipver { return false; }
        if m & IFNET_TRAFFIC_DESCRIPTOR_INET_PROTO != 0 && self.proto != pkt.proto { return false; }
        if m & IFNET_TRAFFIC_DESCRIPTOR_INET_LADDR != 0 && self.laddr != pkt.laddr { return false; }
        if m & IFNET_TRAFFIC_DESCRIPTOR_INET_RADDR != 0 && self.raddr != pkt.raddr { return false; }
        if m & IFNET_TRAFFIC_DESCRIPTOR_INET_LPORT != 0 && self.lport != pkt.lport { return false; }
        if m & IFNET_TRAFFIC_DESCRIPTOR_INET_RPORT != 0 && self.rport != pkt.rport { return false; }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InetTrafficRule {
    pub uuid: [u8; 16],
    pub ifname: String,
    pub procname: String,
    pub ntr_flags: u32,
    pub refcnt: u32,
    pub priority: u16,
    pub td: InetTrafficDescriptor,
    pub action: TrafficRuleAction,
}

#[derive(Debug, Default)]
pub struct InetTrafficRuleTable {
    rules: Vec<InetTrafficRule>,
    notifications: VecDeque<([u8; 16], u32)>,
    next_seq: u64,
}

impl InetTrafficRuleTable {
    pub fn new() -> Self { Self::default() }

    pub fn validate(
        &self, ifname: &str, td: &InetTrafficDescriptor, action: &TrafficRuleAction,
    ) -> Result<(), TrafficRuleError> {
        if ifname.is_empty() || ifname.len() > 15 { return Err(TrafficRuleError::InvalidIfName); }
        let dir_mask = IFNET_TRAFFIC_DESCRIPTOR_FLAG_INBOUND | IFNET_TRAFFIC_DESCRIPTOR_FLAG_OUTBOUND;
        if td.flags == 0 || (td.flags & !dir_mask) != 0 { return Err(TrafficRuleError::InvalidDirection); }
        if td.mask == 0 || (td.mask & !INET_MASK_ALL) != 0 { return Err(TrafficRuleError::InvalidMask); }
        if td.mask & IFNET_TRAFFIC_DESCRIPTOR_INET_IPVER != 0 && td.ipver != 4 && td.ipver != 6 {
            return Err(TrafficRuleError::InvalidIpVersion);
        }
        if td.mask & IFNET_TRAFFIC_DESCRIPTOR_INET_PROTO != 0 && td.proto != 6 && td.proto != 17 {
            return Err(TrafficRuleError::InvalidProtocol);
        }
        if action.ra_type != IFNET_TRAFFIC_RULE_ACTION_STEER { return Err(TrafficRuleError::InvalidAction); }
        Ok(())
    }

    pub fn create(
        &mut self, ifname: &str, procname: &str, ntr_flags: u32, priority: u16,
        td: InetTrafficDescriptor, action: TrafficRuleAction,
    ) -> Result<[u8; 16], TrafficRuleError> {
        self.validate(ifname, &td, &action)?;
        if self.find_exact(ifname, &td).is_some() { return Err(TrafficRuleError::DuplicateRule); }
        self.next_seq = self.next_seq.wrapping_add(1);
        let mut uuid = [0u8; 16];
        uuid[0..8].copy_from_slice(&0x534B_5957_5452_0001u64.to_be_bytes());
        uuid[8..16].copy_from_slice(&self.next_seq.to_be_bytes());
        let mut pname = procname.to_string();
        if pname.len() >= NTR_PROCNAME_SZ { pname.truncate(NTR_PROCNAME_SZ - 1); }
        self.rules.push(InetTrafficRule {
            uuid, ifname: ifname.to_string(), procname: pname,
            ntr_flags: ntr_flags | NTR_FLAG_ON_NXCTL_LIST, refcnt: 1, priority, td, action,
        });
        self.notifications.push_back((uuid, NTR_NOTIFY_FLAG_ADD));
        Ok(uuid)
    }

    pub fn find_exact(&self, ifname: &str, td: &InetTrafficDescriptor) -> Option<&InetTrafficRule> {
        self.rules.iter().find(|r| r.ifname == ifname && r.td == *td)
    }

    pub fn find_by_uuid(&self, uuid: &[u8; 16]) -> Option<&InetTrafficRule> {
        self.rules.iter().find(|r| &r.uuid == uuid)
    }

    pub fn retain(&mut self, uuid: &[u8; 16]) -> Result<u32, TrafficRuleError> {
        let rule = self.rules.iter_mut().find(|r| &r.uuid == uuid).ok_or(TrafficRuleError::NotFound)?;
        rule.refcnt = rule.refcnt.saturating_add(1);
        Ok(rule.refcnt)
    }

    pub fn release(&mut self, uuid: &[u8; 16]) -> Result<bool, TrafficRuleError> {
        let idx = self.rules.iter().position(|r| &r.uuid == uuid).ok_or(TrafficRuleError::NotFound)?;
        if self.rules[idx].refcnt > 0 { self.rules[idx].refcnt -= 1; }
        let persist = (self.rules[idx].ntr_flags & NTR_FLAG_PERSIST) != 0;
        if self.rules[idx].refcnt == 0 && !persist {
            self.rules.remove(idx);
            self.notifications.push_back((*uuid, NTR_NOTIFY_FLAG_REMOVE));
            return Ok(true);
        }
        Ok(false)
    }

    pub fn get_count(&self, ifname: &str) -> usize {
        self.rules.iter().filter(|r| r.ifname == ifname).count()
    }

    /// Selects the highest-priority matching rule, breaking ties by descriptor specificity.
    pub fn classify(&self, ifname: &str, pkt: &InetTrafficDescriptor) -> Option<&InetTrafficRule> {
        let mut best: Option<&InetTrafficRule> = None;
        for rule in &self.rules {
            if rule.ifname != ifname || !rule.td.matches(pkt) { continue; }
            best = match best {
                None => Some(rule),
                Some(cur) if (rule.priority, rule.td.specificity()) > (cur.priority, cur.td.specificity()) => Some(rule),
                Some(cur) => Some(cur),
            };
        }
        best
    }

    pub fn drain_notifications(&mut self) -> Vec<([u8; 16], u32)> {
        self.notifications.drain(..).collect()
    }
}

// ---------------------------------------------------------------------------
// 2. Skywalk Bounded Multi-Class Packet Queue (bsd/skywalk/nexus/nexus_pktq.h)
// ---------------------------------------------------------------------------

pub const NX_PKTQ_NO_LIMIT: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PktqDropPolicy { DropTail, AqmDropHead }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PktqError { DroppedTail, PacketTooLarge }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PktqPacket {
    pub id: u64,
    pub class_idx: u8,
    pub payload: Vec<u8>,
}

impl PktqPacket {
    pub fn new(id: u64, class_idx: u8, payload: Vec<u8>) -> Self { Self { id, class_idx, payload } }
    pub fn len_bytes(&self) -> usize { self.payload.len() }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PktqStats {
    pub enqueued: u64,
    pub dequeued: u64,
    pub dropped_tail: u64,
    pub dropped_aqm: u64,
    pub purged: u64,
}

#[derive(Debug, Clone)]
pub struct NxPktq {
    queue: VecDeque<PktqPacket>,
    pkt_limit: u32,
    byte_limit: usize,
    high_watermark_bytes: usize,
    low_watermark_bytes: usize,
    current_bytes: usize,
    congested: bool,
    drop_policy: PktqDropPolicy,
    stats: PktqStats,
}

impl NxPktq {
    pub fn new(
        pkt_limit: u32, byte_limit: usize,
        high_watermark_bytes: usize, low_watermark_bytes: usize, drop_policy: PktqDropPolicy,
    ) -> Self {
        Self {
            queue: VecDeque::new(), pkt_limit, byte_limit,
            high_watermark_bytes, low_watermark_bytes, current_bytes: 0,
            congested: false, drop_policy, stats: PktqStats::default(),
        }
    }

    pub fn len(&self) -> usize { self.queue.len() }
    pub fn is_empty(&self) -> bool { self.queue.is_empty() }
    pub fn size_bytes(&self) -> usize { self.current_bytes }
    pub fn pkt_limit(&self) -> u32 { self.pkt_limit }
    pub fn is_congested(&self) -> bool { self.congested }
    pub fn peek(&self) -> Option<&PktqPacket> { self.queue.front() }
    pub fn stats(&self) -> PktqStats { self.stats }

    fn update_congestion(&mut self) {
        if self.current_bytes >= self.high_watermark_bytes && self.high_watermark_bytes > 0 {
            self.congested = true;
        } else if self.current_bytes <= self.low_watermark_bytes {
            self.congested = false;
        }
    }

    pub fn enq(&mut self, pkt: PktqPacket) -> Result<(), PktqError> {
        let pkt_bytes = pkt.len_bytes();
        if pkt_bytes > self.byte_limit {
            self.stats.dropped_tail += 1;
            return Err(PktqError::PacketTooLarge);
        }
        let over_pkt = self.pkt_limit != NX_PKTQ_NO_LIMIT && self.queue.len() >= self.pkt_limit as usize;
        let over_byte = self.current_bytes.saturating_add(pkt_bytes) > self.byte_limit;
        if over_pkt || over_byte {
            match self.drop_policy {
                PktqDropPolicy::DropTail => {
                    self.stats.dropped_tail += 1;
                    return Err(PktqError::DroppedTail);
                }
                PktqDropPolicy::AqmDropHead => {
                    while (self.pkt_limit != NX_PKTQ_NO_LIMIT && self.queue.len() >= self.pkt_limit as usize)
                        || self.current_bytes.saturating_add(pkt_bytes) > self.byte_limit
                    {
                        if let Some(old) = self.queue.pop_front() {
                            self.current_bytes = self.current_bytes.saturating_sub(old.len_bytes());
                            self.stats.dropped_aqm += 1;
                        } else {
                            break;
                        }
                    }
                }
            }
        }
        self.current_bytes = self.current_bytes.saturating_add(pkt_bytes);
        self.queue.push_back(pkt);
        self.stats.enqueued += 1;
        self.update_congestion();
        Ok(())
    }

    pub fn deq(&mut self) -> Option<PktqPacket> {
        let pkt = self.queue.pop_front()?;
        self.current_bytes = self.current_bytes.saturating_sub(pkt.len_bytes());
        self.stats.dequeued += 1;
        self.update_congestion();
        Some(pkt)
    }

    pub fn deq_batch(&mut self, max_count: usize) -> Vec<PktqPacket> {
        let mut out = Vec::new();
        for _ in 0..max_count {
            match self.deq() { Some(p) => out.push(p), None => break }
        }
        out
    }

    pub fn deq_all(&mut self) -> Vec<PktqPacket> { self.deq_batch(self.queue.len()) }

    pub fn concat(&mut self, other: &mut Self) {
        while let Some(p) = other.deq() { let _ = self.enq(p); }
    }

    pub fn purge(&mut self) -> usize {
        let n = self.queue.len();
        self.queue.clear();
        self.current_bytes = 0;
        self.congested = false;
        self.stats.purged += n as u64;
        n
    }
}

/// Multi-class strict-priority packet queue bank built on `NxPktq`.
#[derive(Debug, Clone)]
pub struct MultiClassNxPktq { classes: Vec<NxPktq> }

impl MultiClassNxPktq {
    pub fn new(
        num_classes: usize, pkt_limit: u32, byte_limit: usize,
        high_watermark_bytes: usize, low_watermark_bytes: usize, drop_policy: PktqDropPolicy,
    ) -> Self {
        let mut classes = Vec::with_capacity(num_classes);
        for _ in 0..num_classes {
            classes.push(NxPktq::new(pkt_limit, byte_limit, high_watermark_bytes, low_watermark_bytes, drop_policy));
        }
        Self { classes }
    }

    pub fn enq(&mut self, pkt: PktqPacket) -> Result<(), PktqError> {
        let idx = (pkt.class_idx as usize).min(self.classes.len().saturating_sub(1));
        self.classes[idx].enq(pkt)
    }

    pub fn deq_highest(&mut self) -> Option<PktqPacket> {
        for q in self.classes.iter_mut().rev() {
            if let Some(p) = q.deq() { return Some(p); }
        }
        None
    }

    pub fn deq_batch_priority(&mut self, max_count: usize) -> Vec<PktqPacket> {
        let mut out = Vec::new();
        for _ in 0..max_count {
            match self.deq_highest() { Some(p) => out.push(p), None => break }
        }
        out
    }

    pub fn class_queue(&self, class_idx: usize) -> Option<&NxPktq> { self.classes.get(class_idx) }
}

// ---------------------------------------------------------------------------
// 3. IEEE 802.2 LLC & SNAP Frame Codec (bsd/net/if_llc.h)
// ---------------------------------------------------------------------------

pub const LLC_ISFRAMELEN: usize = 4;
pub const LLC_UFRAMELEN: usize = 3;
pub const LLC_FRMRLEN: usize = 7;
pub const LLC_SNAPFRAMELEN: usize = 8;

pub const LLC_UI: u8 = 0x03;
pub const LLC_UI_P: u8 = 0x13;
pub const LLC_DISC: u8 = 0x43;
pub const LLC_UA: u8 = 0x63;
pub const LLC_TEST: u8 = 0xE3;
pub const LLC_FRMR: u8 = 0x87;
pub const LLC_DM: u8 = 0x0F;
pub const LLC_XID: u8 = 0xAF;
pub const LLC_SABME: u8 = 0x6F;
pub const LLC_RR: u8 = 0x01;
pub const LLC_RNR: u8 = 0x05;
pub const LLC_REJ: u8 = 0x09;
pub const LLC_INFO: u8 = 0x00;
pub const LLC_8021D_LSAP: u8 = 0x42;
pub const LLC_X25_LSAP: u8 = 0x7E;
pub const LLC_SNAP_LSAP: u8 = 0xAA;
pub const LLC_ISO_LSAP: u8 = 0xFE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LlcError { BufferTooShort, NotSnap }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LlcHeader {
    Unnumbered { dsap: u8, ssap: u8, control: u8 },
    Snap { dsap: u8, ssap: u8, control: u8, oui: [u8; 3], ether_type: u16 },
    Supervisory { dsap: u8, ssap: u8, control: u8, nr_x2: u8 },
    Information { dsap: u8, ssap: u8, ns_x2: u8, nr_x2: u8 },
}

pub fn encode_llc_frame(hdr: &LlcHeader, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(LLC_SNAPFRAMELEN + payload.len());
    match *hdr {
        LlcHeader::Unnumbered { dsap, ssap, control } => buf.extend_from_slice(&[dsap, ssap, control]),
        LlcHeader::Snap { dsap, ssap, control, oui, ether_type } => {
            buf.extend_from_slice(&[dsap, ssap, control, oui[0], oui[1], oui[2]]);
            buf.extend_from_slice(&ether_type.to_be_bytes());
        }
        LlcHeader::Supervisory { dsap, ssap, control, nr_x2 } => buf.extend_from_slice(&[dsap, ssap, control, nr_x2]),
        LlcHeader::Information { dsap, ssap, ns_x2, nr_x2 } => buf.extend_from_slice(&[dsap, ssap, ns_x2, nr_x2]),
    }
    buf.extend_from_slice(payload);
    buf
}

pub fn decode_llc_frame(buf: &[u8]) -> Result<(LlcHeader, &[u8]), LlcError> {
    if buf.len() < LLC_UFRAMELEN { return Err(LlcError::BufferTooShort); }
    let (dsap, ssap, control) = (buf[0], buf[1], buf[2]);
    if (control & 0x01) == 0 {
        if buf.len() < LLC_ISFRAMELEN { return Err(LlcError::BufferTooShort); }
        return Ok((LlcHeader::Information { dsap, ssap, ns_x2: control, nr_x2: buf[3] }, &buf[LLC_ISFRAMELEN..]));
    }
    if (control & 0x03) == 0x01 {
        if buf.len() < LLC_ISFRAMELEN { return Err(LlcError::BufferTooShort); }
        return Ok((LlcHeader::Supervisory { dsap, ssap, control, nr_x2: buf[3] }, &buf[LLC_ISFRAMELEN..]));
    }
    if dsap == LLC_SNAP_LSAP && ssap == LLC_SNAP_LSAP && control == LLC_UI {
        if buf.len() < LLC_SNAPFRAMELEN { return Err(LlcError::BufferTooShort); }
        return Ok((
            LlcHeader::Snap {
                dsap, ssap, control, oui: [buf[3], buf[4], buf[5]],
                ether_type: u16::from_be_bytes([buf[6], buf[7]]),
            },
            &buf[LLC_SNAPFRAMELEN..],
        ));
    }
    Ok((LlcHeader::Unnumbered { dsap, ssap, control }, &buf[LLC_UFRAMELEN..]))
}

pub fn encode_snap_frame(oui: [u8; 3], ether_type: u16, payload: &[u8]) -> Vec<u8> {
    encode_llc_frame(&LlcHeader::Snap { dsap: LLC_SNAP_LSAP, ssap: LLC_SNAP_LSAP, control: LLC_UI, oui, ether_type }, payload)
}

pub fn decode_snap_frame(buf: &[u8]) -> Result<([u8; 3], u16, &[u8]), LlcError> {
    match decode_llc_frame(buf)? {
        (LlcHeader::Snap { oui, ether_type, .. }, rest) => Ok((oui, ether_type, rest)),
        _ => Err(LlcError::NotSnap),
    }
}

// ---------------------------------------------------------------------------
// 4. Multicast List Synchronizer (bsd/net/multicast_list.h)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MulticastDiff { pub added: Vec<[u8; 6]>, pub removed: Vec<[u8; 6]> }

#[derive(Debug, Default)]
pub struct MulticastList { programmed: BTreeMap<[u8; 6], u32> }

impl MulticastList {
    pub fn new() -> Self { Self::default() }
    pub fn multicast_list_init(&mut self) { self.programmed.clear(); }
    pub fn ref_count(&self, mac: [u8; 6]) -> u32 { self.programmed.get(&mac).copied().unwrap_or(0) }
    pub fn programmed_macs(&self) -> Vec<[u8; 6]> { self.programmed.keys().copied().collect() }

    /// Programs the target list to match `desired_macs` (multiplicity tracked as refcounts)
    /// and returns exact sorted `(added, removed)` MAC diffs for the hardware interface.
    pub fn multicast_list_program(&mut self, desired_macs: &[[u8; 6]]) -> MulticastDiff {
        let mut desired_counts: BTreeMap<[u8; 6], u32> = BTreeMap::new();
        for mac in desired_macs { *desired_counts.entry(*mac).or_insert(0) += 1; }
        let existing_keys: BTreeSet<[u8; 6]> = self.programmed.keys().copied().collect();
        let desired_keys: BTreeSet<[u8; 6]> = desired_counts.keys().copied().collect();
        let added = desired_keys.difference(&existing_keys).copied().collect();
        let removed = existing_keys.difference(&desired_keys).copied().collect();
        self.programmed = desired_counts;
        MulticastDiff { added, removed }
    }

    pub fn multicast_list_remove(&mut self) -> Vec<[u8; 6]> {
        let removed = self.programmed.keys().copied().collect();
        self.programmed.clear();
        removed
    }
}

// ---------------------------------------------------------------------------
// 5. Serialized Network Workqueue (bsd/net/nwk_wq.h)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NwkWqEvent {
    MulticastSync { if_index: u32 },
    TrafficRuleNotify { uuid: [u8; 16], flags: u32 },
    Custom { tag: u32, arg: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NwkWqEntry { pub seq: u64, pub event: NwkWqEvent, pub enqueued_tick: u64 }

#[derive(Debug, Default)]
pub struct NwkWq { queue: VecDeque<NwkWqEntry>, next_seq: u64, dispatched_count: u64 }

impl NwkWq {
    pub fn new() -> Self { Self::default() }

    pub fn enqueue(&mut self, event: NwkWqEvent, tick: u64) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        self.queue.push_back(NwkWqEntry { seq, event, enqueued_tick: tick });
        seq
    }

    pub fn len(&self) -> usize { self.queue.len() }
    pub fn is_empty(&self) -> bool { self.queue.is_empty() }
    pub fn dispatched_count(&self) -> u64 { self.dispatched_count }

    pub fn drain_one(&mut self) -> Option<NwkWqEntry> {
        let entry = self.queue.pop_front()?;
        self.dispatched_count += 1;
        Some(entry)
    }

    pub fn drain_all_with<F: FnMut(NwkWqEntry)>(&mut self, mut f: F) -> usize {
        let mut count = 0usize;
        while let Some(entry) = self.drain_one() { f(entry); count += 1; }
        count
    }
}
