#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity for:
//! - `bsd/skywalk/packet/{packet_common,packet_queue,pbufpool_var}.h`
//! - `bsd/net/{devtimer,etherdefs,netsrc,raw_cb,sockaddr_utils}.h`
extern crate alloc;
use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

// Skywalk packet_common.h / os_packet_private.h / os_packet.h
pub const PKT_F_FLOW_ID: u64 = 0x0000_0000_0000_0001;
pub const PKT_F_FLOW_ADV: u64 = 0x0000_0000_0000_0002;
pub const PKT_F_WAKE_PKT: u64 = 0x0000_0000_0000_0400;
pub const PKT_F_BACKGROUND: u64 = 0x0000_0000_0000_8000;
pub const PKT_F_KEEPALIVE: u64 = 0x0000_0000_0004_0000;
pub const PKT_F_REALTIME: u64 = 0x0000_0000_0008_0000;
pub const PKT_F_REXMT: u64 = 0x0000_0000_0020_0000;
pub const PKT_F_TX_COMPL_TS_REQ: u64 = 0x0000_0000_0080_0000;
pub const PKT_F_TS_VALID: u64 = 0x0000_0000_0100_0000;
pub const PKT_F_NEW_FLOW: u64 = 0x0000_0000_0400_0000;
pub const PKT_F_START_SEQ: u64 = 0x0000_0000_0800_0000;
pub const PKT_F_LAST_PKT: u64 = 0x0000_0000_1000_0000;
pub const PKT_F_OPT_GROUP_START: u64 = 0x0000_0001_0000_0000;
pub const PKT_F_OPT_GROUP_END: u64 = 0x0000_0002_0000_0000;
pub const PKT_F_OPT_EXPIRE_TS: u64 = 0x0000_0004_0000_0000;
pub const PKT_F_OPT_TOKEN: u64 = 0x0000_0008_0000_0000;
pub const PKT_F_TRUNCATED: u64 = 0x0000_0080_0000_0000;
pub const PKT_F_PROMISC: u64 = 0x0000_0200_0000_0000;
pub const PKT_F_OPT_VLTAG: u64 = 0x0000_0400_0000_0000;
pub const PKT_F_OPT_EXP_ACTION: u64 = 0x0000_2000_0000_0000;
pub const PKT_F_OPT_APP_METADATA: u64 = 0x0000_4000_0000_0000;
pub const PKT_F_L4S: u64 = 0x0000_8000_0000_0000;
pub const PKT_F_OPT_TX_TIMESTAMP: u64 = 0x0001_0000_0000_0000;
pub const PKT_F_ULPN: u64 = 0x0004_0000_0000_0000;
pub const PKT_F_OPT_DATA: u64 = PKT_F_OPT_GROUP_START | PKT_F_OPT_GROUP_END | PKT_F_OPT_EXPIRE_TS
    | PKT_F_OPT_TOKEN | PKT_F_OPT_VLTAG | PKT_F_OPT_EXP_ACTION | PKT_F_OPT_APP_METADATA | PKT_F_OPT_TX_TIMESTAMP;
pub const PKT_F_USER_MASK: u64 = PKT_F_BACKGROUND | PKT_F_REALTIME | PKT_F_REXMT | PKT_F_LAST_PKT
    | PKT_F_OPT_DATA | PKT_F_PROMISC | PKT_F_TRUNCATED | PKT_F_WAKE_PKT | PKT_F_L4S | PKT_F_ULPN;

pub const KPKT_SC_MAX_CLASSES: usize = 10;
pub const KPKT_SC_UNSPEC: i32 = -1;
pub const KPKT_SC_BE: u32 = 0x0000_0000;
pub const KPKT_SC_BK_SYS: u32 = 0x0008_0090;
pub const KPKT_SC_BK: u32 = 0x0010_0080;
pub const KPKT_SC_RD: u32 = 0x0018_0010;
pub const KPKT_SC_OAM: u32 = 0x0020_0020;
pub const KPKT_SC_AV: u32 = 0x0028_0120;
pub const KPKT_SC_RV: u32 = 0x0030_0110;
pub const KPKT_SC_VI: u32 = 0x0038_0100;
pub const KPKT_SC_SIG: u32 = 0x0038_0130;
pub const KPKT_SC_VO: u32 = 0x0040_0180;
pub const KPKT_SC_CTL: u32 = 0x0048_0190;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WmmAc { Background = 0, BestEffort = 1, Video = 2, Voice = 3 }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceClassQos { pub dscp: u8, pub wmm_ac: WmmAc }

#[inline]
pub const fn kpkt_sc_valid(sc: u32) -> bool {
    matches!(sc, KPKT_SC_BK_SYS | KPKT_SC_BK | KPKT_SC_BE | KPKT_SC_RD | KPKT_SC_OAM
        | KPKT_SC_AV | KPKT_SC_RV | KPKT_SC_VI | KPKT_SC_SIG | KPKT_SC_VO | KPKT_SC_CTL)
}

#[inline]
pub const fn kpkt_svc_idx(sc: u32) -> u32 { ((sc >> 16) & 0xff) >> 3 }

/// Maps Darwin `KPKT_SC_*` service class to RFC 4594 DSCP and IEEE 802.11e WMM AC.
pub const fn kpkt_sc_to_qos(sc: u32) -> ServiceClassQos {
    match sc {
        KPKT_SC_BK_SYS => ServiceClassQos { dscp: 8, wmm_ac: WmmAc::Background },
        KPKT_SC_BK => ServiceClassQos { dscp: 10, wmm_ac: WmmAc::Background },
        KPKT_SC_RD => ServiceClassQos { dscp: 18, wmm_ac: WmmAc::BestEffort },
        KPKT_SC_OAM => ServiceClassQos { dscp: 16, wmm_ac: WmmAc::BestEffort },
        KPKT_SC_AV => ServiceClassQos { dscp: 26, wmm_ac: WmmAc::Video },
        KPKT_SC_RV => ServiceClassQos { dscp: 34, wmm_ac: WmmAc::Video },
        KPKT_SC_VI => ServiceClassQos { dscp: 32, wmm_ac: WmmAc::Video },
        KPKT_SC_SIG => ServiceClassQos { dscp: 40, wmm_ac: WmmAc::Video },
        KPKT_SC_VO => ServiceClassQos { dscp: 46, wmm_ac: WmmAc::Voice },
        KPKT_SC_CTL => ServiceClassQos { dscp: 48, wmm_ac: WmmAc::Voice },
        _ => ServiceClassQos { dscp: 0, wmm_ac: WmmAc::BestEffort },
    }
}

// Skywalk packet_queue.h (`KPKTQ_*` / `struct pktq`)
#[derive(Debug, Clone, Default)]
pub struct PktQueue<T> { inner: VecDeque<T> }

impl<T> PktQueue<T> {
    pub const fn new() -> Self { Self { inner: VecDeque::new() } }
    #[inline] pub fn is_empty(&self) -> bool { self.inner.is_empty() }
    #[inline] pub fn len(&self) -> usize { self.inner.len() }
    #[inline] pub fn enqueue(&mut self, pkt: T) { self.inner.push_back(pkt); }
    #[inline] pub fn prepend(&mut self, pkt: T) { self.inner.push_front(pkt); }
    #[inline] pub fn dequeue(&mut self) -> Option<T> { self.inner.pop_front() }
    pub fn concat(&mut self, other: &mut Self) {
        while let Some(pkt) = other.inner.pop_front() { self.inner.push_back(pkt); }
    }
}

// Skywalk pbufpool_var.h (`PPF_*`, slab-backed `PpBufPool` + per-CPU magazines)
pub const PBUFPOOL_MAX_BUF_REGIONS: usize = 2;
pub const PPF_EXTERNAL: u32 = 0x1;
pub const PPF_CLOSED: u32 = 0x2;
pub const PPF_MONOLITHIC: u32 = 0x4;
pub const PPF_TRUNCATED_BUF: u32 = 0x8;
pub const PPF_KERNEL: u32 = 0x10;
pub const PPF_BUFFER_ON_DEMAND: u32 = 0x20;
pub const PPF_BATCH: u32 = 0x40;
pub const PPF_DYNAMIC: u32 = 0x80;
pub const PPF_LARGE_BUF: u32 = 0x100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PpBufHandle { pub index: u32, pub generation: u32 }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PpError { PoolClosed, OutOfMemory, InvalidHandle, DoubleFree }

struct PpSlot { data: Vec<u8>, generation: u32, in_use: bool, in_magazine: bool }

pub struct PpBufPool {
    flags: u32,
    buf_size: usize,
    mag_cap: usize,
    slots: Vec<PpSlot>,
    slab_free: Vec<u32>,
    magazines: Vec<Vec<u32>>,
    live_count: usize,
    total_allocs: u64,
    total_frees: u64,
}

impl PpBufPool {
    pub fn new(capacity: usize, buf_size: usize, num_cpus: usize, mag_cap: usize, flags: u32) -> Self {
        let cpus = num_cpus.max(1);
        let mut slots = Vec::with_capacity(capacity);
        let mut slab_free = Vec::with_capacity(capacity);
        for i in 0..capacity {
            slots.push(PpSlot { data: vec![0u8; buf_size], generation: 1, in_use: false, in_magazine: false });
            slab_free.push((capacity - 1 - i) as u32);
        }
        let magazines = (0..cpus).map(|_| Vec::with_capacity(mag_cap)).collect();
        Self { flags, buf_size, mag_cap, slots, slab_free, magazines, live_count: 0, total_allocs: 0, total_frees: 0 }
    }

    #[inline] pub fn flags(&self) -> u32 { self.flags }
    #[inline] pub fn buf_size(&self) -> usize { self.buf_size }
    #[inline] pub fn live_count(&self) -> usize { self.live_count }
    #[inline] pub fn has_leaks(&self) -> bool { self.live_count != 0 }
    pub fn magazine_len(&self, cpu_id: usize) -> usize { self.magazines[cpu_id % self.magazines.len()].len() }
    pub fn slab_free_len(&self) -> usize { self.slab_free.len() }

    pub fn alloc_for_cpu(&mut self, cpu_id: usize) -> Result<PpBufHandle, PpError> {
        if (self.flags & PPF_CLOSED) != 0 { return Err(PpError::PoolClosed); }
        let cpu = cpu_id % self.magazines.len();
        let idx = if let Some(cached) = self.magazines[cpu].pop() {
            self.slots[cached as usize].in_magazine = false;
            cached
        } else if let Some(fresh) = self.slab_free.pop() {
            fresh
        } else {
            return Err(PpError::OutOfMemory);
        };
        let slot = &mut self.slots[idx as usize];
        slot.in_use = true;
        slot.data.fill(0);
        self.live_count += 1;
        self.total_allocs += 1;
        Ok(PpBufHandle { index: idx, generation: slot.generation })
    }

    pub fn free_for_cpu(&mut self, cpu_id: usize, handle: PpBufHandle) -> Result<(), PpError> {
        let Some(slot) = self.slots.get_mut(handle.index as usize) else { return Err(PpError::InvalidHandle); };
        if !slot.in_use {
            return Err(if slot.generation > handle.generation { PpError::DoubleFree } else { PpError::InvalidHandle });
        }
        if slot.generation != handle.generation { return Err(PpError::InvalidHandle); }
        slot.in_use = false;
        slot.generation = slot.generation.wrapping_add(1).max(1);
        self.live_count -= 1;
        self.total_frees += 1;
        let cpu = cpu_id % self.magazines.len();
        if (self.flags & PPF_CLOSED) == 0 && self.magazines[cpu].len() < self.mag_cap {
            slot.in_magazine = true;
            self.magazines[cpu].push(handle.index);
        } else {
            self.slab_free.push(handle.index);
        }
        Ok(())
    }

    pub fn data(&self, handle: PpBufHandle) -> Result<&[u8], PpError> {
        let slot = self.slots.get(handle.index as usize).ok_or(PpError::InvalidHandle)?;
        if !slot.in_use || slot.generation != handle.generation { return Err(PpError::InvalidHandle); }
        Ok(&slot.data)
    }

    pub fn data_mut(&mut self, handle: PpBufHandle) -> Result<&mut [u8], PpError> {
        let slot = self.slots.get_mut(handle.index as usize).ok_or(PpError::InvalidHandle)?;
        if !slot.in_use || slot.generation != handle.generation { return Err(PpError::InvalidHandle); }
        Ok(&mut slot.data)
    }

    pub fn reap_caches(&mut self) -> usize {
        let mut reaped = 0usize;
        for mag in &mut self.magazines {
            while let Some(idx) = mag.pop() {
                self.slots[idx as usize].in_magazine = false;
                self.slab_free.push(idx);
                reaped += 1;
            }
        }
        reaped
    }

    pub fn close(&mut self) { self.flags |= PPF_CLOSED; self.reap_caches(); }
    pub fn stats(&self) -> (u64, u64, usize) { (self.total_allocs, self.total_frees, self.live_count) }
}

// bsd/net/devtimer.h
pub const DEVTIMER_USECS_PER_SEC: u64 = 1_000_000;

#[derive(Debug, Clone)]
pub struct DevTimer {
    valid: bool,
    refcnt: u32,
    enabled: bool,
    generation: u64,
    deadline_us: Option<u64>,
    fires: u64,
    cancels: u64,
}

impl Default for DevTimer { fn default() -> Self { Self::new() } }

impl DevTimer {
    pub const fn new() -> Self {
        Self { valid: true, refcnt: 1, enabled: false, generation: 0, deadline_us: None, fires: 0, cancels: 0 }
    }
    #[inline] pub const fn is_valid(&self) -> bool { self.valid }
    #[inline] pub const fn is_enabled(&self) -> bool { self.enabled }
    #[inline] pub const fn generation(&self) -> u64 { self.generation }
    #[inline] pub const fn fires(&self) -> u64 { self.fires }
    #[inline] pub const fn cancels(&self) -> u64 { self.cancels }
    pub fn retain(&mut self) { self.refcnt = self.refcnt.saturating_add(1); }
    pub fn release(&mut self) -> u32 { self.refcnt = self.refcnt.saturating_sub(1); self.refcnt }

    pub fn set_absolute(&mut self, abs_us: u64) -> Option<u64> {
        if !self.valid { return None; }
        self.generation = self.generation.wrapping_add(1);
        self.enabled = true;
        self.deadline_us = Some(abs_us);
        Some(self.generation)
    }
    pub fn set_relative(&mut self, now_us: u64, rel_us: u64) -> Option<u64> {
        self.set_absolute(now_us.saturating_add(rel_us))
    }
    pub fn cancel(&mut self) {
        if self.enabled { self.cancels = self.cancels.saturating_add(1); }
        self.enabled = false;
        self.deadline_us = None;
        self.generation = self.generation.wrapping_add(1);
    }
    pub fn invalidate(&mut self) { self.valid = false; self.cancel(); }
    pub fn poll_fire(&mut self, now_us: u64, token: u64) -> bool {
        if !self.valid || !self.enabled || self.generation != token { return false; }
        if let Some(dl) = self.deadline_us {
            if now_us >= dl {
                self.enabled = false;
                self.deadline_us = None;
                self.fires = self.fires.saturating_add(1);
                return true;
            }
        }
        false
    }
}

// bsd/net/etherdefs.h (IEEE 802.3 Ethernet constants & helpers)
pub const ETHER_ADDR_LEN: usize = 6;
pub const ETHER_HDR_LEN: usize = 14;
pub const ETHER_CRC_LEN: usize = 4;
pub const ETHER_MIN_LEN: usize = 64;
pub const ETHER_MAX_LEN: usize = 1518;
pub const EA_GROUP_BYTE: usize = 0;
pub const EA_GROUP_BIT: u8 = 0x01;
pub const EA_LOCAL_BIT: u8 = 0x02;
pub const ETHERTYPE_IP: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_VLAN: u16 = 0x8100;
pub const ETHERTYPE_IPV6: u16 = 0x86DD;
pub const ETHERTYPE_PAE: u16 = 0x888E;

#[inline] pub const fn ether_is_multicast(mac: [u8; ETHER_ADDR_LEN]) -> bool { (mac[EA_GROUP_BYTE] & EA_GROUP_BIT) != 0 }
#[inline] pub const fn ether_is_broadcast(mac: [u8; ETHER_ADDR_LEN]) -> bool {
    mac[0] == 0xff && mac[1] == 0xff && mac[2] == 0xff && mac[3] == 0xff && mac[4] == 0xff && mac[5] == 0xff
}
#[inline] pub const fn ether_is_locally_administered(mac: [u8; ETHER_ADDR_LEN]) -> bool { (mac[EA_GROUP_BYTE] & EA_LOCAL_BIT) != 0 }
#[inline] pub const fn ether_is_unicast(mac: [u8; ETHER_ADDR_LEN]) -> bool { !ether_is_multicast(mac) }
#[inline] pub const fn ether_oui(mac: [u8; ETHER_ADDR_LEN]) -> [u8; 3] { [mac[0], mac[1], mac[2]] }

// bsd/net/netsrc.h (RFC 6724 source-address selection)
pub const NETSRC_CTLNAME: &str = "com.apple.netsrc";
pub const NETSRC_VERSION1: u32 = 1;
pub const NETSRC_VERSION2: u32 = 2;
pub const NETSRC_CURVERS: u32 = NETSRC_VERSION2;
pub const NETSRC_FLAG_IP6_TENTATIVE: u32 = 0x0000_0001;
pub const NETSRC_FLAG_IP6_TEMPORARY: u32 = 0x0000_0002;
pub const NETSRC_FLAG_IP6_DEPRECATED: u32 = 0x0000_0004;
pub const NETSRC_FLAG_IP6_OPTIMISTIC: u32 = 0x0000_0008;
pub const NETSRC_FLAG_IP6_SECURED: u32 = 0x0000_0010;
pub const NETSRC_FLAG_ROUTEABLE: u32 = 0x0000_0020;
pub const NETSRC_FLAG_DIRECT: u32 = 0x0000_0040;
pub const NETSRC_FLAG_AWDL: u32 = 0x0000_0080;
pub const NETSRC_FLAG_IP6_DYNAMIC: u32 = 0x0000_0100;
pub const NETSRC_FLAG_IP6_AUTOCONF: u32 = 0x0000_0200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetSrcAddr { V4([u8; 4]), V6([u8; 16]) }

impl NetSrcAddr {
    pub fn as_v6_mapped(&self) -> [u8; 16] {
        match *self {
            Self::V6(b) => b,
            Self::V4(b) => [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, b[0], b[1], b[2], b[3]],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetSrcReq { pub ver: u32, pub ifscope: u32, pub dst: NetSrcAddr }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetSrcCandidate {
    pub src: NetSrcAddr, pub flags: u32, pub ifindex: u16,
    pub min_rtt: u32, pub conn_attempts: u32, pub conn_successes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetSrcRep {
    pub src: NetSrcAddr, pub min_rtt: u32, pub conn_attempts: u32, pub conn_successes: u32,
    pub flags: u32, pub label: u16, pub precedence: u16, pub dstlabel: u16, pub dstprecedence: u16, pub ifindex: u16,
}

/// Returns RFC 6724 Section 2.1 default policy `(label, precedence)`.
pub fn rfc6724_policy(addr: NetSrcAddr) -> (u16, u16) {
    let b = addr.as_v6_mapped();
    if b == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] { return (0, 50); }
    if b[..10] == [0; 10] && b[10] == 0xff && b[11] == 0xff { return (4, 35); }
    if b[0] == 0x20 && b[1] == 0x02 { return (2, 30); }
    if b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00 { return (5, 5); }
    if (b[0] & 0xfe) == 0xfc { return (13, 3); }
    (1, 40)
}

pub fn rfc6724_scope(addr: NetSrcAddr) -> u8 {
    match addr {
        NetSrcAddr::V4(b) => if b[0] == 127 || (b[0] == 169 && b[1] == 254) { 2 } else { 14 },
        NetSrcAddr::V6(b) => {
            if b == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) { 2 } else { 14 }
        }
    }
}

pub fn common_prefix_len(a: NetSrcAddr, b: NetSrcAddr) -> u8 {
    let (ab, bb, mut bits) = (a.as_v6_mapped(), b.as_v6_mapped(), 0u8);
    for i in 0..16 {
        let diff = ab[i] ^ bb[i];
        if diff == 0 { bits += 8; } else { bits += diff.leading_zeros() as u8; break; }
    }
    bits
}

pub fn netsrc_select_best(req: &NetSrcReq, candidates: &[NetSrcCandidate]) -> Option<NetSrcRep> {
    let (dst_label, dst_prec) = rfc6724_policy(req.dst);
    let dst_scope = rfc6724_scope(req.dst);
    let mut best: Option<((u8, u8, u8, u8, u8, u8, u8), NetSrcRep)> = None;
    for c in candidates {
        if (req.ifscope != 0 && u32::from(c.ifindex) != req.ifscope) || (c.flags & NETSRC_FLAG_IP6_TENTATIVE) != 0 {
            continue;
        }
        let (s_label, s_prec) = rfc6724_policy(c.src);
        let key = (
            u8::from(c.src == req.dst),
            u8::from(rfc6724_scope(c.src) == dst_scope),
            u8::from((c.flags & NETSRC_FLAG_IP6_DEPRECATED) == 0),
            u8::from(s_label == dst_label),
            s_prec as u8,
            u8::from((c.flags & NETSRC_FLAG_IP6_TEMPORARY) == 0),
            common_prefix_len(c.src, req.dst),
        );
        let rep = NetSrcRep {
            src: c.src, min_rtt: c.min_rtt, conn_attempts: c.conn_attempts, conn_successes: c.conn_successes,
            flags: c.flags, label: s_label, precedence: s_prec, dstlabel: dst_label, dstprecedence: dst_prec, ifindex: c.ifindex,
        };
        if best.as_ref().is_none_or(|(bk, _)| key > *bk) { best = Some((key, rep)); }
    }
    best.map(|(_, rep)| rep)
}

// bsd/net/raw_cb.h & bsd/net/sockaddr_utils.h
pub const RAW_SENDSPACE: usize = 8192;
pub const RAW_RCVSPACE: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawCb {
    pub socket_id: u32, pub family: u16, pub protocol: u16,
    pub local_addr: Option<NetSrcAddr>, pub foreign_addr: Option<NetSrcAddr>, pub gencnt: u64,
}

pub fn raw_cb_matches(cb: &RawCb, family: u16, protocol: u16, src: NetSrcAddr, dst: NetSrcAddr) -> bool {
    cb.family == family
        && (cb.protocol == 0 || cb.protocol == protocol)
        && cb.local_addr.is_none_or(|a| a == dst)
        && cb.foreign_addr.is_none_or(|a| a == src)
}

pub fn raw_cb_fanout(cbs: &[RawCb], family: u16, protocol: u16, src: NetSrcAddr, dst: NetSrcAddr) -> Vec<u32> {
    cbs.iter().filter(|cb| raw_cb_matches(cb, family, protocol, src, dst)).map(|cb| cb.socket_id).collect()
}

pub const AF_UNSPEC: u8 = 0;
pub const AF_UNIX: u8 = 1;
pub const AF_INET: u8 = 2;
pub const AF_LINK: u8 = 18;
pub const AF_INET6: u8 = 30;
pub const SA_MAX_LEN: usize = 128;

pub fn sockaddr_validate(buf: &[u8]) -> Result<(u8, u8), &'static str> {
    if buf.len() < 2 { return Err("sockaddr buffer shorter than header"); }
    let (sa_len, sa_family) = (buf[0] as usize, buf[1]);
    if sa_len < 2 || sa_len > buf.len() || sa_len > SA_MAX_LEN { return Err("invalid sa_len bounds"); }
    match sa_family {
        AF_INET if sa_len < 16 => return Err("AF_INET sa_len < 16"),
        AF_INET6 if sa_len < 28 => return Err("AF_INET6 sa_len < 28"),
        _ => {}
    }
    Ok((buf[0], sa_family))
}

pub fn sockaddr_equal(a: &[u8], b: &[u8]) -> bool {
    let (Ok((alen, afam)), Ok((blen, bfam))) = (sockaddr_validate(a), sockaddr_validate(b)) else { return false; };
    alen == blen && afam == bfam && a[..alen as usize] == b[..blen as usize]
}
