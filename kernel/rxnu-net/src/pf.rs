//! Stage M58 (`v10.3.0`) — Darwin `/dev/pf` Stateful & Stateless IPv4/IPv6 Packet Filter Engine
//! (`xnu/bsd/net/pf.c`, `xnu/bsd/net/pf_ioctl.c`, `xnu/bsd/net/pfvar.h`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqSpinLock;

use crate::consts::*;
use crate::consts_route::{AF_INET6, IPPROTO_ICMPV6};
use crate::pf_consts::*;

/// Canonical 96-byte `/dev/pf` rule record (`PfRuleIoctlWire`):
/// - `0..4`: `ticket: u32`
/// - `4..8`: `nr: u32`
/// - `8`: `action` (`PF_PASS = 0`, `PF_DROP = 1`)
/// - `9`: `direction` (`PF_INOUT = 0`, `PF_IN = 1`, `PF_OUT = 2`)
/// - `10`: `af` (`0` = any, `AF_INET = 2`, `AF_INET6 = 30`)
/// - `11`: `proto` (`0` = any, `IPPROTO_ICMP = 1`, `TCP = 6`, `UDP = 17`, `ICMPV6 = 58`)
/// - `12`: `keep_state` (`PF_STATE_NONE = 0`, `PF_STATE_NORMAL = 1`)
/// - `13`: `src_prefix_len` (`0..=128`; for `AF_INET`, `0..=32`)
/// - `14`: `dst_prefix_len` (`0..=128`; for `AF_INET`, `0..=32`)
/// - `15`: `flags` (`PFRULE_QUICK = 0x01`)
/// - `16..18`: `src_port_lo: u16` (LE; `0` = any)
/// - `18..20`: `src_port_hi: u16` (LE; `0` = single/any)
/// - `20..22`: `dst_port_lo: u16` (LE; `0` = any)
/// - `22..24`: `dst_port_hi: u16` (LE; `0` = single/any)
/// - `24..40`: `src_addr: [u8; 16]` (for `AF_INET`, `src_addr[0..4]` holds IPv4 address)
/// - `40..56`: `dst_addr: [u8; 16]` (for `AF_INET`, `dst_addr[0..4]` holds IPv4 address)
/// - `56..72`: `ifname: [u8; 16]` (NUL-padded, all-zero = any interface)
/// - `72..80`: `evaluations: u64`
/// - `80..88`: `packets: u64`
/// - `88..96`: `bytes: u64`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PfRule {
    pub action: u8,
    pub direction: u8,
    pub af: u8,
    pub proto: u8,
    pub keep_state: u8,
    pub src_prefix_len: u8,
    pub dst_prefix_len: u8,
    pub flags: u8,
    pub src_port_lo: u16,
    pub src_port_hi: u16,
    pub dst_port_lo: u16,
    pub dst_port_hi: u16,
    pub src_addr: [u8; 16],
    pub dst_addr: [u8; 16],
    pub ifname: [u8; 16],
    pub evaluations: u64,
    pub packets: u64,
    pub bytes: u64,
}

impl PfRule {
    pub fn decode_ioctl_wire(raw: &[u8]) -> Option<(u32, u32, Self)> {
        if raw.len() < PF_RULE_IOCTL_WIRE_SIZE {
            return None;
        }
        let ticket = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let nr = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let action = raw[8];
        let direction = raw[9];
        let af = raw[10];
        let proto = raw[11];
        if action > PF_SCRUB || direction > PF_OUT {
            return None;
        }
        if af != 0 && af != AF_INET && af != AF_INET6 {
            return None;
        }
        let mut src_addr = [0u8; 16];
        src_addr.copy_from_slice(&raw[24..40]);
        let mut dst_addr = [0u8; 16];
        dst_addr.copy_from_slice(&raw[40..56]);
        let mut ifname = [0u8; 16];
        ifname.copy_from_slice(&raw[56..72]);
        Some((
            ticket,
            nr,
            Self {
                action,
                direction,
                af,
                proto,
                keep_state: raw[12],
                src_prefix_len: raw[13],
                dst_prefix_len: raw[14],
                flags: raw[15],
                src_port_lo: u16::from_le_bytes([raw[16], raw[17]]),
                src_port_hi: u16::from_le_bytes([raw[18], raw[19]]),
                dst_port_lo: u16::from_le_bytes([raw[20], raw[21]]),
                dst_port_hi: u16::from_le_bytes([raw[22], raw[23]]),
                src_addr,
                dst_addr,
                ifname,
                evaluations: 0,
                packets: 0,
                bytes: 0,
            },
        ))
    }

    pub fn encode_ioctl_wire(&self, ticket: u32, nr: u32) -> [u8; PF_RULE_IOCTL_WIRE_SIZE] {
        let mut b = [0u8; PF_RULE_IOCTL_WIRE_SIZE];
        b[0..4].copy_from_slice(&ticket.to_le_bytes());
        b[4..8].copy_from_slice(&nr.to_le_bytes());
        b[8] = self.action;
        b[9] = self.direction;
        b[10] = self.af;
        b[11] = self.proto;
        b[12] = self.keep_state;
        b[13] = self.src_prefix_len;
        b[14] = self.dst_prefix_len;
        b[15] = self.flags;
        b[16..18].copy_from_slice(&self.src_port_lo.to_le_bytes());
        b[18..20].copy_from_slice(&self.src_port_hi.to_le_bytes());
        b[20..22].copy_from_slice(&self.dst_port_lo.to_le_bytes());
        b[22..24].copy_from_slice(&self.dst_port_hi.to_le_bytes());
        b[24..40].copy_from_slice(&self.src_addr);
        b[40..56].copy_from_slice(&self.dst_addr);
        b[56..72].copy_from_slice(&self.ifname);
        b[72..80].copy_from_slice(&self.evaluations.to_le_bytes());
        b[80..88].copy_from_slice(&self.packets.to_le_bytes());
        b[88..96].copy_from_slice(&self.bytes.to_le_bytes());
        b
    }

    #[inline]
    fn matches_ifname(&self, pkt_if: &[u8]) -> bool {
        if self.ifname[0] == 0 {
            return true;
        }
        let rlen = self
            .ifname
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(PF_IFNAMSIZ);
        &self.ifname[..rlen] == pkt_if
    }

    #[inline]
    fn matches_port(lo: u16, hi: u16, port: u16) -> bool {
        if lo == 0 && hi == 0 {
            return true;
        }
        let upper = if hi == 0 { lo } else { hi };
        port >= lo && port <= upper
    }

    #[inline]
    fn matches_prefix(rule_addr: &[u8; 16], prefix_bits: u8, pkt_addr: &[u8; 16], max_bits: u8) -> bool {
        let bits = prefix_bits.min(max_bits);
        if bits == 0 {
            return true;
        }
        let full = (bits / 8) as usize;
        if rule_addr[..full] != pkt_addr[..full] {
            return false;
        }
        let rem = bits % 8;
        if rem > 0 {
            let mask = 0xFFu8 << (8 - rem);
            if (rule_addr[full] & mask) != (pkt_addr[full] & mask) {
                return false;
            }
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn matches_packet(
        &self,
        dir: u8,
        pkt_if: &[u8],
        af: u8,
        proto: u8,
        src_addr: &[u8; 16],
        sport: u16,
        dst_addr: &[u8; 16],
        dport: u16,
    ) -> bool {
        if self.direction != PF_INOUT && self.direction != dir {
            return false;
        }
        if !self.matches_ifname(pkt_if) {
            return false;
        }
        if self.af != 0 && self.af != af {
            return false;
        }
        if self.proto != 0 && self.proto != proto {
            return false;
        }
        let max_bits = if af == AF_INET { 32 } else { 128 };
        if !Self::matches_prefix(&self.src_addr, self.src_prefix_len, src_addr, max_bits) {
            return false;
        }
        if !Self::matches_prefix(&self.dst_addr, self.dst_prefix_len, dst_addr, max_bits) {
            return false;
        }
        if !Self::matches_port(self.src_port_lo, self.src_port_hi, sport) {
            return false;
        }
        if !Self::matches_port(self.dst_port_lo, self.dst_port_hi, dport) {
            return false;
        }
        true
    }
}

/// Canonical bidirectional flow key so reply traffic matches the `keep state` entry in O(log N).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct PfFlowKey {
    af: u8,
    proto: u8,
    addr_a: [u8; 16],
    port_a: u16,
    addr_b: [u8; 16],
    port_b: u16,
}

impl PfFlowKey {
    fn canonical(
        af: u8,
        proto: u8,
        src_addr: [u8; 16],
        sport: u16,
        dst_addr: [u8; 16],
        dport: u16,
    ) -> Self {
        if (src_addr, sport) <= (dst_addr, dport) {
            Self {
                af,
                proto,
                addr_a: src_addr,
                port_a: sport,
                addr_b: dst_addr,
                port_b: dport,
            }
        } else {
            Self {
                af,
                proto,
                addr_a: dst_addr,
                port_a: dport,
                addr_b: src_addr,
                port_b: sport,
            }
        }
    }
}

/// 64-byte state record exported by `DIOCGETSTATES_LITE`.
#[derive(Debug, Clone)]
pub struct PfStateEntry {
    pub state_id: u64,
    pub af: u8,
    pub proto: u8,
    pub direction: u8,
    pub orig_src: [u8; 16],
    pub orig_dst: [u8; 16],
    pub orig_sport: u16,
    pub orig_dport: u16,
    pub packets: u64,
    pub bytes: u64,
    pub last_seen_us: u64,
}

impl PfStateEntry {
    pub fn encode_wire(&self) -> [u8; PF_STATE_WIRE_SIZE] {
        let mut b = [0u8; PF_STATE_WIRE_SIZE];
        b[0..8].copy_from_slice(&self.state_id.to_le_bytes());
        b[8] = self.af;
        b[9] = self.proto;
        b[10] = self.direction;
        b[12..14].copy_from_slice(&self.orig_sport.to_le_bytes());
        b[14..16].copy_from_slice(&self.orig_dport.to_le_bytes());
        b[16..32].copy_from_slice(&self.orig_src);
        b[32..48].copy_from_slice(&self.orig_dst);
        b[48..56].copy_from_slice(&self.packets.to_le_bytes());
        b[56..64].copy_from_slice(&self.bytes.to_le_bytes());
        b
    }
}

struct PfFirewallInner {
    running: bool,
    since_sec: u64,
    next_ticket: u32,
    staged_ticket: u32,
    active_ticket: u32,
    staged_rules: Vec<PfRule>,
    active_rules: Vec<PfRule>,
    states: BTreeMap<PfFlowKey, PfStateEntry>,
    next_state_id: u64,
    counters: [u64; PFRES_MAX],
    fcounters: [u64; FCNT_MAX],
    pcounters: [[[u64; 3]; 2]; 2],
    bcounters: [[u64; 2]; 2],
    ioctl_ops: u64,
}

pub struct PfFirewall {
    running_fast: AtomicBool,
    inner: IrqSpinLock<PfFirewallInner>,
}

impl Default for PfFirewall {
    fn default() -> Self {
        Self::new()
    }
}

impl PfFirewall {
    pub fn new() -> Self {
        Self {
            running_fast: AtomicBool::new(false),
            inner: IrqSpinLock::new(PfFirewallInner {
                running: false,
                since_sec: 0,
                next_ticket: 1,
                staged_ticket: 0,
                active_ticket: 1,
                staged_rules: Vec::new(),
                active_rules: Vec::new(),
                states: BTreeMap::new(),
                next_state_id: 1,
                counters: [0; PFRES_MAX],
                fcounters: [0; FCNT_MAX],
                pcounters: [[[0; 3]; 2]; 2],
                bcounters: [[0; 2]; 2],
                ioctl_ops: 0,
            }),
        }
    }

    #[inline]
    pub fn is_running(&self) -> bool {
        self.running_fast.load(Ordering::Acquire)
    }

    /// `DIOCSTART`: returns `false` (`EEXIST`) if already running.
    pub fn start(&self, now_sec: u64) -> bool {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        if g.running {
            return false;
        }
        g.running = true;
        g.since_sec = now_sec;
        self.running_fast.store(true, Ordering::Release);
        true
    }

    /// `DIOCSTOP`: returns `false` (`ENOENT`) if not running.
    pub fn stop(&self) -> bool {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        if !g.running {
            return false;
        }
        g.running = false;
        self.running_fast.store(false, Ordering::Release);
        true
    }

    pub fn clear_status_counters(&self) {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        g.counters = [0; PFRES_MAX];
        g.fcounters = [0; FCNT_MAX];
        g.pcounters = [[[0; 3]; 2]; 2];
        g.bcounters = [[0; 2]; 2];
    }

    pub fn clear_rule_counters(&self) {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        for r in &mut g.active_rules {
            r.evaluations = 0;
            r.packets = 0;
            r.bytes = 0;
        }
    }

    pub fn begin_rules_transaction(&self) -> u32 {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        let t = g.next_ticket;
        g.next_ticket = g.next_ticket.wrapping_add(1).max(1);
        g.staged_ticket = t;
        g.staged_rules.clear();
        t
    }

    pub fn add_staged_rule(&self, ticket: u32, rule: PfRule) -> Result<u32, ()> {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        if ticket == 0 || ticket != g.staged_ticket {
            return Err(());
        }
        if g.staged_rules.len() >= 256 {
            return Err(());
        }
        let nr = g.staged_rules.len() as u32;
        g.staged_rules.push(rule);
        Ok(nr)
    }

    pub fn commit_rules_transaction(&self, ticket: u32) -> Result<usize, ()> {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        if ticket == 0 || ticket != g.staged_ticket {
            return Err(());
        }
        let committed = core::mem::take(&mut g.staged_rules);
        let count = committed.len();
        g.active_rules = committed;
        g.active_ticket = ticket;
        g.staged_ticket = 0;
        Ok(count)
    }

    pub fn get_active_rules_meta(&self) -> (u32, u32) {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        (g.active_ticket, g.active_rules.len() as u32)
    }

    pub fn get_active_rule(&self, nr: u32) -> Option<(u32, PfRule)> {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        let rule = g.active_rules.get(nr as usize)?.clone();
        Some((g.active_ticket, rule))
    }

    pub fn clear_states(&self) -> u64 {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        let killed = g.states.len() as u64;
        g.states.clear();
        g.fcounters[FCNT_STATE_REMOVALS] += killed;
        killed
    }

    pub fn snapshot_states_wire(&self) -> Vec<u8> {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        let mut out = Vec::with_capacity(g.states.len() * PF_STATE_WIRE_SIZE);
        for st in g.states.values() {
            out.extend_from_slice(&st.encode_wire());
        }
        out
    }

    /// Encodes the exact 440-byte LP64 Darwin `struct pf_status` (`xnu/bsd/net/pfvar.h`).
    pub fn encode_pf_status(&self) -> [u8; PF_STATUS_SIZE] {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        let mut b = [0u8; PF_STATUS_SIZE];
        for (i, &v) in g.counters.iter().enumerate() {
            let off = PF_STATUS_OFF_COUNTERS + i * 8;
            b[off..off + 8].copy_from_slice(&v.to_le_bytes());
        }
        for (i, &v) in g.fcounters.iter().enumerate() {
            let off = PF_STATUS_OFF_FCOUNTERS + i * 8;
            b[off..off + 8].copy_from_slice(&v.to_le_bytes());
        }
        for af in 0..2 {
            for dir in 0..2 {
                let boff = PF_STATUS_OFF_BCOUNTERS + (af * 2 + dir) * 8;
                b[boff..boff + 8].copy_from_slice(&g.bcounters[af][dir].to_le_bytes());
                for act in 0..3 {
                    let poff = PF_STATUS_OFF_PCOUNTERS + ((af * 2 + dir) * 3 + act) * 8;
                    b[poff..poff + 8].copy_from_slice(&g.pcounters[af][dir][act].to_le_bytes());
                }
            }
        }
        b[PF_STATUS_OFF_STATEID..PF_STATUS_OFF_STATEID + 8]
            .copy_from_slice(&g.next_state_id.to_le_bytes());
        b[PF_STATUS_OFF_RUNNING..PF_STATUS_OFF_RUNNING + 4]
            .copy_from_slice(&(u32::from(g.running)).to_le_bytes());
        b[PF_STATUS_OFF_STATES..PF_STATUS_OFF_STATES + 4]
            .copy_from_slice(&(g.states.len() as u32).to_le_bytes());
        b[PF_STATUS_OFF_SINCE..PF_STATUS_OFF_SINCE + 8]
            .copy_from_slice(&g.since_sec.to_le_bytes());
        b[PF_STATUS_OFF_DEBUG..PF_STATUS_OFF_DEBUG + 4].copy_from_slice(&1u32.to_le_bytes());
        b[PF_STATUS_OFF_HOSTID..PF_STATUS_OFF_HOSTID + 4]
            .copy_from_slice(&0x5258_4E55u32.to_le_bytes());
        b[PF_STATUS_OFF_IFNAME..PF_STATUS_OFF_IFNAME + 3].copy_from_slice(b"en0");
        b
    }

    pub fn format_summary(&self) -> String {
        let g = self.inner.lock();
        let v4_pass = g.pcounters[0][0][0] + g.pcounters[0][1][0];
        let v4_drop = g.pcounters[0][0][1] + g.pcounters[0][1][1];
        let v6_pass = g.pcounters[1][0][0] + g.pcounters[1][1][0];
        let v6_drop = g.pcounters[1][0][1] + g.pcounters[1][1][1];
        format!(
            "running={} rules={} states={} matches={} state_searches={} state_inserts={} state_removals={} v4_pass={} v4_drop={} v6_pass={} v6_drop={} ioctl_ops={}",
            u8::from(g.running),
            g.active_rules.len(),
            g.states.len(),
            g.counters[PFRES_MATCH],
            g.fcounters[FCNT_STATE_SEARCH],
            g.fcounters[FCNT_STATE_INSERT],
            g.fcounters[FCNT_STATE_REMOVALS],
            v4_pass,
            v4_drop,
            v6_pass,
            v6_drop,
            g.ioctl_ops,
        )
    }

    /// Evaluates an IPv4 packet (`AF_INET = 2`) against the PF state table and active ruleset.
    /// Returns `PF_PASS` (`0`) or `PF_DROP` (`1`).
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_ipv4(
        &self,
        dir: u8,
        ifname: &[u8],
        proto: u8,
        src_ip: [u8; 4],
        sport: u16,
        dst_ip: [u8; 4],
        dport: u16,
        pkt_bytes: usize,
        now_us: u64,
    ) -> u8 {
        if !self.is_running() {
            return PF_PASS;
        }
        let mut s16 = [0u8; 16];
        s16[0..4].copy_from_slice(&src_ip);
        let mut d16 = [0u8; 16];
        d16[0..4].copy_from_slice(&dst_ip);
        self.evaluate_common(dir, ifname, AF_INET, proto, s16, sport, d16, dport, pkt_bytes, now_us)
    }

    /// Evaluates an IPv6 packet (`AF_INET6 = 30`) against the PF state table and active ruleset.
    /// Returns `PF_PASS` (`0`) or `PF_DROP` (`1`).
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_ipv6(
        &self,
        dir: u8,
        ifname: &[u8],
        proto: u8,
        src_v6: [u8; 16],
        sport: u16,
        dst_v6: [u8; 16],
        dport: u16,
        pkt_bytes: usize,
        now_us: u64,
    ) -> u8 {
        if !self.is_running() {
            return PF_PASS;
        }
        self.evaluate_common(
            dir, ifname, AF_INET6, proto, src_v6, sport, dst_v6, dport, pkt_bytes, now_us,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_common(
        &self,
        dir: u8,
        ifname: &[u8],
        af: u8,
        proto: u8,
        src_addr: [u8; 16],
        sport: u16,
        dst_addr: [u8; 16],
        dport: u16,
        pkt_bytes: usize,
        now_us: u64,
    ) -> u8 {
        let mut g = self.inner.lock();
        if !g.running {
            return PF_PASS;
        }
        let af_idx = usize::from(af == AF_INET6);
        let dir_idx = usize::from(dir == PF_OUT);
        let bytes_u64 = pkt_bytes as u64;
        g.bcounters[af_idx][dir_idx] += bytes_u64;

        // 1. State table lookup precedes ruleset evaluation (Darwin / OpenBSD `pf_test_state_*`).
        g.fcounters[FCNT_STATE_SEARCH] += 1;
        let flow_key = PfFlowKey::canonical(af, proto, src_addr, sport, dst_addr, dport);
        if let Some(st) = g.states.get_mut(&flow_key) {
            st.packets += 1;
            st.bytes += bytes_u64;
            st.last_seen_us = now_us;
            g.pcounters[af_idx][dir_idx][PF_PASS as usize] += 1;
            return PF_PASS;
        }

        // 2. Ruleset evaluation (`PFRULE_QUICK` stops immediately; otherwise last-match wins, default `PF_PASS`).
        let mut matched: Option<(usize, u8, u8)> = None;
        for (idx, rule) in g.active_rules.iter_mut().enumerate() {
            rule.evaluations += 1;
            if rule.matches_packet(dir, ifname, af, proto, &src_addr, sport, &dst_addr, dport) {
                matched = Some((idx, rule.action, rule.keep_state));
                if (rule.flags & PFRULE_QUICK) != 0 {
                    break;
                }
            }
        }

        let (action, keep_state) = if let Some((idx, act, ks)) = matched {
            g.counters[PFRES_MATCH] += 1;
            if let Some(r) = g.active_rules.get_mut(idx) {
                r.packets += 1;
                r.bytes += bytes_u64;
            }
            (act, ks)
        } else {
            (PF_PASS, PF_STATE_NONE)
        };

        if action == PF_DROP {
            g.pcounters[af_idx][dir_idx][PF_DROP as usize] += 1;
            return PF_DROP;
        }

        g.pcounters[af_idx][dir_idx][PF_PASS as usize] += 1;
        if keep_state != PF_STATE_NONE && g.states.len() < 4096 {
            let sid = g.next_state_id;
            g.next_state_id += 1;
            g.fcounters[FCNT_STATE_INSERT] += 1;
            g.states.insert(
                flow_key,
                PfStateEntry {
                    state_id: sid,
                    af,
                    proto,
                    direction: dir,
                    orig_src: src_addr,
                    orig_dst: dst_addr,
                    orig_sport: sport,
                    orig_dport: dport,
                    packets: 1,
                    bytes: bytes_u64,
                    last_seen_us: now_us,
                },
            );
        }
        PF_PASS
    }
}

/// Extracts Layer-4 `(sport, dport)` for PF matching (or `(icmp_id, icmp_id)` for ICMP Echo Req/Reply).
pub(crate) fn extract_pf_l4_ports(proto: u8, l4: &[u8]) -> (u16, u16) {
    match proto {
        IPPROTO_TCP | IPPROTO_UDP if l4.len() >= 4 => (
            u16::from_be_bytes([l4[0], l4[1]]),
            u16::from_be_bytes([l4[2], l4[3]]),
        ),
        IPPROTO_ICMP if l4.len() >= 6 && (l4[0] == 8 || l4[0] == 0) => {
            let id = u16::from_be_bytes([l4[4], l4[5]]);
            (id, id)
        }
        IPPROTO_ICMPV6 if l4.len() >= 6 && (l4[0] == 128 || l4[0] == 129) => {
            let id = u16::from_be_bytes([l4[4], l4[5]]);
            (id, id)
        }
        _ => (0, 0),
    }
}
