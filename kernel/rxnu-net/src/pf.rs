//! Stage M58 (`v10.3.0`) — Darwin `/dev/pf` Stateful & Stateless IPv4/IPv6 Packet Filter Engine
//! (`xnu/bsd/net/pf.c`, `xnu/bsd/net/pf_ioctl.c`, `xnu/bsd/net/pfvar.h`).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqSpinLock;

use crate::consts::AF_INET;
use crate::consts_route::AF_INET6;
use crate::pf_consts::*;

#[path = "pf_ext.rs"]
mod pf_ext;
pub(crate) use pf_ext::extract_pf_l4_ports;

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
}
