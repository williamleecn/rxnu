//! Stage M58 (`v10.3.0`) — Darwin `/dev/pf` Status Encoder, State Snapshot, & Packet Evaluation Engine.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{PfFirewall, PfFlowKey, PfStateEntry};
use crate::consts::{AF_INET, IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP};
use crate::consts_route::{AF_INET6, IPPROTO_ICMPV6};
use crate::pf_consts::*;

impl PfFirewall {
    pub fn clear_states(&self) -> u64 {
        let mut g = self.inner.write();
        self.ioctl_ops.fetch_add(1, Ordering::Relaxed);
        g.ioctl_ops += 1;
        let killed = g.states.len() as u64;
        g.states.clear();
        self.active_states_count.store(0, Ordering::Release);
        g.fcounters[FCNT_STATE_REMOVALS] += killed;
        killed
    }

    pub fn snapshot_states_wire(&self) -> Vec<u8> {
        let g = self.inner.read();
        self.ioctl_ops.fetch_add(1, Ordering::Relaxed);
        let mut out = Vec::with_capacity(g.states.len() * PF_STATE_WIRE_SIZE);
        for st in g.states.values() {
            out.extend_from_slice(&st.encode_wire());
        }
        out
    }

    /// Encodes the exact 440-byte LP64 Darwin `struct pf_status` (`xnu/bsd/net/pfvar.h`).
    pub fn encode_pf_status(&self) -> [u8; PF_STATUS_SIZE] {
        let g = self.inner.read();
        self.ioctl_ops.fetch_add(1, Ordering::Relaxed);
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
                let bytes_val = self.atomic_bcounters[af][dir].load(Ordering::Relaxed);
                b[boff..boff + 8].copy_from_slice(&bytes_val.to_le_bytes());
                for act in 0..3 {
                    let poff = PF_STATUS_OFF_PCOUNTERS + ((af * 2 + dir) * 3 + act) * 8;
                    let pkt_val = if act < 2 {
                        self.atomic_pcounters[af][dir][act].load(Ordering::Relaxed)
                    } else {
                        g.pcounters[af][dir][act]
                    };
                    b[poff..poff + 8].copy_from_slice(&pkt_val.to_le_bytes());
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
        let g = self.inner.read();
        let v4_pass = self.atomic_pcounters[0][0][0].load(Ordering::Relaxed)
            + self.atomic_pcounters[0][1][0].load(Ordering::Relaxed);
        let v4_drop = self.atomic_pcounters[0][0][1].load(Ordering::Relaxed)
            + self.atomic_pcounters[0][1][1].load(Ordering::Relaxed);
        let v6_pass = self.atomic_pcounters[1][0][0].load(Ordering::Relaxed)
            + self.atomic_pcounters[1][1][0].load(Ordering::Relaxed);
        let v6_drop = self.atomic_pcounters[1][0][1].load(Ordering::Relaxed)
            + self.atomic_pcounters[1][1][1].load(Ordering::Relaxed);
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
            self.ioctl_ops.load(Ordering::Relaxed),
        )
    }

    /// Evaluates an IPv4 packet (`AF_INET = 2`) against the PF state table and active ruleset.
    /// Returns `PF_PASS` (`0`) or `PF_DROP` (`1`).
    /// When PF is disabled (`enabled_flag == false`), returns `PF_PASS` in 1 atomic load with 0 locks.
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
        if !self.enabled_flag.load(Ordering::Acquire) {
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
    /// When PF is disabled (`enabled_flag == false`), returns `PF_PASS` in 1 atomic load with 0 locks.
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
        if !self.enabled_flag.load(Ordering::Acquire) {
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
        let af_idx = usize::from(af == AF_INET6);
        let dir_idx = usize::from(dir == PF_OUT);
        let bytes_u64 = pkt_bytes as u64;

        // Fast stateless path: concurrent SMP reads under `IrqRwLock::read()`.
        if !self.has_stateful_rules.load(Ordering::Acquire)
            && self.active_states_count.load(Ordering::Acquire) == 0
        {
            let g = self.inner.read();
            if !g.running {
                return PF_PASS;
            }
            if g.states.is_empty() && !self.has_stateful_rules.load(Ordering::Acquire) {
                let mut action = PF_PASS;
                for rule in &g.active_rules {
                    if rule.matches_packet(dir, ifname, af, proto, &src_addr, sport, &dst_addr, dport)
                    {
                        action = rule.action;
                        if (rule.flags & PFRULE_QUICK) != 0 {
                            break;
                        }
                    }
                }
                self.record_atomic_verdict(af_idx, dir_idx, action, bytes_u64);
                return action;
            }
        }

        let mut g = self.inner.write();
        if !g.running {
            return PF_PASS;
        }
        g.bcounters[af_idx][dir_idx] += bytes_u64;

        // 1. State table lookup precedes ruleset evaluation (Darwin / OpenBSD `pf_test_state_*`).
        g.fcounters[FCNT_STATE_SEARCH] += 1;
        let flow_key = PfFlowKey::canonical(af, proto, src_addr, sport, dst_addr, dport);
        if let Some(st) = g.states.get_mut(&flow_key) {
            st.packets += 1;
            st.bytes += bytes_u64;
            st.last_seen_us = now_us;
            g.pcounters[af_idx][dir_idx][PF_PASS as usize] += 1;
            self.record_atomic_verdict(af_idx, dir_idx, PF_PASS, bytes_u64);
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
            self.record_atomic_verdict(af_idx, dir_idx, PF_DROP, bytes_u64);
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
            self.active_states_count.store(g.states.len(), Ordering::Release);
        }
        self.record_atomic_verdict(af_idx, dir_idx, PF_PASS, bytes_u64);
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
