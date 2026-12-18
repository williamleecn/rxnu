#![forbid(unsafe_code)]

//! Stage M187 (`v36.2.0`, Phase XXXVIII) — Darwin 24.2 / IETF RFC 8985 TCP `RACK-TLP`
//! Microsecond Time-Based Loss Detection, `PTO` Tail Loss Probe & `DSACK` Reordering Window
//! Engine (`/dev/tcprack` and `sysctl [1, 268]` `kern.net_tcp_rack_tlp_summary`).

#[path = "net_tcp_rack_tlp_ext.rs"]
mod net_tcp_rack_tlp_ext;

pub use crate::net_tcp_rack_tlp_consts::*;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

/// Global static `/dev/tcprack` Darwin 24.2 / RFC 8985 TCP `RACK-TLP` loss detection subsystem.
pub static GLOBAL_NET_TCP_RACK_TLP: NetTcpRackTlpSubsystem = NetTcpRackTlpSubsystem::new();

/// Per-segment RFC 8985 RACK transmission and loss-marking state within a tracked TCP flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RackSegmentState {
    /// Segment slot has not yet been transmitted.
    #[default]
    Empty,
    /// Segment is currently in flight with microsecond transmit timestamp `xmit_us`.
    InFlight { xmit_us: u64 },
    /// Segment delivery was confirmed via `SACK` / `DSACK` (`xmit_us` preserved for RACK comparisons).
    Sacked { xmit_us: u64 },
    /// Segment was deemed lost by RFC 8985 RACK microsecond reordering window expiration.
    LostMarked { xmit_us: u64 },
}

/// Read-only snapshot of an active TCP `RACK-TLP` flow entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpRackFlowSnapshot {
    pub flow_id: u32,
    pub owner_pid: u32,
    pub reo_wnd_us: u32,
    pub loss_recoveries: u32,
    pub dsack_adaptations: u32,
    pub segs: [RackSegmentState; TRACK_MAX_SEGS_PER_FLOW],
}

impl TcpRackFlowSnapshot {
    /// Count of segments currently in `RackSegmentState::InFlight`.
    #[inline]
    pub fn inflight_count(&self) -> usize {
        self.segs
            .iter()
            .filter(|s| matches!(s, RackSegmentState::InFlight { .. }))
            .count()
    }

    /// Count of segments currently in `RackSegmentState::LostMarked`.
    #[inline]
    pub fn lost_marked_count(&self) -> usize {
        self.segs
            .iter()
            .filter(|s| matches!(s, RackSegmentState::LostMarked { .. }))
            .count()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpRackFlowSlot {
    active: bool,
    flow_id: u32,
    owner_pid: u32,
    reo_wnd_us: u32,
    loss_recoveries: u32,
    dsack_adaptations: u32,
    segs: [RackSegmentState; TRACK_MAX_SEGS_PER_FLOW],
}

impl TcpRackFlowSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            flow_id: 0,
            owner_pid: 0,
            reo_wnd_us: 0,
            loss_recoveries: 0,
            dsack_adaptations: 0,
            segs: [RackSegmentState::Empty; TRACK_MAX_SEGS_PER_FLOW],
        }
    }

    const fn to_snapshot(self) -> TcpRackFlowSnapshot {
        TcpRackFlowSnapshot {
            flow_id: self.flow_id,
            owner_pid: self.owner_pid,
            reo_wnd_us: self.reo_wnd_us,
            loss_recoveries: self.loss_recoveries,
            dsack_adaptations: self.dsack_adaptations,
            segs: self.segs,
        }
    }
}

struct TcpRackFlowTable {
    slots: [TcpRackFlowSlot; TRACK_MAX_FLOWS],
}

impl TcpRackFlowTable {
    const fn new() -> Self {
        Self {
            slots: [TcpRackFlowSlot::empty(); TRACK_MAX_FLOWS],
        }
    }

    #[inline]
    fn active_flows_count(&self) -> usize {
        self.slots.iter().filter(|s| s.active).count()
    }

    #[inline]
    fn find_slot(&self, flow_id: u32) -> Option<&TcpRackFlowSlot> {
        if flow_id == 0 {
            return None;
        }
        self.slots
            .iter()
            .find(|s| s.active && s.flow_id == flow_id)
    }

    #[inline]
    fn find_slot_mut(&mut self, flow_id: u32) -> Option<&mut TcpRackFlowSlot> {
        if flow_id == 0 {
            return None;
        }
        self.slots
            .iter_mut()
            .find(|s| s.active && s.flow_id == flow_id)
    }
}

#[inline]
const fn sat_u64_to_u32(val: u64) -> u32 {
    if val > (u32::MAX as u64) {
        u32::MAX
    } else {
        val as u32
    }
}

/// Kernel-wide Stage M187 (`v36.2.0`, Phase XXXVIII) Darwin 24.2 / IETF RFC 8985 TCP `RACK-TLP`
/// Microsecond Time-Based Loss Detection, `PTO` Tail Loss Probe & `DSACK` Reordering Window Engine.
pub struct NetTcpRackTlpSubsystem {
    state: IrqRwLock<TcpRackFlowTable>,
    min_pto_us: AtomicU32,
    rack_loss_recoveries: AtomicU64,
    tlp_probes_sent: AtomicU64,
    dsack_reo_adaptations: AtomicU64,
    unpriv_denials: AtomicU64,
}

impl Default for NetTcpRackTlpSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl NetTcpRackTlpSubsystem {
    /// Const-constructible Darwin 24.2 / RFC 8985 TCP `RACK-TLP` subsystem.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(TcpRackFlowTable::new()),
            min_pto_us: AtomicU32::new(TRACK_DEFAULT_MIN_PTO_US),
            rack_loss_recoveries: AtomicU64::new(0),
            tlp_probes_sent: AtomicU64::new(0),
            dsack_reo_adaptations: AtomicU64::new(0),
            unpriv_denials: AtomicU64::new(0),
        }
    }

    /// Creates or updates a bounded (`<= 32`) TCP `RACK` flow and records `seg[seq_idx]` as
    /// `RackSegmentState::InFlight { xmit_us }`.
    /// - Validates `flow_id != 0` and `seq_idx < 32` (`Err(Errno::Einval)` otherwise).
    /// - Initializes `reo_wnd_us = (min_rtt_us / 4).max(1_000)` when the flow is newly created
    ///   and `min_rtt_us > 0` (`Err(Errno::Enomem)` if all `32` flow slots are already occupied).
    pub fn send_segment(
        &self,
        caller_pid: u32,
        flow_id: u32,
        seq_idx: u32,
        xmit_us: u64,
        min_rtt_us: u32,
    ) -> BsdResult<TcpRackFlowSnapshot> {
        if flow_id == 0 || (seq_idx as usize) >= TRACK_MAX_SEGS_PER_FLOW {
            return Err(Errno::Einval);
        }
        let idx = seq_idx as usize;

        let mut tbl = self.state.write();
        if let Some(existing) = tbl.find_slot_mut(flow_id) {
            if existing.owner_pid == 0 && caller_pid != 0 {
                existing.owner_pid = caller_pid;
            }
            existing.segs[idx] = RackSegmentState::InFlight { xmit_us };
            return Ok(existing.to_snapshot());
        }

        let Some(free_idx) = tbl.slots.iter().position(|s| !s.active) else {
            return Err(Errno::Enomem);
        };
        let mut slot = TcpRackFlowSlot {
            active: true,
            flow_id,
            owner_pid: caller_pid,
            reo_wnd_us: compute_initial_reo_wnd_us(min_rtt_us),
            loss_recoveries: 0,
            dsack_adaptations: 0,
            segs: [RackSegmentState::Empty; TRACK_MAX_SEGS_PER_FLOW],
        };
        slot.segs[idx] = RackSegmentState::InFlight { xmit_us };
        tbl.slots[free_idx] = slot;
        Ok(slot.to_snapshot())
    }

    /// Processes an RFC 8985 `SACK` / `DSACK` event for `(flow_id, seq_idx)` at `now_us`:
    /// - Validates `flow_id != 0` and `seq_idx < 32` (`Err(Errno::Einval)`), looks up `flow_id`
    ///   (`Err(Errno::Enoent)` if missing), and requires `min_rtt_us > 0 && rack_rtt_us > 0`
    ///   (`Err(Errno::Einval)` otherwise).
    /// - On `TRACK_FLAG_IS_DSACK`, widens `flow.reo_wnd_us = min_rtt_us` and increments
    ///   `dsack_reo_adaptations`; otherwise initializes `flow.reo_wnd_us = (min_rtt_us / 4).max(1_000)`
    ///   when `flow.reo_wnd_us == 0`.
    /// - Marks `seg[seq_idx]` as `Sacked` and transitions prior `InFlight` segments `i < seq_idx`
    ///   with `seg_xmit_us <= acked_xmit_us` and `seg_xmit_us + rack_rtt_us + reo_wnd_us <= now_us`
    ///   to `LostMarked`, incrementing `rack_loss_recoveries` when `newly_lost > 0`.
    pub fn process_sack_dsack(
        &self,
        flow_id: u32,
        seq_idx: u32,
        flags: u32,
        now_us: u64,
        min_rtt_us: u32,
        rack_rtt_us: u32,
    ) -> BsdResult<(TcpRackFlowSnapshot, u32, u32, u32)> {
        if flow_id == 0 || (seq_idx as usize) >= TRACK_MAX_SEGS_PER_FLOW {
            return Err(Errno::Einval);
        }
        let idx = seq_idx as usize;

        let mut tbl = self.state.write();
        let Some(flow) = tbl.find_slot_mut(flow_id) else {
            return Err(Errno::Enoent);
        };
        if min_rtt_us == 0 || rack_rtt_us == 0 {
            return Err(Errno::Einval);
        }

        let dsack_total = if (flags & TRACK_FLAG_IS_DSACK) != 0 {
            flow.reo_wnd_us = min_rtt_us;
            flow.dsack_adaptations = flow.dsack_adaptations.saturating_add(1);
            self.dsack_reo_adaptations.fetch_add(1, Ordering::Relaxed) + 1
        } else {
            if flow.reo_wnd_us == 0 {
                flow.reo_wnd_us = compute_initial_reo_wnd_us(min_rtt_us);
            }
            self.dsack_reo_adaptations.load(Ordering::Relaxed)
        };

        let acked_xmit_us = match flow.segs[idx] {
            RackSegmentState::InFlight { xmit_us }
            | RackSegmentState::Sacked { xmit_us }
            | RackSegmentState::LostMarked { xmit_us } => xmit_us,
            RackSegmentState::Empty => now_us,
        };
        flow.segs[idx] = RackSegmentState::Sacked {
            xmit_us: acked_xmit_us,
        };

        let mut newly_lost = 0u32;
        let rack_window_us = u128::from(rack_rtt_us) + u128::from(flow.reo_wnd_us);
        let now_u128 = u128::from(now_us);
        for i in 0..idx {
            if let RackSegmentState::InFlight {
                xmit_us: seg_xmit_us,
            } = flow.segs[i]
            {
                if seg_xmit_us <= acked_xmit_us
                    && u128::from(seg_xmit_us) + rack_window_us <= now_u128
                {
                    flow.segs[i] = RackSegmentState::LostMarked {
                        xmit_us: seg_xmit_us,
                    };
                    newly_lost = newly_lost.saturating_add(1);
                }
            }
        }

        let rec_total = if newly_lost > 0 {
            flow.loss_recoveries = flow.loss_recoveries.saturating_add(1);
            self.rack_loss_recoveries.fetch_add(1, Ordering::Relaxed) + 1
        } else {
            self.rack_loss_recoveries.load(Ordering::Relaxed)
        };

        Ok((
            flow.to_snapshot(),
            newly_lost,
            sat_u64_to_u32(rec_total),
            sat_u64_to_u32(dsack_total),
        ))
    }

    /// Updates the kernel-wide RFC 8985 §7.2 `min_pto_us` floor (`TRACK_OP_SET_GLOBAL_MIN_PTO`).
    /// Requires `caller_euid == 0` (else increments `unpriv_denials` and returns `Err(Errno::Eperm)`)
    /// and validates `new_min_pto_us` in `1_000..=1_000_000` (`Err(Errno::Einval)` otherwise).
    pub fn set_global_min_pto(&self, caller_euid: u32, new_min_pto_us: u32) -> BsdResult<u32> {
        if caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        if !is_valid_min_pto_us(new_min_pto_us) {
            return Err(Errno::Einval);
        }
        self.min_pto_us.store(new_min_pto_us, Ordering::Relaxed);
        Ok(new_min_pto_us)
    }

    /// Returns the currently configured kernel-wide minimum `PTO` duration in microseconds.
    #[inline]
    pub fn min_pto_us(&self) -> u32 {
        self.min_pto_us.load(Ordering::Relaxed)
    }

    /// Executes a `TRACK_IOC_RECORD_ACK` (`TcpRackSegmentAckWire`, `48` bytes) request in-place.
    pub fn record_ack_wire(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut TcpRackSegmentAckWire,
    ) -> BsdResult<()> {
        match req.op {
            TRACK_OP_SEND_SEG => {
                let snap = self.send_segment(
                    caller_pid,
                    req.flow_id,
                    req.seq_idx,
                    req.xmit_or_now_us,
                    req.min_rtt_us,
                )?;
                req.out_reo_wnd_us = snap.reo_wnd_us;
                req.out_newly_lost_segs = 0;
                req.out_loss_recoveries =
                    sat_u64_to_u32(self.rack_loss_recoveries.load(Ordering::Relaxed));
                req.out_dsack_adaptations =
                    sat_u64_to_u32(self.dsack_reo_adaptations.load(Ordering::Relaxed));
                Ok(())
            }
            TRACK_OP_PROCESS_SACK_DSACK => {
                let (snap, newly_lost, loss_recs, dsack_adapts) = self.process_sack_dsack(
                    req.flow_id,
                    req.seq_idx,
                    req.flags,
                    req.xmit_or_now_us,
                    req.min_rtt_us,
                    req.rack_rtt_us,
                )?;
                req.out_reo_wnd_us = snap.reo_wnd_us;
                req.out_newly_lost_segs = newly_lost;
                req.out_loss_recoveries = loss_recs;
                req.out_dsack_adaptations = dsack_adapts;
                Ok(())
            }
            TRACK_OP_SET_GLOBAL_MIN_PTO => {
                self.set_global_min_pto(caller_euid, req.min_rtt_us)?;
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Evaluates a `TRACK_IOC_EVAL_TLP` (`TcpTlpProbeEvalWire`, `40` bytes) RFC 8985 §7.2 Tail Loss
    /// Probe request in-place:
    /// - Validates `flow_id != 0` and `srtt_us > 0` (`Err(Errno::Einval)` otherwise).
    /// - Computes `pto_us = ((2 * srtt_us) + if flight_segs == 1 { wc_delack_us } else { 0 }).max(min_pto_us)`.
    /// - Fires TLP (`out_tlp_fired = 1`, `tlp_probes_sent += 1`) iff `flight_segs >= 1 && elapsed_idle_us >= pto_us`.
    pub fn eval_tlp_wire(&self, req: &mut TcpTlpProbeEvalWire) -> BsdResult<()> {
        if req.flow_id == 0 || req.srtt_us == 0 {
            return Err(Errno::Einval);
        }
        let min_pto = self.min_pto_us.load(Ordering::Relaxed);
        let pto_us =
            compute_rfc8985_pto_us(req.flight_segs, req.srtt_us, req.wc_delack_us, min_pto);
        let fired = req.flight_segs >= 1 && req.elapsed_idle_us >= pto_us;
        let total = if fired {
            self.tlp_probes_sent.fetch_add(1, Ordering::Relaxed) + 1
        } else {
            self.tlp_probes_sent.load(Ordering::Relaxed)
        };

        req.out_pto_us = pto_us;
        req.out_tlp_fired = u32::from(fired);
        req.out_tlp_probes_total = sat_u64_to_u32(total);
        Ok(())
    }

    /// Queries a read-only snapshot of `flow_id` (`Err(Errno::Enoent)` if not active).
    pub fn get_flow(&self, flow_id: u32) -> BsdResult<TcpRackFlowSnapshot> {
        self.state
            .read()
            .find_slot(flow_id)
            .copied()
            .map(TcpRackFlowSlot::to_snapshot)
            .ok_or(Errno::Enoent)
    }

    /// Returns a snapshot vector of all currently active TCP `RACK-TLP` flow entries.
    pub fn snapshot_flows(&self) -> Vec<TcpRackFlowSnapshot> {
        self.state
            .read()
            .slots
            .iter()
            .filter(|s| s.active)
            .copied()
            .map(TcpRackFlowSlot::to_snapshot)
            .collect()
    }
}
