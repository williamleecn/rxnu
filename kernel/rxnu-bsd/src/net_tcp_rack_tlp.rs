#![forbid(unsafe_code)]

//! Stage M187 (`v36.2.0`, Phase XXXVIII) — Darwin 24.2 / IETF RFC 8985 TCP `RACK-TLP`
//! Microsecond Time-Based Loss Detection, `PTO` Tail Loss Probe & `DSACK` Reordering Window
//! Engine (`/dev/tcprack` and `sysctl [1, 268]` `kern.net_tcp_rack_tlp_summary`).

pub use crate::net_tcp_rack_tlp_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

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

    /// Buffer-oriented `/dev/tcprack` `ioctl` dispatcher supporting:
    /// - `TRACK_IOC_RECORD_ACK` (`0xC030_5201`, `48` bytes)
    /// - `TRACK_IOC_EVAL_TLP` (`0xC028_5202`, `40` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            TRACK_IOC_RECORD_ACK => {
                let mut req = TcpRackSegmentAckWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.record_ack_wire(caller_pid, caller_euid, &mut req)?;
                arg_buf[..TCP_RACK_ACK_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(TCP_RACK_ACK_WIRE_LEN)
            }
            TRACK_IOC_EVAL_TLP => {
                let mut req = TcpTlpProbeEvalWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.eval_tlp_wire(&mut req)?;
                arg_buf[..TCP_TLP_EVAL_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(TCP_TLP_EVAL_WIRE_LEN)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process-VM-backed `/dev/tcprack` character device `ioctl` entry point for `tty_dev_ioctl`.
    pub fn ioctl_dev_tcprack(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            TRACK_IOC_RECORD_ACK => TCP_RACK_ACK_WIRE_LEN,
            TRACK_IOC_EVAL_TLP => TCP_TLP_EVAL_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        self.ioctl(proc.pid, caller_euid, cmd, &mut raw)?;
        Self::write_user(proc, ptr, &raw)?;
        Ok(0)
    }

    /// Serves a newline-terminated human-readable `/dev/tcprack` status snapshot for VFS `read`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let status = self.format_status();
        let bytes = status.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/tcprack`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Human-readable `/dev/tcprack` character device status line.
    pub fn format_status(&self) -> String {
        format!("net_tcp_rack_tlp {}\n", self.format_sysctl_summary())
    }

    /// Formats `sysctl kern.net_tcp_rack_tlp_summary` (`[1, 268]`) telemetry summary string:
    /// `active_flows={} rack_loss_recoveries={} tlp_probes_sent={} dsack_reo_adaptations={} unpriv_denials={}`
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "active_flows={} rack_loss_recoveries={} tlp_probes_sent={} dsack_reo_adaptations={} unpriv_denials={}",
            self.active_flows_count(),
            self.rack_loss_recoveries_count(),
            self.tlp_probes_sent_count(),
            self.dsack_reo_adaptations_count(),
            self.unpriv_denials_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase37Hub` / `Phase38Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching hub telemetry summary conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active TCP `RACK-TLP` flow entries owned by `pid` upon process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut tbl = self.state.write();
        for slot in &mut tbl.slots {
            if slot.active && slot.owner_pid == pid {
                *slot = TcpRackFlowSlot::empty();
            }
        }
    }

    /// Resets all active TCP `RACK-TLP` flows, `min_pto_us`, and telemetry counters for isolated runs.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.state.write();
            tbl.slots = [TcpRackFlowSlot::empty(); TRACK_MAX_FLOWS];
        }
        self.min_pto_us
            .store(TRACK_DEFAULT_MIN_PTO_US, Ordering::Relaxed);
        self.rack_loss_recoveries.store(0, Ordering::Relaxed);
        self.tlp_probes_sent.store(0, Ordering::Relaxed);
        self.dsack_reo_adaptations.store(0, Ordering::Relaxed);
        self.unpriv_denials.store(0, Ordering::Relaxed);
    }

    /// Count of currently active TCP `RACK-TLP` flow entries.
    #[inline]
    pub fn active_flows_count(&self) -> usize {
        self.state.read().active_flows_count()
    }

    /// Cumulative RFC 8985 RACK loss recovery episodes triggered (`newly_lost > 0`).
    #[inline]
    pub fn rack_loss_recoveries_count(&self) -> u64 {
        self.rack_loss_recoveries.load(Ordering::Relaxed)
    }

    /// Cumulative RFC 8985 §7.2 Tail Loss Probes fired by `TRACK_IOC_EVAL_TLP`.
    #[inline]
    pub fn tlp_probes_sent_count(&self) -> u64 {
        self.tlp_probes_sent.load(Ordering::Relaxed)
    }

    /// Cumulative RFC 8985 §6.2 `DSACK` reordering window widening adaptations.
    #[inline]
    pub fn dsack_reo_adaptations_count(&self) -> u64 {
        self.dsack_reo_adaptations.load(Ordering::Relaxed)
    }

    /// Cumulative unprivileged (`caller_euid != 0`) `TRACK_OP_SET_GLOBAL_MIN_PTO` denials.
    #[inline]
    pub fn unpriv_denials_count(&self) -> u64 {
        self.unpriv_denials.load(Ordering::Relaxed)
    }

    #[inline]
    const fn require_uptr(arg_va: u64) -> BsdResult<u64> {
        if arg_va == 0 {
            Err(Errno::Efault)
        } else {
            Ok(arg_va)
        }
    }

    #[inline]
    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task
            .vm
            .lock()
            .read_user_bytes(uptr, len)
            .map_err(Errno::from_kern_return)
    }

    #[inline]
    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, data)
            .map_err(Errno::from_kern_return)
    }
}
