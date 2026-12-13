#![forbid(unsafe_code)]

//! Stage M177 (`v34.2.0`, Phase XXXVI) — Darwin 24.2 `Network.framework` QUIC / UDP Generic
//! Segmentation & Receive Offload (`UDP_GSO` / `UDP_GRO` 64-Segment Batching) & `EDT`
//! Earliest-Departure-Time Pacing Engine (`/dev/quicpace` and `sysctl [1, 258]`
//! `kern.net_quic_gso_pacing_summary`).

pub use crate::net_quic_gso_pacing_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/quicpace` Darwin 24.2 QUIC `UDP_GSO` / `UDP_GRO` & `EDT` pacing subsystem.
pub static GLOBAL_NET_QUIC_GSO_PACING: NetQuicGsoPacingSubsystem = NetQuicGsoPacingSubsystem::new();

/// Read-only snapshot of an active per-flow `EDT` Earliest-Departure-Time pacing entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdtFlowSnapshot {
    pub flow_id: u32,
    pub owner_pid: u32,
    pub rate_bps: u64,
    pub horizon_ns: u64,
    pub last_edt_ns: u64,
    pub paced_pkts: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EdtFlowSlot {
    active: bool,
    flow_id: u32,
    owner_pid: u32,
    rate_bps: u64,
    horizon_ns: u64,
    last_edt_ns: u64,
    paced_pkts: u32,
}

impl EdtFlowSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            flow_id: 0,
            owner_pid: 0,
            rate_bps: 0,
            horizon_ns: 0,
            last_edt_ns: 0,
            paced_pkts: 0,
        }
    }

    const fn to_snapshot(self) -> EdtFlowSnapshot {
        EdtFlowSnapshot {
            flow_id: self.flow_id,
            owner_pid: self.owner_pid,
            rate_bps: self.rate_bps,
            horizon_ns: self.horizon_ns,
            last_edt_ns: self.last_edt_ns,
            paced_pkts: self.paced_pkts,
        }
    }
}

struct EdtFlowTable {
    slots: [EdtFlowSlot; QUIC_MAX_FLOWS],
}

impl EdtFlowTable {
    const fn new() -> Self {
        Self {
            slots: [EdtFlowSlot::empty(); QUIC_MAX_FLOWS],
        }
    }

    #[inline]
    fn active_flows_count(&self) -> usize {
        self.slots.iter().filter(|s| s.active).count()
    }

    #[inline]
    fn find_slot(&self, flow_id: u32) -> Option<&EdtFlowSlot> {
        if flow_id == 0 {
            return None;
        }
        self.slots
            .iter()
            .find(|s| s.active && s.flow_id == flow_id)
    }

    #[inline]
    fn find_slot_mut(&mut self, flow_id: u32) -> Option<&mut EdtFlowSlot> {
        if flow_id == 0 {
            return None;
        }
        self.slots
            .iter_mut()
            .find(|s| s.active && s.flow_id == flow_id)
    }
}

/// Kernel-wide Stage M177 (`v34.2.0`, Phase XXXVI) Darwin 24.2 `Network.framework` QUIC / UDP
/// `UDP_GSO` / `UDP_GRO` 64-Segment Batching & `EDT` Earliest-Departure-Time Pacing Subsystem.
pub struct NetQuicGsoPacingSubsystem {
    state: IrqRwLock<EdtFlowTable>,
    gso_batches: AtomicU64,
    gro_batches: AtomicU64,
    edt_scheduled_pkts: AtomicU64,
    horizon_backpressures: AtomicU64,
}

impl Default for NetQuicGsoPacingSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl NetQuicGsoPacingSubsystem {
    /// Const-constructible Darwin 24.2 QUIC `UDP_GSO` / `UDP_GRO` & `EDT` pacing subsystem.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(EdtFlowTable::new()),
            gso_batches: AtomicU64::new(0),
            gro_batches: AtomicU64::new(0),
            edt_scheduled_pkts: AtomicU64::new(0),
            horizon_backpressures: AtomicU64::new(0),
        }
    }

    /// Evaluates a `QPACE_IOC_GSO_GRO` (`QuicUdpGsoBatchWire`, `40` bytes) segmentation or
    /// receive-coalescing batch in-place:
    /// - Validates `op` in `{QUIC_OP_GSO_SEGMENT, QUIC_OP_GRO_COALESCE}`, `flow_id != 0`,
    ///   `total_payload_bytes` in `1..=65535`, `gso_segment_size` in `512..=1472`, and
    ///   `seg_cnt = (total_payload_bytes + gso_segment_size - 1) / gso_segment_size <= 64`
    ///   (`Err(Errno::Einval)` otherwise).
    /// - Computes `tail_bytes = total_payload_bytes - (seg_cnt - 1) * gso_segment_size`.
    /// - Preserves `out_tos_tclass = in_tos_tclass` and sets `out_l4s_ect1 = 1` iff ECN bits are
    ///   `ECT(1)` (`0x01`) or `CE` (`0x03`).
    pub fn evaluate_gso_gro_batch(&self, req: &mut QuicUdpGsoBatchWire) -> BsdResult<()> {
        if req.op != QUIC_OP_GSO_SEGMENT && req.op != QUIC_OP_GRO_COALESCE {
            return Err(Errno::Einval);
        }
        if req.flow_id == 0 {
            return Err(Errno::Einval);
        }
        if req.total_payload_bytes == 0 || req.total_payload_bytes > QUIC_GSO_MAX_SUPER_BYTES {
            return Err(Errno::Einval);
        }
        if req.gso_segment_size < QUIC_GSO_MIN_MSS || req.gso_segment_size > QUIC_GSO_MAX_MSS {
            return Err(Errno::Einval);
        }

        let seg_cnt = (req.total_payload_bytes + req.gso_segment_size - 1) / req.gso_segment_size;
        if seg_cnt > QUIC_GSO_MAX_SEGMENTS {
            return Err(Errno::Einval);
        }
        let tail_bytes = req.total_payload_bytes - (seg_cnt - 1) * req.gso_segment_size;

        req.out_segment_count = seg_cnt;
        req.out_tail_segment_bytes = tail_bytes;
        req.out_tos_tclass = req.in_tos_tclass;
        req.out_l4s_ect1 = u8::from(is_l4s_ect1_or_ce(req.in_tos_tclass));

        if req.op == QUIC_OP_GSO_SEGMENT {
            req.out_wire_packets = seg_cnt;
            self.gso_batches.fetch_add(1, Ordering::Relaxed);
        } else {
            req.out_wire_packets = 1;
            self.gro_batches.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Configures or reconfigures a per-flow `EDT` pacing entry (`EDT_OP_CONFIGURE_FLOW`):
    /// - Validates `caller_pid != 0`, `flow_id != 0`, and `rate_bps >= EDT_MIN_RATE_BPS` (`Einval`).
    /// - Enforces `rate_bps <= EDT_UNPRIV_MAX_RATE_BPS` for `caller_euid != 0` (`Eperm`).
    /// - Allocates up to `QUIC_MAX_FLOWS` (`64`) flows (`Enomem` when full) or updates an owned
    ///   existing `flow_id` (`Eperm` if owned by another PID and `caller_euid != 0`).
    pub fn configure_flow(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        flow_id: u32,
        rate_bps: u64,
        now_ns: u64,
        horizon_ns: u64,
    ) -> BsdResult<EdtFlowSnapshot> {
        if caller_pid == 0 || flow_id == 0 || rate_bps < EDT_MIN_RATE_BPS {
            return Err(Errno::Einval);
        }
        if rate_bps > EDT_UNPRIV_MAX_RATE_BPS && caller_euid != 0 {
            return Err(Errno::Eperm);
        }

        let effective_horizon_ns = if horizon_ns == 0 {
            EDT_DEFAULT_HORIZON_NS
        } else {
            horizon_ns
        };

        let mut tbl = self.state.write();
        if let Some(existing) = tbl.find_slot_mut(flow_id) {
            if existing.owner_pid != caller_pid && caller_euid != 0 {
                return Err(Errno::Eperm);
            }
            existing.owner_pid = caller_pid;
            existing.rate_bps = rate_bps;
            existing.horizon_ns = effective_horizon_ns;
            existing.last_edt_ns = now_ns;
            existing.paced_pkts = 0;
            return Ok(existing.to_snapshot());
        }

        let Some(free_idx) = tbl.slots.iter().position(|s| !s.active) else {
            return Err(Errno::Enomem);
        };
        let slot = EdtFlowSlot {
            active: true,
            flow_id,
            owner_pid: caller_pid,
            rate_bps,
            horizon_ns: effective_horizon_ns,
            last_edt_ns: now_ns,
            paced_pkts: 0,
        };
        tbl.slots[free_idx] = slot;
        Ok(slot.to_snapshot())
    }

    /// Executes a `QPACE_IOC_EDT_PACE` (`EdtPacingScheduleWire`, `48` bytes) request in-place.
    /// On horizon backpressure (`Err(Errno::Eagain)`), `req.out_paced_pkts` and
    /// `req.out_departure_ns` are populated with the current paced count and blocked departure timestamp.
    pub fn edt_pace_wire(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut EdtPacingScheduleWire,
    ) -> BsdResult<()> {
        match req.op {
            EDT_OP_CONFIGURE_FLOW => {
                let snap = self.configure_flow(
                    caller_pid,
                    caller_euid,
                    req.flow_id,
                    req.rate_bps,
                    req.now_ns,
                    req.horizon_ns,
                )?;
                req.out_paced_pkts = snap.paced_pkts;
                req.out_departure_ns = req.now_ns;
                Ok(())
            }
            EDT_OP_SCHEDULE_PKT => {
                let mut tbl = self.state.write();
                let Some(flow) = tbl.find_slot_mut(req.flow_id) else {
                    return Err(Errno::Enoent);
                };
                if flow.owner_pid != caller_pid && caller_euid != 0 {
                    return Err(Errno::Eperm);
                }
                if req.pkt_bytes == 0 || req.pkt_bytes > QUIC_GSO_MAX_SUPER_BYTES {
                    return Err(Errno::Einval);
                }

                let dep_ns = req.now_ns.max(flow.last_edt_ns);
                let tx_time_ns =
                    ((u128::from(req.pkt_bytes) * 8 * 1_000_000_000) / u128::from(flow.rate_bps))
                        as u64;

                if dep_ns.saturating_sub(req.now_ns) > flow.horizon_ns {
                    req.out_paced_pkts = flow.paced_pkts;
                    req.out_departure_ns = dep_ns;
                    self.horizon_backpressures.fetch_add(1, Ordering::Relaxed);
                    return Err(Errno::Eagain);
                }

                flow.last_edt_ns = dep_ns.saturating_add(tx_time_ns);
                flow.paced_pkts = flow.paced_pkts.saturating_add(1);
                let paced_pkts = flow.paced_pkts;
                drop(tbl);

                self.edt_scheduled_pkts.fetch_add(1, Ordering::Relaxed);
                req.out_paced_pkts = paced_pkts;
                req.out_departure_ns = dep_ns;
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Queries a read-only snapshot of `flow_id` (`Err(Errno::Enoent)` if not configured).
    pub fn get_flow(&self, flow_id: u32) -> BsdResult<EdtFlowSnapshot> {
        self.state
            .read()
            .find_slot(flow_id)
            .copied()
            .map(EdtFlowSlot::to_snapshot)
            .ok_or(Errno::Enoent)
    }

    /// Buffer-oriented `/dev/quicpace` `ioctl` dispatcher supporting:
    /// - `QPACE_IOC_GSO_GRO` (`0xC028_5101`, `40` bytes)
    /// - `QPACE_IOC_EDT_PACE` (`0xC030_5102`, `48` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            QPACE_IOC_GSO_GRO => {
                let mut req = QuicUdpGsoBatchWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.evaluate_gso_gro_batch(&mut req)?;
                arg_buf[..QUIC_UDP_GSO_BATCH_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(QUIC_UDP_GSO_BATCH_WIRE_LEN)
            }
            QPACE_IOC_EDT_PACE => {
                let mut req = EdtPacingScheduleWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match self.edt_pace_wire(caller_pid, caller_euid, &mut req) {
                    Ok(()) => {
                        arg_buf[..EDT_PACING_WIRE_LEN].copy_from_slice(&req.encode());
                        Ok(EDT_PACING_WIRE_LEN)
                    }
                    Err(Errno::Eagain) => {
                        arg_buf[36..40].copy_from_slice(&req.out_paced_pkts.to_le_bytes());
                        arg_buf[40..48].copy_from_slice(&req.out_departure_ns.to_le_bytes());
                        Err(Errno::Eagain)
                    }
                    Err(e) => Err(e),
                }
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process-VM-backed `/dev/quicpace` character device `ioctl` entry point for `tty_dev_ioctl`.
    pub fn ioctl_dev_quicpace(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let wire_len = match cmd {
            QPACE_IOC_GSO_GRO => QUIC_UDP_GSO_BATCH_WIRE_LEN,
            QPACE_IOC_EDT_PACE => EDT_PACING_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        match self.ioctl(proc.pid, caller_euid, cmd, &mut raw) {
            Ok(_) => {
                Self::write_user(proc, ptr, &raw)?;
                Ok(0)
            }
            Err(Errno::Eagain) => {
                Self::write_user(proc, ptr, &raw)?;
                Err(Errno::Eagain)
            }
            Err(e) => Err(e),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/quicpace` status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/quicpace`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Human-readable `/dev/quicpace` character device status line.
    pub fn format_status(&self) -> String {
        format!("net_quic_gso_pacing {}\n", self.format_sysctl_summary())
    }

    /// Formats `sysctl kern.net_quic_gso_pacing_summary` (`[1, 258]`) telemetry summary string:
    /// `active_flows={} gso_batches={} gro_batches={} edt_scheduled_pkts={} horizon_backpressures={}`
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "active_flows={} gso_batches={} gro_batches={} edt_scheduled_pkts={} horizon_backpressures={}",
            self.active_flows_count(),
            self.gso_batches_count(),
            self.gro_batches_count(),
            self.edt_scheduled_pkts_count(),
            self.horizon_backpressures_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase35Hub` / `Phase36Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching hub telemetry summary conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active `EDT` pacing flow entries owned by `pid` upon process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut tbl = self.state.write();
        for slot in &mut tbl.slots {
            if slot.active && slot.owner_pid == pid {
                *slot = EdtFlowSlot::empty();
            }
        }
    }

    /// Resets all configured `EDT` pacing flows and `GSO` / `GRO` / `EDT` telemetry counters for testing.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.state.write();
            tbl.slots = [EdtFlowSlot::empty(); QUIC_MAX_FLOWS];
        }
        self.gso_batches.store(0, Ordering::Relaxed);
        self.gro_batches.store(0, Ordering::Relaxed);
        self.edt_scheduled_pkts.store(0, Ordering::Relaxed);
        self.horizon_backpressures.store(0, Ordering::Relaxed);
    }

    /// Returns a snapshot vector of all currently active `EDT` pacing flow entries.
    pub fn snapshot_flows(&self) -> Vec<EdtFlowSnapshot> {
        self.state
            .read()
            .slots
            .iter()
            .filter(|s| s.active)
            .copied()
            .map(EdtFlowSlot::to_snapshot)
            .collect()
    }

    /// Count of currently active `EDT` pacing flows.
    #[inline]
    pub fn active_flows_count(&self) -> usize {
        self.state.read().active_flows_count()
    }

    /// Cumulative `QUIC_OP_GSO_SEGMENT` (`1`) batches processed.
    #[inline]
    pub fn gso_batches_count(&self) -> u64 {
        self.gso_batches.load(Ordering::Relaxed)
    }

    /// Cumulative `QUIC_OP_GRO_COALESCE` (`2`) batches processed.
    #[inline]
    pub fn gro_batches_count(&self) -> u64 {
        self.gro_batches.load(Ordering::Relaxed)
    }

    /// Cumulative packets scheduled across all `EDT` flows (`EDT_OP_SCHEDULE_PKT`).
    #[inline]
    pub fn edt_scheduled_pkts_count(&self) -> u64 {
        self.edt_scheduled_pkts.load(Ordering::Relaxed)
    }

    /// Cumulative `EDT_OP_SCHEDULE_PKT` attempts rejected with `Eagain` due to horizon backpressure.
    #[inline]
    pub fn horizon_backpressures_count(&self) -> u64 {
        self.horizon_backpressures.load(Ordering::Relaxed)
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
