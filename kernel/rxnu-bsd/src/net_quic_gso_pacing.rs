#![forbid(unsafe_code)]

//! Stage M177 (`v34.2.0`, Phase XXXVI) — Darwin 24.2 `Network.framework` QUIC / UDP Generic
//! Segmentation & Receive Offload (`UDP_GSO` / `UDP_GRO` 64-Segment Batching) & `EDT`
//! Earliest-Departure-Time Pacing Engine (`/dev/quicpace` and `sysctl [1, 258]`
//! `kern.net_quic_gso_pacing_summary`).

#[path = "net_quic_gso_pacing_p63.rs"]
mod net_quic_gso_pacing_p63;

pub use crate::net_quic_gso_pacing_consts::*;

use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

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
    state: ActivePidRwLock<EdtFlowTable>,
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
            state: ActivePidRwLock::new(EdtFlowTable::new()),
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
}

trait PidItemCount {
    fn active_pid_item_count(&self) -> usize;
}

struct ActivePidRwLock<T: PidItemCount> {
    lock: IrqRwLock<T>,
    active_pid_items: core::sync::atomic::AtomicUsize,
}

impl<T: PidItemCount> ActivePidRwLock<T> {
    const fn new(inner: T) -> Self {
        Self {
            lock: IrqRwLock::new(inner),
            active_pid_items: core::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(core::sync::atomic::Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, T> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> ActivePidWriteGuard<'_, T> {
        ActivePidWriteGuard {
            guard: self.lock.write(),
            active_pid_items: &self.active_pid_items,
        }
    }
}

struct ActivePidWriteGuard<'a, T: PidItemCount> {
    guard: rxnu_hal::sync::IrqRwWriteGuard<'a, T>,
    active_pid_items: &'a core::sync::atomic::AtomicUsize,
}

impl<T: PidItemCount> core::ops::Deref for ActivePidWriteGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<T: PidItemCount> core::ops::DerefMut for ActivePidWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<T: PidItemCount> Drop for ActivePidWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        let count = self.guard.active_pid_item_count();
        self.active_pid_items
            .store(count, core::sync::atomic::Ordering::Release);
    }
}

impl PidItemCount for EdtFlowTable {
    #[inline]
    fn active_pid_item_count(&self) -> usize {
        self.slots.iter().filter(|s| s.active && s.owner_pid != 0).count()
    }
}
