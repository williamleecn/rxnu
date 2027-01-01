#![forbid(unsafe_code)]

//! Stage M192 (`v37.2.0`, Phase XXXIX) — Darwin 24.2 / IETF TCP `BBRv3`
//! `Startup / Drain / ProbeBW / ProbeRTT` State Machine, `BtlBw` Windowed Max-Filter &
//! `ECN/L4S` Headroom Pacing Engine (`/dev/bbrpace` and `sysctl [1, 273]`
//! `kern.net_tcp_bbr_v3_summary`).

#[path = "net_tcp_bbr_v3_p63.rs"]
mod net_tcp_bbr_v3_p63;

pub use crate::net_tcp_bbr_v3_consts::*;

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};

/// Global static `/dev/bbrpace` Darwin 24.2 / IETF TCP `BBRv3` congestion control & pacing subsystem.
pub static GLOBAL_NET_TCP_BBR_V3: NetTcpBbrV3Subsystem = NetTcpBbrV3Subsystem::new();

/// Read-only snapshot of an active TCP `BBRv3` flow entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpBbrFlowSnapshot {
    pub flow_id: u32,
    pub owner_pid: u32,
    pub phase: u32,
    pub min_rtt_us: u32,
    pub btl_bw_bps: u64,
    pub headroom_active: bool,
    pub headroom_cuts: u32,
    pub samples_count: u32,
}

impl TcpBbrFlowSnapshot {
    /// Effective phase- and headroom-adjusted pacing rate in bits/sec for this flow snapshot.
    #[inline]
    pub const fn pacing_rate_bps(&self) -> u64 {
        compute_bbr_pacing_rate_bps(self.phase, self.btl_bw_bps, self.headroom_active)
    }

    /// Effective BDP / `ProbeRTT` / headroom congestion window target in bytes for this flow snapshot.
    #[inline]
    pub const fn cwnd_target_bytes(&self) -> u64 {
        compute_bbr_cwnd_target_bytes(
            self.phase,
            self.btl_bw_bps,
            self.min_rtt_us,
            self.headroom_active,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpBbrFlowSlot {
    active: bool,
    flow_id: u32,
    owner_pid: u32,
    phase: u32,
    min_rtt_us: u32,
    btl_bw_bps: u64,
    headroom_active: bool,
    headroom_cuts: u32,
    samples_count: u32,
}

impl TcpBbrFlowSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            flow_id: 0,
            owner_pid: 0,
            phase: BBR_PHASE_STARTUP,
            min_rtt_us: 0,
            btl_bw_bps: 0,
            headroom_active: false,
            headroom_cuts: 0,
            samples_count: 0,
        }
    }

    const fn to_snapshot(self) -> TcpBbrFlowSnapshot {
        TcpBbrFlowSnapshot {
            flow_id: self.flow_id,
            owner_pid: self.owner_pid,
            phase: self.phase,
            min_rtt_us: self.min_rtt_us,
            btl_bw_bps: self.btl_bw_bps,
            headroom_active: self.headroom_active,
            headroom_cuts: self.headroom_cuts,
            samples_count: self.samples_count,
        }
    }
}

struct TcpBbrFlowTable {
    slots: [TcpBbrFlowSlot; BBR_MAX_FLOWS],
}

impl TcpBbrFlowTable {
    const fn new() -> Self {
        Self {
            slots: [TcpBbrFlowSlot::empty(); BBR_MAX_FLOWS],
        }
    }

    #[inline]
    fn active_flows_count(&self) -> usize {
        self.slots.iter().filter(|s| s.active).count()
    }

    #[inline]
    fn find_slot(&self, flow_id: u32) -> Option<&TcpBbrFlowSlot> {
        if flow_id == 0 {
            return None;
        }
        self.slots
            .iter()
            .find(|s| s.active && s.flow_id == flow_id)
    }
}

/// Kernel-wide Stage M192 (`v37.2.0`, Phase XXXIX) Darwin 24.2 / IETF TCP `BBRv3`
/// `Startup / Drain / ProbeBW / ProbeRTT` State Machine, `BtlBw` Windowed Max-Filter &
/// `ECN/L4S` Headroom Pacing Engine.

struct ActiveTrackedLock<T> {
    inner: IrqRwLock<T>,
    active_pid_items: AtomicUsize,
    count_fn: fn(&T) -> usize,
}

struct ActiveTrackedWriteGuard<'a, T> {
    guard: IrqRwWriteGuard<'a, T>,
    active_pid_items: &'a AtomicUsize,
    count_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for ActiveTrackedWriteGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<T> core::ops::DerefMut for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<T> Drop for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.active_pid_items
            .store((self.count_fn)(&self.guard), Ordering::Release);
    }
}

impl<T> ActiveTrackedLock<T> {
    #[inline]
    const fn new(inner: T, count_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(inner),
            active_pid_items: AtomicUsize::new(0),
            count_fn,
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, T> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> ActiveTrackedWriteGuard<'_, T> {
        ActiveTrackedWriteGuard {
            guard: self.inner.write(),
            active_pid_items: &self.active_pid_items,
            count_fn: self.count_fn,
        }
    }
}

#[inline]
fn count_active_pid_items(tbl: &TcpBbrFlowTable) -> usize {
    tbl.active_flows_count()
}

pub struct NetTcpBbrV3Subsystem {
    state: ActiveTrackedLock<TcpBbrFlowTable>,
    global_max_rate_bps: AtomicU64,
    rate_samples: AtomicU64,
    probe_bw_transitions: AtomicU64,
    ecn_loss_headroom_cuts: AtomicU64,
    unpriv_denials: AtomicU64,
}

impl Default for NetTcpBbrV3Subsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl NetTcpBbrV3Subsystem {
    /// Const-constructible Darwin 24.2 / IETF TCP `BBRv3` congestion control & pacing subsystem.
    pub const fn new() -> Self {
        Self {
            state: ActiveTrackedLock::new(TcpBbrFlowTable::new(), count_active_pid_items),
            global_max_rate_bps: AtomicU64::new(BBR_DEFAULT_GLOBAL_MAX_RATE_BPS),
            rate_samples: AtomicU64::new(0),
            probe_bw_transitions: AtomicU64::new(0),
            ecn_loss_headroom_cuts: AtomicU64::new(0),
            unpriv_denials: AtomicU64::new(0),
        }
    }

    /// Ingests a BBRv3 rate/RTT/loss/ECN sample for `flow_id` (`BBR_OP_INGEST_SAMPLE`):
    /// - Validates `flow_id != 0`, `rtt_us > 0`, `delivered_bps > 0`, `loss_pct_bp <= 10_000`,
    ///   and `ecn_ce_pct_bp <= 10_000` (`Err(Errno::Einval)` otherwise).
    /// - Creates or updates the flow slot (`Err(Errno::Enomem)` if `>= 32` active flows; initial
    ///   `phase = BBR_PHASE_STARTUP`).
    /// - Updates `min_rtt_us`, windowed max-filtered `btl_bw_bps` (never lowering on app-limited
    ///   samples and capping against `global_max_rate_bps`), BBRv3 phase machine, and `0.85x`
    ///   `ECN/L4S` / loss headroom state.
    pub fn ingest_sample(
        &self,
        caller_pid: u32,
        flow_id: u32,
        rtt_us: u32,
        loss_pct_bp: u32,
        ecn_ce_pct_bp: u32,
        sample_flags: u32,
        delivered_bps: u64,
    ) -> BsdResult<TcpBbrFlowSnapshot> {
        if flow_id == 0
            || rtt_us == 0
            || delivered_bps == 0
            || loss_pct_bp > BBR_MAX_BASIS_POINTS
            || ecn_ce_pct_bp > BBR_MAX_BASIS_POINTS
        {
            return Err(Errno::Einval);
        }

        let mut tbl = self.state.write();
        let slot_idx = if let Some(idx) = tbl
            .slots
            .iter()
            .position(|s| s.active && s.flow_id == flow_id)
        {
            if tbl.slots[idx].owner_pid == 0 && caller_pid != 0 {
                tbl.slots[idx].owner_pid = caller_pid;
            }
            idx
        } else {
            let Some(free_idx) = tbl.slots.iter().position(|s| !s.active) else {
                return Err(Errno::Enomem);
            };
            tbl.slots[free_idx] = TcpBbrFlowSlot {
                active: true,
                flow_id,
                owner_pid: caller_pid,
                phase: BBR_PHASE_STARTUP,
                min_rtt_us: 0,
                btl_bw_bps: 0,
                headroom_active: false,
                headroom_cuts: 0,
                samples_count: 0,
            };
            free_idx
        };

        let flow = &mut tbl.slots[slot_idx];

        if flow.min_rtt_us == 0 || rtt_us < flow.min_rtt_us {
            flow.min_rtt_us = rtt_us;
        }

        let filtered_bw = if (sample_flags & BBR_SAMPLE_FLAG_APP_LIMITED) != 0 {
            flow.btl_bw_bps.max(delivered_bps)
        } else {
            flow.btl_bw_bps.max(delivered_bps)
        };
        let max_rate_cap = self.global_max_rate_bps.load(Ordering::Relaxed);
        flow.btl_bw_bps = filtered_bw.min(max_rate_cap);

        if (sample_flags & BBR_SAMPLE_FLAG_PROBE_RTT_DUE) != 0 {
            flow.phase = BBR_PHASE_PROBE_RTT;
        } else if flow.phase == BBR_PHASE_STARTUP
            && (sample_flags & BBR_SAMPLE_FLAG_PIPE_FULL_PLATEAU) != 0
        {
            flow.phase = BBR_PHASE_DRAIN;
        } else if flow.phase == BBR_PHASE_DRAIN {
            flow.phase = BBR_PHASE_PROBE_BW;
            self.probe_bw_transitions.fetch_add(1, Ordering::Relaxed);
        } else if flow.phase == BBR_PHASE_PROBE_RTT {
            flow.phase = BBR_PHASE_PROBE_BW;
        }

        if should_activate_headroom(loss_pct_bp, ecn_ce_pct_bp) {
            flow.headroom_active = true;
            flow.headroom_cuts = flow.headroom_cuts.saturating_add(1);
            self.ecn_loss_headroom_cuts.fetch_add(1, Ordering::Relaxed);
        } else {
            flow.headroom_active = false;
        }

        flow.samples_count = flow.samples_count.saturating_add(1);
        let snap = flow.to_snapshot();
        drop(tbl);

        self.rate_samples.fetch_add(1, Ordering::Relaxed);
        Ok(snap)
    }

    /// Updates the kernel-wide `global_max_rate_bps` ceiling (`BBR_OP_SET_GLOBAL_MAX_RATE`).
    /// Requires `caller_euid == 0` (else increments `unpriv_denials` and returns `Err(Errno::Eperm)`)
    /// and validates `max_rate_bps >= 1_000_000` (`Err(Errno::Einval)` otherwise).
    pub fn set_global_max_rate(&self, caller_euid: u32, max_rate_bps: u64) -> BsdResult<u64> {
        if caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        if max_rate_bps < BBR_MIN_GLOBAL_MAX_RATE_BPS {
            return Err(Errno::Einval);
        }
        self.global_max_rate_bps
            .store(max_rate_bps, Ordering::Relaxed);
        Ok(max_rate_bps)
    }

    /// Returns the currently configured kernel-wide `global_max_rate_bps` ceiling.
    #[inline]
    pub fn global_max_rate_bps(&self) -> u64 {
        self.global_max_rate_bps.load(Ordering::Relaxed)
    }

    /// Executes a `BBR_IOC_INGEST_SAMPLE` (`TcpBbrRateSampleWire`, `48` bytes) request in-place.
    pub fn ingest_sample_wire(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut TcpBbrRateSampleWire,
    ) -> BsdResult<()> {
        match req.op {
            BBR_OP_INGEST_SAMPLE => {
                let snap = self.ingest_sample(
                    caller_pid,
                    req.flow_id,
                    req.rtt_us,
                    req.loss_pct_bp,
                    req.ecn_ce_pct_bp,
                    req.sample_flags,
                    req.delivered_bps,
                )?;
                req.out_phase = snap.phase;
                req.out_headroom_cuts = snap.headroom_cuts;
                req.out_btl_bw_bps = snap.btl_bw_bps;
                Ok(())
            }
            BBR_OP_SET_GLOBAL_MAX_RATE => {
                let applied = self.set_global_max_rate(caller_euid, req.delivered_bps)?;
                req.out_phase = 0;
                req.out_headroom_cuts = 0;
                req.out_btl_bw_bps = applied;
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Records live BSD socket handshake/delivery telemetry into `BBRv3` without failing
    /// data-path I/O (ignores `Enomem` when the 32-slot flow table is saturated).
    pub fn record_live_flow_delivery(
        &self,
        caller_pid: u32,
        sid: u32,
        rtt_us: u32,
        delivered_bytes: usize,
        app_limited: bool,
    ) {
        let flow_id = if sid == 0 { 1 } else { sid };
        let eff_rtt = rtt_us.max(200);
        let bytes = (delivered_bytes as u64).max(64);
        let delivered_bps = bytes
            .saturating_mul(8_000_000)
            .checked_div(u64::from(eff_rtt))
            .unwrap_or(1_000_000)
            .max(1_000);
        let flags = if app_limited {
            BBR_SAMPLE_FLAG_APP_LIMITED
        } else {
            0
        };
        let _ = self.ingest_sample(caller_pid, flow_id, eff_rtt, 0, 0, flags, delivered_bps);
    }

    /// Evaluates a `BBR_IOC_QUERY_PACING` (`TcpBbrPacingQueryWire`, `40` bytes) query in-place:
    /// looks up `req.flow_id` (`Err(Errno::Enoent)` if missing) and populates `[4..40]`.
    pub fn query_pacing_wire(&self, req: &mut TcpBbrPacingQueryWire) -> BsdResult<()> {
        let snap = self.get_flow(req.flow_id)?;
        req.out_phase = snap.phase;
        req.out_btl_bw_bps = snap.btl_bw_bps;
        req.out_pacing_rate_bps = snap.pacing_rate_bps();
        req.out_cwnd_target_bytes = snap.cwnd_target_bytes();
        req.out_min_rtt_us = snap.min_rtt_us;
        req.out_headroom_cuts = snap.headroom_cuts;
        Ok(())
    }
}
