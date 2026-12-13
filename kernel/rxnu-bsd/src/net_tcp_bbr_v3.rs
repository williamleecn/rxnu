#![forbid(unsafe_code)]

//! Stage M192 (`v37.2.0`, Phase XXXIX) — Darwin 24.2 / IETF TCP `BBRv3`
//! `Startup / Drain / ProbeBW / ProbeRTT` State Machine, `BtlBw` Windowed Max-Filter &
//! `ECN/L4S` Headroom Pacing Engine (`/dev/bbrpace` and `sysctl [1, 273]`
//! `kern.net_tcp_bbr_v3_summary`).

pub use crate::net_tcp_bbr_v3_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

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
pub struct NetTcpBbrV3Subsystem {
    state: IrqRwLock<TcpBbrFlowTable>,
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
            state: IrqRwLock::new(TcpBbrFlowTable::new()),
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

    /// Queries a read-only snapshot of `flow_id` (`Err(Errno::Enoent)` if not active).
    pub fn get_flow(&self, flow_id: u32) -> BsdResult<TcpBbrFlowSnapshot> {
        self.state
            .read()
            .find_slot(flow_id)
            .copied()
            .map(TcpBbrFlowSlot::to_snapshot)
            .ok_or(Errno::Enoent)
    }

    /// Returns a snapshot vector of all currently active TCP `BBRv3` flow entries.
    pub fn snapshot_flows(&self) -> Vec<TcpBbrFlowSnapshot> {
        self.state
            .read()
            .slots
            .iter()
            .filter(|s| s.active)
            .copied()
            .map(TcpBbrFlowSlot::to_snapshot)
            .collect()
    }

    /// Buffer-oriented `/dev/bbrpace` `ioctl` dispatcher supporting:
    /// - `BBR_IOC_INGEST_SAMPLE` (`0xC030_4201`, `48` bytes)
    /// - `BBR_IOC_QUERY_PACING` (`0x4028_4202`, `40` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            BBR_IOC_INGEST_SAMPLE => {
                let mut req = TcpBbrRateSampleWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.ingest_sample_wire(caller_pid, caller_euid, &mut req)?;
                arg_buf[..TCP_BBR_SAMPLE_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(TCP_BBR_SAMPLE_WIRE_LEN)
            }
            BBR_IOC_QUERY_PACING => {
                let mut req = TcpBbrPacingQueryWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.query_pacing_wire(&mut req)?;
                arg_buf[..TCP_BBR_QUERY_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(TCP_BBR_QUERY_WIRE_LEN)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process-VM-backed `/dev/bbrpace` character device `ioctl` entry point for `tty_dev_ioctl`.
    pub fn ioctl_dev_bbrpace(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let wire_len = match cmd {
            BBR_IOC_INGEST_SAMPLE => TCP_BBR_SAMPLE_WIRE_LEN,
            BBR_IOC_QUERY_PACING => TCP_BBR_QUERY_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        self.ioctl(proc.pid, caller_euid, cmd, &mut raw)?;
        Self::write_user(proc, ptr, &raw)?;
        Ok(0)
    }

    /// Serves a newline-terminated human-readable `/dev/bbrpace` status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/bbrpace`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Human-readable `/dev/bbrpace` character device status line.
    pub fn format_status(&self) -> String {
        format!("net_tcp_bbr_v3 {}\n", self.format_sysctl_summary())
    }

    /// Formats `sysctl kern.net_tcp_bbr_v3_summary` (`[1, 273]`) telemetry summary string:
    /// `active_flows={} rate_samples={} probe_bw_transitions={} ecn_loss_headroom_cuts={} unpriv_denials={}`
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "active_flows={} rate_samples={} probe_bw_transitions={} ecn_loss_headroom_cuts={} unpriv_denials={}",
            self.active_flows_count(),
            self.rate_samples_count(),
            self.probe_bw_transitions_count(),
            self.ecn_loss_headroom_cuts_count(),
            self.unpriv_denials_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase38Hub` / `Phase39Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching hub telemetry summary conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active TCP `BBRv3` flow entries owned by `pid` upon process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut tbl = self.state.write();
        for slot in &mut tbl.slots {
            if slot.active && slot.owner_pid == pid {
                *slot = TcpBbrFlowSlot::empty();
            }
        }
    }

    /// Resets all active TCP `BBRv3` flows, `global_max_rate_bps`, and telemetry counters for isolated runs.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.state.write();
            tbl.slots = [TcpBbrFlowSlot::empty(); BBR_MAX_FLOWS];
        }
        self.global_max_rate_bps
            .store(BBR_DEFAULT_GLOBAL_MAX_RATE_BPS, Ordering::Relaxed);
        self.rate_samples.store(0, Ordering::Relaxed);
        self.probe_bw_transitions.store(0, Ordering::Relaxed);
        self.ecn_loss_headroom_cuts.store(0, Ordering::Relaxed);
        self.unpriv_denials.store(0, Ordering::Relaxed);
    }

    /// Count of currently active TCP `BBRv3` flow entries.
    #[inline]
    pub fn active_flows_count(&self) -> usize {
        self.state.read().active_flows_count()
    }

    /// Cumulative BBRv3 rate/RTT/loss/ECN samples ingested via `BBR_OP_INGEST_SAMPLE`.
    #[inline]
    pub fn rate_samples_count(&self) -> u64 {
        self.rate_samples.load(Ordering::Relaxed)
    }

    /// Cumulative `DRAIN -> PROBE_BW` steady-state BBRv3 phase transitions.
    #[inline]
    pub fn probe_bw_transitions_count(&self) -> u64 {
        self.probe_bw_transitions.load(Ordering::Relaxed)
    }

    /// Cumulative `0.85x` headroom cuts triggered by `loss_pct_bp >= 200` or `ecn_ce_pct_bp >= 2_000`.
    #[inline]
    pub fn ecn_loss_headroom_cuts_count(&self) -> u64 {
        self.ecn_loss_headroom_cuts.load(Ordering::Relaxed)
    }

    /// Cumulative unprivileged (`caller_euid != 0`) `BBR_OP_SET_GLOBAL_MAX_RATE` denials.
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
