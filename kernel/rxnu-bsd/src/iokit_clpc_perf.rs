#![forbid(unsafe_code)]

//! Stage M183 (`v35.3.0`) of Phase XXXVII — Darwin 24.2 IOKit `AppleCLPC` Closed-Loop P/E
//! Cluster DVFS Performance Controller & Thermal TDP Power Envelope Matrix (`/dev/clpc0`):
//! - Per-PID Workload Performance Voting (`CLPC_MAX_VOTES = 32`) across discrete 6-tier OPP
//!   P-States (`600..=3800 MHz`, default idle `E-Cluster = PState 2 / 1200 MHz`,
//!   `P-Cluster = PState 3 / 1800 MHz`)
//! - QoS Cluster Routing (`BACKGROUND_SPILL -> E-Cluster`, `INTERACTIVE_BURST -> P-Cluster` or
//!   thermal spill to `E-Cluster` at `>= CLPC_THERMAL_SERIOUS`, `REALTIME_MEDIA -> P-Cluster`)
//! - 4-Tier Thermal Ceiling (`NOMINAL=6, FAIR=5, SERIOUS=3, CRITICAL=2`) & SoC TDP Power
//!   Envelope Clamping (`< 10 W => PState 2`, `< 18 W => PState 4`, `>= 18 W => PState 6`),
//!   crash-safe `on_process_exit(pid)` teardown, and `sysctl [1, 264]`
//!   (`kern.iokit_clpc_perf_summary`).

pub use crate::iokit_clpc_perf_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/clpc0` `AppleCLPC` subsystem instance for kernel, VFS, and sysctl callers.
pub static GLOBAL_IOKIT_CLPC_PERF: IoKitClpcPerfSubsystem = IoKitClpcPerfSubsystem::new();

/// Read-only snapshot of an active per-process `AppleCLPC` performance vote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActiveClpcVoteSnapshot {
    pub vote_id: u32,
    pub owner_pid: u32,
    pub workload_class: u32,
    pub requested_pstate: u32,
    pub assigned_cluster: u32,
    pub effective_pstate: u32,
}

/// Complete lock-consistent snapshot of `IoKitClpcPerfSubsystem` closed-loop DVFS state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClpcPerfStateSnapshot {
    pub active_votes: usize,
    pub pcluster_pstate: u32,
    pub ecluster_pstate: u32,
    pub pcluster_mhz: u32,
    pub ecluster_mhz: u32,
    pub thermal_level: u32,
    pub tdp_budget_mw: u32,
    pub est_power_mw: u32,
    pub thermal_clamps: u32,
    pub ecluster_spills: u32,
}

#[derive(Clone, Copy, Debug)]
struct ClpcVoteEntry {
    vote_id: u32,
    owner_pid: u32,
    workload_class: u32,
    requested_pstate: u32,
    assigned_cluster: u32,
    effective_pstate: u32,
}

impl ClpcVoteEntry {
    #[inline]
    const fn to_snapshot(&self) -> ActiveClpcVoteSnapshot {
        ActiveClpcVoteSnapshot {
            vote_id: self.vote_id,
            owner_pid: self.owner_pid,
            workload_class: self.workload_class,
            requested_pstate: self.requested_pstate,
            assigned_cluster: self.assigned_cluster,
            effective_pstate: self.effective_pstate,
        }
    }
}

struct IoKitClpcPerfState {
    thermal_level: u32,
    tdp_budget_mw: u32,
    pcluster_pstate: u32,
    ecluster_pstate: u32,
    thermal_clamps: u32,
    ecluster_spills: u32,
    next_vote_id: u32,
    votes: Vec<ClpcVoteEntry>,
}

impl IoKitClpcPerfState {
    const fn new() -> Self {
        Self {
            thermal_level: CLPC_THERMAL_NOMINAL,
            tdp_budget_mw: CLPC_DEFAULT_TDP_BUDGET_MW,
            pcluster_pstate: CLPC_DEFAULT_IDLE_PCLUSTER_PSTATE,
            ecluster_pstate: CLPC_DEFAULT_IDLE_ECLUSTER_PSTATE,
            thermal_clamps: 0,
            ecluster_spills: 0,
            next_vote_id: 1,
            votes: Vec::new(),
        }
    }

    fn alloc_vote_id(&mut self) -> BsdResult<u32> {
        let start = if self.next_vote_id == 0 {
            1
        } else {
            self.next_vote_id
        };
        let mut candidate = start;
        loop {
            if candidate != 0 && !self.votes.iter().any(|v| v.vote_id == candidate) {
                self.next_vote_id = if candidate == u32::MAX {
                    1
                } else {
                    candidate + 1
                };
                return Ok(candidate);
            }
            candidate = if candidate == u32::MAX {
                1
            } else {
                candidate + 1
            };
            if candidate == start {
                return Err(Errno::Enomem);
            }
        }
    }

    fn recompute_cluster_pstates(&mut self) {
        let mut max_p: Option<u32> = None;
        let mut max_e: Option<u32> = None;

        for vote in &self.votes {
            let eff = clamp_pstate_to_envelope(
                vote.requested_pstate,
                self.thermal_level,
                self.tdp_budget_mw,
            );
            if vote.assigned_cluster == CLPC_CLUSTER_EFFICIENCY {
                max_e = Some(match max_e {
                    Some(cur) if cur >= eff => cur,
                    _ => eff,
                });
            } else {
                max_p = Some(match max_p {
                    Some(cur) if cur >= eff => cur,
                    _ => eff,
                });
            }
        }

        self.pcluster_pstate = match max_p {
            Some(p) => p,
            None => clamp_pstate_to_envelope(
                CLPC_DEFAULT_IDLE_PCLUSTER_PSTATE,
                self.thermal_level,
                self.tdp_budget_mw,
            ),
        };
        self.ecluster_pstate = match max_e {
            Some(e) => e,
            None => clamp_pstate_to_envelope(
                CLPC_DEFAULT_IDLE_ECLUSTER_PSTATE,
                self.thermal_level,
                self.tdp_budget_mw,
            ),
        };
    }

    #[inline]
    fn to_telemetry_wire(&self) -> ClpcClusterTelemetryWire {
        ClpcClusterTelemetryWire {
            out_active_votes: self.votes.len() as u32,
            out_pcluster_pstate: self.pcluster_pstate,
            out_ecluster_pstate: self.ecluster_pstate,
            out_pcluster_mhz: pstate_to_freq_mhz(self.pcluster_pstate),
            out_ecluster_mhz: pstate_to_freq_mhz(self.ecluster_pstate),
            out_thermal_level: self.thermal_level,
            out_tdp_budget_mw: self.tdp_budget_mw,
            out_est_power_mw: estimate_cluster_power_mw(
                self.pcluster_pstate,
                self.ecluster_pstate,
            ),
            out_thermal_clamps: self.thermal_clamps,
            out_ecluster_spills: self.ecluster_spills,
        }
    }

    #[inline]
    fn to_snapshot(&self) -> ClpcPerfStateSnapshot {
        ClpcPerfStateSnapshot {
            active_votes: self.votes.len(),
            pcluster_pstate: self.pcluster_pstate,
            ecluster_pstate: self.ecluster_pstate,
            pcluster_mhz: pstate_to_freq_mhz(self.pcluster_pstate),
            ecluster_mhz: pstate_to_freq_mhz(self.ecluster_pstate),
            thermal_level: self.thermal_level,
            tdp_budget_mw: self.tdp_budget_mw,
            est_power_mw: estimate_cluster_power_mw(self.pcluster_pstate, self.ecluster_pstate),
            thermal_clamps: self.thermal_clamps,
            ecluster_spills: self.ecluster_spills,
        }
    }
}

/// Kernel-wide Stage M183 (`v35.3.0`) Darwin 24.2 IOKit `AppleCLPC` Closed-Loop P/E Cluster
/// DVFS Performance Controller & Thermal TDP Power Envelope Matrix (`/dev/clpc0`).
pub struct IoKitClpcPerfSubsystem {
    state: IrqRwLock<IoKitClpcPerfState>,
    unpriv_denials: AtomicU64,
}

impl Default for IoKitClpcPerfSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl IoKitClpcPerfSubsystem {
    /// Const-constructible `IoKitClpcPerfSubsystem` initialized at nominal idle (`P=1800 MHz`,
    /// `E=1200 MHz`, `tdp_budget_mw = 28_000`).
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(IoKitClpcPerfState::new()),
            unpriv_denials: AtomicU64::new(0),
        }
    }

    /// Dispatches `/dev/clpc0` buffer-oriented `ioctl` commands:
    /// - `CLPC_IOC_PERF_CONTROL` (`0xC030_4301`, `48` bytes): workload voting, thermal/TDP
    ///   power envelope updates (`caller_euid == 0`), and vote release.
    /// - `CLPC_IOC_READ_CLUSTER` (`0x4028_4302`, `40` bytes): unprivileged cluster DVFS and
    ///   power envelope telemetry snapshot.
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            CLPC_IOC_PERF_CONTROL => {
                let mut req = ClpcPerfTargetWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match req.op {
                    CLPC_OP_VOTE_WORKLOAD => {
                        self.handle_vote_workload(caller_pid, &mut req)?;
                    }
                    CLPC_OP_SET_TDP_ENVELOPE => {
                        self.handle_set_tdp_envelope(caller_euid, &mut req)?;
                    }
                    CLPC_OP_RELEASE_VOTE => {
                        self.handle_release_vote(caller_pid, caller_euid, &mut req)?;
                    }
                    _ => return Err(Errno::Einval),
                }
                arg_buf[..CLPC_PERF_TARGET_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(CLPC_PERF_TARGET_WIRE_LEN)
            }
            CLPC_IOC_READ_CLUSTER => {
                if arg_buf.len() < CLPC_CLUSTER_TELEMETRY_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                let tel = self.state.read().to_telemetry_wire();
                arg_buf[..CLPC_CLUSTER_TELEMETRY_WIRE_LEN].copy_from_slice(&tel.encode());
                Ok(CLPC_CLUSTER_TELEMETRY_WIRE_LEN)
            }
            _ => Err(Errno::Enotty),
        }
    }

    fn handle_vote_workload(
        &self,
        caller_pid: u32,
        req: &mut ClpcPerfTargetWire,
    ) -> BsdResult<()> {
        if caller_pid == 0
            || !is_valid_workload_class(req.workload_class)
            || !is_valid_pstate(req.requested_pstate)
        {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        if st.votes.len() >= CLPC_MAX_VOTES {
            return Err(Errno::Enomem);
        }

        let vote_id = st.alloc_vote_id()?;
        let (assigned_cluster, spilled) =
            route_workload_cluster(req.workload_class, st.thermal_level);
        if spilled {
            st.ecluster_spills = st.ecluster_spills.saturating_add(1);
        }

        let effective_pstate =
            clamp_pstate_to_envelope(req.requested_pstate, st.thermal_level, st.tdp_budget_mw);
        if effective_pstate < req.requested_pstate {
            st.thermal_clamps = st.thermal_clamps.saturating_add(1);
        }

        st.votes.push(ClpcVoteEntry {
            vote_id,
            owner_pid: caller_pid,
            workload_class: req.workload_class,
            requested_pstate: req.requested_pstate,
            assigned_cluster,
            effective_pstate,
        });
        st.recompute_cluster_pstates();

        req.out_vote_id = vote_id;
        req.out_recommended_cluster = assigned_cluster;
        req.out_effective_pstate = effective_pstate;
        req.out_effective_freq_mhz = pstate_to_freq_mhz(effective_pstate);
        req.out_thermal_clamps = st.thermal_clamps;
        req.out_ecluster_spills = st.ecluster_spills;
        Ok(())
    }

    fn handle_set_tdp_envelope(
        &self,
        caller_euid: u32,
        req: &mut ClpcPerfTargetWire,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        if !is_valid_thermal_level(req.thermal_level)
            || !is_valid_tdp_budget_mw(req.tdp_budget_mw)
        {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        let prev_pcluster_pstate = st.pcluster_pstate;
        st.thermal_level = req.thermal_level;
        st.tdp_budget_mw = req.tdp_budget_mw;

        let thermal = st.thermal_level;
        let tdp = st.tdp_budget_mw;
        for vote in st.votes.iter_mut() {
            vote.effective_pstate =
                clamp_pstate_to_envelope(vote.requested_pstate, thermal, tdp);
        }
        st.recompute_cluster_pstates();

        if st.pcluster_pstate < prev_pcluster_pstate {
            st.thermal_clamps = st.thermal_clamps.saturating_add(1);
        }

        req.out_vote_id = 0;
        req.out_recommended_cluster = CLPC_CLUSTER_PERFORMANCE;
        req.out_effective_pstate = st.pcluster_pstate;
        req.out_effective_freq_mhz = pstate_to_freq_mhz(st.pcluster_pstate);
        req.out_thermal_clamps = st.thermal_clamps;
        req.out_ecluster_spills = st.ecluster_spills;
        Ok(())
    }

    fn handle_release_vote(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut ClpcPerfTargetWire,
    ) -> BsdResult<()> {
        if req.vote_id_in == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .votes
            .iter()
            .position(|v| v.vote_id == req.vote_id_in)
            .ok_or(Errno::Enoent)?;
        if st.votes[idx].owner_pid != caller_pid && caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        let removed = st.votes.remove(idx);
        st.recompute_cluster_pstates();

        let cluster_pstate = if removed.assigned_cluster == CLPC_CLUSTER_EFFICIENCY {
            st.ecluster_pstate
        } else {
            st.pcluster_pstate
        };

        req.out_vote_id = removed.vote_id;
        req.out_recommended_cluster = removed.assigned_cluster;
        req.out_effective_pstate = cluster_pstate;
        req.out_effective_freq_mhz = pstate_to_freq_mhz(cluster_pstate);
        req.out_thermal_clamps = st.thermal_clamps;
        req.out_ecluster_spills = st.ecluster_spills;
        Ok(())
    }

    /// Services VFS `/dev/clpc0` user-VA `ioctl` calls on behalf of `proc`.
    pub fn ioctl_dev_clpc0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let wire_len = match cmd {
            CLPC_IOC_PERF_CONTROL => CLPC_PERF_TARGET_WIRE_LEN,
            CLPC_IOC_READ_CLUSTER => CLPC_CLUSTER_TELEMETRY_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        if arg_va == 0 {
            return Err(Errno::Efault);
        }
        let mut raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(arg_va, wire_len)
            .map_err(Errno::from_kern_return)?;
        let euid = proc.euid.load(Ordering::Relaxed);
        self.ioctl(proc.pid, euid, cmd, &mut raw)?;
        proc.task
            .vm
            .lock()
            .write_user_bytes(arg_va, &raw[..wire_len])
            .map_err(Errno::from_kern_return)?;
        Ok(0)
    }

    /// Serves a human-readable `/dev/clpc0` character device status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/clpc0`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/clpc0` human-readable subsystem status including P/E OPP state & TDP envelope.
    pub fn format_status(&self) -> String {
        let snap = self.state.read().to_snapshot();
        format!(
            "clpc dev={} thermal={} tdp_budget_mw={} est_power_mw={} p_pstate={} e_pstate={} active_votes={} pcluster_mhz={} ecluster_mhz={} thermal_clamps={} ecluster_spills={}\n",
            DEV_CLPC0_PATH,
            clpc_thermal_name(snap.thermal_level),
            snap.tdp_budget_mw,
            snap.est_power_mw,
            snap.pcluster_pstate,
            snap.ecluster_pstate,
            snap.active_votes,
            snap.pcluster_mhz,
            snap.ecluster_mhz,
            snap.thermal_clamps,
            snap.ecluster_spills,
        )
    }

    /// Formats `sysctl kern.iokit_clpc_perf_summary` (`[1, 264]`) exact summary string:
    /// `active_votes={} pcluster_mhz={} ecluster_mhz={} thermal_clamps={} ecluster_spills={}`
    pub fn format_sysctl_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "active_votes={} pcluster_mhz={} ecluster_mhz={} thermal_clamps={} ecluster_spills={}",
            st.votes.len(),
            pstate_to_freq_mhz(st.pcluster_pstate),
            pstate_to_freq_mhz(st.ecluster_pstate),
            st.thermal_clamps,
            st.ecluster_spills,
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase37Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase37Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Crash-safe process exit teardown: removes all active DVFS votes owned by `pid` and
    /// immediately recomputes P/E cluster P-States so exited processes never pin turbo clocks.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut st = self.state.write();
        let before = st.votes.len();
        st.votes.retain(|v| v.owner_pid != pid);
        if st.votes.len() != before {
            st.recompute_cluster_pstates();
        }
    }

    /// Resets `AppleCLPC` state back to nominal idle (`P=1800 MHz`, `E=1200 MHz`, `28_000 mW`).
    pub fn reset_for_test(&self) {
        *self.state.write() = IoKitClpcPerfState::new();
        self.unpriv_denials.store(0, Ordering::Relaxed);
    }

    /// Returns a complete lock-consistent snapshot of `IoKitClpcPerfSubsystem`.
    #[inline]
    pub fn state_snapshot(&self) -> ClpcPerfStateSnapshot {
        self.state.read().to_snapshot()
    }

    /// Returns a read-only snapshot of an active vote by `vote_id`, if present.
    pub fn vote_snapshot(&self, vote_id: u32) -> Option<ActiveClpcVoteSnapshot> {
        if vote_id == 0 {
            return None;
        }
        self.state
            .read()
            .votes
            .iter()
            .find(|v| v.vote_id == vote_id)
            .map(ClpcVoteEntry::to_snapshot)
    }

    /// Returns snapshots of all currently active performance votes.
    pub fn snapshot_all_votes(&self) -> Vec<ActiveClpcVoteSnapshot> {
        self.state
            .read()
            .votes
            .iter()
            .map(ClpcVoteEntry::to_snapshot)
            .collect()
    }

    #[inline]
    pub fn active_votes_count(&self) -> usize {
        self.state.read().votes.len()
    }

    #[inline]
    pub fn pcluster_pstate(&self) -> u32 {
        self.state.read().pcluster_pstate
    }

    #[inline]
    pub fn ecluster_pstate(&self) -> u32 {
        self.state.read().ecluster_pstate
    }

    #[inline]
    pub fn pcluster_mhz(&self) -> u32 {
        pstate_to_freq_mhz(self.state.read().pcluster_pstate)
    }

    #[inline]
    pub fn ecluster_mhz(&self) -> u32 {
        pstate_to_freq_mhz(self.state.read().ecluster_pstate)
    }

    #[inline]
    pub fn current_thermal_level(&self) -> u32 {
        self.state.read().thermal_level
    }

    #[inline]
    pub fn current_tdp_budget_mw(&self) -> u32 {
        self.state.read().tdp_budget_mw
    }

    #[inline]
    pub fn estimated_power_mw(&self) -> u32 {
        let st = self.state.read();
        estimate_cluster_power_mw(st.pcluster_pstate, st.ecluster_pstate)
    }

    #[inline]
    pub fn thermal_clamps_count(&self) -> u32 {
        self.state.read().thermal_clamps
    }

    #[inline]
    pub fn ecluster_spills_count(&self) -> u32 {
        self.state.read().ecluster_spills
    }

    #[inline]
    pub fn unpriv_denials_count(&self) -> u64 {
        self.unpriv_denials.load(Ordering::Relaxed)
    }
}
