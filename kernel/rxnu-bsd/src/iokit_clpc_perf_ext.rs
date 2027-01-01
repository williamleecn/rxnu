#![forbid(unsafe_code)]

//! `/dev/clpc0` VFS character device operations (`ioctl_dev_clpc0`, `read_at`, `poll_readiness`),
//! `sysctl kern.iokit_clpc_perf_summary` (`[1, 264]`) formatters, `on_process_exit`, and snapshots.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    clpc_thermal_name, estimate_cluster_power_mw, pstate_to_freq_mhz, ActiveClpcVoteSnapshot,
    ClpcPerfStateSnapshot, ClpcVoteEntry, IoKitClpcPerfState, IoKitClpcPerfSubsystem,
    CLPC_CLUSTER_TELEMETRY_WIRE_LEN, CLPC_IOC_PERF_CONTROL, CLPC_IOC_READ_CLUSTER,
    CLPC_PERF_TARGET_WIRE_LEN, DEV_CLPC0_PATH,
};

impl IoKitClpcPerfSubsystem {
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
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        if !self.state.read().votes.iter().any(|v| v.owner_pid == pid) {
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
