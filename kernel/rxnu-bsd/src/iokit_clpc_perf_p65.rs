#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `iokit_clpc_perf.rs`.

use super::*;
use core::sync::atomic::Ordering;

impl IoKitClpcPerfSubsystem {
    pub(crate) fn handle_set_tdp_envelope(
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

    pub(crate) fn handle_release_vote(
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
}
