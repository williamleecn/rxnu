#![forbid(unsafe_code)]

//! Fixed-Size Little-Endian `/dev/clpc0` `ioctl` Wire Codecs (`ClpcPerfTargetWire` `48B`,
//! `ClpcClusterTelemetryWire` `40B`, extracted from `iokit_clpc_perf_consts.rs`).

use super::{
    CLPC_CLUSTER_TELEMETRY_WIRE_LEN, CLPC_OP_RELEASE_VOTE, CLPC_OP_SET_TDP_ENVELOPE,
    CLPC_OP_VOTE_WORKLOAD, CLPC_PERF_TARGET_WIRE_LEN,
};

/// 48-byte wire payload for `CLPC_IOC_PERF_CONTROL` (`0xC030_4301`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClpcPerfTargetWire {
    pub op: u32,
    pub workload_class: u32,
    pub requested_pstate: u32,
    pub thermal_level: u32,
    pub tdp_budget_mw: u32,
    pub vote_id_in: u32,
    pub out_vote_id: u32,
    pub out_recommended_cluster: u32,
    pub out_effective_pstate: u32,
    pub out_effective_freq_mhz: u32,
    pub out_thermal_clamps: u32,
    pub out_ecluster_spills: u32,
}

impl ClpcPerfTargetWire {
    pub const SIZE: usize = CLPC_PERF_TARGET_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            workload_class: 0,
            requested_pstate: 0,
            thermal_level: 0,
            tdp_budget_mw: 0,
            vote_id_in: 0,
            out_vote_id: 0,
            out_recommended_cluster: 0,
            out_effective_pstate: 0,
            out_effective_freq_mhz: 0,
            out_thermal_clamps: 0,
            out_ecluster_spills: 0,
        }
    }

    #[inline]
    pub const fn new_vote_workload(workload_class: u32, requested_pstate: u32) -> Self {
        Self {
            op: CLPC_OP_VOTE_WORKLOAD,
            workload_class,
            requested_pstate,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_set_tdp_envelope(thermal_level: u32, tdp_budget_mw: u32) -> Self {
        Self {
            op: CLPC_OP_SET_TDP_ENVELOPE,
            thermal_level,
            tdp_budget_mw,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_release_vote(vote_id_in: u32) -> Self {
        Self {
            op: CLPC_OP_RELEASE_VOTE,
            vote_id_in,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; CLPC_PERF_TARGET_WIRE_LEN] {
        let mut out = [0u8; CLPC_PERF_TARGET_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.workload_class.to_le_bytes());
        out[8..12].copy_from_slice(&self.requested_pstate.to_le_bytes());
        out[12..16].copy_from_slice(&self.thermal_level.to_le_bytes());
        out[16..20].copy_from_slice(&self.tdp_budget_mw.to_le_bytes());
        out[20..24].copy_from_slice(&self.vote_id_in.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_vote_id.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_recommended_cluster.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_effective_pstate.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_effective_freq_mhz.to_le_bytes());
        out[40..44].copy_from_slice(&self.out_thermal_clamps.to_le_bytes());
        out[44..48].copy_from_slice(&self.out_ecluster_spills.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CLPC_PERF_TARGET_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            workload_class: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            requested_pstate: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            thermal_level: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            tdp_budget_mw: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            vote_id_in: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_vote_id: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_recommended_cluster: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_effective_pstate: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_effective_freq_mhz: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            out_thermal_clamps: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            out_ecluster_spills: u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]),
        })
    }
}

/// 40-byte wire payload for `CLPC_IOC_READ_CLUSTER` (`0x4028_4302`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClpcClusterTelemetryWire {
    pub out_active_votes: u32,
    pub out_pcluster_pstate: u32,
    pub out_ecluster_pstate: u32,
    pub out_pcluster_mhz: u32,
    pub out_ecluster_mhz: u32,
    pub out_thermal_level: u32,
    pub out_tdp_budget_mw: u32,
    pub out_est_power_mw: u32,
    pub out_thermal_clamps: u32,
    pub out_ecluster_spills: u32,
}

impl ClpcClusterTelemetryWire {
    pub const SIZE: usize = CLPC_CLUSTER_TELEMETRY_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            out_active_votes: 0,
            out_pcluster_pstate: 0,
            out_ecluster_pstate: 0,
            out_pcluster_mhz: 0,
            out_ecluster_mhz: 0,
            out_thermal_level: 0,
            out_tdp_budget_mw: 0,
            out_est_power_mw: 0,
            out_thermal_clamps: 0,
            out_ecluster_spills: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; CLPC_CLUSTER_TELEMETRY_WIRE_LEN] {
        let mut out = [0u8; CLPC_CLUSTER_TELEMETRY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.out_active_votes.to_le_bytes());
        out[4..8].copy_from_slice(&self.out_pcluster_pstate.to_le_bytes());
        out[8..12].copy_from_slice(&self.out_ecluster_pstate.to_le_bytes());
        out[12..16].copy_from_slice(&self.out_pcluster_mhz.to_le_bytes());
        out[16..20].copy_from_slice(&self.out_ecluster_mhz.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_thermal_level.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_tdp_budget_mw.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_est_power_mw.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_thermal_clamps.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_ecluster_spills.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CLPC_CLUSTER_TELEMETRY_WIRE_LEN {
            return None;
        }
        Some(Self {
            out_active_votes: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            out_pcluster_pstate: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_ecluster_pstate: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            out_pcluster_mhz: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            out_ecluster_mhz: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_thermal_level: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_tdp_budget_mw: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_est_power_mw: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_thermal_clamps: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_ecluster_spills: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
