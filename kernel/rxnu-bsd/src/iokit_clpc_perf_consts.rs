#![forbid(unsafe_code)]

//! Stage M183 (`v35.3.0`) of Phase XXXVII — Darwin 24.2 IOKit `AppleCLPC` Closed-Loop P/E
//! Cluster DVFS Performance Controller & Thermal TDP Power Envelope Matrix (`/dev/clpc0`),
//! `sysctl kern.iokit_clpc_perf_summary` (`[1, 264]`), and Fixed-Size Little-Endian `ioctl`
//! Wire Codecs (`ClpcPerfTargetWire` `48B`, `ClpcClusterTelemetryWire` `40B`).

#[path = "iokit_clpc_perf_consts_p63.rs"]
mod iokit_clpc_perf_consts_p63;
pub use self::iokit_clpc_perf_consts_p63::*;

/// VFS character device path for the Darwin 24.2 IOKit `AppleCLPC` Closed-Loop Performance
/// Controller (`/dev/clpc0`).
pub const DEV_CLPC0_PATH: &str = "/dev/clpc0";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.iokit_clpc_perf_summary` (`[1, 264]`).
pub const KERN_IOKIT_CLPC_PERF_SUMMARY_OID: i32 = 264;

/// Alias for `KERN_IOKIT_CLPC_PERF_SUMMARY_OID` (`264`).
pub const CTL_KERN_IOKIT_CLPC_PERF_SUMMARY: i32 = KERN_IOKIT_CLPC_PERF_SUMMARY_OID;

/// Canonical `sysctl` MIB name for `IoKitClpcPerfSubsystem` (`kern.iokit_clpc_perf_summary`).
pub const SYSCTL_IOKIT_CLPC_PERF_SUMMARY_NAME: &str = "kern.iokit_clpc_perf_summary";

/// Alias for `SYSCTL_IOKIT_CLPC_PERF_SUMMARY_NAME`.
pub const SYSCTL_KERN_IOKIT_CLPC_PERF_SUMMARY_NAME: &str = SYSCTL_IOKIT_CLPC_PERF_SUMMARY_NAME;

/// Apple Silicon `AppleCLPC` cluster `1`: Efficiency (`E-Cluster`) core complex.
pub const CLPC_CLUSTER_EFFICIENCY: u32 = 1;

/// Apple Silicon `AppleCLPC` cluster `2`: Performance (`P-Cluster`) core complex.
pub const CLPC_CLUSTER_PERFORMANCE: u32 = 2;

/// Workload class `1`: background / maintenance QoS spilled directly to `E-Cluster`.
pub const CLPC_WORKLOAD_BACKGROUND_SPILL: u32 = 1;

/// Workload class `2`: interactive UI / burst QoS (`P-Cluster` when `< SERIOUS`, spills to
/// `E-Cluster` when system `thermal_level >= CLPC_THERMAL_SERIOUS`).
pub const CLPC_WORKLOAD_INTERACTIVE_BURST: u32 = 2;

/// Workload class `3`: low-latency realtime media / audio / ProMotion pipeline (`P-Cluster`).
pub const CLPC_WORKLOAD_REALTIME_MEDIA: u32 = 3;

/// Minimum discrete OPP P-State index (`1` => `600 MHz`).
pub const CLPC_PSTATE_MIN: u32 = 1;

/// Maximum discrete OPP P-State index (`6` => `3800 MHz`).
pub const CLPC_PSTATE_MAX: u32 = 6;

/// Discrete OPP P-State `1` (`600 MHz`).
pub const CLPC_PSTATE_1: u32 = 1;

/// Discrete OPP P-State `2` (`1200 MHz`, default idle `E-Cluster` P-State).
pub const CLPC_PSTATE_2: u32 = 2;

/// Discrete OPP P-State `3` (`1800 MHz`, default idle `P-Cluster` P-State).
pub const CLPC_PSTATE_3: u32 = 3;

/// Discrete OPP P-State `4` (`2400 MHz`).
pub const CLPC_PSTATE_4: u32 = 4;

/// Discrete OPP P-State `5` (`3200 MHz`).
pub const CLPC_PSTATE_5: u32 = 5;

/// Discrete OPP P-State `6` (`3800 MHz`).
pub const CLPC_PSTATE_6: u32 = 6;

/// Default idle `E-Cluster` discrete OPP P-State (`2` => `1200 MHz`).
pub const CLPC_DEFAULT_IDLE_ECLUSTER_PSTATE: u32 = CLPC_PSTATE_2;

/// Default idle `P-Cluster` discrete OPP P-State (`3` => `1800 MHz`).
pub const CLPC_DEFAULT_IDLE_PCLUSTER_PSTATE: u32 = CLPC_PSTATE_3;

/// Default idle `E-Cluster` frequency in MHz (`1200 MHz`).
pub const CLPC_DEFAULT_IDLE_ECLUSTER_MHZ: u32 = 1_200;

/// Default idle `P-Cluster` frequency in MHz (`1800 MHz`).
pub const CLPC_DEFAULT_IDLE_PCLUSTER_MHZ: u32 = 1_800;

/// Thermal pressure tier `0`: nominal headroom (max P-State `6`, `3800 MHz`).
pub const CLPC_THERMAL_NOMINAL: u32 = 0;

/// Thermal pressure tier `1`: fair / elevated temperature (max P-State `5`, `3200 MHz`).
pub const CLPC_THERMAL_FAIR: u32 = 1;

/// Thermal pressure tier `2`: serious thermal throttling (max P-State `3`, `1800 MHz`; spills
/// `INTERACTIVE_BURST` workloads onto `E-Cluster`).
pub const CLPC_THERMAL_SERIOUS: u32 = 2;

/// Thermal pressure tier `3`: critical thermal emergency (max P-State `2`, `1200 MHz`).
pub const CLPC_THERMAL_CRITICAL: u32 = 3;

/// Default SoC package TDP power envelope budget in milliwatts (`28_000 mW` / `28 W`).
pub const CLPC_DEFAULT_TDP_BUDGET_MW: u32 = 28_000;

/// Minimum configurable TDP power envelope budget in milliwatts (`3_000 mW` / `3 W`).
pub const CLPC_MIN_TDP_BUDGET_MW: u32 = 3_000;

/// Maximum configurable TDP power envelope budget in milliwatts (`120_000 mW` / `120 W`).
pub const CLPC_MAX_TDP_BUDGET_MW: u32 = 120_000;

/// Ultra-low TDP ceiling threshold (`< 10_000 mW` clamps maximum OPP P-State to `2`).
pub const CLPC_TDP_LOW_CEILING_MW: u32 = 10_000;

/// Moderate TDP ceiling threshold (`< 18_000 mW` clamps maximum OPP P-State to `4`).
pub const CLPC_TDP_MID_CEILING_MW: u32 = 18_000;

/// Base SoC fabric / uncore quiescent power draw in milliwatts (`400 mW`).
pub const CLPC_SOC_BASE_POWER_MW: u32 = 400;

/// Maximum number of concurrently active per-process `AppleCLPC` performance votes (`32`).
pub const CLPC_MAX_VOTES: usize = 32;

/// Fixed byte length for `ClpcPerfTargetWire` (`48` bytes).
pub const CLPC_PERF_TARGET_WIRE_LEN: usize = 48;

/// Fixed byte length for `ClpcClusterTelemetryWire` (`40` bytes).
pub const CLPC_CLUSTER_TELEMETRY_WIRE_LEN: usize = 40;

/// Darwin `ioctl` `_IOWR('C', 1, ClpcPerfTargetWire)` (`48` bytes): vote workload, configure
/// thermal/TDP power envelope, or release an active vote.
pub const CLPC_IOC_PERF_CONTROL: u64 = 0xC030_4301;

/// Darwin `ioctl` `_IOR('C', 2, ClpcClusterTelemetryWire)` (`40` bytes): read closed-loop P/E
/// cluster DVFS frequencies, P-States, power estimate, and clamp/spill telemetry.
pub const CLPC_IOC_READ_CLUSTER: u64 = 0x4028_4302;

/// `ClpcPerfTargetWire::op` (`1`): register a per-PID workload performance vote (`vote_id >= 1`).
pub const CLPC_OP_VOTE_WORKLOAD: u32 = 1;

/// `ClpcPerfTargetWire::op` (`2`): privileged (`caller_euid == 0`) thermal/TDP envelope update.
pub const CLPC_OP_SET_TDP_ENVELOPE: u32 = 2;

/// `ClpcPerfTargetWire::op` (`3`): release an existing performance vote (`vote_id_in`).
pub const CLPC_OP_RELEASE_VOTE: u32 = 3;

/// Returns `true` iff `cluster` is `CLPC_CLUSTER_EFFICIENCY` (`1`) or
/// `CLPC_CLUSTER_PERFORMANCE` (`2`).
#[inline]
pub const fn is_valid_cluster(cluster: u32) -> bool {
    cluster == CLPC_CLUSTER_EFFICIENCY || cluster == CLPC_CLUSTER_PERFORMANCE
}

/// Returns `true` iff `workload_class` is in `1..=3`.
#[inline]
pub const fn is_valid_workload_class(workload_class: u32) -> bool {
    workload_class >= CLPC_WORKLOAD_BACKGROUND_SPILL
        && workload_class <= CLPC_WORKLOAD_REALTIME_MEDIA
}

/// Returns `true` iff `pstate` is a valid discrete OPP P-State in `1..=6`.
#[inline]
pub const fn is_valid_pstate(pstate: u32) -> bool {
    pstate >= CLPC_PSTATE_MIN && pstate <= CLPC_PSTATE_MAX
}

/// Returns `true` iff `thermal_level` is in `CLPC_THERMAL_NOMINAL..=CLPC_THERMAL_CRITICAL` (`0..=3`).
#[inline]
pub const fn is_valid_thermal_level(thermal_level: u32) -> bool {
    thermal_level <= CLPC_THERMAL_CRITICAL
}

/// Returns `true` iff `tdp_budget_mw` is within `3_000..=120_000`.
#[inline]
pub const fn is_valid_tdp_budget_mw(tdp_budget_mw: u32) -> bool {
    tdp_budget_mw >= CLPC_MIN_TDP_BUDGET_MW && tdp_budget_mw <= CLPC_MAX_TDP_BUDGET_MW
}

/// Returns `true` iff `op` is in `CLPC_OP_VOTE_WORKLOAD..=CLPC_OP_RELEASE_VOTE` (`1..=3`).
#[inline]
pub const fn is_valid_perf_op(op: u32) -> bool {
    op >= CLPC_OP_VOTE_WORKLOAD && op <= CLPC_OP_RELEASE_VOTE
}

/// Maps discrete OPP P-State (`1..=6`) to operating frequency in MHz (`0` if invalid).
#[inline]
pub const fn pstate_to_freq_mhz(pstate: u32) -> u32 {
    match pstate {
        CLPC_PSTATE_1 => 600,
        CLPC_PSTATE_2 => 1_200,
        CLPC_PSTATE_3 => 1_800,
        CLPC_PSTATE_4 => 2_400,
        CLPC_PSTATE_5 => 3_200,
        CLPC_PSTATE_6 => 3_800,
        _ => 0,
    }
}

/// Returns the maximum permitted OPP P-State (`2..=6`) for a 4-tier `thermal_level` (`0..=3`).
#[inline]
pub const fn thermal_max_pstate(thermal_level: u32) -> u32 {
    match thermal_level {
        CLPC_THERMAL_NOMINAL => CLPC_PSTATE_6,
        CLPC_THERMAL_FAIR => CLPC_PSTATE_5,
        CLPC_THERMAL_SERIOUS => CLPC_PSTATE_3,
        _ => CLPC_PSTATE_2,
    }
}

/// Returns the maximum permitted OPP P-State (`2`, `4`, or `6`) for `tdp_budget_mw`.
#[inline]
pub const fn tdp_max_pstate(tdp_budget_mw: u32) -> u32 {
    if tdp_budget_mw < CLPC_TDP_LOW_CEILING_MW {
        CLPC_PSTATE_2
    } else if tdp_budget_mw < CLPC_TDP_MID_CEILING_MW {
        CLPC_PSTATE_4
    } else {
        CLPC_PSTATE_6
    }
}

/// Returns the combined thermal & TDP envelope ceiling P-State (`min(thermal_max, tdp_max)`).
#[inline]
pub const fn envelope_max_pstate(thermal_level: u32, tdp_budget_mw: u32) -> u32 {
    let t_max = thermal_max_pstate(thermal_level);
    let p_max = tdp_max_pstate(tdp_budget_mw);
    if t_max < p_max {
        t_max
    } else {
        p_max
    }
}

/// Clamps `requested_pstate` against the active `(thermal_level, tdp_budget_mw)` envelope.
#[inline]
pub const fn clamp_pstate_to_envelope(
    requested_pstate: u32,
    thermal_level: u32,
    tdp_budget_mw: u32,
) -> u32 {
    let ceiling = envelope_max_pstate(thermal_level, tdp_budget_mw);
    if requested_pstate > ceiling {
        ceiling
    } else {
        requested_pstate
    }
}

/// Routes `workload_class` under `thermal_level`, returning `(recommended_cluster, spilled_to_e)`.
#[inline]
pub const fn route_workload_cluster(workload_class: u32, thermal_level: u32) -> (u32, bool) {
    match workload_class {
        CLPC_WORKLOAD_BACKGROUND_SPILL => (CLPC_CLUSTER_EFFICIENCY, true),
        CLPC_WORKLOAD_INTERACTIVE_BURST => {
            if thermal_level >= CLPC_THERMAL_SERIOUS {
                (CLPC_CLUSTER_EFFICIENCY, true)
            } else {
                (CLPC_CLUSTER_PERFORMANCE, false)
            }
        }
        _ => (CLPC_CLUSTER_PERFORMANCE, false),
    }
}

/// Estimated dynamic power draw (mW) of the `P-Cluster` at discrete `pstate` (`1..=6`).
#[inline]
pub const fn pcluster_pstate_power_mw(pstate: u32) -> u32 {
    match pstate {
        CLPC_PSTATE_1 => 800,
        CLPC_PSTATE_2 => 1_800,
        CLPC_PSTATE_3 => 3_800,
        CLPC_PSTATE_4 => 7_400,
        CLPC_PSTATE_5 => 13_800,
        CLPC_PSTATE_6 => 21_000,
        _ => 0,
    }
}

/// Estimated dynamic power draw (mW) of the `E-Cluster` at discrete `pstate` (`1..=6`).
#[inline]
pub const fn ecluster_pstate_power_mw(pstate: u32) -> u32 {
    match pstate {
        CLPC_PSTATE_1 => 300,
        CLPC_PSTATE_2 => 600,
        CLPC_PSTATE_3 => 1_100,
        CLPC_PSTATE_4 => 1_800,
        CLPC_PSTATE_5 => 2_900,
        CLPC_PSTATE_6 => 4_200,
        _ => 0,
    }
}

/// Estimates closed-loop package power draw in milliwatts for `(pcluster_pstate, ecluster_pstate)`.
#[inline]
pub const fn estimate_cluster_power_mw(pcluster_pstate: u32, ecluster_pstate: u32) -> u32 {
    CLPC_SOC_BASE_POWER_MW
        .saturating_add(pcluster_pstate_power_mw(pcluster_pstate))
        .saturating_add(ecluster_pstate_power_mw(ecluster_pstate))
}

/// Canonical symbolic name for an `AppleCLPC` cluster (`1..=2`).
#[inline]
pub const fn clpc_cluster_name(cluster: u32) -> &'static str {
    match cluster {
        CLPC_CLUSTER_EFFICIENCY => "ECluster",
        CLPC_CLUSTER_PERFORMANCE => "PCluster",
        _ => "UnknownCluster",
    }
}

/// Canonical symbolic name for an `AppleCLPC` thermal tier (`0..=3`).
#[inline]
pub const fn clpc_thermal_name(thermal_level: u32) -> &'static str {
    match thermal_level {
        CLPC_THERMAL_NOMINAL => "Nominal",
        CLPC_THERMAL_FAIR => "Fair",
        CLPC_THERMAL_SERIOUS => "Serious",
        CLPC_THERMAL_CRITICAL => "Critical",
        _ => "UnknownThermal",
    }
}
