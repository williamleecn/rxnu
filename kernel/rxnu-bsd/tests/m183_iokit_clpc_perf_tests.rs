#![forbid(unsafe_code)]

//! Stage M183 (`v35.3.0`, Phase XXXVII) — External Host Integration Tests (Part 1: `01..06`) for
//! Darwin 24.2 IOKit `AppleCLPC` Closed-Loop P/E Cluster DVFS Performance Controller & Thermal
//! TDP Power Envelope Matrix (`/dev/clpc0`, `48B` / `40B` Wire Codecs, Routing, Clamping, & Votes).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_clpc_perf::*;

#[test]
fn test_m183_01_constants_oids_clusters_workloads_pstates_thermals_and_ioctls() {
    assert_eq!(DEV_CLPC0_PATH, "/dev/clpc0");
    assert_eq!(KERN_IOKIT_CLPC_PERF_SUMMARY_OID, 264);
    assert_eq!(CTL_KERN_IOKIT_CLPC_PERF_SUMMARY, 264);
    assert_eq!(SYSCTL_IOKIT_CLPC_PERF_SUMMARY_NAME, "kern.iokit_clpc_perf_summary");
    assert_eq!(SYSCTL_KERN_IOKIT_CLPC_PERF_SUMMARY_NAME, "kern.iokit_clpc_perf_summary");
    assert_eq!((CLPC_CLUSTER_EFFICIENCY, CLPC_CLUSTER_PERFORMANCE), (1, 2));
    assert_eq!(
        (
            CLPC_WORKLOAD_BACKGROUND_SPILL,
            CLPC_WORKLOAD_INTERACTIVE_BURST,
            CLPC_WORKLOAD_REALTIME_MEDIA,
        ),
        (1, 2, 3)
    );
    assert_eq!(
        [1, 2, 3, 4, 5, 6].map(pstate_to_freq_mhz),
        [600, 1_200, 1_800, 2_400, 3_200, 3_800]
    );
    assert_eq!(pstate_to_freq_mhz(0), 0);
    assert_eq!(pstate_to_freq_mhz(7), 0);
    assert_eq!(
        (CLPC_DEFAULT_IDLE_ECLUSTER_PSTATE, CLPC_DEFAULT_IDLE_PCLUSTER_PSTATE),
        (2, 3)
    );
    assert_eq!(
        (
            CLPC_THERMAL_NOMINAL,
            CLPC_THERMAL_FAIR,
            CLPC_THERMAL_SERIOUS,
            CLPC_THERMAL_CRITICAL,
        ),
        (0, 1, 2, 3)
    );
    assert_eq!([0, 1, 2, 3].map(thermal_max_pstate), [6, 5, 3, 2]);
    assert_eq!((CLPC_DEFAULT_TDP_BUDGET_MW, CLPC_MAX_VOTES), (28_000, 32));
    assert_eq!((CLPC_IOC_PERF_CONTROL, CLPC_PERF_TARGET_WIRE_LEN), (0xC030_4301, 48));
    assert_eq!((CLPC_IOC_READ_CLUSTER, CLPC_CLUSTER_TELEMETRY_WIRE_LEN), (0x4028_4302, 40));
    assert_eq!(
        (CLPC_OP_VOTE_WORKLOAD, CLPC_OP_SET_TDP_ENVELOPE, CLPC_OP_RELEASE_VOTE),
        (1, 2, 3)
    );
}

#[test]
fn test_m183_02_wire_codecs_exact_48b_and_40b_little_endian_offsets() {
    assert_eq!(
        (ClpcPerfTargetWire::SIZE, core::mem::size_of::<ClpcPerfTargetWire>()),
        (48, 48)
    );
    assert_eq!(
        (
            ClpcClusterTelemetryWire::SIZE,
            core::mem::size_of::<ClpcClusterTelemetryWire>(),
        ),
        (40, 40)
    );

    let pw = ClpcPerfTargetWire {
        op: CLPC_OP_VOTE_WORKLOAD,
        workload_class: CLPC_WORKLOAD_INTERACTIVE_BURST,
        requested_pstate: 5,
        thermal_level: CLPC_THERMAL_FAIR,
        tdp_budget_mw: 18_500,
        vote_id_in: 9,
        out_vote_id: 11,
        out_recommended_cluster: CLPC_CLUSTER_PERFORMANCE,
        out_effective_pstate: 5,
        out_effective_freq_mhz: 3_200,
        out_thermal_clamps: 3,
        out_ecluster_spills: 4,
    };
    let raw48 = pw.encode();
    let expected48 = [1u32, 2, 5, 1, 18_500, 9, 11, 2, 5, 3_200, 3, 4];
    for (idx, val) in expected48.into_iter().enumerate() {
        let off = idx * 4;
        assert_eq!(u32::from_le_bytes(raw48[off..off + 4].try_into().unwrap()), val);
    }
    assert_eq!(ClpcPerfTargetWire::decode(&raw48), Some(pw));
    assert_eq!(ClpcPerfTargetWire::decode(&raw48[..47]), None);

    let tw = ClpcClusterTelemetryWire {
        out_active_votes: 6,
        out_pcluster_pstate: 5,
        out_ecluster_pstate: 3,
        out_pcluster_mhz: 3_200,
        out_ecluster_mhz: 1_800,
        out_thermal_level: CLPC_THERMAL_FAIR,
        out_tdp_budget_mw: 24_000,
        out_est_power_mw: 15_300,
        out_thermal_clamps: 2,
        out_ecluster_spills: 5,
    };
    let raw40 = tw.encode();
    let expected40 = [6u32, 5, 3, 3_200, 1_800, 1, 24_000, 15_300, 2, 5];
    for (idx, val) in expected40.into_iter().enumerate() {
        let off = idx * 4;
        assert_eq!(u32::from_le_bytes(raw40[off..off + 4].try_into().unwrap()), val);
    }
    assert_eq!(ClpcClusterTelemetryWire::decode(&raw40), Some(tw));
    assert_eq!(ClpcClusterTelemetryWire::decode(&raw40[..39]), None);
}

#[test]
fn test_m183_03_default_idle_state_and_workload_cluster_routing_nominal_vs_serious_spill() {
    let sub = IoKitClpcPerfSubsystem::new();
    assert_eq!((sub.pcluster_pstate(), sub.ecluster_pstate()), (3, 2));
    assert_eq!((sub.pcluster_mhz(), sub.ecluster_mhz()), (1_800, 1_200));
    assert_eq!(sub.current_tdp_budget_mw(), 28_000);

    let mut bg = ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_BACKGROUND_SPILL, 4).encode();
    assert_eq!(sub.ioctl(1001, 501, CLPC_IOC_PERF_CONTROL, &mut bg), Ok(48));
    let bg_out = ClpcPerfTargetWire::decode(&bg).unwrap();
    assert_eq!(
        (
            bg_out.out_vote_id,
            bg_out.out_recommended_cluster,
            bg_out.out_effective_pstate,
            bg_out.out_effective_freq_mhz,
            bg_out.out_ecluster_spills,
        ),
        (1, CLPC_CLUSTER_EFFICIENCY, 4, 2_400, 1)
    );

    let mut ib_nom =
        ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_INTERACTIVE_BURST, 5).encode();
    assert_eq!(sub.ioctl(1002, 501, CLPC_IOC_PERF_CONTROL, &mut ib_nom), Ok(48));
    let ib_nom_out = ClpcPerfTargetWire::decode(&ib_nom).unwrap();
    assert_eq!(
        (
            ib_nom_out.out_recommended_cluster,
            ib_nom_out.out_effective_pstate,
            ib_nom_out.out_effective_freq_mhz,
            ib_nom_out.out_ecluster_spills,
        ),
        (CLPC_CLUSTER_PERFORMANCE, 5, 3_200, 1)
    );

    let mut env =
        ClpcPerfTargetWire::new_set_tdp_envelope(CLPC_THERMAL_SERIOUS, 28_000).encode();
    assert_eq!(sub.ioctl(1, 0, CLPC_IOC_PERF_CONTROL, &mut env), Ok(48));
    assert_eq!(sub.thermal_clamps_count(), 1);

    let mut ib_ser =
        ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_INTERACTIVE_BURST, 5).encode();
    assert_eq!(sub.ioctl(1003, 501, CLPC_IOC_PERF_CONTROL, &mut ib_ser), Ok(48));
    let ib_ser_out = ClpcPerfTargetWire::decode(&ib_ser).unwrap();
    assert_eq!(
        (
            ib_ser_out.out_recommended_cluster,
            ib_ser_out.out_effective_pstate,
            ib_ser_out.out_effective_freq_mhz,
            ib_ser_out.out_thermal_clamps,
            ib_ser_out.out_ecluster_spills,
        ),
        (CLPC_CLUSTER_EFFICIENCY, 3, 1_800, 2, 2)
    );

    let mut rt =
        ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_REALTIME_MEDIA, 6).encode();
    assert_eq!(sub.ioctl(1004, 501, CLPC_IOC_PERF_CONTROL, &mut rt), Ok(48));
    let rt_out = ClpcPerfTargetWire::decode(&rt).unwrap();
    assert_eq!(
        (
            rt_out.out_recommended_cluster,
            rt_out.out_effective_pstate,
            rt_out.out_ecluster_spills,
            rt_out.out_thermal_clamps,
        ),
        (CLPC_CLUSTER_PERFORMANCE, 3, 2, 3)
    );
}

#[test]
fn test_m183_04_thermal_and_tdp_ceiling_clamping_matrix_on_vote_and_envelope_tightening() {
    let sub = IoKitClpcPerfSubsystem::new();

    let mut v = ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_REALTIME_MEDIA, 6).encode();
    sub.ioctl(2001, 501, CLPC_IOC_PERF_CONTROL, &mut v).unwrap();
    assert_eq!((sub.pcluster_pstate(), sub.pcluster_mhz(), sub.thermal_clamps_count()), (6, 3_800, 0));

    for (thermal, tdp, exp_pstate, exp_mhz, exp_clamps) in [
        (CLPC_THERMAL_FAIR, 28_000, 5, 3_200, 1),
        (CLPC_THERMAL_FAIR, 15_000, 4, 2_400, 2),
        (CLPC_THERMAL_SERIOUS, 15_000, 3, 1_800, 3),
        (CLPC_THERMAL_SERIOUS, 8_000, 2, 1_200, 4),
        (CLPC_THERMAL_CRITICAL, 8_000, 2, 1_200, 4),
        (CLPC_THERMAL_NOMINAL, 28_000, 6, 3_800, 4),
    ] {
        let mut env = ClpcPerfTargetWire::new_set_tdp_envelope(thermal, tdp).encode();
        assert_eq!(sub.ioctl(1, 0, CLPC_IOC_PERF_CONTROL, &mut env), Ok(48));
        let out = ClpcPerfTargetWire::decode(&env).unwrap();
        assert_eq!(
            (out.out_effective_pstate, out.out_effective_freq_mhz, out.out_thermal_clamps),
            (exp_pstate, exp_mhz, exp_clamps)
        );
        assert_eq!((sub.pcluster_pstate(), sub.pcluster_mhz()), (exp_pstate, exp_mhz));
    }
}

#[test]
fn test_m183_05_multi_vote_aggregation_release_vote_ownership_and_root_override() {
    let sub = IoKitClpcPerfSubsystem::new();

    let mut v1 = ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_INTERACTIVE_BURST, 4).encode();
    sub.ioctl(3001, 501, CLPC_IOC_PERF_CONTROL, &mut v1).unwrap();
    let id1 = ClpcPerfTargetWire::decode(&v1).unwrap().out_vote_id;

    let mut v2 = ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_REALTIME_MEDIA, 6).encode();
    sub.ioctl(3002, 501, CLPC_IOC_PERF_CONTROL, &mut v2).unwrap();
    let id2 = ClpcPerfTargetWire::decode(&v2).unwrap().out_vote_id;

    let mut v3 = ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_BACKGROUND_SPILL, 1).encode();
    sub.ioctl(3003, 501, CLPC_IOC_PERF_CONTROL, &mut v3).unwrap();
    let id3 = ClpcPerfTargetWire::decode(&v3).unwrap().out_vote_id;

    assert_eq!((sub.pcluster_mhz(), sub.ecluster_mhz()), (3_800, 600));

    let mut bad_rel = ClpcPerfTargetWire::new_release_vote(id2).encode();
    assert_eq!(sub.ioctl(9999, 501, CLPC_IOC_PERF_CONTROL, &mut bad_rel), Err(Errno::Eperm));
    assert_eq!(sub.unpriv_denials_count(), 1);

    let mut rel2 = ClpcPerfTargetWire::new_release_vote(id2).encode();
    assert_eq!(sub.ioctl(3002, 501, CLPC_IOC_PERF_CONTROL, &mut rel2), Ok(48));
    assert_eq!(sub.pcluster_mhz(), 2_400);

    let mut rel1 = ClpcPerfTargetWire::new_release_vote(id1).encode();
    assert_eq!(sub.ioctl(1, 0, CLPC_IOC_PERF_CONTROL, &mut rel1), Ok(48));
    assert_eq!(sub.pcluster_mhz(), 1_800);

    let mut rel3 = ClpcPerfTargetWire::new_release_vote(id3).encode();
    assert_eq!(sub.ioctl(3003, 501, CLPC_IOC_PERF_CONTROL, &mut rel3), Ok(48));
    assert_eq!((sub.active_votes_count(), sub.pcluster_mhz(), sub.ecluster_mhz()), (0, 1_800, 1_200));

    assert_eq!(sub.ioctl(3003, 501, CLPC_IOC_PERF_CONTROL, &mut rel3), Err(Errno::Enoent));
}

#[test]
fn test_m183_06_read_cluster_telemetry_wire_and_monotonic_power_estimation() {
    let sub = IoKitClpcPerfSubsystem::new();

    let mut tbuf = [0u8; CLPC_CLUSTER_TELEMETRY_WIRE_LEN];
    assert_eq!(sub.ioctl(4001, 501, CLPC_IOC_READ_CLUSTER, &mut tbuf), Ok(40));
    let idle_tel = ClpcClusterTelemetryWire::decode(&tbuf).unwrap();
    assert_eq!(
        (
            idle_tel.out_active_votes,
            idle_tel.out_pcluster_pstate,
            idle_tel.out_ecluster_pstate,
            idle_tel.out_pcluster_mhz,
            idle_tel.out_ecluster_mhz,
            idle_tel.out_thermal_level,
            idle_tel.out_tdp_budget_mw,
        ),
        (0, 3, 2, 1_800, 1_200, CLPC_THERMAL_NOMINAL, 28_000)
    );
    assert!(idle_tel.out_est_power_mw > 0 && idle_tel.out_est_power_mw < 28_000);

    let mut vp = ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_REALTIME_MEDIA, 6).encode();
    sub.ioctl(4001, 501, CLPC_IOC_PERF_CONTROL, &mut vp).unwrap();
    let mut ve = ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_BACKGROUND_SPILL, 6).encode();
    sub.ioctl(4001, 501, CLPC_IOC_PERF_CONTROL, &mut ve).unwrap();

    sub.ioctl(4001, 501, CLPC_IOC_READ_CLUSTER, &mut tbuf).unwrap();
    let turbo_tel = ClpcClusterTelemetryWire::decode(&tbuf).unwrap();
    assert_eq!(
        (turbo_tel.out_active_votes, turbo_tel.out_pcluster_mhz, turbo_tel.out_ecluster_mhz),
        (2, 3_800, 3_800)
    );
    assert!(turbo_tel.out_est_power_mw > idle_tel.out_est_power_mw);
    assert!(turbo_tel.out_est_power_mw <= turbo_tel.out_tdp_budget_mw);

    let mut low_env = ClpcPerfTargetWire::new_set_tdp_envelope(CLPC_THERMAL_NOMINAL, 3_000).encode();
    sub.ioctl(1, 0, CLPC_IOC_PERF_CONTROL, &mut low_env).unwrap();
    sub.ioctl(4001, 501, CLPC_IOC_READ_CLUSTER, &mut tbuf).unwrap();
    let clamped_tel = ClpcClusterTelemetryWire::decode(&tbuf).unwrap();
    assert_eq!((clamped_tel.out_pcluster_pstate, clamped_tel.out_ecluster_pstate), (2, 2));
    assert!(clamped_tel.out_est_power_mw <= 3_000);
}
