#![forbid(unsafe_code)]

//! Stage M183 (`v35.3.0`, Phase XXXVII) — External Host Integration Tests for Darwin 24.2 IOKit
//! `AppleCLPC` Closed-Loop P/E Cluster DVFS Performance Controller & Thermal TDP Power Envelope
//! Matrix (`/dev/clpc0`, `IoKitClpcPerfSubsystem`, `GLOBAL_IOKIT_CLPC_PERF`, `ClpcPerfTargetWire`
//! `48B`, `ClpcClusterTelemetryWire` `40B`, and `sysctl [1, 264]` `kern.iokit_clpc_perf_summary`).

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_clpc_perf::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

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
    let expected48 = [
        1u32, 2, 5, 1, 18_500, 9, 11, 2, 5, 3_200, 3, 4,
    ];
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

    // 1. BACKGROUND_SPILL under NOMINAL -> E-Cluster (spills = 1).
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

    // 2. INTERACTIVE_BURST under NOMINAL -> P-Cluster (spills unchanged = 1).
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

    // 3. Elevate system thermal_level to SERIOUS (max PState = 3).
    let mut env =
        ClpcPerfTargetWire::new_set_tdp_envelope(CLPC_THERMAL_SERIOUS, 28_000).encode();
    assert_eq!(sub.ioctl(1, 0, CLPC_IOC_PERF_CONTROL, &mut env), Ok(48));
    assert_eq!(sub.thermal_clamps_count(), 1);

    // 4. INTERACTIVE_BURST under SERIOUS -> spills to E-Cluster (spills = 2), clamped to PState 3!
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

    // 5. REALTIME_MEDIA even under SERIOUS -> stays on P-Cluster (spills = 2), clamped to PState 3.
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

    // Place a P-State 6 REALTIME_MEDIA vote on P-Cluster under NOMINAL / 28W -> 3800 MHz.
    let mut v = ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_REALTIME_MEDIA, 6).encode();
    sub.ioctl(2001, 501, CLPC_IOC_PERF_CONTROL, &mut v).unwrap();
    assert_eq!((sub.pcluster_pstate(), sub.pcluster_mhz(), sub.thermal_clamps_count()), (6, 3_800, 0));

    // Step down thermal/TDP ceilings sequentially and verify P-Cluster P-State clamping:
    // FAIR (max 5) -> clamps 6 -> 5 (clamps=1)
    // TDP 15_000 mW (<18_000 => max 4) -> clamps 5 -> 4 (clamps=2)
    // SERIOUS (max 3) -> clamps 4 -> 3 (clamps=3)
    // TDP 8_000 mW (<10_000 => max 2) -> clamps 3 -> 2 (clamps=4)
    // CRITICAL (also max 2) -> stays 2 -> 2 (no additional clampdown, clamps=4)
    // NOMINAL + 28_000 mW -> unclamps 2 -> 6 (no clampdown, clamps=4)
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

    // Two P-Cluster votes (PState 4 by PID 3001, PState 6 by PID 3002) and one E-Cluster vote (PState 1 by PID 3003).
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

    // Unprivileged wrong PID (9999, euid=501) attempting to release id2 -> Errno::Eperm.
    let mut bad_rel = ClpcPerfTargetWire::new_release_vote(id2).encode();
    assert_eq!(sub.ioctl(9999, 501, CLPC_IOC_PERF_CONTROL, &mut bad_rel), Err(Errno::Eperm));
    assert_eq!(sub.unpriv_denials_count(), 1);

    // Owner PID 3002 releases id2 -> P-Cluster steps down to PID 3001's PState 4 (2400 MHz).
    let mut rel2 = ClpcPerfTargetWire::new_release_vote(id2).encode();
    assert_eq!(sub.ioctl(3002, 501, CLPC_IOC_PERF_CONTROL, &mut rel2), Ok(48));
    assert_eq!(sub.pcluster_mhz(), 2_400);

    // Root (euid=0, PID 1) overrides to release PID 3001's id1 -> P-Cluster returns to idle PState 3 (1800 MHz).
    let mut rel1 = ClpcPerfTargetWire::new_release_vote(id1).encode();
    assert_eq!(sub.ioctl(1, 0, CLPC_IOC_PERF_CONTROL, &mut rel1), Ok(48));
    assert_eq!(sub.pcluster_mhz(), 1_800);

    // Owner PID 3003 releases id3 -> E-Cluster returns from 600 MHz back to idle PState 2 (1200 MHz).
    let mut rel3 = ClpcPerfTargetWire::new_release_vote(id3).encode();
    assert_eq!(sub.ioctl(3003, 501, CLPC_IOC_PERF_CONTROL, &mut rel3), Ok(48));
    assert_eq!((sub.active_votes_count(), sub.pcluster_mhz(), sub.ecluster_mhz()), (0, 1_800, 1_200));

    // Releasing an already-released vote returns Errno::Enoent.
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

    // Vote turbo PState 6 on both clusters and confirm power increases monotonically within 28W TDP.
    let mut vp = ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_REALTIME_MEDIA, 6).encode();
    sub.ioctl(4001, 501, CLPC_IOC_PERF_CONTROL, &mut vp).unwrap();
    let mut ve = ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_BACKGROUND_SPILL, 6).encode();
    sub.ioctl(4001, 501, CLPC_IOC_PERF_CONTROL, &mut ve).unwrap();

    sub.ioctl(4001, 501, CLPC_IOC_READ_CLUSTER, &mut tbuf).unwrap();
    let turbo_tel = ClpcClusterTelemetryWire::decode(&tbuf).unwrap();
    assert_eq!((turbo_tel.out_active_votes, turbo_tel.out_pcluster_mhz, turbo_tel.out_ecluster_mhz), (2, 3_800, 3_800));
    assert!(turbo_tel.out_est_power_mw > idle_tel.out_est_power_mw);
    assert!(turbo_tel.out_est_power_mw <= turbo_tel.out_tdp_budget_mw);

    // Clamp TDP down to minimum 3_000 mW -> both clusters clamped to PState 2 (1200 MHz), est_power <= 3_000 mW!
    let mut low_env = ClpcPerfTargetWire::new_set_tdp_envelope(CLPC_THERMAL_NOMINAL, 3_000).encode();
    sub.ioctl(1, 0, CLPC_IOC_PERF_CONTROL, &mut low_env).unwrap();
    sub.ioctl(4001, 501, CLPC_IOC_READ_CLUSTER, &mut tbuf).unwrap();
    let clamped_tel = ClpcClusterTelemetryWire::decode(&tbuf).unwrap();
    assert_eq!((clamped_tel.out_pcluster_pstate, clamped_tel.out_ecluster_pstate), (2, 2));
    assert!(clamped_tel.out_est_power_mw <= 3_000);
}

#[test]
fn test_m183_07_privilege_and_argument_validation_eperm_einval_enoent_enotty() {
    let sub = IoKitClpcPerfSubsystem::new();

    // Unprivileged SET_TDP_ENVELOPE -> Eperm.
    let mut unpriv_env =
        ClpcPerfTargetWire::new_set_tdp_envelope(CLPC_THERMAL_FAIR, 20_000).encode();
    assert_eq!(sub.ioctl(500, 501, CLPC_IOC_PERF_CONTROL, &mut unpriv_env), Err(Errno::Eperm));
    assert_eq!(sub.unpriv_denials_count(), 1);

    // Invalid SET_TDP_ENVELOPE bounds (thermal > 3, tdp < 3_000, tdp > 120_000) -> Einval.
    for (thermal, tdp) in [(4u32, 28_000u32), (0, 2_999), (0, 120_001)] {
        let mut bad_env = ClpcPerfTargetWire::new_set_tdp_envelope(thermal, tdp).encode();
        assert_eq!(sub.ioctl(1, 0, CLPC_IOC_PERF_CONTROL, &mut bad_env), Err(Errno::Einval));
    }

    // Invalid VOTE_WORKLOAD args (pid == 0, workload 0/4, pstate 0/7) -> Einval.
    let mut ok_vote = ClpcPerfTargetWire::new_vote_workload(1, 3).encode();
    assert_eq!(sub.ioctl(0, 0, CLPC_IOC_PERF_CONTROL, &mut ok_vote), Err(Errno::Einval));
    for (wl, ps) in [(0u32, 3u32), (4, 3), (1, 0), (1, 7)] {
        let mut bad_v = ClpcPerfTargetWire::new_vote_workload(wl, ps).encode();
        assert_eq!(sub.ioctl(500, 501, CLPC_IOC_PERF_CONTROL, &mut bad_v), Err(Errno::Einval));
    }

    // Invalid op, short buffers, unknown cmd, and missing vote_id -> Einval / Enotty / Enoent.
    let mut bad_op = ClpcPerfTargetWire::zeroed().encode();
    assert_eq!(sub.ioctl(500, 0, CLPC_IOC_PERF_CONTROL, &mut bad_op), Err(Errno::Einval));
    assert_eq!(sub.ioctl(500, 0, CLPC_IOC_PERF_CONTROL, &mut [0u8; 47]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(500, 0, CLPC_IOC_READ_CLUSTER, &mut [0u8; 39]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(500, 0, 0xDEAD_BEEF, &mut bad_op), Err(Errno::Enotty));

    for missing in [0u32, 42u32] {
        let mut rel = ClpcPerfTargetWire::new_release_vote(missing).encode();
        assert_eq!(sub.ioctl(500, 0, CLPC_IOC_PERF_CONTROL, &mut rel), Err(Errno::Enoent));
    }
}

#[test]
fn test_m183_08_max_32_votes_enomem_cap_and_on_process_exit_recomputes_frequencies() {
    let sub = IoKitClpcPerfSubsystem::new();

    for i in 0..CLPC_MAX_VOTES {
        // First 4 votes belong to turbo PID 7000 at PState 6; remaining 28 votes belong to PIDs 7100+ at PState 4.
        let (pid, pstate) = if i < 4 {
            (7000, 6)
        } else {
            (7100 + (i as u32), 4)
        };
        let mut v =
            ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_REALTIME_MEDIA, pstate).encode();
        assert_eq!(sub.ioctl(pid, 501, CLPC_IOC_PERF_CONTROL, &mut v), Ok(48));
        assert_eq!(ClpcPerfTargetWire::decode(&v).unwrap().out_vote_id, (i as u32) + 1);
    }
    assert_eq!((sub.active_votes_count(), sub.pcluster_mhz()), (CLPC_MAX_VOTES, 3_800));

    // 33rd vote fails with Errno::Enomem.
    let mut overflow =
        ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_REALTIME_MEDIA, 5).encode();
    assert_eq!(sub.ioctl(8888, 501, CLPC_IOC_PERF_CONTROL, &mut overflow), Err(Errno::Enomem));

    // Exiting pid 0 is a no-op; exiting crashed PID 7000 reaps its 4 PState-6 votes and drops P-Cluster to 2400 MHz!
    sub.on_process_exit(0);
    assert_eq!(sub.active_votes_count(), 32);
    sub.on_process_exit(7000);
    assert_eq!((sub.active_votes_count(), sub.pcluster_mhz()), (28, 2_400));

    // Freed vote slots can be reused immediately.
    let mut reuse =
        ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_BACKGROUND_SPILL, 5).encode();
    assert_eq!(sub.ioctl(9000, 501, CLPC_IOC_PERF_CONTROL, &mut reuse), Ok(48));
    assert_eq!((sub.active_votes_count(), sub.ecluster_mhz()), (29, 3_200));
}

#[test]
fn test_m183_09_dev_clpc0_user_va_ioctl_read_at_poll_readiness_and_exact_sysctl_summary() {
    let sub = IoKitClpcPerfSubsystem::default();
    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(18301, 0, Arc::clone(&vfs), false);
    let app_proc = BsdProcess::spawn_new(18302, 501, Arc::clone(&vfs), false);

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6200_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let app_va = app_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6200_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(sub.ioctl_dev_clpc0(CLPC_IOC_PERF_CONTROL, 0, &root_proc), Err(Errno::Efault));
    assert_eq!(sub.ioctl_dev_clpc0(0xCAFE_0000, root_va, &root_proc), Err(Errno::Enotty));

    // App tries SET_TDP_ENVELOPE -> Eperm; root sets FAIR + 16_000 mW (< 18W => max PState 4).
    let env_w = ClpcPerfTargetWire::new_set_tdp_envelope(CLPC_THERMAL_FAIR, 16_000);
    app_proc.task.vm.lock().write_user_bytes(app_va, &env_w.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_clpc0(CLPC_IOC_PERF_CONTROL, app_va, &app_proc), Err(Errno::Eperm));

    root_proc.task.vm.lock().write_user_bytes(root_va, &env_w.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_clpc0(CLPC_IOC_PERF_CONTROL, root_va, &root_proc), Ok(0));

    // App votes REALTIME_MEDIA PState 6 -> clamped to PState 4 (2400 MHz, thermal_clamps = 1),
    // and BACKGROUND_SPILL PState 3 -> E-Cluster PState 3 (1800 MHz, ecluster_spills = 1).
    let v_rt = ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_REALTIME_MEDIA, 6);
    app_proc.task.vm.lock().write_user_bytes(app_va, &v_rt.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_clpc0(CLPC_IOC_PERF_CONTROL, app_va, &app_proc), Ok(0));

    let v_bg = ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_BACKGROUND_SPILL, 3);
    app_proc.task.vm.lock().write_user_bytes(app_va + 0x80, &v_bg.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_clpc0(CLPC_IOC_PERF_CONTROL, app_va + 0x80, &app_proc), Ok(0));

    // App reads 40B telemetry via user VA.
    assert_eq!(sub.ioctl_dev_clpc0(CLPC_IOC_READ_CLUSTER, app_va + 0x100, &app_proc), Ok(0));
    let tel_raw = app_proc
        .task
        .vm
        .lock()
        .read_user_bytes(app_va + 0x100, CLPC_CLUSTER_TELEMETRY_WIRE_LEN)
        .unwrap();
    let tel = ClpcClusterTelemetryWire::decode(&tel_raw).unwrap();
    assert_eq!((tel.out_active_votes, tel.out_pcluster_mhz, tel.out_ecluster_mhz), (2, 2_400, 1_800));

    let expected_summary =
        "active_votes=2 pcluster_mhz=2400 ecluster_mhz=1800 thermal_clamps=1 ecluster_spills=1";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);
    assert!(sub.format_status().contains(DEV_CLPC0_PATH));
    assert!(sub.format_status().contains(expected_summary));

    let mut rbuf = [0u8; 256];
    let n = sub.read_at(0, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..n], sub.format_status().as_bytes());
    let mut slice_buf = [0u8; 20];
    let n_slice = sub.read_at(5, &mut slice_buf).unwrap();
    assert_eq!(&slice_buf[..n_slice], &sub.format_status().as_bytes()[5..5 + n_slice]);
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n + 16, &mut rbuf), Ok(0));
    assert_eq!(sub.poll_readiness(), (sub.format_status().len(), true));
}

#[test]
fn test_m183_10_global_iokit_clpc_perf_static_lifecycle_snapshots_and_reset() {
    GLOBAL_IOKIT_CLPC_PERF.reset_for_test();
    assert_eq!(
        GLOBAL_IOKIT_CLPC_PERF.format_sysctl_summary(),
        "active_votes=0 pcluster_mhz=1800 ecluster_mhz=1200 thermal_clamps=0 ecluster_spills=0"
    );

    let mut env =
        ClpcPerfTargetWire::new_set_tdp_envelope(CLPC_THERMAL_SERIOUS, 14_000).encode();
    GLOBAL_IOKIT_CLPC_PERF
        .ioctl(1, 0, CLPC_IOC_PERF_CONTROL, &mut env)
        .unwrap();

    // Under SERIOUS (max PState 3), INTERACTIVE_BURST PState 5 spills to E-Cluster & clamps to 3 (1800 MHz).
    let mut v =
        ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_INTERACTIVE_BURST, 5).encode();
    GLOBAL_IOKIT_CLPC_PERF
        .ioctl(9500, 501, CLPC_IOC_PERF_CONTROL, &mut v)
        .unwrap();
    let v_out = ClpcPerfTargetWire::decode(&v).unwrap();
    let snap = GLOBAL_IOKIT_CLPC_PERF.vote_snapshot(v_out.out_vote_id).unwrap();
    assert_eq!(
        (snap.owner_pid, snap.assigned_cluster, snap.effective_pstate),
        (9500, CLPC_CLUSTER_EFFICIENCY, 3)
    );
    assert_eq!(GLOBAL_IOKIT_CLPC_PERF.snapshot_all_votes().len(), 1);
    assert_eq!(GLOBAL_IOKIT_CLPC_PERF.vote_snapshot(0), None);
    assert_eq!(
        GLOBAL_IOKIT_CLPC_PERF.format_summary(),
        "active_votes=1 pcluster_mhz=1800 ecluster_mhz=1800 thermal_clamps=1 ecluster_spills=1"
    );

    GLOBAL_IOKIT_CLPC_PERF.reset_for_test();
    let idle = GLOBAL_IOKIT_CLPC_PERF.state_snapshot();
    assert_eq!((idle.active_votes, idle.pcluster_mhz, idle.ecluster_mhz), (0, 1_800, 1_200));
    assert_eq!(
        GLOBAL_IOKIT_CLPC_PERF.format_sysctl_summary(),
        "active_votes=0 pcluster_mhz=1800 ecluster_mhz=1200 thermal_clamps=0 ecluster_spills=0"
    );
}
