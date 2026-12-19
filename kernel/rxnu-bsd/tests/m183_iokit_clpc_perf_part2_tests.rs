#![forbid(unsafe_code)]

//! Stage M183 (`v35.3.0`, Phase XXXVII) — External Host Integration Tests (Part 2: `07..10`) for
//! `AppleCLPC` Privilege & Argument Validation, 32-Vote `Enomem` Capacity, `on_process_exit`,
//! `/dev/clpc0` User-VA `ioctl` / `read_at`, `GLOBAL_IOKIT_CLPC_PERF`, and `sysctl [1, 264]`.

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_clpc_perf::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m183_07_privilege_and_argument_validation_eperm_einval_enoent_enotty() {
    let sub = IoKitClpcPerfSubsystem::new();

    let mut unpriv_env =
        ClpcPerfTargetWire::new_set_tdp_envelope(CLPC_THERMAL_FAIR, 20_000).encode();
    assert_eq!(sub.ioctl(500, 501, CLPC_IOC_PERF_CONTROL, &mut unpriv_env), Err(Errno::Eperm));
    assert_eq!(sub.unpriv_denials_count(), 1);

    for (thermal, tdp) in [(4u32, 28_000u32), (0, 2_999), (0, 120_001)] {
        let mut bad_env = ClpcPerfTargetWire::new_set_tdp_envelope(thermal, tdp).encode();
        assert_eq!(sub.ioctl(1, 0, CLPC_IOC_PERF_CONTROL, &mut bad_env), Err(Errno::Einval));
    }

    let mut ok_vote = ClpcPerfTargetWire::new_vote_workload(1, 3).encode();
    assert_eq!(sub.ioctl(0, 0, CLPC_IOC_PERF_CONTROL, &mut ok_vote), Err(Errno::Einval));
    for (wl, ps) in [(0u32, 3u32), (4, 3), (1, 0), (1, 7)] {
        let mut bad_v = ClpcPerfTargetWire::new_vote_workload(wl, ps).encode();
        assert_eq!(sub.ioctl(500, 501, CLPC_IOC_PERF_CONTROL, &mut bad_v), Err(Errno::Einval));
    }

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

    let mut overflow =
        ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_REALTIME_MEDIA, 5).encode();
    assert_eq!(sub.ioctl(8888, 501, CLPC_IOC_PERF_CONTROL, &mut overflow), Err(Errno::Enomem));

    sub.on_process_exit(0);
    assert_eq!(sub.active_votes_count(), 32);
    sub.on_process_exit(7000);
    assert_eq!((sub.active_votes_count(), sub.pcluster_mhz()), (28, 2_400));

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

    let env_w = ClpcPerfTargetWire::new_set_tdp_envelope(CLPC_THERMAL_FAIR, 16_000);
    app_proc.task.vm.lock().write_user_bytes(app_va, &env_w.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_clpc0(CLPC_IOC_PERF_CONTROL, app_va, &app_proc), Err(Errno::Eperm));

    root_proc.task.vm.lock().write_user_bytes(root_va, &env_w.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_clpc0(CLPC_IOC_PERF_CONTROL, root_va, &root_proc), Ok(0));

    let v_rt = ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_REALTIME_MEDIA, 6);
    app_proc.task.vm.lock().write_user_bytes(app_va, &v_rt.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_clpc0(CLPC_IOC_PERF_CONTROL, app_va, &app_proc), Ok(0));

    let v_bg = ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_BACKGROUND_SPILL, 3);
    app_proc.task.vm.lock().write_user_bytes(app_va + 0x80, &v_bg.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_clpc0(CLPC_IOC_PERF_CONTROL, app_va + 0x80, &app_proc), Ok(0));

    assert_eq!(sub.ioctl_dev_clpc0(CLPC_IOC_READ_CLUSTER, app_va + 0x100, &app_proc), Ok(0));
    let tel_raw = app_proc
        .task
        .vm
        .lock()
        .read_user_bytes(app_va + 0x100, CLPC_CLUSTER_TELEMETRY_WIRE_LEN)
        .unwrap();
    let tel = ClpcClusterTelemetryWire::decode(&tel_raw).unwrap();
    assert_eq!(
        (tel.out_active_votes, tel.out_pcluster_mhz, tel.out_ecluster_mhz),
        (2, 2_400, 1_800)
    );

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
