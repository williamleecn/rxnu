//! Stage M128 (`v24.3.0`, Phase XXVI) — External Host Integration Tests for Darwin Mach
//! Realtime Deadline & Affinity Policies (`MIG 3616..3624` `thread_policy_set` /
//! `thread_policy_get`: Band `97` EDF `THREAD_TIME_CONSTRAINT_POLICY` `<= 90%` Duty-Cycle
//! Admission & Demotion via `THREAD_EXTENDED_POLICY`, `THREAD_PRECEDENCE_POLICY` `-63..=63`,
//! `THREAD_AFFINITY_POLICY` 4-Core L2/L3 Cache Tags), `os_workgroup` / `thread_group`
//! Lifecycle, `ThreadRtCtlWire` (24B) `sysctl [1, 209]` Codec, and `on_process_exit` Telemetry.

#![forbid(unsafe_code)]

use rxnu_bsd::errno::Errno;
use rxnu_bsd::thread_rt_workgroup::*;
use rxnu_mach::KernReturn;

#[test]
fn test_m128_01_constants_and_mig_policy_identifiers() {
    assert_eq!(KERN_THREAD_RT_WORKGROUP_SUMMARY_OID, 209);
    assert_eq!(CTL_KERN_THREAD_RT_WORKGROUP_SUMMARY, 209);
    assert_eq!(
        (MIG_THREAD_POLICY, MIG_THREAD_POLICY_SET, MIG_THREAD_POLICY_GET, MIG_THREAD_SET_POLICY),
        (3616, 3617, 3618, 3624)
    );
    assert_eq!(THREAD_EXTENDED_POLICY, 1);
    assert_eq!(THREAD_TIME_CONSTRAINT_POLICY, 2);
    assert_eq!(THREAD_PRECEDENCE_POLICY, 3);
    assert_eq!(THREAD_AFFINITY_POLICY, 4);
    assert_eq!((THREAD_THROUGHPUT_QOS_POLICY, THREAD_LATENCY_QOS_POLICY), (9, 10));
    assert_eq!(RT_BAND_PRIORITY_BASE, 97);
    assert_eq!(RT_MAX_DUTY_CYCLE_PCT, 90);
    assert_eq!((THREAD_PRECEDENCE_MIN, THREAD_PRECEDENCE_MAX), (-63, 63));
    assert_eq!((THREAD_AFFINITY_SMP_CORES, THREAD_RT_CTL_WIRE_LEN), (4, 24));
}

#[test]
fn test_m128_02_thread_rt_ctl_wire_24b_codec_and_time_constraint_spec() {
    assert_eq!(ThreadRtCtlWire::WIRE_LEN, 24);
    let wire = ThreadRtCtlWire::new(
        THPOL_OP_SET_RT_CONSTRAINT,
        0x1042,
        5_000_000,
        1_000_000,
        2_000_000,
        1,
    );
    let raw = wire.encode();
    assert_eq!(raw.len(), 24);
    assert_eq!(ThreadRtCtlWire::decode(&raw), Some(wire));
    assert_eq!(
        ThreadRtCtlWire::decode(&ThreadRtCtlWire::default().encode()),
        Some(ThreadRtCtlWire::default())
    );
    assert_eq!(ThreadRtCtlWire::decode(&raw[..23]), None);
    assert_eq!(ThreadRtCtlWire::decode(&[]), None);

    let spec = TimeConstraintSpec::new(5_000_000, 1_000_000, 2_000_000, true);
    let words = spec.to_words();
    assert_eq!(words, [5_000_000, 1_000_000, 2_000_000, 1]);
    assert_eq!(TimeConstraintSpec::from_words(&words), Some(spec));
    assert_eq!(TimeConstraintSpec::from_words(&words[..3]), None);
}

#[test]
fn test_m128_03_time_constraint_band_97_admission_duty_cycle_guard_and_extended_demotion() {
    let sub = ThreadRtWorkgroupSubsystem::new();
    let (pid, tid) = (12803u32, 0xA1u64);

    // Default unset thread reports timeshare=1 and zeroed time constraint.
    assert_eq!(sub.get_thread_policy_raw(pid, tid, THREAD_EXTENDED_POLICY, false), Ok(vec![1]));
    assert_eq!(
        sub.get_thread_policy_raw(pid, tid, THREAD_TIME_CONSTRAINT_POLICY, false),
        Ok(vec![0, 0, 0, 0])
    );
    assert_eq!(sub.effective_band_for_thread(pid, tid), None);

    // Valid 5ms period / 1ms computation / 2ms constraint (50% <= 90% duty cycle) is admitted to Band 97.
    sub.set_thread_policy_raw(
        pid,
        tid,
        THREAD_TIME_CONSTRAINT_POLICY,
        &[5_000_000, 1_000_000, 2_000_000, 1],
    )
    .unwrap();
    assert_eq!(sub.effective_band_for_thread(pid, tid), Some(RT_BAND_PRIORITY_BASE));
    assert_eq!(
        sub.time_constraint_for_thread(pid, tid),
        Some(TimeConstraintSpec::new(5_000_000, 1_000_000, 2_000_000, true))
    );
    assert_eq!(sub.rt_threads_count(), 1);
    assert_eq!(sub.get_thread_policy_raw(pid, tid, THREAD_EXTENDED_POLICY, false), Ok(vec![0]));
    assert_eq!(
        sub.get_thread_policy_raw(pid, tid, THREAD_TIME_CONSTRAINT_POLICY, false),
        Ok(vec![5_000_000, 1_000_000, 2_000_000, 1])
    );
    assert_eq!(
        sub.get_thread_policy_raw(pid, tid, THREAD_TIME_CONSTRAINT_POLICY, true),
        Ok(vec![0, 0, 0, 0])
    );

    // Starvation (> 90% duty cycle: 1.9ms / 2.0ms = 95%), short buffers, and invalid bounds are rejected.
    for bad_words in [
        &[5_000_000u32, 1_900_000, 2_000_000, 1][..],
        &[5_000_000, 2_000_000, 2_000_000, 1][..],
        &[5_000_000, RT_MIN_COMPUTATION_TICKS - 1, 2_000_000, 1][..],
        &[100_000_000, RT_MAX_COMPUTATION_TICKS + 1, 80_000_000, 1][..],
        &[1_000_000, 500_000, 2_000_000, 1][..],
        &[5_000_000, 1_000_000, 2_000_000][..],
    ] {
        assert_eq!(
            sub.set_thread_policy_raw(pid, tid + 1, THREAD_TIME_CONSTRAINT_POLICY, bad_words),
            Err(KernReturn::InvalidArgument)
        );
    }
    assert_eq!(sub.rt_threads_count(), 1);

    // Demote back to timeshare via `THREAD_EXTENDED_POLICY` (`timeshare = 1`).
    sub.set_thread_policy_raw(pid, tid, THREAD_EXTENDED_POLICY, &[1]).unwrap();
    assert_eq!(sub.effective_band_for_thread(pid, tid), None);
    assert_eq!(sub.time_constraint_for_thread(pid, tid), None);
    assert_eq!(sub.rt_threads_count(), 0);
    assert_eq!(sub.get_thread_policy_raw(pid, tid, THREAD_EXTENDED_POLICY, false), Ok(vec![1]));
    assert_eq!(
        sub.get_thread_policy_raw(pid, tid, THREAD_TIME_CONSTRAINT_POLICY, false),
        Ok(vec![0, 0, 0, 0])
    );
}

#[test]
fn test_m128_04_thread_precedence_bounds_and_qos_flavors() {
    let sub = ThreadRtWorkgroupSubsystem::new();
    let (pid, tid) = (12804u32, 0xB2u64);

    assert_eq!(sub.set_thread_policy_raw(pid, tid, THREAD_PRECEDENCE_POLICY, &[]), Err(KernReturn::InvalidArgument));
    assert_eq!(
        sub.set_thread_policy_raw(pid, tid, THREAD_PRECEDENCE_POLICY, &[(-64i32) as u32]),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        sub.set_thread_policy_raw(pid, tid, THREAD_PRECEDENCE_POLICY, &[64u32]),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(sub.set_thread_policy_raw(pid, tid, 999, &[1]), Err(KernReturn::InvalidArgument));
    assert_eq!(sub.get_thread_policy_raw(pid, tid, 999, false), Err(KernReturn::InvalidArgument));

    for valid in [THREAD_PRECEDENCE_MIN, -12, 0, 25, THREAD_PRECEDENCE_MAX] {
        let raw_word = valid as u32;
        sub.set_thread_policy_raw(pid, tid, THREAD_PRECEDENCE_POLICY, &[raw_word]).unwrap();
        assert_eq!(
            sub.get_thread_policy_raw(pid, tid, THREAD_PRECEDENCE_POLICY, false),
            Ok(vec![raw_word])
        );
    }

    sub.set_thread_policy_raw(pid, tid, THREAD_THROUGHPUT_QOS_POLICY, &[0x00FE_0002]).unwrap();
    sub.set_thread_policy_raw(pid, tid, THREAD_LATENCY_QOS_POLICY, &[0x00FF_0001]).unwrap();
    assert_eq!(
        sub.get_thread_policy_raw(pid, tid, THREAD_THROUGHPUT_QOS_POLICY, false),
        Ok(vec![0x00FE_0002])
    );
    assert_eq!(
        sub.get_thread_policy_raw(pid, tid, THREAD_LATENCY_QOS_POLICY, false),
        Ok(vec![0x00FF_0001])
    );
}

#[test]
fn test_m128_05_thread_affinity_policy_4_core_cache_tag_mapping() {
    let sub = ThreadRtWorkgroupSubsystem::new();
    let (pid, tid) = (12805u32, 0xC3u64);

    assert_eq!(sub.preferred_cpu_for_thread(pid, tid), None);
    assert_eq!(sub.set_thread_policy_raw(pid, tid, THREAD_AFFINITY_POLICY, &[]), Err(KernReturn::InvalidArgument));

    for (tag, expected_cpu) in [(1u32, 1usize), (2, 2), (3, 3), (4, 0), (11, 3), (16, 0)] {
        sub.set_thread_policy_raw(pid, tid, THREAD_AFFINITY_POLICY, &[tag]).unwrap();
        assert_eq!(sub.preferred_cpu_for_thread(pid, tid), Some(expected_cpu));
        assert_eq!(sub.get_thread_policy_raw(pid, tid, THREAD_AFFINITY_POLICY, false), Ok(vec![tag]));
    }

    // `THREAD_AFFINITY_TAG_NULL (0)` clears core affinity back to `None`.
    sub.set_thread_policy_raw(pid, tid, THREAD_AFFINITY_POLICY, &[THREAD_AFFINITY_TAG_NULL])
        .unwrap();
    assert_eq!(sub.preferred_cpu_for_thread(pid, tid), None);
    assert_eq!(sub.affinity_binds_count(), 7);
}

#[test]
fn test_m128_06_workgroup_create_join_leave_and_bad_token_rejection() {
    let sub = ThreadRtWorkgroupSubsystem::new();
    let (pid_a, pid_b) = (12860u32, 12861u32);

    assert_eq!(sub.create_workgroup_raw(pid_a, WORKGROUP_ID_NULL, 5_000_000), Err(Errno::Einval));
    assert_eq!(
        sub.create_workgroup_raw(pid_a, 77, WORKGROUP_MIN_INTERVAL_NS - 1),
        Err(Errno::Einval)
    );
    assert_eq!(sub.join_workgroup_raw(pid_a, 1, WORKGROUP_ID_NULL), Err(Errno::Einval));
    assert_eq!(sub.leave_workgroup_raw(pid_a, 1, WORKGROUP_ID_NULL, 1), Err(Errno::Einval));

    // Explicit `create_workgroup_raw` + duplicate detection (`Eexist`).
    sub.create_workgroup_raw(pid_a, 77, 2_666_666).unwrap();
    assert_eq!(sub.create_workgroup_raw(pid_b, 77, 5_000_000), Err(Errno::Eexist));
    assert_eq!(sub.workgroup_interval_ns(77), Some(2_666_666));

    let tok1 = sub.join_workgroup_raw(pid_a, 10, 77).unwrap();
    assert_eq!(tok1, 1);
    assert_eq!(sub.join_workgroup_raw(pid_a, 10, 77), Err(Errno::Ebusy));

    // Auto-created workgroup uses `WORKGROUP_DEFAULT_INTERVAL_NS` (`10_000_000` ns).
    let tok2 = sub.join_workgroup_raw(pid_b, 20, 88).unwrap();
    assert_eq!(tok2, 2);
    assert_eq!(sub.workgroup_interval_ns(88), Some(WORKGROUP_DEFAULT_INTERVAL_NS));
    assert_eq!(sub.active_workgroups_count(), 2);

    // Mismatched `join_token` fails with `Einval`; missing wg/member fails with `Enoent`.
    assert_eq!(sub.leave_workgroup_raw(pid_a, 10, 77, tok1 + 99), Err(Errno::Einval));
    assert_eq!(sub.leave_workgroup_raw(pid_a, 999, 77, tok1), Err(Errno::Enoent));
    assert_eq!(sub.leave_workgroup_raw(pid_a, 10, 999, tok1), Err(Errno::Enoent));

    assert_eq!(sub.leave_workgroup_raw(pid_a, 10, 77, tok1), Ok(()));
    assert_eq!(sub.leave_workgroup_raw(pid_a, 10, 77, tok1), Err(Errno::Enoent));
    assert_eq!((sub.wg_joins_count(), sub.wg_leaves_count()), (2, 1));
}

#[test]
fn test_m128_07_apply_sysctl_ctl_wire_end_to_end_dispatch() {
    let sub = ThreadRtWorkgroupSubsystem::new();
    let pid = 12870u32;

    assert_eq!(sub.apply_sysctl_ctl_wire(pid, &[0u8; 12]), Err(Errno::Einval));
    assert_eq!(
        sub.apply_sysctl_ctl_wire(pid, &ThreadRtCtlWire::new(99, 1, 0, 0, 0, 0).encode()),
        Err(Errno::Einval)
    );

    // 1. `THPOL_OP_SET_RT_CONSTRAINT` (5ms / 1ms / 2ms / preemptible=1)
    let rt_wire =
        ThreadRtCtlWire::new(THPOL_OP_SET_RT_CONSTRAINT, 7, 5_000_000, 1_000_000, 2_000_000, 1);
    sub.apply_sysctl_ctl_wire(pid, &rt_wire.encode()).unwrap();
    assert_eq!(sub.effective_band_for_thread(pid, 7), Some(RT_BAND_PRIORITY_BASE));

    // 2. `THPOL_OP_SET_AFFINITY` (`tag = 6` -> core `6 % 4 = 2`)
    let aff_wire = ThreadRtCtlWire::new(THPOL_OP_SET_AFFINITY, 7, 6, 0, 0, 0);
    sub.apply_sysctl_ctl_wire(pid, &aff_wire.encode()).unwrap();
    assert_eq!(sub.preferred_cpu_for_thread(pid, 7), Some(2));

    // 3. `THPOL_OP_WORKGROUP_JOIN` (`wg_id = 301`, first token = `1`) + `THPOL_OP_WORKGROUP_LEAVE`
    let join_wire = ThreadRtCtlWire::new(THPOL_OP_WORKGROUP_JOIN, 7, 301, 0, 0, 0);
    sub.apply_sysctl_ctl_wire(pid, &join_wire.encode()).unwrap();
    assert_eq!(sub.active_workgroups_count(), 1);

    let bad_leave = ThreadRtCtlWire::new(THPOL_OP_WORKGROUP_LEAVE, 7, 301, 99, 0, 0);
    assert_eq!(sub.apply_sysctl_ctl_wire(pid, &bad_leave.encode()), Err(Errno::Einval));

    let good_leave = ThreadRtCtlWire::new(THPOL_OP_WORKGROUP_LEAVE, 7, 301, 1, 0, 0);
    sub.apply_sysctl_ctl_wire(pid, &good_leave.encode()).unwrap();
    assert_eq!((sub.wg_joins_count(), sub.wg_leaves_count()), (1, 1));
}

#[test]
fn test_m128_08_on_process_exit_reclamation_and_format_summary() {
    let sub = ThreadRtWorkgroupSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "rt_threads=0 active_workgroups=0 policy_sets=0 policy_gets=0 affinity_binds=0 wg_joins=0 wg_leaves=0"
    );

    let (pid_exit, pid_keep) = (12880u32, 12881u32);
    sub.set_thread_policy_raw(
        pid_exit,
        1,
        THREAD_TIME_CONSTRAINT_POLICY,
        &[5_000_000, 1_000_000, 2_000_000, 1],
    )
    .unwrap();
    sub.set_thread_policy_raw(pid_exit, 1, THREAD_AFFINITY_POLICY, &[3]).unwrap();
    sub.set_thread_policy_raw(
        pid_keep,
        2,
        THREAD_TIME_CONSTRAINT_POLICY,
        &[5_000_000, 1_000_000, 2_000_000, 1],
    )
    .unwrap();
    let _ = sub.get_thread_policy_raw(pid_keep, 2, THREAD_TIME_CONSTRAINT_POLICY, false).unwrap();

    // `wg 500` owned solely by `pid_exit` is reclaimed; `wg 501` shared with `pid_keep` survives.
    sub.create_workgroup_raw(pid_exit, 500, 4_000_000).unwrap();
    let _ = sub.join_workgroup_raw(pid_exit, 1, 500).unwrap();

    sub.create_workgroup_raw(pid_exit, 501, 8_000_000).unwrap();
    let _ = sub.join_workgroup_raw(pid_exit, 1, 501).unwrap();
    let tok_keep = sub.join_workgroup_raw(pid_keep, 2, 501).unwrap();

    assert_eq!((sub.rt_threads_count(), sub.active_workgroups_count()), (2, 2));

    sub.on_process_exit(pid_exit);
    assert_eq!(sub.effective_band_for_thread(pid_exit, 1), None);
    assert_eq!(sub.preferred_cpu_for_thread(pid_exit, 1), None);
    assert_eq!(sub.workgroup_interval_ns(500), None);
    assert_eq!(sub.workgroup_interval_ns(501), Some(8_000_000));
    assert_eq!((sub.rt_threads_count(), sub.active_workgroups_count()), (1, 1));

    sub.leave_workgroup_raw(pid_keep, 2, 501, tok_keep).unwrap();
    let expected =
        "rt_threads=1 active_workgroups=1 policy_sets=3 policy_gets=1 affinity_binds=1 wg_joins=3 wg_leaves=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}
