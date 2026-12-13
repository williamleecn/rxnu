//! Stage M148 (`v28.3.0`, Phase XXX) — External Host Integration Tests for Darwin `kperf` /
//! `kpc` (`/dev/kperf`, `KperfX86StateSubsystem`) Hardware PMU Counter Sampling, `KperfPmuCfgWire`
//! (16B) & `X86DebugState64Wire` (48B) Codecs, Per-Task `TASK_POWER_INFO_V2` Accounting, Mach
//! `MIG 3603/3604` `x86_FLOAT_STATE64` / `x86_AVX_STATE64` / Ring 3 `x86_DEBUG_STATE64` Canonical
//! Address Security Gate (`KERNEL_CANONICAL_ADDR_FLOOR = 0xFFFF_8000_0000_0000`) & `DR7_GD_BIT`
//! Stripping, Crash-Safe `on_process_exit` Reaping, `/dev/kperf` `ioctl`s, and `sysctl [1, 229]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::kperf_x86_state::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m148_01_kperf_x86_state_constants_and_thread_flavors() {
    assert_eq!(DEV_KPERF_PATH, "/dev/kperf");
    assert_eq!(KERN_KPERF_X86_STATE_SUMMARY_OID, 229);
    assert_eq!(CTL_KERN_KPERF_X86_STATE_SUMMARY, 229);
    assert_eq!(
        (X86_FLOAT_STATE64_FLAVOR, X86_DEBUG_STATE64_FLAVOR, X86_AVX_STATE64_FLAVOR),
        (5, 11, 17)
    );
    assert_eq!((MIG_THREAD_GET_STATE, MIG_THREAD_SET_STATE), (3603, 3604));
    assert_eq!(KERNEL_CANONICAL_ADDR_FLOOR, 0xFFFF_8000_0000_0000);
    assert_eq!(
        (KPC_CLASS_FIXED_MASK, KPC_CLASS_CONFIGURABLE_MASK, KPC_CLASS_VALID_MASK, KPC_MIN_PERIOD_NS),
        (1, 2, 3, 1_000)
    );
    assert_eq!(
        (KPERF_DEFAULT_SAMPLE_CYCLES, KPERF_DEFAULT_SAMPLE_INSTRS),
        (250_000, 180_000)
    );
    assert_eq!(
        (DR7_GD_BIT, DR7_GLOBAL_ENABLE_BITS, DR7_LOWER32_MASK, DR6_VALID_STATUS_MASK),
        (1 << 13, 0xAA, 0x0000_0000_FFFF_FFFF, 0x0000_0000_0000_E00F)
    );
    assert_eq!((KPERF_PMU_CFG_WIRE_LEN, X86_DEBUG_STATE64_WIRE_LEN), (16, 48));
    assert_eq!(
        (KPERF_IOC_CONFIG_PMU, KPERF_IOC_SANITIZE_DEBUG64),
        (0xC010_4B01, 0xC030_4B02)
    );
}

#[test]
fn test_m148_02_kperf_pmu_cfg_16b_and_x86_debug_state64_48b_wire_codecs() {
    assert_eq!((KperfPmuCfgWire::SIZE, KPERF_PMU_CFG_WIRE_LEN), (16, 16));
    assert_eq!((X86DebugState64Wire::SIZE, X86_DEBUG_STATE64_WIRE_LEN), (48, 48));

    let mut pmu_w = KperfPmuCfgWire::new(KPC_CLASS_VALID_MASK, 10_000);
    pmu_w.out_fixed_cycles = KPERF_DEFAULT_SAMPLE_CYCLES;
    let pmu_b = pmu_w.encode();
    assert_eq!((pmu_b.len(), KperfPmuCfgWire::decode(&pmu_b)), (16, Some(pmu_w)));
    assert_eq!(
        KperfPmuCfgWire::decode(&KperfPmuCfgWire::zeroed().encode()),
        Some(KperfPmuCfgWire::default())
    );
    assert_eq!((KperfPmuCfgWire::decode(&pmu_b[..15]), KperfPmuCfgWire::decode(&[])), (None, None));

    let dbg_w = X86DebugState64Wire::new(
        0x0000_0001_0000_1000,
        0x0000_0001_0000_2000,
        0x0000_0001_0000_3000,
        0x0000_0001_0000_4000,
        0x0000_0000_0000_4003,
        0x0000_0000_000F_0055,
    );
    let dbg_b = dbg_w.encode();
    assert_eq!((dbg_b.len(), X86DebugState64Wire::decode(&dbg_b)), (48, Some(dbg_w)));
    assert_eq!(
        X86DebugState64Wire::decode(&X86DebugState64Wire::zeroed().encode()),
        Some(X86DebugState64Wire::default())
    );
    assert_eq!(
        (X86DebugState64Wire::decode(&dbg_b[..47]), X86DebugState64Wire::decode(&[])),
        (None, None)
    );
}

#[test]
fn test_m148_03_configure_kpc_classes_raw_root_gate_and_period_bounds() {
    let sub = KperfX86StateSubsystem::new();
    assert_eq!((sub.active_kpc_mask(), sub.active_kpc_period_ns()), (0, 0));

    // Non-root (`caller_euid != 0`) fails with `Eperm`; unknown class bits or `< 1_000` ns fail with `Einval`.
    assert_eq!(sub.configure_kpc_classes_raw(501, KPC_CLASS_FIXED_MASK, 10_000), Err(Errno::Eperm));
    assert_eq!(sub.configure_kpc_classes_raw(0, 0x04, 10_000), Err(Errno::Einval));
    assert_eq!(sub.configure_kpc_classes_raw(0, KPC_CLASS_FIXED_MASK, 0), Err(Errno::Einval));
    assert_eq!(sub.configure_kpc_classes_raw(0, KPC_CLASS_CONFIGURABLE_MASK, 999), Err(Errno::Einval));
    assert_eq!((sub.active_kpc_mask(), sub.active_kpc_period_ns()), (0, 0));

    assert_eq!(sub.configure_kpc_classes_raw(0, KPC_CLASS_FIXED_MASK, KPC_MIN_PERIOD_NS), Ok(()));
    assert_eq!((sub.active_kpc_mask(), sub.active_kpc_period_ns()), (KPC_CLASS_FIXED_MASK, 1_000));

    assert_eq!(sub.configure_kpc_classes_raw(0, KPC_CLASS_VALID_MASK, 50_000), Ok(()));
    assert_eq!((sub.active_kpc_mask(), sub.active_kpc_period_ns()), (KPC_CLASS_VALID_MASK, 50_000));

    // Disabling (`class_mask == 0`) zeroes both active mask and sampling period.
    assert_eq!(sub.configure_kpc_classes_raw(0, 0, 500), Ok(()));
    assert_eq!((sub.active_kpc_mask(), sub.active_kpc_period_ns()), (0, 0));
}

#[test]
fn test_m148_04_sample_pmu_counters_raw_and_task_power_info_v2_accumulation() {
    let sub = KperfX86StateSubsystem::new();
    let (pid_a, pid_b) = (14804u32, 14805u32);

    assert_eq!(sub.sample_pmu_counters_raw(0, 10_000, 5_000), Err(Errno::Einval));
    assert_eq!(sub.pmu_samples_count(), 0);
    assert_eq!(sub.get_task_power_info_v2_raw(pid_a), None);

    assert_eq!(sub.sample_pmu_counters_raw(pid_a, 250_000, 180_000), Ok((250_000, 180_000)));
    assert_eq!(sub.sample_pmu_counters_raw(pid_a, 150_000, 120_000), Ok((400_000, 300_000)));
    assert_eq!(sub.sample_pmu_counters_raw(pid_b, 90_000, 60_000), Ok((90_000, 60_000)));

    assert_eq!(
        sub.get_task_power_info_v2_raw(pid_a),
        Some(TaskPowerInfoV2Snapshot {
            pid: pid_a,
            total_cycles: 400_000,
            total_instrs: 300_000,
        })
    );
    assert_eq!(
        sub.get_task_power_info_v2_raw(pid_b),
        Some(TaskPowerInfoV2Snapshot {
            pid: pid_b,
            total_cycles: 90_000,
            total_instrs: 60_000,
        })
    );
    assert_eq!(sub.pmu_samples_count(), 3);
}

#[test]
fn test_m148_05_set_thread_debug_state64_raw_user_va_and_dr7_gd_stripping() {
    let sub = KperfX86StateSubsystem::new();
    let pid = 14810u32;

    assert_eq!(
        sub.set_thread_debug_state64_raw(0, X86DebugState64Wire::zeroed()),
        Err(Errno::Einval)
    );

    let raw_req = X86DebugState64Wire::new(
        0x0000_0001_0040_1000,
        0x0000_7FFF_FFFF_FFF8,
        0x0000_0000_2000_0000,
        0,
        0xFFFF_FFFF_FFFF_FFFF,
        0xDEAD_BEEF_000F_0055 | DR7_GD_BIT | DR7_GLOBAL_ENABLE_BITS,
    );
    let sanitized = sub.set_thread_debug_state64_raw(pid, raw_req).unwrap();
    assert_eq!(
        (sanitized.dr0, sanitized.dr1, sanitized.dr2, sanitized.dr3),
        (0x0000_0001_0040_1000, 0x0000_7FFF_FFFF_FFF8, 0x0000_0000_2000_0000, 0)
    );
    assert_eq!(sanitized.dr6, DR6_VALID_STATUS_MASK);
    assert_eq!((sanitized.dr7 & DR7_GD_BIT, sanitized.dr7 & DR7_GLOBAL_ENABLE_BITS), (0, 0));
    assert_eq!(sanitized.dr7, 0x0000_0000_000F_0055);
    assert_eq!(sub.get_thread_debug_state64_raw(pid), Some(sanitized));
    assert_eq!(
        (sub.tracked_debug_pids_count(), sub.state_ops_count(), sub.kernel_dr_rejects_count()),
        (1, 1, 0)
    );
}

#[test]
fn test_m148_06_set_thread_debug_state64_raw_kernel_va_rejection_and_counter() {
    let sub = KperfX86StateSubsystem::new();
    let pid = 14820u32;

    let kernel_probes = [
        X86DebugState64Wire::new(KERNEL_CANONICAL_ADDR_FLOOR, 0, 0, 0, 0, 0x01),
        X86DebugState64Wire::new(0x1000, KERNEL_CANONICAL_ADDR_FLOOR + 0x10, 0, 0, 0, 0x04),
        X86DebugState64Wire::new(0x1000, 0x2000, 0xFFFF_FFFF_8000_0000, 0, 0, 0x10),
        X86DebugState64Wire::new(0x1000, 0x2000, 0x3000, u64::MAX, 0, 0x40),
    ];

    for (idx, bad_state) in kernel_probes.into_iter().enumerate() {
        assert_eq!(sub.set_thread_debug_state64_raw(pid, bad_state), Err(Errno::Einval));
        assert_eq!(sub.kernel_dr_rejects_count(), (idx + 1) as u64);
    }

    assert_eq!(sub.get_thread_debug_state64_raw(pid), None);
    assert_eq!((sub.tracked_debug_pids_count(), sub.state_ops_count()), (0, 0));
}

#[test]
fn test_m148_07_on_process_exit_reaps_debug_state_and_power_info_records() {
    let sub = KperfX86StateSubsystem::new();
    let (pid_crash, pid_keep) = (14830u32, 14831u32);

    sub.sample_pmu_counters_raw(pid_crash, 100_000, 80_000).unwrap();
    sub.sample_pmu_counters_raw(pid_keep, 200_000, 150_000).unwrap();
    sub.set_thread_debug_state64_raw(pid_crash, X86DebugState64Wire::new(0x4000_1000, 0, 0, 0, 0, 0x01))
        .unwrap();
    sub.set_thread_debug_state64_raw(pid_keep, X86DebugState64Wire::new(0x5000_2000, 0, 0, 0, 0, 0x01))
        .unwrap();
    assert_eq!(sub.tracked_debug_pids_count(), 2);

    sub.on_process_exit(pid_crash);

    assert_eq!(sub.get_thread_debug_state64_raw(pid_crash), None);
    assert_eq!(sub.get_task_power_info_v2_raw(pid_crash), None);
    assert!(sub.get_thread_debug_state64_raw(pid_keep).is_some());
    assert!(sub.get_task_power_info_v2_raw(pid_keep).is_some());
    assert_eq!(sub.tracked_debug_pids_count(), 1);
}

#[test]
fn test_m148_08_ioctl_dev_kperf_end_to_end_user_vm_dispatch() {
    let sub = KperfX86StateSubsystem::new();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(14840, 501, Arc::clone(&vfs), false);
    let root_proc = BsdProcess::spawn_new(14841, 0, Arc::clone(&vfs), false);
    let u_va = user_proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x5A00_0000, false, true, 4096, 0, VmProt::RW).unwrap();
    let r_va = root_proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x5B00_0000, false, true, 4096, 0, VmProt::RW).unwrap();

    for cmd in [KPERF_IOC_CONFIG_PMU, KPERF_IOC_SANITIZE_DEBUG64] {
        assert_eq!(sub.ioctl_dev_kperf(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_kperf(0xDEAD_BEEF, r_va, &root_proc), Err(Errno::Enotty));

    let cfg_req = KperfPmuCfgWire::new(KPC_CLASS_VALID_MASK, 5_000);
    user_proc.task.vm.lock().write_user_bytes(u_va, &cfg_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_kperf(KPERF_IOC_CONFIG_PMU, u_va, &user_proc), Err(Errno::Eperm));

    root_proc.task.vm.lock().write_user_bytes(r_va, &cfg_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_kperf(KPERF_IOC_CONFIG_PMU, r_va, &root_proc), Ok(0));
    let cfg_raw = root_proc.task.vm.lock().read_user_bytes(r_va, KPERF_PMU_CFG_WIRE_LEN).unwrap();
    assert_eq!(KperfPmuCfgWire::decode(&cfg_raw).unwrap().out_fixed_cycles, KPERF_DEFAULT_SAMPLE_CYCLES);
    assert_eq!(
        sub.get_task_power_info_v2_raw(root_proc.pid),
        Some(TaskPowerInfoV2Snapshot {
            pid: root_proc.pid,
            total_cycles: KPERF_DEFAULT_SAMPLE_CYCLES,
            total_instrs: KPERF_DEFAULT_SAMPLE_INSTRS,
        })
    );

    let dbg_req = X86DebugState64Wire::new(
        0x0000_0001_0080_0000,
        0,
        0,
        0,
        0xFFFF,
        DR7_GD_BIT | DR7_GLOBAL_ENABLE_BITS | 0x01,
    );
    user_proc.task.vm.lock().write_user_bytes(u_va + 0x40, &dbg_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_kperf(KPERF_IOC_SANITIZE_DEBUG64, u_va + 0x40, &user_proc), Ok(0));
    let dbg_raw = user_proc.task.vm.lock().read_user_bytes(u_va + 0x40, X86_DEBUG_STATE64_WIRE_LEN).unwrap();
    let dbg_out = X86DebugState64Wire::decode(&dbg_raw).unwrap();
    assert_eq!((dbg_out.dr0, dbg_out.dr6, dbg_out.dr7), (0x0000_0001_0080_0000, DR6_VALID_STATUS_MASK, 0x01));

    let bad_dbg = X86DebugState64Wire::new(0, 0, KERNEL_CANONICAL_ADDR_FLOOR, 0, 0, 0x10);
    user_proc.task.vm.lock().write_user_bytes(u_va + 0x80, &bad_dbg.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_kperf(KPERF_IOC_SANITIZE_DEBUG64, u_va + 0x80, &user_proc), Err(Errno::Einval));
    assert_eq!(sub.kernel_dr_rejects_count(), 1);
}

#[test]
fn test_m148_09_read_at_poll_readiness_and_format_summary_exact_output() {
    let sub = KperfX86StateSubsystem::default();
    assert_eq!(
        sub.format_summary(),
        "kpc_mask=0x0 debug_pids=0 pmu_samples=0 state_ops=0 kernel_dr_rejects=0"
    );

    sub.configure_kpc_classes_raw(0, KPC_CLASS_VALID_MASK, 10_000).unwrap();
    sub.sample_pmu_counters_raw(14890, 250_000, 180_000).unwrap();
    sub.set_thread_debug_state64_raw(
        14890,
        X86DebugState64Wire::new(0x0000_0001_0020_0000, 0, 0, 0, 0, DR7_GD_BIT | 0x01),
    )
    .unwrap();
    assert_eq!(
        sub.set_thread_debug_state64_raw(
            14890,
            X86DebugState64Wire::new(KERNEL_CANONICAL_ADDR_FLOOR, 0, 0, 0, 0, 0x01),
        ),
        Err(Errno::Einval)
    );

    let expected = "kpc_mask=0x3 debug_pids=1 pmu_samples=1 state_ops=1 kernel_dr_rejects=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    let mut snap_buf = [0u8; 256];
    let n = sub.read_at(0, &mut snap_buf).unwrap();
    assert_eq!(&snap_buf[..n], format!("{expected}\n").as_bytes());
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n, &mut snap_buf), Ok(0));
    assert_eq!(sub.poll_readiness(), (expected.len() + 1, true));
}
