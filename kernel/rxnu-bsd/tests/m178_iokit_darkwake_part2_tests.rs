#![forbid(unsafe_code)]

//! Stage M178 (`v34.3.0`, Phase XXXVI) — External Host Integration Tests for `IoKitDarkWakeSubsystem`
//! `WakeReason` Attribution Ledger, Validation Guards, 32-Driver Cap & Exit Reaping, `/dev/darkwake`
//! User-VA `ioctl`s, and Multi-Cycle Lifecycle (Part 2: `07..12`).

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_darkwake::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m178_07_wake_reason_attribution_ledger_rtc_wom_lid_cxl_and_full_wake_clears_acks() {
    let sub = IoKitDarkWakeSubsystem::new();
    let mut reg = DriverSleepAckBarrierWire::new_register(2_500).encode();
    sub.ioctl(4100, 501, DWAKE_IOC_DRIVER_ACK, &mut reg).unwrap();

    let mut prep = DarkWakeTransitionWire::new_transition(
        PM_PHASE_SLEEP_PREP,
        WAKE_REASON_NONE,
        THERMAL_LEVEL_NOMINAL,
    )
    .encode();
    sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut prep).unwrap();
    assert_eq!(sub.pending_acks_count(), 1);

    // HID lid open -> FULL_WAKE clears pending_acks immediately!
    let mut lid_wake = DarkWakeTransitionWire::new_transition(
        PM_PHASE_FULL_WAKE,
        WAKE_REASON_HID_LID_OPEN,
        THERMAL_LEVEL_NOMINAL,
    )
    .encode();
    assert_eq!(sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut lid_wake), Ok(48));
    let lid_out = DarkWakeTransitionWire::decode(&lid_wake).unwrap();
    assert_eq!((lid_out.out_effective_phase, lid_out.out_pending_acks), (PM_PHASE_FULL_WAKE, 0));
    assert!(!sub.driver_snapshot(1).unwrap().pending_ack);
    assert_eq!(sub.last_wake_reason(), WAKE_REASON_HID_LID_OPEN);

    for reason in [
        WAKE_REASON_RTC_ALARM,
        WAKE_REASON_MAGIC_PACKET_WOM,
        WAKE_REASON_CXL_VMEM_HOTPLUG,
        WAKE_REASON_CXL_VMEM_HOTPLUG,
    ] {
        let mut dw = DarkWakeTransitionWire::new_transition(PM_PHASE_DARK_WAKE, reason, THERMAL_LEVEL_FAIR).encode();
        sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut dw).unwrap();
    }

    let ledger = sub.wake_ledger_snapshot();
    assert_eq!(ledger.last_wake_reason, WAKE_REASON_CXL_VMEM_HOTPLUG);
    assert_eq!(sub.wake_reason_count(WAKE_REASON_RTC_ALARM), 1);
    assert_eq!(sub.wake_reason_count(WAKE_REASON_MAGIC_PACKET_WOM), 1);
    assert_eq!(sub.wake_reason_count(WAKE_REASON_HID_LID_OPEN), 1);
    assert_eq!(sub.wake_reason_count(WAKE_REASON_CXL_VMEM_HOTPLUG), 2);
    assert_eq!(sub.wake_reason_count(99), 0);
}

#[test]
fn test_m178_08_privilege_and_argument_validation_eperm_einval_enoent_enotty() {
    let sub = IoKitDarkWakeSubsystem::new();

    let mut unpriv_tr = DarkWakeTransitionWire::new_transition(
        PM_PHASE_SLEEP_PREP,
        WAKE_REASON_NONE,
        THERMAL_LEVEL_NOMINAL,
    )
    .encode();
    assert_eq!(sub.ioctl(500, 501, DWAKE_IOC_TRANSITION, &mut unpriv_tr), Err(Errno::Eperm));
    assert_eq!(sub.unpriv_denials_count(), 1);

    for (phase, reason, thermal) in [
        (0u32, WAKE_REASON_NONE, THERMAL_LEVEL_NOMINAL),
        (5u32, WAKE_REASON_NONE, THERMAL_LEVEL_NOMINAL),
        (PM_PHASE_DARK_WAKE, 5u32, THERMAL_LEVEL_NOMINAL),
        (PM_PHASE_DARK_WAKE, WAKE_REASON_RTC_ALARM, 4u32),
    ] {
        let mut bad = DarkWakeTransitionWire::new_transition(phase, reason, thermal).encode();
        assert_eq!(sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut bad), Err(Errno::Einval));
    }

    let mut bad_op = DarkWakeTransitionWire::zeroed().encode();
    assert_eq!(sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut bad_op), Err(Errno::Einval));
    assert_eq!(sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut [0u8; 47]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(1, 0, DWAKE_IOC_DRIVER_ACK, &mut [0u8; 31]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(1, 0, 0xDEAD_BEEF, &mut bad_op), Err(Errno::Enotty));

    let mut pid0_reg = DriverSleepAckBarrierWire::new_register(1_000).encode();
    assert_eq!(sub.ioctl(0, 0, DWAKE_IOC_DRIVER_ACK, &mut pid0_reg), Err(Errno::Einval));
    let mut bad_ack_op = DriverSleepAckBarrierWire::zeroed().encode();
    assert_eq!(sub.ioctl(100, 0, DWAKE_IOC_DRIVER_ACK, &mut bad_ack_op), Err(Errno::Einval));

    for missing_id in [0u32, 77u32] {
        let mut ack_missing = DriverSleepAckBarrierWire::new_ack_prep(missing_id, 0).encode();
        assert_eq!(sub.ioctl(100, 0, DWAKE_IOC_DRIVER_ACK, &mut ack_missing), Err(Errno::Enoent));
    }
}

#[test]
fn test_m178_09_max_32_drivers_enomem_cap_and_on_process_exit_unwedges_system_sleep() {
    let sub = IoKitDarkWakeSubsystem::new();
    for i in 0..DWAKE_MAX_DRIVERS {
        let owner_pid = if i < 2 { 6000 } else { 6000 + (i as u32) };
        let mut r = DriverSleepAckBarrierWire::new_register(4_000).encode();
        assert_eq!(sub.ioctl(owner_pid, 501, DWAKE_IOC_DRIVER_ACK, &mut r), Ok(32));
        assert_eq!(DriverSleepAckBarrierWire::decode(&r).unwrap().driver_id, (i as u32) + 1);
    }
    assert_eq!(sub.registered_drivers_count(), DWAKE_MAX_DRIVERS);

    let mut overflow = DriverSleepAckBarrierWire::new_register(4_000).encode();
    assert_eq!(sub.ioctl(7777, 501, DWAKE_IOC_DRIVER_ACK, &mut overflow), Err(Errno::Enomem));

    let mut prep = DarkWakeTransitionWire::new_transition(
        PM_PHASE_SLEEP_PREP,
        WAKE_REASON_NONE,
        THERMAL_LEVEL_NOMINAL,
    )
    .encode();
    sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut prep).unwrap();
    assert_eq!(sub.pending_acks_count(), 32);

    // Survivors (driver_ids 3..=32) ack; crashed PID 6000 leaves 2 drivers wedged.
    for i in 2..DWAKE_MAX_DRIVERS {
        let mut ack = DriverSleepAckBarrierWire::new_ack_prep((i as u32) + 1, 0).encode();
        sub.ioctl(6000 + (i as u32), 501, DWAKE_IOC_DRIVER_ACK, &mut ack).unwrap();
    }
    assert_eq!(sub.pending_acks_count(), 2);

    let mut sleep_req = DarkWakeTransitionWire::new_transition(
        PM_PHASE_SYSTEM_SLEEP,
        WAKE_REASON_NONE,
        THERMAL_LEVEL_NOMINAL,
    )
    .encode();
    assert_eq!(sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut sleep_req), Err(Errno::Ebusy));

    sub.on_process_exit(0);
    assert_eq!(sub.registered_drivers_count(), 32);
    sub.on_process_exit(6000);
    assert_eq!((sub.registered_drivers_count(), sub.pending_acks_count()), (30, 0));

    // SYSTEM_SLEEP immediately succeeds after crashed PID 6000 teardown, and freed slots are reusable.
    assert_eq!(sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut sleep_req), Ok(48));
    assert_eq!(sub.current_phase(), PM_PHASE_SYSTEM_SLEEP);

    let mut new_drv = DriverSleepAckBarrierWire::new_register(2_000).encode();
    assert_eq!(sub.ioctl(8888, 501, DWAKE_IOC_DRIVER_ACK, &mut new_drv), Ok(32));
    assert_eq!(sub.registered_drivers_count(), 31);
}

#[test]
fn test_m178_10_dev_darkwake_user_va_ioctl_read_at_poll_readiness_and_sysctl_summary() {
    let sub = IoKitDarkWakeSubsystem::default();
    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(17810, 0, Arc::clone(&vfs), false);
    let dext_proc = BsdProcess::spawn_new(17811, 501, Arc::clone(&vfs), false);

    let root_va = root_proc.task.vm.lock()
        .map_mach_vm_anonymous_lazy(0x6100_0000, false, true, 4096, 0, VmProt::RW).unwrap();
    let dext_va = dext_proc.task.vm.lock()
        .map_mach_vm_anonymous_lazy(0x6100_0000, false, true, 4096, 0, VmProt::RW).unwrap();

    assert_eq!(sub.ioctl_dev_darkwake(DWAKE_IOC_TRANSITION, 0, &root_proc), Err(Errno::Efault));
    assert_eq!(sub.ioctl_dev_darkwake(0xCAFE_0000, root_va, &root_proc), Err(Errno::Enotty));

    let reg_w = DriverSleepAckBarrierWire::new_register(1_000);
    dext_proc.task.vm.lock().write_user_bytes(dext_va, &reg_w.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_darkwake(DWAKE_IOC_DRIVER_ACK, dext_va, &dext_proc), Ok(0));
    let reg_raw = dext_proc.task.vm.lock().read_user_bytes(dext_va, DRIVER_SLEEP_ACK_WIRE_LEN).unwrap();
    assert_eq!(DriverSleepAckBarrierWire::decode(&reg_raw).unwrap().driver_id, 1);

    let prep_w = DarkWakeTransitionWire::new_transition(
        PM_PHASE_SLEEP_PREP,
        WAKE_REASON_NONE,
        THERMAL_LEVEL_NOMINAL,
    );
    dext_proc.task.vm.lock().write_user_bytes(dext_va + 0x80, &prep_w.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_darkwake(DWAKE_IOC_TRANSITION, dext_va + 0x80, &dext_proc), Err(Errno::Eperm));

    root_proc.task.vm.lock().write_user_bytes(root_va, &prep_w.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_darkwake(DWAKE_IOC_TRANSITION, root_va, &root_proc), Ok(0));

    let exp_w = DriverSleepAckBarrierWire::new_expire_tardy(1_200);
    root_proc.task.vm.lock().write_user_bytes(root_va + 0x80, &exp_w.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_darkwake(DWAKE_IOC_DRIVER_ACK, root_va + 0x80, &root_proc), Ok(0));

    for (phase, reason, thermal) in [
        (PM_PHASE_SYSTEM_SLEEP, WAKE_REASON_NONE, THERMAL_LEVEL_NOMINAL),
        (PM_PHASE_DARK_WAKE, WAKE_REASON_RTC_ALARM, THERMAL_LEVEL_SERIOUS),
        (PM_PHASE_DARK_WAKE, WAKE_REASON_RTC_ALARM, THERMAL_LEVEL_FAIR),
    ] {
        let tw = DarkWakeTransitionWire::new_transition(phase, reason, thermal);
        root_proc.task.vm.lock().write_user_bytes(root_va, &tw.encode()).unwrap();
        assert_eq!(sub.ioctl_dev_darkwake(DWAKE_IOC_TRANSITION, root_va, &root_proc), Ok(0));
    }

    let expected_summary =
        "phase=4 registered_drivers=1 darkwake_entries=1 thermal_aborts=1 tardy_timeouts=1";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);
    assert!(sub.format_status().contains(DEV_DARKWAKE_PATH));
    assert!(sub.format_status().contains(expected_summary));

    let mut rbuf = [0u8; 256];
    let n = sub.read_at(0, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..n], sub.format_status().as_bytes());
    let mut slice_buf = [0u8; 16];
    let n_slice = sub.read_at(5, &mut slice_buf).unwrap();
    assert_eq!(&slice_buf[..n_slice], &sub.format_status().as_bytes()[5..5 + n_slice]);
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n + 8, &mut rbuf), Ok(0));
    assert_eq!(sub.poll_readiness(), (sub.format_status().len(), true));
}

#[test]
fn test_m178_11_multi_cycle_sleep_darkwake_fullwake_lifecycle_and_idempotent_ack() {
    let sub = IoKitDarkWakeSubsystem::new();
    let mut reg = DriverSleepAckBarrierWire::new_register(2_000).encode();
    sub.ioctl(5150, 501, DWAKE_IOC_DRIVER_ACK, &mut reg).unwrap();
    let drv_id = DriverSleepAckBarrierWire::decode(&reg).unwrap().driver_id;

    let mut prev_uuid = [0u8; 16];
    for cycle in 1..=3u32 {
        let mut prep = DarkWakeTransitionWire::new_transition(
            PM_PHASE_SLEEP_PREP,
            WAKE_REASON_NONE,
            THERMAL_LEVEL_NOMINAL,
        )
        .encode();
        sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut prep).unwrap();
        let prep_out = DarkWakeTransitionWire::decode(&prep).unwrap();
        assert_ne!(prep_out.out_sleep_wake_uuid, prev_uuid);
        prev_uuid = prep_out.out_sleep_wake_uuid;

        for _ in 0..2 {
            let mut ack = DriverSleepAckBarrierWire::new_ack_prep(drv_id, 0).encode();
            assert_eq!(sub.ioctl(5150, 501, DWAKE_IOC_DRIVER_ACK, &mut ack), Ok(32));
            assert_eq!(DriverSleepAckBarrierWire::decode(&ack).unwrap().out_remaining_acks, 0);
        }

        for (phase, reason, thermal) in [
            (PM_PHASE_SYSTEM_SLEEP, WAKE_REASON_NONE, THERMAL_LEVEL_NOMINAL),
            (PM_PHASE_DARK_WAKE, WAKE_REASON_RTC_ALARM, THERMAL_LEVEL_NOMINAL),
            (PM_PHASE_FULL_WAKE, WAKE_REASON_HID_LID_OPEN, THERMAL_LEVEL_NOMINAL),
        ] {
            let mut t = DarkWakeTransitionWire::new_transition(phase, reason, thermal).encode();
            sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut t).unwrap();
        }
        assert_eq!(sub.darkwake_entries_count(), cycle);
    }

    let snap = sub.state_snapshot();
    assert_eq!((snap.phase, snap.cycle_seq, snap.registered_drivers), (PM_PHASE_FULL_WAKE, 3, 1));
    assert_eq!((snap.darkwake_entries, snap.thermal_aborts, snap.tardy_timeouts), (3, 0, 0));
    assert_eq!(sub.snapshot_all_drivers().len(), 1);
}

#[test]
fn test_m178_12_global_iokit_darkwake_static_initial_phase_summary_and_reset() {
    GLOBAL_IOKIT_DARKWAKE.reset_for_test();
    assert_eq!(GLOBAL_IOKIT_DARKWAKE.current_phase(), PM_PHASE_FULL_WAKE);
    assert_eq!(
        GLOBAL_IOKIT_DARKWAKE.format_sysctl_summary(),
        "phase=1 registered_drivers=0 darkwake_entries=0 thermal_aborts=0 tardy_timeouts=0"
    );

    let mut reg = DriverSleepAckBarrierWire::new_register(500).encode();
    GLOBAL_IOKIT_DARKWAKE.ioctl(9001, 501, DWAKE_IOC_DRIVER_ACK, &mut reg).unwrap();
    let mut prep = DarkWakeTransitionWire::new_transition(
        PM_PHASE_SLEEP_PREP,
        WAKE_REASON_NONE,
        THERMAL_LEVEL_NOMINAL,
    )
    .encode();
    GLOBAL_IOKIT_DARKWAKE.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut prep).unwrap();
    let mut exp = DriverSleepAckBarrierWire::new_expire_tardy(500).encode();
    GLOBAL_IOKIT_DARKWAKE.ioctl(1, 0, DWAKE_IOC_DRIVER_ACK, &mut exp).unwrap();
    let mut dw = DarkWakeTransitionWire::new_transition(
        PM_PHASE_DARK_WAKE,
        WAKE_REASON_MAGIC_PACKET_WOM,
        THERMAL_LEVEL_NOMINAL,
    )
    .encode();
    GLOBAL_IOKIT_DARKWAKE.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut dw).unwrap();

    assert_eq!(
        GLOBAL_IOKIT_DARKWAKE.format_summary(),
        "phase=4 registered_drivers=1 darkwake_entries=1 thermal_aborts=0 tardy_timeouts=1"
    );

    GLOBAL_IOKIT_DARKWAKE.reset_for_test();
    assert_eq!(
        GLOBAL_IOKIT_DARKWAKE.format_sysctl_summary(),
        "phase=1 registered_drivers=0 darkwake_entries=0 thermal_aborts=0 tardy_timeouts=0"
    );
}
