//! Stage M178 (`v34.3.0`, Phase XXXVI) — External Host Integration Tests for Darwin 24.2 IOKit
//! `IOPMrootDomain` `DarkWake` / `PowerNap` Thermal-Budgeted Power State Machine, `SleepWakeUUID`
//! Driver Ack Barrier & `WakeReason` Attribution Ledger (`/dev/darkwake`, `IoKitDarkWakeSubsystem`,
//! `GLOBAL_IOKIT_DARKWAKE`, `DarkWakeTransitionWire` `48B`, `DriverSleepAckBarrierWire` `32B`, and
//! `sysctl [1, 259]` `kern.iokit_darkwake_summary`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_darkwake::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m178_01_constants_oids_phases_reasons_thermals_and_ioctl_numbers() {
    assert_eq!(DEV_DARKWAKE_PATH, "/dev/darkwake");
    assert_eq!(KERN_IOKIT_DARKWAKE_SUMMARY_OID, 259);
    assert_eq!(CTL_KERN_IOKIT_DARKWAKE_SUMMARY, 259);
    assert_eq!(SYSCTL_IOKIT_DARKWAKE_SUMMARY_NAME, "kern.iokit_darkwake_summary");
    assert_eq!(SYSCTL_KERN_IOKIT_DARKWAKE_SUMMARY_NAME, "kern.iokit_darkwake_summary");
    assert_eq!(
        (PM_PHASE_FULL_WAKE, PM_PHASE_SLEEP_PREP, PM_PHASE_SYSTEM_SLEEP, PM_PHASE_DARK_WAKE),
        (1, 2, 3, 4)
    );
    assert_eq!((is_valid_pm_phase(0), is_valid_pm_phase(1), is_valid_pm_phase(4), is_valid_pm_phase(5)), (false, true, true, false));
    assert_eq!(
        (WAKE_REASON_NONE, WAKE_REASON_RTC_ALARM, WAKE_REASON_MAGIC_PACKET_WOM, WAKE_REASON_HID_LID_OPEN, WAKE_REASON_CXL_VMEM_HOTPLUG),
        (0, 1, 2, 3, 4)
    );
    assert_eq!((is_valid_wake_reason(0), is_valid_wake_reason(4), is_valid_wake_reason(5)), (true, true, false));
    assert_eq!(
        (THERMAL_LEVEL_NOMINAL, THERMAL_LEVEL_FAIR, THERMAL_LEVEL_SERIOUS, THERMAL_LEVEL_CRITICAL),
        (0, 1, 2, 3)
    );
    assert_eq!((is_valid_thermal_level(0), is_valid_thermal_level(3), is_valid_thermal_level(4)), (true, true, false));
    assert_eq!((DWAKE_MAX_DRIVERS, DWAKE_DEFAULT_ACK_TIMEOUT_MS), (32, 5_000));
    assert_eq!((DWAKE_IOC_TRANSITION, DARKWAKE_TRANSITION_WIRE_LEN), (0xC030_4401, 48));
    assert_eq!((DWAKE_IOC_DRIVER_ACK, DRIVER_SLEEP_ACK_WIRE_LEN), (0xC020_4402, 32));
    assert_eq!((DWAKE_OP_TRANSITION, DWAKE_OP_QUERY), (1, 2));
    assert_eq!((DWAKE_ACK_OP_REGISTER, DWAKE_ACK_OP_ACK_PREP, DWAKE_ACK_OP_EXPIRE_TARDY), (1, 2, 3));
}

#[test]
fn test_m178_02_wire_codecs_exact_48b_and_32b_little_endian_offsets() {
    assert_eq!((DarkWakeTransitionWire::SIZE, core::mem::size_of::<DarkWakeTransitionWire>()), (48, 48));
    assert_eq!((DriverSleepAckBarrierWire::SIZE, core::mem::size_of::<DriverSleepAckBarrierWire>()), (32, 32));

    let uuid = [0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x47, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0, 0x0F];
    let mut tw = DarkWakeTransitionWire::new_transition(
        PM_PHASE_DARK_WAKE,
        WAKE_REASON_MAGIC_PACKET_WOM,
        THERMAL_LEVEL_FAIR,
    );
    tw.out_sleep_wake_uuid = uuid;
    tw.out_effective_phase = PM_PHASE_DARK_WAKE;
    tw.out_darkwake_entries = 7;
    tw.out_thermal_aborts = 2;
    tw.out_pending_acks = 3;

    let raw48 = tw.encode();
    assert_eq!(u32::from_le_bytes(raw48[0..4].try_into().unwrap()), DWAKE_OP_TRANSITION);
    assert_eq!(u32::from_le_bytes(raw48[4..8].try_into().unwrap()), PM_PHASE_DARK_WAKE);
    assert_eq!(u32::from_le_bytes(raw48[8..12].try_into().unwrap()), WAKE_REASON_MAGIC_PACKET_WOM);
    assert_eq!(u32::from_le_bytes(raw48[12..16].try_into().unwrap()), THERMAL_LEVEL_FAIR);
    assert_eq!(&raw48[16..32], &uuid);
    assert_eq!(u32::from_le_bytes(raw48[32..36].try_into().unwrap()), PM_PHASE_DARK_WAKE);
    assert_eq!(u32::from_le_bytes(raw48[36..40].try_into().unwrap()), 7);
    assert_eq!(u32::from_le_bytes(raw48[40..44].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(raw48[44..48].try_into().unwrap()), 3);
    assert_eq!(DarkWakeTransitionWire::decode(&raw48), Some(tw));
    assert_eq!(DarkWakeTransitionWire::decode(&raw48[..47]), None);

    let aw = DriverSleepAckBarrierWire {
        op: DWAKE_ACK_OP_ACK_PREP,
        driver_id: 19,
        ack_cookie: 0x0123_4567_89AB_CDEF,
        elapsed_ms: 1_250,
        timeout_ms: 4_500,
        out_remaining_acks: 2,
        out_tardy_timeouts: 5,
    };
    let raw32 = aw.encode();
    assert_eq!(u32::from_le_bytes(raw32[0..4].try_into().unwrap()), DWAKE_ACK_OP_ACK_PREP);
    assert_eq!(u32::from_le_bytes(raw32[4..8].try_into().unwrap()), 19);
    assert_eq!(u64::from_le_bytes(raw32[8..16].try_into().unwrap()), 0x0123_4567_89AB_CDEF);
    assert_eq!(u32::from_le_bytes(raw32[16..20].try_into().unwrap()), 1_250);
    assert_eq!(u32::from_le_bytes(raw32[20..24].try_into().unwrap()), 4_500);
    assert_eq!(u32::from_le_bytes(raw32[24..28].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(raw32[28..32].try_into().unwrap()), 5);
    assert_eq!(DriverSleepAckBarrierWire::decode(&raw32), Some(aw));
    assert_eq!(DriverSleepAckBarrierWire::decode(&raw32[..31]), None);
    assert_eq!(DriverSleepAckBarrierWire::zeroed().op, 0);
}

#[test]
fn test_m178_03_sleep_prep_uuid_rotation_ack_cookie_rotation_and_query_snapshot() {
    let sub = IoKitDarkWakeSubsystem::new();
    assert_eq!(sub.current_phase(), PM_PHASE_FULL_WAKE);
    assert_eq!(sub.current_sleep_wake_uuid(), [0u8; 16]);

    // Register a driver before first SLEEP_PREP (timeout_ms = 0 -> defaults to 5000ms).
    let mut reg_buf = DriverSleepAckBarrierWire::new_register(0).encode();
    assert_eq!(sub.ioctl(1100, 501, DWAKE_IOC_DRIVER_ACK, &mut reg_buf), Ok(32));
    let reg = DriverSleepAckBarrierWire::decode(&reg_buf).unwrap();
    assert_eq!(reg.driver_id, 1);
    assert_ne!(reg.ack_cookie, 0);
    let initial_cookie = reg.ack_cookie;
    let drv0 = sub.driver_snapshot(1).unwrap();
    assert_eq!((drv0.timeout_ms, drv0.pending_ack), (DWAKE_DEFAULT_ACK_TIMEOUT_MS, false));

    // Cycle 1 SLEEP_PREP: rotates deterministic non-zero SleepWakeUUID and marks driver pending.
    let mut prep1 = DarkWakeTransitionWire::new_transition(
        PM_PHASE_SLEEP_PREP,
        WAKE_REASON_NONE,
        THERMAL_LEVEL_NOMINAL,
    )
    .encode();
    assert_eq!(sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut prep1), Ok(48));
    let prep1_out = DarkWakeTransitionWire::decode(&prep1).unwrap();
    assert_eq!(prep1_out.out_effective_phase, PM_PHASE_SLEEP_PREP);
    assert_ne!(prep1_out.out_sleep_wake_uuid, [0u8; 16]);
    assert_eq!(prep1_out.out_pending_acks, 1);
    let drv1 = sub.driver_snapshot(1).unwrap();
    assert!(drv1.pending_ack);
    assert_ne!(drv1.ack_cookie, initial_cookie);

    // Unprivileged DWAKE_OP_QUERY (euid = 501) fills [16..48] while preserving [0..16].
    let mut q = DarkWakeTransitionWire::new_query();
    q.target_phase = 0xAA;
    q.wake_reason = 0xBB;
    q.thermal_level = 0xCC;
    let mut q_buf = q.encode();
    assert_eq!(sub.ioctl(999, 501, DWAKE_IOC_TRANSITION, &mut q_buf), Ok(48));
    let q_out = DarkWakeTransitionWire::decode(&q_buf).unwrap();
    assert_eq!((q_out.op, q_out.target_phase, q_out.wake_reason, q_out.thermal_level), (DWAKE_OP_QUERY, 0xAA, 0xBB, 0xCC));
    assert_eq!(q_out.out_sleep_wake_uuid, prep1_out.out_sleep_wake_uuid);
    assert_eq!((q_out.out_effective_phase, q_out.out_pending_acks), (PM_PHASE_SLEEP_PREP, 1));

    // Cycle 2 SLEEP_PREP rotates to a distinct non-zero SleepWakeUUID and fresh ack_cookie.
    let mut prep2 = DarkWakeTransitionWire::new_transition(
        PM_PHASE_SLEEP_PREP,
        WAKE_REASON_NONE,
        THERMAL_LEVEL_NOMINAL,
    )
    .encode();
    assert_eq!(sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut prep2), Ok(48));
    let prep2_out = DarkWakeTransitionWire::decode(&prep2).unwrap();
    assert_ne!(prep2_out.out_sleep_wake_uuid, [0u8; 16]);
    assert_ne!(prep2_out.out_sleep_wake_uuid, prep1_out.out_sleep_wake_uuid);
    assert_ne!(sub.driver_snapshot(1).unwrap().ack_cookie, drv1.ack_cookie);

    // Determinism check: twin subsystem executing Cycle 1 produces identical Cycle-1 UUID.
    let sub_twin = IoKitDarkWakeSubsystem::new();
    let mut twin_prep1 = DarkWakeTransitionWire::new_transition(
        PM_PHASE_SLEEP_PREP,
        WAKE_REASON_NONE,
        THERMAL_LEVEL_NOMINAL,
    )
    .encode();
    sub_twin.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut twin_prep1).unwrap();
    assert_eq!(
        DarkWakeTransitionWire::decode(&twin_prep1).unwrap().out_sleep_wake_uuid,
        prep1_out.out_sleep_wake_uuid
    );
}

#[test]
fn test_m178_04_driver_ack_barrier_ebusy_until_all_drivers_ack_and_root_override() {
    let sub = IoKitDarkWakeSubsystem::new();
    let mut ids = [0u32; 3];
    for (i, pid) in [2001u32, 2002, 2003].into_iter().enumerate() {
        let mut r = DriverSleepAckBarrierWire::new_register(3_000).encode();
        sub.ioctl(pid, 501, DWAKE_IOC_DRIVER_ACK, &mut r).unwrap();
        ids[i] = DriverSleepAckBarrierWire::decode(&r).unwrap().driver_id;
    }
    assert_eq!(ids, [1, 2, 3]);

    let mut prep = DarkWakeTransitionWire::new_transition(
        PM_PHASE_SLEEP_PREP,
        WAKE_REASON_NONE,
        THERMAL_LEVEL_NOMINAL,
    )
    .encode();
    sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut prep).unwrap();
    assert_eq!(sub.pending_acks_count(), 3);

    let mut sleep_req = DarkWakeTransitionWire::new_transition(
        PM_PHASE_SYSTEM_SLEEP,
        WAKE_REASON_NONE,
        THERMAL_LEVEL_NOMINAL,
    )
    .encode();
    assert_eq!(sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut sleep_req), Err(Errno::Ebusy));
    assert_eq!(sub.current_phase(), PM_PHASE_SLEEP_PREP);

    // Wrong non-root PID (9999, euid=501) trying to ack driver 1 -> Eperm.
    let mut bad_ack = DriverSleepAckBarrierWire::new_ack_prep(ids[0], 0).encode();
    assert_eq!(sub.ioctl(9999, 501, DWAKE_IOC_DRIVER_ACK, &mut bad_ack), Err(Errno::Eperm));
    assert_eq!(sub.pending_acks_count(), 3);

    // Owner PID 2001 acks driver 1 -> remaining = 2; Owner PID 2002 acks driver 2 -> remaining = 1.
    for (pid, id, expected_rem) in [(2001u32, ids[0], 2u32), (2002u32, ids[1], 1u32)] {
        let mut ack = DriverSleepAckBarrierWire::new_ack_prep(id, 0).encode();
        assert_eq!(sub.ioctl(pid, 501, DWAKE_IOC_DRIVER_ACK, &mut ack), Ok(32));
        assert_eq!(DriverSleepAckBarrierWire::decode(&ack).unwrap().out_remaining_acks, expected_rem);
        assert_eq!(sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut sleep_req), Err(Errno::Ebusy));
    }

    // Root (euid = 0) overrides on behalf of driver 3 -> remaining = 0, unblocking SYSTEM_SLEEP!
    let mut ack3 = DriverSleepAckBarrierWire::new_ack_prep(ids[2], 0).encode();
    assert_eq!(sub.ioctl(1, 0, DWAKE_IOC_DRIVER_ACK, &mut ack3), Ok(32));
    assert_eq!(DriverSleepAckBarrierWire::decode(&ack3).unwrap().out_remaining_acks, 0);

    assert_eq!(sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut sleep_req), Ok(48));
    let sleep_out = DarkWakeTransitionWire::decode(&sleep_req).unwrap();
    assert_eq!((sleep_out.out_effective_phase, sleep_out.out_pending_acks), (PM_PHASE_SYSTEM_SLEEP, 0));
}

#[test]
fn test_m178_05_expire_tardy_heterogeneous_timeouts_and_default_5000ms_unblocks_sleep() {
    let sub = IoKitDarkWakeSubsystem::new();
    let mut r1 = DriverSleepAckBarrierWire::new_register(1_500).encode();
    sub.ioctl(3001, 501, DWAKE_IOC_DRIVER_ACK, &mut r1).unwrap();
    let mut r2 = DriverSleepAckBarrierWire::new_register(0).encode();
    sub.ioctl(3002, 501, DWAKE_IOC_DRIVER_ACK, &mut r2).unwrap();

    let mut prep = DarkWakeTransitionWire::new_transition(
        PM_PHASE_SLEEP_PREP,
        WAKE_REASON_NONE,
        THERMAL_LEVEL_NOMINAL,
    )
    .encode();
    sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut prep).unwrap();

    let mut unpriv_exp = DriverSleepAckBarrierWire::new_expire_tardy(10_000).encode();
    assert_eq!(sub.ioctl(3001, 501, DWAKE_IOC_DRIVER_ACK, &mut unpriv_exp), Err(Errno::Eperm));

    let mut sleep_req = DarkWakeTransitionWire::new_transition(
        PM_PHASE_SYSTEM_SLEEP,
        WAKE_REASON_NONE,
        THERMAL_LEVEL_NOMINAL,
    )
    .encode();

    for (elapsed, exp_rem, exp_tardy, should_sleep) in [
        (1_499u32, 2u32, 0u32, false),
        (1_500u32, 1u32, 1u32, false),
        (5_000u32, 0u32, 2u32, true),
    ] {
        let mut exp = DriverSleepAckBarrierWire::new_expire_tardy(elapsed).encode();
        assert_eq!(sub.ioctl(1, 0, DWAKE_IOC_DRIVER_ACK, &mut exp), Ok(32));
        let out = DriverSleepAckBarrierWire::decode(&exp).unwrap();
        assert_eq!((out.out_remaining_acks, out.out_tardy_timeouts), (exp_rem, exp_tardy));
        if should_sleep {
            assert_eq!(sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut sleep_req), Ok(48));
        } else {
            assert_eq!(sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut sleep_req), Err(Errno::Ebusy));
        }
    }
    assert_eq!((sub.current_phase(), sub.tardy_timeouts_count()), (PM_PHASE_SYSTEM_SLEEP, 2));
}

#[test]
fn test_m178_06_darkwake_powernap_nominal_fair_entry_vs_serious_critical_thermal_abort() {
    let sub = IoKitDarkWakeSubsystem::new();
    for phase in [PM_PHASE_SLEEP_PREP, PM_PHASE_SYSTEM_SLEEP] {
        let mut t = DarkWakeTransitionWire::new_transition(phase, WAKE_REASON_NONE, THERMAL_LEVEL_NOMINAL).encode();
        sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut t).unwrap();
    }

    for (reason, thermal, exp_phase, exp_entries, exp_aborts) in [
        (WAKE_REASON_RTC_ALARM, THERMAL_LEVEL_NOMINAL, PM_PHASE_DARK_WAKE, 1u32, 0u32),
        (WAKE_REASON_MAGIC_PACKET_WOM, THERMAL_LEVEL_FAIR, PM_PHASE_DARK_WAKE, 2u32, 0u32),
        (WAKE_REASON_RTC_ALARM, THERMAL_LEVEL_SERIOUS, PM_PHASE_SYSTEM_SLEEP, 2u32, 1u32),
        (WAKE_REASON_CXL_VMEM_HOTPLUG, THERMAL_LEVEL_CRITICAL, PM_PHASE_SYSTEM_SLEEP, 2u32, 2u32),
    ] {
        let mut dw = DarkWakeTransitionWire::new_transition(PM_PHASE_DARK_WAKE, reason, thermal).encode();
        assert_eq!(sub.ioctl(1, 0, DWAKE_IOC_TRANSITION, &mut dw), Ok(48));
        let out = DarkWakeTransitionWire::decode(&dw).unwrap();
        assert_eq!(
            (out.out_effective_phase, out.out_darkwake_entries, out.out_thermal_aborts),
            (exp_phase, exp_entries, exp_aborts)
        );
        assert_eq!(sub.current_phase(), exp_phase);
    }
}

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
