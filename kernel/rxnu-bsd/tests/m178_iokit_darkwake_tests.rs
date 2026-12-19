#![forbid(unsafe_code)]

//! Stage M178 (`v34.3.0`, Phase XXXVI) — External Host Integration Tests for `IoKitDarkWakeSubsystem`
//! Wire Codecs, `SleepWakeUUID` Rotation, Driver Ack Barrier, Tardy Timeouts, and Thermal-Budgeted
//! `DarkWake` Entry (Part 1: `01..06`).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_darkwake::*;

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
