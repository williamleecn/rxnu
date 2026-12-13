//! Stage M141 (`v27.1.0`, Phase XXIX) — External Host Integration Tests for Darwin Mach `clock`
//! Service (`MIG 203` `host_get_clock_service`, `MIG 1000..1003` `clock_get_time` /
//! `clock_get_attributes` / `clock_alarm`, `MIG 1200` `clock_set_time` Root Gate,
//! `MIG 3125107` `clock_alarm_reply`), `MachClockCtlWire` (24B) `sysctl [1, 222]` Codec,
//! and `on_process_exit` Pending Alarm Reclamation.

#![forbid(unsafe_code)]

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_clock_rpc::*;

const NON_ROOT_EUID: u32 = 501;

#[test]
fn test_m141_01_mach_clock_rpc_constants_and_mig_identifiers() {
    assert_eq!(KERN_MACH_CLOCK_RPC_SUMMARY_OID, 222);
    assert_eq!(CTL_KERN_MACH_CLOCK_RPC_SUMMARY, 222);
    assert_eq!((SYSTEM_CLOCK, CALENDAR_CLOCK, REALTIME_CLOCK), (0, 1, 2));
    assert_eq!((TIME_ABSOLUTE, TIME_RELATIVE), (0, 1));
    assert_eq!(
        (CLOCK_GET_TIME_RES, CLOCK_ALARM_CURRES, CLOCK_ALARM_MINRES, CLOCK_ALARM_MAXRES),
        (1, 3, 4, 5)
    );
    assert_eq!((DEFAULT_CLOCK_RESOLUTION_NS, NSEC_PER_SEC), (1_000, 1_000_000_000));
    assert_eq!(
        (MACH_CLOCK_PORT_BASE, MACH_CLOCK_INITIAL_ALARM_ID, MACH_CLOCK_CTL_WIRE_LEN),
        (0xC100, 1, 24)
    );

    assert_eq!(MIG_HOST_GET_CLOCK_SERVICE, 203);
    assert_eq!(
        (
            MIG_CLOCK_SUBSYSTEM_BASE,
            MIG_CLOCK_GET_TIME,
            MIG_CLOCK_GET_ATTRIBUTES,
            MIG_CLOCK_ALARM,
            MIG_CLOCK_MAP_TIME,
        ),
        (1000, 1000, 1001, 1002, 1003)
    );
    assert_eq!(
        (
            MIG_CLOCK_PRIV_SUBSYSTEM_BASE,
            MIG_CLOCK_SET_TIME,
            MIG_CLOCK_SET_ATTRIBUTES,
            MIG_CLOCK_PRIV_RESERVED,
        ),
        (1200, 1200, 1201, 1202)
    );
    assert_eq!(MIG_CLOCK_ALARM_REPLY, 3_125_107);
    assert_eq!(
        (
            MCLK_OP_GET_CLOCK_SERVICE,
            MCLK_OP_SAMPLE_TIME_AND_ATTR,
            MCLK_OP_SCHEDULE_ALARM,
            MCLK_OP_FIRE_DUE_ALARMS,
        ),
        (1, 2, 3, 4)
    );
}

#[test]
fn test_m141_02_mach_clock_ctl_wire_24b_codec_and_timespec_tuple() {
    assert_eq!(
        (MachClockCtlWire::WIRE_LEN, core::mem::size_of::<MachClockCtlWire>()),
        (24, 24)
    );

    let wire = MachClockCtlWire::new(
        MCLK_OP_SCHEDULE_ALARM,
        REALTIME_CLOCK,
        TIME_RELATIVE,
        0x4455,
        0x0102_0304_0506_0708,
    );
    let raw = wire.encode();
    assert_eq!(raw.len(), 24);
    assert_eq!(MachClockCtlWire::decode(&raw), Some(wire));
    assert_eq!(
        MachClockCtlWire::decode(&MachClockCtlWire::default().encode()),
        Some(MachClockCtlWire::default())
    );
    assert_eq!(MachClockCtlWire::decode(&raw[..23]), None);
    assert_eq!(MachClockCtlWire::decode(&[]), None);

    let ts = MachTimespecTuple::from_nanos(7_654_321_098);
    assert_eq!(ts, MachTimespecTuple::new(7, 654_321_098));
    assert_eq!(ts.to_nanos(), Some(7_654_321_098));
    assert_eq!(MachTimespecTuple::new(1, 0).to_nanos(), Some(1_000_000_000));
    assert_eq!(MachTimespecTuple::new(1, 999_999_999).to_nanos(), Some(1_999_999_999));
    assert_eq!(MachTimespecTuple::new(1, -1).to_nanos(), None);
    assert_eq!(MachTimespecTuple::new(1, 1_000_000_000).to_nanos(), None);
}

#[test]
fn test_m141_03_get_clock_service_port_and_clock_get_attributes() {
    let sub = MachClockRpcSubsystem::new();
    let pid = 14110u32;

    assert_eq!(sub.get_clock_service_port_raw(pid, -1), Err(Errno::Einval));
    assert_eq!(sub.get_clock_service_port_raw(pid, 3), Err(Errno::Einval));
    assert_eq!(sub.clock_service_lookups_count(), 0);

    assert_eq!(sub.get_clock_service_port_raw(pid, SYSTEM_CLOCK), Ok(MACH_CLOCK_PORT_BASE));
    assert_eq!(sub.get_clock_service_port_raw(pid, CALENDAR_CLOCK), Ok(MACH_CLOCK_PORT_BASE + 1));
    assert_eq!(sub.get_clock_service_port_raw(pid, REALTIME_CLOCK), Ok(MACH_CLOCK_PORT_BASE + 2));
    assert_eq!(sub.clock_service_lookups_count(), 3);

    for clock_id in [SYSTEM_CLOCK, CALENDAR_CLOCK, REALTIME_CLOCK] {
        for flavor in [
            CLOCK_GET_TIME_RES,
            CLOCK_ALARM_CURRES,
            CLOCK_ALARM_MINRES,
            CLOCK_ALARM_MAXRES,
        ] {
            assert_eq!(
                sub.clock_get_attributes_raw(clock_id, flavor),
                Ok(DEFAULT_CLOCK_RESOLUTION_NS)
            );
        }
    }
    assert_eq!(sub.clock_get_attributes_raw(99, CLOCK_GET_TIME_RES), Err(Errno::Einval));
    assert_eq!(sub.clock_get_attributes_raw(SYSTEM_CLOCK, 2), Err(Errno::Einval));
}

#[test]
fn test_m141_04_clock_get_time_and_calendar_offset_eperm_root_gate() {
    let sub = MachClockRpcSubsystem::new();

    assert_eq!(
        sub.clock_set_calendar_offset_raw(NON_ROOT_EUID, 1_700_000_000),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.calendar_offset_sec(), 0);

    assert_eq!(sub.clock_set_calendar_offset_raw(0, 1_700_000_000), Ok(()));
    assert_eq!(sub.calendar_offset_sec(), 1_700_000_000);

    assert_eq!(sub.clock_get_time_raw(-1, 12_345_678_901), Err(Errno::Einval));
    assert_eq!(sub.clock_get_time_raw(3, 12_345_678_901), Err(Errno::Einval));
    assert_eq!(sub.time_queries_count(), 0);

    assert_eq!(
        sub.clock_get_time_raw(SYSTEM_CLOCK, 12_345_678_901),
        Ok(MachTimespecTuple::new(12, 345_678_901))
    );
    assert_eq!(
        sub.clock_get_time_raw(REALTIME_CLOCK, 12_345_678_901),
        Ok(MachTimespecTuple::new(12, 345_678_901))
    );
    assert_eq!(
        sub.clock_get_time_raw(CALENDAR_CLOCK, 12_345_678_901),
        Ok(MachTimespecTuple::new(1_700_000_012, 345_678_901))
    );
    assert_eq!(sub.time_queries_count(), 3);
}

#[test]
fn test_m141_05_schedule_clock_alarm_relative_absolute_and_tv_nsec_bounds() {
    let sub = MachClockRpcSubsystem::new();
    let pid = 14120u32;
    let spec = MachTimespecTuple::new(2, 250_000_000);

    for (cid, atype, ts, port) in [
        (-1, TIME_RELATIVE, spec, 0x301u32),
        (3, TIME_RELATIVE, spec, 0x301),
        (SYSTEM_CLOCK, -1, spec, 0x301),
        (SYSTEM_CLOCK, 2, spec, 0x301),
        (SYSTEM_CLOCK, TIME_RELATIVE, spec, 0),
        (SYSTEM_CLOCK, TIME_RELATIVE, MachTimespecTuple::new(1, -1), 0x301),
        (SYSTEM_CLOCK, TIME_ABSOLUTE, MachTimespecTuple::new(1, 1_000_000_000), 0x301),
    ] {
        assert_eq!(
            sub.schedule_clock_alarm_raw(pid, cid, atype, ts, port, 1_000),
            Err(Errno::Einval)
        );
    }
    assert_eq!((sub.pending_alarms_count(), sub.alarms_scheduled_count()), (0, 0));

    let a1 = sub
        .schedule_clock_alarm_raw(pid, SYSTEM_CLOCK, TIME_RELATIVE, spec, 0x501, 5_000_000_000)
        .unwrap();
    let a2 = sub
        .schedule_clock_alarm_raw(
            pid,
            REALTIME_CLOCK,
            TIME_ABSOLUTE,
            MachTimespecTuple::new(10, 999_999_999),
            0x502,
            5_000_000_000,
        )
        .unwrap();
    assert_eq!((a1, a2), (1, 2));
    assert_eq!(
        sub.inspect_alarm(a1),
        Some((pid, SYSTEM_CLOCK, TIME_RELATIVE, 0x501, 7_250_000_000))
    );
    assert_eq!(
        sub.inspect_alarm(a2),
        Some((pid, REALTIME_CLOCK, TIME_ABSOLUTE, 0x502, 10_999_999_999))
    );
    assert_eq!((sub.pending_alarms_count(), sub.alarms_scheduled_count()), (2, 2));
}

#[test]
fn test_m141_06_poll_and_fire_due_alarms_and_reply_delivery_tracking() {
    let sub = MachClockRpcSubsystem::new();
    let pid = 14130u32;

    let a1 = sub
        .schedule_clock_alarm_raw(
            pid,
            SYSTEM_CLOCK,
            TIME_ABSOLUTE,
            MachTimespecTuple::new(0, 2_000_000),
            0x601,
            0,
        )
        .unwrap();
    let a2 = sub
        .schedule_clock_alarm_raw(
            pid,
            CALENDAR_CLOCK,
            TIME_RELATIVE,
            MachTimespecTuple::new(0, 4_000_000),
            0x602,
            1_000_000,
        )
        .unwrap();
    let a3 = sub
        .schedule_clock_alarm_raw(
            pid,
            REALTIME_CLOCK,
            TIME_ABSOLUTE,
            MachTimespecTuple::new(0, 9_000_000),
            0x603,
            0,
        )
        .unwrap();

    assert_eq!(sub.poll_and_fire_due_alarms_raw(1_999_999), 0);
    assert_eq!(sub.last_alarm_reply_delivery(), (0, 0));
    assert_eq!((sub.pending_alarms_count(), sub.alarms_fired_count()), (3, 0));

    assert_eq!(sub.poll_and_fire_due_alarms_raw(5_000_000), 2);
    assert_eq!((sub.inspect_alarm(a1), sub.inspect_alarm(a2)), (None, None));
    assert!(sub.inspect_alarm(a3).is_some());
    assert_eq!(sub.last_alarm_reply_delivery(), (MIG_CLOCK_ALARM_REPLY, 0x602));
    assert_eq!((sub.pending_alarms_count(), sub.alarms_fired_count()), (1, 2));

    assert_eq!(sub.poll_and_fire_due_alarms_raw(9_000_000), 1);
    assert_eq!(sub.inspect_alarm(a3), None);
    assert_eq!(sub.last_alarm_reply_delivery(), (MIG_CLOCK_ALARM_REPLY, 0x603));
    assert_eq!((sub.pending_alarms_count(), sub.alarms_fired_count()), (0, 3));
}

#[test]
fn test_m141_07_apply_sysctl_ctl_wire_end_to_end_dispatch() {
    let sub = MachClockRpcSubsystem::default();
    let pid = 14140u32;

    assert_eq!(sub.apply_sysctl_ctl_wire(pid, &[0u8; 23]), Err(Errno::Einval));
    assert_eq!(
        sub.apply_sysctl_ctl_wire(pid, &MachClockCtlWire::new(99, 0, 0, 0, 0).encode()),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.apply_sysctl_ctl_wire(
            pid,
            &MachClockCtlWire::new(MCLK_OP_GET_CLOCK_SERVICE, 7, 0, 0, 0).encode()
        ),
        Err(Errno::Einval)
    );

    let w_svc = MachClockCtlWire::new(MCLK_OP_GET_CLOCK_SERVICE, SYSTEM_CLOCK, 0, 0, 0);
    assert_eq!(sub.apply_sysctl_ctl_wire(pid, &w_svc.encode()), Ok(()));
    assert_eq!(sub.clock_service_lookups_count(), 1);

    let w_sample =
        MachClockCtlWire::new(MCLK_OP_SAMPLE_TIME_AND_ATTR, CALENDAR_CLOCK, 0, 0, 50_000_000);
    assert_eq!(sub.apply_sysctl_ctl_wire(pid, &w_sample.encode()), Ok(()));
    assert_eq!(sub.time_queries_count(), 1);

    let w_bad =
        MachClockCtlWire::new(MCLK_OP_SCHEDULE_ALARM, REALTIME_CLOCK, TIME_ABSOLUTE, 0, 1_000);
    assert_eq!(sub.apply_sysctl_ctl_wire(pid, &w_bad.encode()), Err(Errno::Einval));

    let w_alarm = MachClockCtlWire::new(
        MCLK_OP_SCHEDULE_ALARM,
        REALTIME_CLOCK,
        TIME_ABSOLUTE,
        0x777,
        3_500_000,
    );
    assert_eq!(sub.apply_sysctl_ctl_wire(pid, &w_alarm.encode()), Ok(()));
    assert_eq!(
        sub.inspect_alarm(1),
        Some((pid, REALTIME_CLOCK, TIME_ABSOLUTE, 0x777, 3_500_000))
    );

    let w_fire = MachClockCtlWire::new(MCLK_OP_FIRE_DUE_ALARMS, 0, 0, 0, 4_000_000);
    assert_eq!(sub.apply_sysctl_ctl_wire(pid, &w_fire.encode()), Ok(()));
    assert_eq!((sub.pending_alarms_count(), sub.alarms_fired_count()), (0, 1));
    assert_eq!(sub.last_alarm_reply_delivery(), (MIG_CLOCK_ALARM_REPLY, 0x777));
}

#[test]
fn test_m141_08_on_process_exit_reclaims_owned_pending_alarms() {
    let sub = MachClockRpcSubsystem::new();
    let (pid_exit, pid_keep) = (14150u32, 14151u32);

    let a_exit_1 = sub
        .schedule_clock_alarm_raw(
            pid_exit,
            SYSTEM_CLOCK,
            TIME_ABSOLUTE,
            MachTimespecTuple::new(10, 0),
            0x801,
            0,
        )
        .unwrap();
    let a_keep = sub
        .schedule_clock_alarm_raw(
            pid_keep,
            CALENDAR_CLOCK,
            TIME_RELATIVE,
            MachTimespecTuple::new(20, 0),
            0x802,
            1_000,
        )
        .unwrap();
    let a_exit_2 = sub
        .schedule_clock_alarm_raw(
            pid_exit,
            REALTIME_CLOCK,
            TIME_ABSOLUTE,
            MachTimespecTuple::new(30, 0),
            0x803,
            0,
        )
        .unwrap();
    assert_eq!(sub.pending_alarms_count(), 3);

    sub.on_process_exit(pid_exit);

    assert_eq!((sub.inspect_alarm(a_exit_1), sub.inspect_alarm(a_exit_2)), (None, None));
    assert_eq!(
        sub.inspect_alarm(a_keep),
        Some((pid_keep, CALENDAR_CLOCK, TIME_RELATIVE, 0x802, 20_000_001_000))
    );
    assert_eq!(sub.pending_alarms_count(), 1);
}

#[test]
fn test_m141_09_format_summary_and_telemetry_summary_exact_output() {
    let sub = MachClockRpcSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "pending_alarms=0 service_lookups=0 time_queries=0 alarms_scheduled=0 alarms_fired=0"
    );

    let pid = 14160u32;
    let _ = sub.get_clock_service_port_raw(pid, SYSTEM_CLOCK).unwrap();
    let _ = sub.get_clock_service_port_raw(pid, REALTIME_CLOCK).unwrap();
    let _ = sub.clock_get_time_raw(CALENDAR_CLOCK, 1_500_000_000).unwrap();

    sub.schedule_clock_alarm_raw(
        pid,
        SYSTEM_CLOCK,
        TIME_ABSOLUTE,
        MachTimespecTuple::new(0, 1_000_000),
        0x901,
        0,
    )
    .unwrap();
    sub.schedule_clock_alarm_raw(
        pid,
        REALTIME_CLOCK,
        TIME_ABSOLUTE,
        MachTimespecTuple::new(5, 0),
        0x902,
        0,
    )
    .unwrap();
    assert_eq!(sub.poll_and_fire_due_alarms_raw(2_000_000), 1);

    let expected =
        "pending_alarms=1 service_lookups=2 time_queries=1 alarms_scheduled=2 alarms_fired=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}
