#![forbid(unsafe_code)]

use rxnu_mach::vm::{
    encode_exc_resource_cpu, encode_exc_resource_memory_hwm, encode_exc_resource_ports,
    encode_exc_resource_wakeups, exc_resource_cpumonitor_decode_interval,
    exc_resource_cpumonitor_decode_observation_interval, exc_resource_cpumonitor_decode_percentage,
    exc_resource_cpumonitor_decode_percentage_observed,
    exc_resource_cpumonitor_decode_wakeups_observed,
    exc_resource_cpumonitor_decode_wakeups_permitted, exc_resource_decode_flavor,
    exc_resource_decode_observation_interval_xnu_macro, exc_resource_decode_resource_type,
    exc_resource_decode_wakeups_permitted_xnu_macro, exc_resource_hwm_decode_limit,
    exc_resource_hwm_is_active, exc_resource_io_decode_interval, exc_resource_io_decode_limit,
    exc_resource_io_decode_observed, exc_resource_io_encode_interval, exc_resource_io_encode_limit,
    exc_resource_io_encode_observed, exc_resource_ports_decode_ports,
    exc_resource_threads_decode_threads, exc_resource_threads_encode_threads,
    validate_restartable_range, TaskRestartableRangeWire, ENERGY_ID_NONE, ENERGY_ID_SOURCE_GPU,
    FLAVOR_CONCLAVE_LIMIT, FLAVOR_CPU_MONITOR, FLAVOR_CPU_MONITOR_FATAL, FLAVOR_DIAG_MEMLIMIT,
    FLAVOR_HIGH_WATERMARK, FLAVOR_IO_LOGICAL_WRITES, FLAVOR_IO_PHYSICAL_WRITES,
    FLAVOR_PORT_SPACE_FULL, FLAVOR_THREADS_HIGH_WATERMARK, FLAVOR_WAKEUPS_MONITOR, GPU_BUSY_VALID,
    GPU_CYCLE_COUNT_VALID, GPU_MISC_VALID, GPU_NCMDS_VALID, GPU_NOUTSTANDING_VALID,
    GPU_SCOPE_CURRENT_THREAD, GPU_SCOPE_MISC, IO_MEDIUM_ROTATING, IO_MEDIUM_SOLID_STATE,
    IO_PRIORITY_LOW, IO_PRIORITY_PREDICTIVE, RESOURCE_TYPE_CPU, RESOURCE_TYPE_IO,
    RESOURCE_TYPE_MEMORY, RESOURCE_TYPE_PORTS, RESOURCE_TYPE_THREADS, RESOURCE_TYPE_WAKEUPS,
    TASK_RESTARTABLE_OFFSET_MAX, TASK_RESTARTABLE_RANGE_WIRE_SIZE, WI_CLASS_APPLICATION,
    WI_CLASS_APP_SUPPORT, WI_CLASS_BEST_EFFORT, WI_CLASS_COUNT, WI_CLASS_DISCRETIONARY,
    WI_CLASS_NONE, WI_CLASS_REALTIME, WI_CLASS_REALTIME_CRITICAL, WI_CLASS_SYSTEM,
    WI_CLASS_SYSTEM_CRITICAL,
};

#[test]
fn resource_types_and_flavors_match_xnu_header() {
    assert_eq!(RESOURCE_TYPE_CPU, 1);
    assert_eq!(RESOURCE_TYPE_WAKEUPS, 2);
    assert_eq!(RESOURCE_TYPE_MEMORY, 3);
    assert_eq!(RESOURCE_TYPE_IO, 4);
    assert_eq!(RESOURCE_TYPE_THREADS, 5);
    assert_eq!(RESOURCE_TYPE_PORTS, 6);

    assert_eq!(FLAVOR_CPU_MONITOR, 1);
    assert_eq!(FLAVOR_CPU_MONITOR_FATAL, 2);
    assert_eq!(FLAVOR_WAKEUPS_MONITOR, 1);
    assert_eq!(FLAVOR_HIGH_WATERMARK, 1);
    assert_eq!(FLAVOR_DIAG_MEMLIMIT, 2);
    assert_eq!(FLAVOR_CONCLAVE_LIMIT, 3);
    assert_eq!(FLAVOR_IO_PHYSICAL_WRITES, 1);
    assert_eq!(FLAVOR_IO_LOGICAL_WRITES, 2);
    assert_eq!(FLAVOR_THREADS_HIGH_WATERMARK, 1);
    assert_eq!(FLAVOR_PORT_SPACE_FULL, 1);
}

#[test]
fn cpu_and_wakeups_bitfield_round_trips() {
    let (code, subcode) = encode_exc_resource_cpu(true, 180, 50, 92);
    assert_eq!(exc_resource_decode_resource_type(code), RESOURCE_TYPE_CPU);
    assert_eq!(exc_resource_decode_flavor(code), FLAVOR_CPU_MONITOR_FATAL);
    assert_eq!(exc_resource_cpumonitor_decode_interval(code), 180);
    assert_eq!(exc_resource_cpumonitor_decode_percentage(code), 50);
    assert_eq!(exc_resource_cpumonitor_decode_percentage_observed(subcode), 92);

    let (wcode, wsub) = encode_exc_resource_wakeups(300, 45_000, 62_100);
    assert_eq!(exc_resource_decode_resource_type(wcode), RESOURCE_TYPE_WAKEUPS);
    assert_eq!(exc_resource_decode_flavor(wcode), FLAVOR_WAKEUPS_MONITOR);
    assert_eq!(exc_resource_cpumonitor_decode_observation_interval(wcode), 300);
    assert_eq!(exc_resource_cpumonitor_decode_wakeups_permitted(wcode), 45_000);
    assert_eq!(exc_resource_cpumonitor_decode_wakeups_observed(wsub), 62_100);
    // Verify verbatim XNU macro mask truncation behavior is preserved separately.
    assert_eq!(exc_resource_decode_wakeups_permitted_xnu_macro(wcode), 45_000 & 0x0FFF);
    assert_eq!(exc_resource_decode_observation_interval_xnu_macro(wcode), 300);
}

#[test]
fn memory_io_threads_ports_round_trips() {
    let (mcode, msub) = encode_exc_resource_memory_hwm(2048, true);
    assert_eq!(exc_resource_decode_resource_type(mcode), RESOURCE_TYPE_MEMORY);
    assert_eq!(exc_resource_decode_flavor(mcode), FLAVOR_HIGH_WATERMARK);
    assert_eq!(exc_resource_hwm_decode_limit(mcode), 2048);
    assert!(exc_resource_hwm_is_active(mcode));
    assert_eq!(msub, 0);

    let iocode = exc_resource_io_encode_limit(exc_resource_io_encode_interval(0, 86_400), 1024);
    let iosub = exc_resource_io_encode_observed(0, 1500);
    assert_eq!(exc_resource_io_decode_interval(iocode), 86_400);
    assert_eq!(exc_resource_io_decode_limit(iocode), 1024);
    assert_eq!(exc_resource_io_decode_observed(iosub), 1500);

    let tcode = exc_resource_threads_encode_threads(0, 4096);
    assert_eq!(exc_resource_threads_decode_threads(tcode), 4096);

    let (pcode, psub) = encode_exc_resource_ports(262_144);
    assert_eq!(exc_resource_decode_resource_type(pcode), RESOURCE_TYPE_PORTS);
    assert_eq!(exc_resource_decode_flavor(pcode), FLAVOR_PORT_SPACE_FULL);
    assert_eq!(exc_resource_ports_decode_ports(pcode), 262_144);
    assert_eq!(psub, 0);
}

#[test]
fn energy_perf_constants_match_xnu_header() {
    assert_eq!(GPU_SCOPE_CURRENT_THREAD, 0x1);
    assert_eq!(GPU_SCOPE_MISC, 0x2);
    assert_eq!(ENERGY_ID_NONE, 0);
    assert_eq!(ENERGY_ID_SOURCE_GPU, 1);

    assert_eq!(IO_MEDIUM_ROTATING, 0x0);
    assert_eq!(IO_MEDIUM_SOLID_STATE, 0x1);
    assert_eq!(IO_PRIORITY_LOW, 1 << 8);
    assert_eq!(IO_PRIORITY_PREDICTIVE, 1 << 16);

    assert_eq!(GPU_NCMDS_VALID, 0x1);
    assert_eq!(GPU_NOUTSTANDING_VALID, 0x2);
    assert_eq!(GPU_BUSY_VALID, 0x4);
    assert_eq!(GPU_CYCLE_COUNT_VALID, 0x8);
    assert_eq!(GPU_MISC_VALID, 0x10);
}

#[test]
fn restartable_range_wire_codec_and_validator() {
    assert_eq!(TASK_RESTARTABLE_OFFSET_MAX, 4096);
    assert_eq!(TASK_RESTARTABLE_RANGE_WIRE_SIZE, 16);

    let valid = TaskRestartableRangeWire {
        location: 0x0000_0001_0000_4000,
        length: 64,
        recovery_offs: 64,
        flags: 0,
    };
    let bytes = valid.to_le_bytes();
    assert_eq!(TaskRestartableRangeWire::from_le_bytes(bytes), valid);
    assert!(validate_restartable_range(&valid));

    let bad_flags = TaskRestartableRangeWire { flags: 1, ..valid };
    let bad_len = TaskRestartableRangeWire { length: 4097, recovery_offs: 4097, ..valid };
    let bad_rec = TaskRestartableRangeWire { recovery_offs: 32, ..valid };
    let overflow = TaskRestartableRangeWire { location: u64::MAX - 8, ..valid };
    assert!(!validate_restartable_range(&bad_flags));
    assert!(!validate_restartable_range(&bad_len));
    assert!(!validate_restartable_range(&bad_rec));
    assert!(!validate_restartable_range(&overflow));
}

#[test]
fn work_interval_classes_match_xnu_header() {
    assert_eq!(WI_CLASS_NONE, 0);
    assert_eq!(WI_CLASS_DISCRETIONARY, 1);
    assert_eq!(WI_CLASS_BEST_EFFORT, 2);
    assert_eq!(WI_CLASS_APPLICATION, 3);
    assert_eq!(WI_CLASS_SYSTEM, 4);
    assert_eq!(WI_CLASS_SYSTEM_CRITICAL, 5);
    assert_eq!(WI_CLASS_REALTIME, 6);
    assert_eq!(WI_CLASS_REALTIME_CRITICAL, 7);
    assert_eq!(WI_CLASS_APP_SUPPORT, 8);
    assert_eq!(WI_CLASS_COUNT, 9);
}
