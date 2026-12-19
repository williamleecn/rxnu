#![forbid(unsafe_code)]

//! Stage M113 (`v21.3.0`) — External Host Integration Tests for Darwin `#322 iopolicysys`,
//! `#323 process_policy`, and `#186 thread_selfcounts` (Part 1: `01..06`).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iopolicysys::{
    is_throttled_iopol_policy, is_valid_iopol_iotype, is_valid_iopol_policy,
    is_valid_iopol_scope, IoPolParamWire, IoPolicySysSubsystem, ThscCpiWire, IOPOL_CMD_GET,
    IOPOL_CMD_SET, IOPOL_DEFAULT, IOPOL_IMPORTANT, IOPOL_PARAM_MIN_DECODE_LEN,
    IOPOL_PARAM_WIRE_LEN, IOPOL_PASSIVE, IOPOL_SCOPE_DARWIN_BG, IOPOL_SCOPE_PROCESS,
    IOPOL_SCOPE_THREAD, IOPOL_STANDARD, IOPOL_THROTTLE, IOPOL_TYPE_DISK,
    IOPOL_TYPE_VFS_ATIME_UPDATES, IOPOL_TYPE_VFS_STATFS_NO_DATA_VOLUME, IOPOL_UTILITY,
    KERN_IOPOLICYSYS_SUMMARY_OID, PROC_POLICY_ACTION_DISABLE, PROC_POLICY_ACTION_ENABLE,
    PROC_POLICY_ACTION_GET, PROC_POLICY_ACTION_SET, PROC_POLICY_BACKGROUND, PROC_POLICY_BOOST,
    PROC_POLICY_SCOPE_PROCESS, PROC_POLICY_SCOPE_THREAD, PROC_TRACE_RING_CAPACITY,
    SYS_IOPOLICYSYS, SYS_PROCESS_POLICY, SYS_PROC_TRACE_LOG, SYS_TELEMETRY,
    SYS_THREAD_SELFCOUNTS, THSC_CPI, THSC_CPI_WIRE_LEN, THSC_ENERGY, THSC_ENERGY_WIRE_LEN,
    THSC_THC_CPI_PER_PERF_LEVEL, THSC_THC_CPI_PER_PERF_LEVEL_WIRE_LEN,
};

const NON_ROOT_EUID: u32 = 501;

#[test]
fn test_m113_01_iopolicysys_constants_and_predicates() {
    assert_eq!(
        (SYS_THREAD_SELFCOUNTS, SYS_IOPOLICYSYS, SYS_PROCESS_POLICY, SYS_TELEMETRY, SYS_PROC_TRACE_LOG),
        (186, 322, 323, 451, 477)
    );
    assert_eq!(KERN_IOPOLICYSYS_SUMMARY_OID, 194);
    assert_eq!((IOPOL_CMD_GET, IOPOL_CMD_SET), (1, 2));
    assert_eq!((IOPOL_SCOPE_PROCESS, IOPOL_SCOPE_THREAD, IOPOL_SCOPE_DARWIN_BG), (0, 1, 2));
    assert_eq!(
        (IOPOL_DEFAULT, IOPOL_IMPORTANT, IOPOL_PASSIVE, IOPOL_THROTTLE, IOPOL_UTILITY, IOPOL_STANDARD),
        (0, 1, 2, 3, 4, 5)
    );
    assert_eq!((THSC_CPI, PROC_TRACE_RING_CAPACITY), (1, 32));

    assert!(is_valid_iopol_scope(IOPOL_SCOPE_DARWIN_BG) && !is_valid_iopol_scope(3));
    assert!(is_valid_iopol_iotype(IOPOL_TYPE_DISK) && !is_valid_iopol_iotype(1));
    assert!(is_valid_iopol_policy(IOPOL_STANDARD) && !is_valid_iopol_policy(6));
    assert!(is_throttled_iopol_policy(IOPOL_THROTTLE) && is_throttled_iopol_policy(IOPOL_PASSIVE));
    assert!(!is_throttled_iopol_policy(IOPOL_STANDARD));
}

#[test]
fn test_m113_02_iopol_param_wire_16b_and_thsc_cpi_wire_16b_roundtrips() {
    assert_eq!((IoPolParamWire::SIZE, IOPOL_PARAM_WIRE_LEN, IOPOL_PARAM_MIN_DECODE_LEN), (16, 16, 12));

    let param = IoPolParamWire::new(IOPOL_SCOPE_DARWIN_BG, IOPOL_TYPE_DISK, IOPOL_THROTTLE);
    let encoded = param.encode();
    assert_eq!(encoded.len(), 16);
    assert_eq!(&encoded[12..16], &[0, 0, 0, 0]);
    assert_eq!(IoPolParamWire::decode(&encoded), Some(param));
    assert_eq!(IoPolParamWire::decode(&encoded[..12]), Some(param));
    assert_eq!(IoPolParamWire::decode(&encoded[..11]), None);
    assert_eq!(IoPolParamWire::decode(&[]), None);

    assert_eq!((ThscCpiWire::SIZE, THSC_CPI_WIRE_LEN), (16, 16));
    let cpi = ThscCpiWire::new(1_234_567, 2_345_678);
    let cpi_bytes = cpi.encode();
    assert_eq!(cpi_bytes.len(), 16);
    assert_eq!(ThscCpiWire::decode(&cpi_bytes), Some(cpi));
    assert_eq!(ThscCpiWire::decode(&cpi_bytes[..15]), None);
}

#[test]
fn test_m113_03_iopolicysys_raw_defaults_throttled_scopes_and_validation() {
    let sub = IoPolicySysSubsystem::new();
    let (pid, tid) = (11301u32, 0x10_0001u64);

    let bg_q = IoPolParamWire::new(IOPOL_SCOPE_DARWIN_BG, IOPOL_TYPE_DISK, 0);
    let proc_q = IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, 0);
    assert_eq!(sub.iopolicysys_raw(pid, tid, IOPOL_CMD_GET, bg_q), Ok(IOPOL_THROTTLE));
    assert_eq!(sub.iopolicysys_raw(pid, tid, IOPOL_CMD_GET, proc_q), Ok(IOPOL_DEFAULT));
    assert_eq!(sub.throttled_scopes_count(), 0);

    // Setting `IOPOL_THROTTLE` increments `throttled_scopes_count()`; `IOPOL_STANDARD` decrements it.
    let set_thr = IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, IOPOL_THROTTLE);
    assert_eq!(sub.iopolicysys_raw(pid, tid, IOPOL_CMD_SET, set_thr), Ok(IOPOL_THROTTLE));
    assert_eq!(sub.throttled_scopes_count(), 1);
    assert_eq!(sub.iopolicysys_raw(pid, tid, IOPOL_CMD_GET, proc_q), Ok(IOPOL_THROTTLE));

    let set_std = IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, IOPOL_STANDARD);
    assert_eq!(sub.iopolicysys_raw(pid, tid, IOPOL_CMD_SET, set_std), Ok(IOPOL_STANDARD));
    assert_eq!(sub.throttled_scopes_count(), 0);
    assert_eq!(sub.iopolicysys_raw(pid, tid, IOPOL_CMD_GET, proc_q), Ok(IOPOL_STANDARD));

    for (cmd, bad_param) in [
        (0, IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, IOPOL_DEFAULT)),
        (IOPOL_CMD_GET, IoPolParamWire::new(-1, IOPOL_TYPE_DISK, 0)),
        (IOPOL_CMD_GET, IoPolParamWire::new(3, IOPOL_TYPE_DISK, 0)),
        (IOPOL_CMD_GET, IoPolParamWire::new(IOPOL_SCOPE_PROCESS, 1, 0)),
        (IOPOL_CMD_GET, IoPolParamWire::new(IOPOL_SCOPE_PROCESS, 11, 0)),
        (IOPOL_CMD_SET, IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, -1)),
        (IOPOL_CMD_SET, IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, 6)),
        (99, IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, IOPOL_DEFAULT)),
    ] {
        assert_eq!(sub.iopolicysys_raw(pid, tid, cmd, bad_param), Err(Errno::Einval));
    }
}

#[test]
fn test_m113_04_iopolicysys_raw_per_thread_isolation_and_vfs_iotypes() {
    let sub = IoPolicySysSubsystem::new();
    let (pid, tid_a, tid_b) = (11302u32, 0x2001u64, 0x2002u64);

    let thr_set = IoPolParamWire::new(IOPOL_SCOPE_THREAD, IOPOL_TYPE_DISK, IOPOL_THROTTLE);
    let thr_get = IoPolParamWire::new(IOPOL_SCOPE_THREAD, IOPOL_TYPE_DISK, 0);
    assert_eq!(sub.iopolicysys_raw(pid, tid_a, IOPOL_CMD_SET, thr_set), Ok(IOPOL_THROTTLE));
    assert_eq!(sub.iopolicysys_raw(pid, tid_b, IOPOL_CMD_GET, thr_get), Ok(IOPOL_DEFAULT));
    assert_eq!(sub.throttled_scopes_count(), 1);

    for iotype in [IOPOL_TYPE_VFS_ATIME_UPDATES, IOPOL_TYPE_VFS_STATFS_NO_DATA_VOLUME] {
        let p = IoPolParamWire::new(IOPOL_SCOPE_PROCESS, iotype, IOPOL_IMPORTANT);
        assert_eq!(sub.iopolicysys_raw(pid, tid_a, IOPOL_CMD_SET, p), Ok(IOPOL_IMPORTANT));
    }
    assert_eq!(sub.throttled_scopes_count(), 1);
}

#[test]
fn test_m113_05_process_policy_raw_cross_pid_privilege_and_lifecycle() {
    let sub = IoPolicySysSubsystem::new();
    let (caller_pid, other_pid) = (11310u32, 11311u32);
    let (sc_p, sc_t) = (PROC_POLICY_SCOPE_PROCESS, PROC_POLICY_SCOPE_THREAD);
    let (bg, boost) = (PROC_POLICY_BACKGROUND, PROC_POLICY_BOOST);

    assert_eq!(
        sub.process_policy_raw(NON_ROOT_EUID, caller_pid, sc_p, PROC_POLICY_ACTION_ENABLE, bg, 0, other_pid),
        Err(Errno::Eperm)
    );

    assert_eq!(sub.process_policy_raw(NON_ROOT_EUID, caller_pid, sc_p, PROC_POLICY_ACTION_ENABLE, bg, 0, 0), Ok(1));
    assert_eq!(sub.process_policy_raw(NON_ROOT_EUID, caller_pid, sc_p, PROC_POLICY_ACTION_GET, bg, 0, caller_pid), Ok(1));
    assert_eq!(sub.process_policy_raw(NON_ROOT_EUID, caller_pid, sc_t, PROC_POLICY_ACTION_SET, boost, 14, caller_pid), Ok(14));
    assert_eq!(sub.process_policy_raw(NON_ROOT_EUID, caller_pid, sc_t, PROC_POLICY_ACTION_GET, boost, 0, caller_pid), Ok(14));
    assert_eq!(sub.process_policy_raw(NON_ROOT_EUID, caller_pid, sc_p, PROC_POLICY_ACTION_DISABLE, bg, 0, caller_pid), Ok(0));
    assert_eq!(sub.process_policy_raw(NON_ROOT_EUID, caller_pid, sc_p, PROC_POLICY_ACTION_GET, bg, 0, caller_pid), Ok(0));

    assert_eq!(sub.process_policy_raw(0, caller_pid, sc_p, PROC_POLICY_ACTION_ENABLE, bg, 0, other_pid), Ok(1));
    assert_eq!(sub.process_policy_raw(0, caller_pid, 0, PROC_POLICY_ACTION_GET, bg, 0, 0), Err(Errno::Einval));
    assert_eq!(sub.process_policy_raw(0, caller_pid, sc_p, 9, bg, 0, 0), Err(Errno::Einval));
    assert_eq!(sub.process_policy_raw(0, caller_pid, sc_p, PROC_POLICY_ACTION_GET, 99, 0, 0), Err(Errno::Einval));
}

#[test]
fn test_m113_06_sample_thread_selfcounts_raw_thsc_cpi_and_invalid_flavor() {
    let sub = IoPolicySysSubsystem::new();

    let cpi_raw = sub.sample_thread_selfcounts_raw(THSC_CPI, 500_000, 12).unwrap();
    assert_eq!(cpi_raw.len(), THSC_CPI_WIRE_LEN);
    let cpi = ThscCpiWire::decode(&cpi_raw).expect("valid 16B ThscCpiWire");
    assert!(cpi.instructions > 0 && cpi.cycles >= cpi.instructions);

    assert_eq!(
        sub.sample_thread_selfcounts_raw(THSC_THC_CPI_PER_PERF_LEVEL, 500_000, 12).unwrap().len(),
        THSC_THC_CPI_PER_PERF_LEVEL_WIRE_LEN
    );
    assert_eq!(
        sub.sample_thread_selfcounts_raw(THSC_ENERGY, 500_000, 12).unwrap().len(),
        THSC_ENERGY_WIRE_LEN
    );

    for bad_flavor in [0, 4, -1, 99] {
        assert_eq!(sub.sample_thread_selfcounts_raw(bad_flavor, 100, 1), Err(Errno::Einval));
    }
    assert_eq!(sub.selfcounts_calls_count(), 3);
}
