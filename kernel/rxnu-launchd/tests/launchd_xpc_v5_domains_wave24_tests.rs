#![forbid(unsafe_code)]

//! Wave 24 Track 4 (Phase 143) Integration Tests for `rxnu-launchd`:
//! - Darwin 25 XPC wire v5 `XPC_TYPE_*`, `XPC_DOMAIN_*`, `BOOTSTRAP_*`, and `XPC_ROUTINE_*` constants
//! - Extended 4-byte-aligned XPC v5 serialization/deserialization (`Data`, `Uuid`, `Date`, `Array`, nested `Dictionary`)
//! - `validate_xpc_v5_frame()` and malformed/truncated/deeply-nested wire rejection
//! - Read-only introspection helpers on `RxLaunchdSupervisor` (`service_count`, `has_registered_service`,
//!   `job_state_for_label`) with `0` `IrqSpinLock` and `0` `rw_write`

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_launchd::*;
use rxnu_mach::BootstrapSpace;

static STATS_GUARD: Mutex<()> = Mutex::new(());

fn diff_stats(before: LockStatSnapshot, after: LockStatSnapshot) -> LockStatSnapshot {
    LockStatSnapshot {
        spin_fast: after.spin_fast.saturating_sub(before.spin_fast),
        spin_contended: after.spin_contended.saturating_sub(before.spin_contended),
        spin_wait_loops: after.spin_wait_loops.saturating_sub(before.spin_wait_loops),
        spin_try_fails: after.spin_try_fails.saturating_sub(before.spin_try_fails),
        rw_read_fast: after.rw_read_fast.saturating_sub(before.rw_read_fast),
        rw_read_contended: after.rw_read_contended.saturating_sub(before.rw_read_contended),
        rw_write_fast: after.rw_write_fast.saturating_sub(before.rw_write_fast),
        rw_write_contended: after.rw_write_contended.saturating_sub(before.rw_write_contended),
        seqlock_reads: after.seqlock_reads.saturating_sub(before.seqlock_reads),
        seqlock_writes: after.seqlock_writes.saturating_sub(before.seqlock_writes),
        seqlock_retries: after.seqlock_retries.saturating_sub(before.seqlock_retries),
        sleep_mutex_contentions: after
            .sleep_mutex_contentions
            .saturating_sub(before.sleep_mutex_contentions),
        active_lock_cpus: after.active_lock_cpus,
        selftest_passed: after.selftest_passed,
    }
}

fn daemon_plist(label: &str, svc: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>/sbin/daemon</string>
    </array>
    <key>MachServices</key>
    <dict>
        <key>{svc}</key>
        <true/>
    </dict>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>"#
    )
}

#[test]
fn test_wave24_xpc_type_constants_and_names() {
    let expected: &[(u32, &str)] = &[
        (XPC_TYPE_NULL, "null"),
        (XPC_TYPE_BOOL, "bool"),
        (XPC_TYPE_INT64, "int64"),
        (XPC_TYPE_UINT64, "uint64"),
        (XPC_TYPE_DOUBLE, "double"),
        (XPC_TYPE_POINTER, "pointer"),
        (XPC_TYPE_DATE, "date"),
        (XPC_TYPE_DATA, "data"),
        (XPC_TYPE_STRING, "string"),
        (XPC_TYPE_UUID, "uuid"),
        (XPC_TYPE_FD, "fd"),
        (XPC_TYPE_SHMEM, "shmem"),
        (XPC_TYPE_MACH_SEND, "mach_send"),
        (XPC_TYPE_ARRAY, "array"),
        (XPC_TYPE_DICTIONARY, "dictionary"),
        (XPC_TYPE_ERROR, "error"),
        (XPC_TYPE_CONNECTION, "connection"),
        (XPC_TYPE_ENDPOINT, "endpoint"),
        (XPC_TYPE_SERIALIZER, "serializer"),
        (XPC_TYPE_PIPE, "pipe"),
        (XPC_TYPE_MACH_RECV, "mach_recv"),
        (XPC_TYPE_BUNDLE, "bundle"),
        (XPC_TYPE_SERVICE, "service"),
        (XPC_TYPE_SERVICE_INSTANCE, "service_instance"),
        (XPC_TYPE_ACTIVITY, "activity"),
        (XPC_TYPE_FILE_TRANSFER, "file_transfer"),
    ];
    for (idx, &(tag, name)) in expected.iter().enumerate() {
        assert_eq!(tag, ((idx as u32) + 1) * 0x1000);
        assert_eq!(xpc_type_name(tag), Some(name));
    }
    assert_eq!(xpc_type_name(0), None);
    assert_eq!(xpc_type_name(0x0001_B000), None);
}

#[test]
fn test_wave24_domain_bootstrap_and_routine_constants() {
    assert_eq!(XPC_DOMAIN_SYSTEM, 1);
    assert_eq!(XPC_DOMAIN_USER, 2);
    assert_eq!(XPC_DOMAIN_USER_LOGIN, 3);
    assert_eq!(XPC_DOMAIN_SESSION, 4);
    assert_eq!(XPC_DOMAIN_PID, 5);
    assert_eq!(XPC_DOMAIN_MANAGER, 6);
    assert_eq!(XPC_DOMAIN_PORT, 7);
    assert_eq!(XPC_DOMAIN_EXTENSION, 8);

    assert_eq!(BOOTSTRAP_SUCCESS, 0);
    assert_eq!(BOOTSTRAP_NOT_PRIVILEGED, 1100);
    assert_eq!(BOOTSTRAP_NAME_IN_USE, 1101);
    assert_eq!(BOOTSTRAP_UNKNOWN_SERVICE, 1102);
    assert_eq!(BOOTSTRAP_SERVICE_ACTIVE, 1103);
    assert_eq!(BOOTSTRAP_BAD_COUNT, 1104);
    assert_eq!(BOOTSTRAP_NO_MEMORY, 1105);
    assert_eq!(BOOTSTRAP_NO_CHILDREN, 1106);
    assert_eq!(BOOTSTRAP_MAX_LOOKUP_COUNT, 20);
    assert_eq!(BOOTSTRAP_MAX_NAME_LEN, 128);

    assert_eq!(XPC_ROUTINE_BOOTSTRAP_CREATE_SERVER, 201);
    assert_eq!(XPC_ROUTINE_BOOTSTRAP_REGISTER, 206);
    assert_eq!(XPC_ROUTINE_BOOTSTRAP_LOOK_UP, 207);
    assert_eq!(XPC_ROUTINE_BOOTSTRAP_CHECK_IN, 209);
    assert_eq!(XPC_ROUTINE_LOAD, 800);
    assert_eq!(XPC_ROUTINE_UNLOAD, 801);
    assert_eq!(XPC_ROUTINE_ENABLE, 808);
    assert_eq!(XPC_ROUTINE_DISABLE, 809);
    assert_eq!(XPC_ROUTINE_KICKSTART, 813);
    assert_eq!(XPC_ROUTINE_LIST, 815);
    assert_eq!(XPC_ROUTINE_PRINT, 828);
    assert_eq!(XPC_ROUTINE_BOOTOUT, 829);
    assert_eq!(XPC_ROUTINE_BOOTSTRAP, 830);

    assert_eq!(BOOTSTRAP_SUBSYSTEM_ROUTINE_REGISTER, XPC_ROUTINE_BOOTSTRAP_REGISTER);
    assert_eq!(BOOTSTRAP_SUBSYSTEM_ROUTINE_LOOK_UP, XPC_ROUTINE_BOOTSTRAP_LOOK_UP);
    assert_eq!(BOOTSTRAP_SUBSYSTEM_ROUTINE_CHECK_IN, XPC_ROUTINE_BOOTSTRAP_CHECK_IN);
    assert_eq!(BOOTSTRAP_SUBSYSTEM_ROUTINE_LIST_JOBS, XPC_ROUTINE_LIST);
}

#[test]
fn test_wave24_xpc_v5_scalar_extended_types_roundtrip() {
    let uuid: [u8; 16] = [
        0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4,
        0xa7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00, 0x00,
    ];
    let mut dict = XpcDict::new();
    dict.insert(String::from("null"), XpcValue::Null);
    dict.insert(String::from("bool_t"), XpcValue::Bool(true));
    dict.insert(String::from("bool_f"), XpcValue::Bool(false));
    dict.insert(String::from("i64"), XpcValue::Int64(-42_000_000_001));
    dict.insert(String::from("u64"), XpcValue::Uint64(0xDEAD_BEEF_CAFE_BABE));
    dict.insert(String::from("date"), XpcValue::Date(1_798_848_000_000_000_000));
    dict.insert(String::from("data0"), XpcValue::Data(Vec::new()));
    dict.insert(String::from("data1"), XpcValue::Data(vec![0xAA]));
    dict.insert(String::from("data2"), XpcValue::Data(vec![0xAA, 0xBB]));
    dict.insert(String::from("data3"), XpcValue::Data(vec![0xAA, 0xBB, 0xCC]));
    dict.insert(String::from("data4"), XpcValue::Data(vec![1, 2, 3, 4]));
    dict.insert(String::from("data5"), XpcValue::Data(vec![1, 2, 3, 4, 5]));
    dict.insert(String::from("str"), XpcValue::String(String::from("org.rxnu.launchd")));
    dict.insert(String::from("uuid"), XpcValue::Uuid(uuid));

    let wire = encode_xpc_dictionary(&dict);
    assert_eq!(wire.len() & 3, 0, "XPC v5 wire frame must be 4-byte aligned");
    assert_eq!(validate_xpc_v5_frame(&wire), Some(wire.len()));
    let decoded = decode_xpc_dictionary(&wire).expect("decode extended scalar dict");
    assert_eq!(decoded, dict);
}

#[test]
fn test_wave24_xpc_v5_nested_array_and_dictionary_roundtrip() {
    let mut inner = XpcDict::new();
    inner.insert(String::from("domain"), XpcValue::Uint64(XPC_DOMAIN_SYSTEM as u64));
    inner.insert(String::from("label"), XpcValue::String(String::from("org.rxnu.sshd")));
    inner.insert(String::from("payload"), XpcValue::Data(vec![0xDE, 0xAD, 0xBE]));

    let mut elem_dict = XpcDict::new();
    elem_dict.insert(String::from("id"), XpcValue::Int64(7));
    elem_dict.insert(String::from("empty_arr"), XpcValue::Array(Vec::new()));
    elem_dict.insert(String::from("empty_dict"), XpcValue::Dictionary(XpcDict::new()));

    let mut root = XpcDict::new();
    root.insert(String::from("meta"), XpcValue::Dictionary(inner));
    root.insert(
        String::from("items"),
        XpcValue::Array(vec![
            XpcValue::Null,
            XpcValue::Bool(true),
            XpcValue::Date(-1234),
            XpcValue::Uuid([0x42; 16]),
            XpcValue::String(String::from("nested")),
            XpcValue::Dictionary(elem_dict),
            XpcValue::Array(vec![XpcValue::Uint64(1), XpcValue::Uint64(2)]),
        ]),
    );

    let wire = encode_xpc_dictionary(&root);
    assert_eq!(wire.len() & 3, 0);
    let decoded = decode_xpc_dictionary(&wire).expect("decode nested dict/array");
    assert_eq!(decoded, root);
}

#[test]
fn test_wave24_xpc_v5_frame_validation_and_malformed_rejection() {
    let mut dict = XpcDict::new();
    dict.insert(String::from("k"), XpcValue::Uint64(99));
    let mut valid = encode_xpc_dictionary(&dict);
    let expected_len = valid.len();
    assert_eq!(validate_xpc_v5_frame(&valid), Some(expected_len));

    // Trailing padding bytes beyond body_len are still bounded to frame length.
    valid.extend_from_slice(&[0xFF, 0xEE, 0xDD, 0xCC]);
    assert_eq!(validate_xpc_v5_frame(&valid), Some(expected_len));
    assert!(decode_xpc_dictionary(&valid).is_some());

    // Too short
    assert_eq!(validate_xpc_v5_frame(&valid[..19]), None);
    assert!(decode_xpc_dictionary(&valid[..19]).is_none());

    // Wrong magic
    let mut bad_magic = valid[..expected_len].to_vec();
    bad_magic[0] ^= 0xFF;
    assert_eq!(validate_xpc_v5_frame(&bad_magic), None);

    // Wrong version
    let mut bad_ver = valid[..expected_len].to_vec();
    bad_ver[4..8].copy_from_slice(&4u32.to_le_bytes());
    assert_eq!(validate_xpc_v5_frame(&bad_ver), None);

    // Wrong root type
    let mut bad_root = valid[..expected_len].to_vec();
    bad_root[8..12].copy_from_slice(&XPC_TYPE_ARRAY.to_le_bytes());
    assert_eq!(validate_xpc_v5_frame(&bad_root), None);

    // Oversized body_len
    let mut bad_len = valid[..expected_len].to_vec();
    bad_len[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(validate_xpc_v5_frame(&bad_len), None);

    // Truncated body
    assert!(decode_xpc_dictionary(&valid[..expected_len - 1]).is_none());

    // Unknown type tag inside body
    let mut bad_tag = Vec::new();
    bad_tag.extend_from_slice(&XPC_SERIALIZER_MAGIC.to_le_bytes());
    bad_tag.extend_from_slice(&XPC_SERIALIZER_VERSION.to_le_bytes());
    bad_tag.extend_from_slice(&XPC_TYPE_DICTIONARY.to_le_bytes());
    let mut body = Vec::new();
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(b"a\0\0\0");
    body.extend_from_slice(&0x0001_FFFFu32.to_le_bytes());
    bad_tag.extend_from_slice(&(body.len() as u32).to_le_bytes());
    bad_tag.extend_from_slice(&body);
    assert!(decode_xpc_dictionary(&bad_tag).is_none());

    // Excessive nesting depth (> 32) rejected without panicking
    let mut deep = XpcDict::new();
    for _ in 0..40 {
        let mut wrap = XpcDict::new();
        wrap.insert(String::from("n"), XpcValue::Dictionary(deep));
        deep = wrap;
    }
    let deep_wire = encode_xpc_dictionary(&deep);
    assert!(validate_xpc_v5_frame(&deep_wire).is_some());
    assert!(decode_xpc_dictionary(&deep_wire).is_none());
}

#[test]
fn test_wave24_supervisor_introspection_read_only_zero_spin() {
    let _guard = STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let bootstrap = BootstrapSpace::new();
    let sup = RxLaunchdSupervisor::new(bootstrap);

    // Empty fast path
    let s0 = snapshot_lock_stats();
    assert_eq!(sup.service_count(), 0);
    assert!(!sup.has_registered_service("org.rxnu.missing"));
    assert_eq!(sup.job_state_for_label("org.rxnu.missing"), None);
    let d0 = diff_stats(s0, snapshot_lock_stats());
    assert_eq!(d0.spin_fast, 0);
    assert_eq!(d0.rw_write_fast, 0);

    sup.load_plist_xml(&daemon_plist("org.rxnu.alpha", "org.rxnu.alpha.svc"))
        .expect("load alpha");
    sup.load_plist_xml(&daemon_plist("org.rxnu.beta", "org.rxnu.beta.svc"))
        .expect("load beta");
    sup.mark_job_running("org.rxnu.alpha", 4242);
    sup.mark_job_running("org.rxnu.beta", 4243);
    let _ = sup.notify_child_exited(4243, 17);

    let s1 = snapshot_lock_stats();
    assert_eq!(sup.service_count(), 2);
    assert!(sup.has_registered_service("org.rxnu.alpha.svc"));
    assert!(sup.has_registered_service("org.rxnu.beta.svc"));
    assert!(!sup.has_registered_service("org.rxnu.gamma.svc"));
    assert_eq!(
        sup.job_state_for_label("org.rxnu.alpha"),
        Some(DaemonRunState::Running { pid: 4242 })
    );
    assert_eq!(
        sup.job_state_for_label("org.rxnu.beta"),
        Some(DaemonRunState::Exited { last_status: 17 })
    );
    assert_eq!(sup.job_state_for_label("org.rxnu.unknown"), None);
    let d1 = diff_stats(s1, snapshot_lock_stats());

    assert_eq!(d1.spin_fast, 0, "introspection must take 0 spin locks");
    assert_eq!(d1.rw_write_fast, 0, "introspection must take 0 write locks");
    assert!(
        d1.rw_read_fast >= 6,
        "expected >= 6 shared reads from introspection, got {}",
        d1.rw_read_fast
    );
}

#[test]
fn test_wave24_supervisor_8_thread_concurrent_introspection_reads() {
    let _guard = STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let bootstrap = BootstrapSpace::new();
    let sup = RxLaunchdSupervisor::new(bootstrap);

    for i in 0..4 {
        let label = format!("org.rxnu.w24.d{i}");
        let svc = format!("org.rxnu.w24.svc{i}");
        sup.load_plist_xml(&daemon_plist(&label, &svc)).expect("load daemon");
        sup.mark_job_running(&label, 1000 + i as u32);
    }

    let threads = 8usize;
    let iters = 64usize;
    let barrier = Arc::new(Barrier::new(threads));

    let s0 = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let sup_c = sup.clone();
        let bar_c = barrier.clone();
        handles.push(thread::spawn(move || {
            bar_c.wait();
            for j in 0..iters {
                let idx = (tid + j) % 4;
                let label = format!("org.rxnu.w24.d{idx}");
                let svc = format!("org.rxnu.w24.svc{idx}");
                assert_eq!(sup_c.service_count(), 4);
                assert!(sup_c.has_registered_service(&svc));
                assert_eq!(
                    sup_c.job_state_for_label(&label),
                    Some(DaemonRunState::Running { pid: 1000 + idx as u32 })
                );
            }
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }
    let d = diff_stats(s0, snapshot_lock_stats());

    assert_eq!(d.spin_fast, 0, "8-thread introspection must take 0 spin locks");
    assert_eq!(d.rw_write_fast, 0, "8-thread introspection must take 0 write locks");
    assert!(
        d.rw_read_fast > 0,
        "8-thread introspection must execute shared reads"
    );
}
