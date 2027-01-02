#![forbid(unsafe_code)]

//! Wave 19 Track 6 Integration Tests for `rxnu-launchd`:
//! 1. Verifies `ipc: IrqRwLock<IpcSpace>` upgrade (`0` `IrqSpinLock` in `rxnu-launchd/src/`).
//! 2. Verifies `bootstrap_endpoint_arc()` and `collect_jobs_needing_spawn()` use shared `.read()`
//!    (`0` spin locks, `0` write locks, `rw_read_fast > 0`).
//! 3. Verifies 8-thread `Barrier`-synchronized concurrent bootstrap/job/IPC read lookups.
//! 4. Verifies XPC v5 bootstrap `look_up`, `check_in`, and `list_jobs` Mach message dispatch.
//! 5. Verifies demand-activated service detection reads pending messages under shared `.read()`.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_launchd::*;
use rxnu_mach::{BootstrapSpace, IpcSpace, MachMessage, PortName};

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

fn daemon_plist(label: &str, svc: &str, run_at_load: bool, keep_alive: bool) -> String {
    let ral = if run_at_load { "true" } else { "false" };
    let ka = if keep_alive { "true" } else { "false" };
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
    <{ral}/>
    <key>KeepAlive</key>
    <{ka}/>
</dict>
</plist>"#
    )
}

#[test]
fn test_wave19_launchd_bootstrap_endpoint_arc_shared_read_zero_spin() {
    let _guard = STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let bootstrap = BootstrapSpace::new();
    let sup = RxLaunchdSupervisor::new(bootstrap);

    let s0 = snapshot_lock_stats();
    let ep1 = sup.bootstrap_endpoint_arc().expect("bootstrap endpoint");
    let ep2 = sup.bootstrap_endpoint_arc().expect("bootstrap endpoint");
    let d = diff_stats(s0, snapshot_lock_stats());

    assert_eq!(ep1.kuid(), ep2.kuid());
    assert_eq!(d.spin_fast, 0, "bootstrap_endpoint_arc must take 0 spin locks");
    assert_eq!(d.rw_write_fast, 0, "bootstrap_endpoint_arc must take 0 write locks");
    assert!(
        d.rw_read_fast >= 2,
        "two bootstrap_endpoint_arc calls must take >= 2 shared reads, got {}",
        d.rw_read_fast
    );
}

#[test]
fn test_wave19_launchd_collect_jobs_needing_spawn_shared_read_zero_spin() {
    let _guard = STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let bootstrap = BootstrapSpace::new();
    let sup = RxLaunchdSupervisor::new(bootstrap);

    sup.load_plist_xml(&daemon_plist("org.rxnu.always", "org.rxnu.always.svc", true, true))
        .expect("load always daemon");
    sup.load_plist_xml(&daemon_plist("org.rxnu.ondemand", "org.rxnu.ondemand.svc", false, false))
        .expect("load ondemand daemon");

    let s0 = snapshot_lock_stats();
    let to_spawn = sup.collect_jobs_needing_spawn();
    let d = diff_stats(s0, snapshot_lock_stats());

    assert_eq!(to_spawn.len(), 1);
    assert_eq!(to_spawn[0].label, "org.rxnu.always");
    assert_eq!(d.spin_fast, 0, "collect_jobs_needing_spawn must take 0 spin locks");
    assert_eq!(d.rw_write_fast, 0, "collect_jobs_needing_spawn must take 0 write locks");
    assert!(
        d.rw_read_fast >= 2,
        "collect_jobs_needing_spawn must acquire shared .read() on ipc and jobs, got {}",
        d.rw_read_fast
    );
}

#[test]
fn test_wave19_launchd_8_thread_concurrent_ipc_and_bootstrap_reads() {
    let _guard = STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let bootstrap = BootstrapSpace::new();
    let sup = RxLaunchdSupervisor::new(bootstrap.clone());

    for i in 0..8usize {
        let xml = daemon_plist(
            &format!("org.rxnu.t{}", i),
            &format!("org.rxnu.tsvc.{}", i),
            i % 2 == 0,
            true,
        );
        sup.load_plist_xml(&xml).expect("load daemon plist");
    }
    let expected_kuid = sup.bootstrap_endpoint_arc().expect("boot ep").kuid();

    let threads = 8usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    let s_before = snapshot_lock_stats();

    for tid in 0..threads {
        let s = Arc::clone(&sup);
        let b = Arc::clone(&barrier);
        let bs = Arc::clone(&bootstrap);
        handles.push(thread::spawn(move || {
            b.wait();
            for round in 0..64usize {
                let idx = (tid + round) % 8;
                let ep = s.bootstrap_endpoint_arc().expect("bootstrap endpoint");
                assert_eq!(ep.kuid(), expected_kuid);
                assert_eq!(s.job_count(), 8);
                let svc_name = format!("org.rxnu.tsvc.{}", idx);
                assert!(bs.look_up(&svc_name).is_ok());
                if (round & 3) == 0 {
                    let spawn = s.collect_jobs_needing_spawn();
                    assert_eq!(spawn.len(), 8);
                }
                let st = s
                    .job_status(&format!("org.rxnu.t{}", idx))
                    .expect("job status");
                assert_eq!(st.state, DaemonRunState::LoadedIdle);
            }
        }));
    }

    for h in handles {
        h.join().expect("reader thread panicked");
    }

    let d = diff_stats(s_before, snapshot_lock_stats());
    assert_eq!(d.spin_fast, 0, "8-thread concurrent reads must take 0 spin locks");
    assert_eq!(d.rw_write_fast, 0, "8-thread concurrent reads must take 0 write locks");
    assert!(
        d.rw_read_fast > 0,
        "8-thread concurrent reads must increment rw_read_fast"
    );
}

#[test]
fn test_wave19_launchd_bootstrap_register_lookup_and_list_jobs_mach_roundtrip() {
    let bootstrap = BootstrapSpace::new();
    let sup = RxLaunchdSupervisor::new(bootstrap.clone());

    sup.load_plist_xml(&daemon_plist(
        "org.rxnu.alpha",
        "org.rxnu.alpha.ctrl",
        true,
        true,
    ))
    .expect("load alpha");
    sup.load_plist_xml(&daemon_plist(
        "org.rxnu.beta",
        "org.rxnu.beta.ctrl",
        false,
        true,
    ))
    .expect("load beta");

    let mut client_ipc = IpcSpace::new(777);
    let boot_ep = sup.bootstrap_endpoint_arc().expect("bootstrap endpoint");
    let send_to_boot = client_ipc.insert_send_right(boot_ep).expect("send right");

    let make_req = |routine: u64, name: Option<&str>| -> MachMessage {
        let mut dict = XpcDict::new();
        dict.insert(String::from("routine"), XpcValue::Uint64(routine));
        if let Some(n) = name {
            dict.insert(String::from("name"), XpcValue::String(String::from(n)));
        }
        let payload = encode_xpc_dictionary(&dict);
        assert_eq!(decode_xpc_dictionary(&payload).expect("roundtrip"), dict);
        MachMessage {
            msgh_bits: 0x1513,
            msgh_id: XPC_PIPE_ROUTINE_MSGH_ID,
            remote_port: sup.bootstrap_receive_port(),
            local_port: PortName::NULL,
            payload,
        }
    };

    client_ipc
        .post_message(
            send_to_boot,
            make_req(BOOTSTRAP_SUBSYSTEM_ROUTINE_LOOK_UP, Some("org.rxnu.alpha.ctrl")),
        )
        .expect("post look_up");
    client_ipc
        .post_message(
            send_to_boot,
            make_req(BOOTSTRAP_SUBSYSTEM_ROUTINE_CHECK_IN, Some("org.rxnu.beta.ctrl")),
        )
        .expect("post check_in");
    client_ipc
        .post_message(
            send_to_boot,
            make_req(BOOTSTRAP_SUBSYSTEM_ROUTINE_LIST_JOBS, None),
        )
        .expect("post list_jobs");
    client_ipc
        .post_message(
            send_to_boot,
            make_req(BOOTSTRAP_SUBSYSTEM_ROUTINE_LOOK_UP, Some("org.rxnu.missing")),
        )
        .expect("post missing look_up");

    assert_eq!(sup.pump_xpc_bootstrap_requests(), 4);
    assert_eq!(sup.pump_xpc_bootstrap_requests(), 0);
    assert!(bootstrap.look_up("org.rxnu.alpha.ctrl").is_ok());
    assert!(bootstrap.look_up("org.rxnu.beta.ctrl").is_ok());
    assert!(bootstrap.look_up("org.rxnu.missing").is_err());
}

#[test]
fn test_wave19_launchd_demand_activated_service_detection_under_rwlock() {
    let _guard = STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let bootstrap = BootstrapSpace::new();
    let sup = RxLaunchdSupervisor::new(bootstrap.clone());

    sup.load_plist_xml(&daemon_plist(
        "org.rxnu.lazy",
        "org.rxnu.lazy.xpc",
        false,
        false,
    ))
    .expect("load lazy daemon");

    assert!(sup.collect_jobs_needing_spawn().is_empty());

    let svc_port = bootstrap.look_up("org.rxnu.lazy.xpc").expect("lookup lazy svc");
    let mut client_ipc = IpcSpace::new(888);
    let send_to_svc = client_ipc.insert_send_right(svc_port).expect("send right");
    client_ipc
        .post_message(
            send_to_svc,
            MachMessage {
                msgh_bits: 0x1513,
                msgh_id: 0x4242,
                remote_port: PortName::NULL,
                local_port: PortName::NULL,
                payload: vec![1, 2, 3, 4],
            },
        )
        .expect("post demand trigger");

    let s0 = snapshot_lock_stats();
    let spawn = sup.collect_jobs_needing_spawn();
    let d = diff_stats(s0, snapshot_lock_stats());

    assert_eq!(spawn.len(), 1);
    assert_eq!(spawn[0].label, "org.rxnu.lazy");
    assert_eq!(d.spin_fast, 0, "demand detection must take 0 spin locks");
    assert_eq!(d.rw_write_fast, 0, "demand detection must take 0 write locks");
    assert!(
        d.rw_read_fast >= 2,
        "demand detection must take shared .read() on ipc and jobs"
    );
}
