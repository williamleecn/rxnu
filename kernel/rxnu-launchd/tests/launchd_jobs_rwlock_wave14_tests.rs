#![forbid(unsafe_code)]

//! Wave 14 Track 6 Integration Tests for `rxnu-launchd`:
//! 1. Verifies `0`-lock empty fast-paths on a freshly initialized `RxLaunchdSupervisor`
//!    using `rxnu_hal::sync::snapshot_lock_stats()`.
//! 2. Verifies populated read queries (`job_status`, `list_jobs`) acquire shared `.read()`
//!    (`0` spin locks and `0` write locks), while `job_count()` / `is_jobs_empty()` take `0` locks.
//! 3. Verifies 8-thread `Barrier`-synchronized concurrent reads over registered jobs.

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

fn sample_plist(label: &str, svc: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{}</string>
    <key>ProgramArguments</key>
    <array>
        <string>/sbin/daemon</string>
    </array>
    <key>MachServices</key>
    <dict>
        <key>{}</key>
        <true/>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>"#,
        label, svc
    )
}

#[test]
fn test_wave14_launchd_empty_zero_lock_and_populated_rwlock_reads() {
    let _guard = STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let bootstrap = BootstrapSpace::new();
    let sup = RxLaunchdSupervisor::new(bootstrap);

    // 1. Empty supervisor queries must take ZERO locks.
    let s0 = snapshot_lock_stats();
    assert!(sup.is_jobs_empty());
    assert_eq!(sup.job_count(), 0);
    assert!(sup.list_jobs().is_empty());
    assert!(sup.job_status("org.rxnu.missing").is_none());
    assert!(sup.collect_jobs_needing_spawn().is_empty());
    sup.mark_job_running("org.rxnu.missing", 999);
    assert!(sup.notify_child_exited(999, 0).is_none());
    let d_empty = diff_stats(s0, snapshot_lock_stats());
    assert_eq!(d_empty.spin_fast, 0, "empty jobs query must take 0 spin locks");
    assert_eq!(d_empty.rw_read_fast, 0, "empty jobs query must take 0 read locks");
    assert_eq!(d_empty.rw_write_fast, 0, "empty jobs query must take 0 write locks");

    // 2. Register 4 jobs (uses .write() and updates active_jobs).
    for i in 0..4usize {
        let xml = sample_plist(&format!("org.rxnu.d{}", i), &format!("org.rxnu.svc.{}", i));
        sup.load_plist_xml(&xml).expect("load daemon plist");
    }
    assert!(!sup.is_jobs_empty());
    assert_eq!(sup.job_count(), 4);

    // 3. Atomic count/empty remain 0-lock even when populated.
    let s_cnt = snapshot_lock_stats();
    assert_eq!(sup.job_count(), 4);
    assert!(!sup.is_jobs_empty());
    let d_cnt = diff_stats(s_cnt, snapshot_lock_stats());
    assert_eq!(d_cnt.spin_fast, 0);
    assert_eq!(d_cnt.rw_read_fast, 0);
    assert_eq!(d_cnt.rw_write_fast, 0);

    // 4. Populated job_status() and list_jobs() acquire shared .read() ONLY (0 spin, 0 write).
    let s_rd = snapshot_lock_stats();
    let listed = sup.list_jobs();
    assert_eq!(listed.len(), 4);
    for i in 0..4usize {
        let st = sup
            .job_status(&format!("org.rxnu.d{}", i))
            .expect("job present");
        assert_eq!(st.state, DaemonRunState::LoadedIdle);
    }
    let d_rd = diff_stats(s_rd, snapshot_lock_stats());
    assert_eq!(d_rd.spin_fast, 0, "populated jobs read must take 0 spin locks");
    assert_eq!(d_rd.rw_write_fast, 0, "populated jobs read must take 0 write locks");
    assert!(d_rd.rw_read_fast >= 5, "list_jobs + 4 job_status must take shared .read()");
}

#[test]
fn test_wave14_launchd_8_thread_concurrent_job_registry_reads() {
    let _guard = STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let bootstrap = BootstrapSpace::new();
    let sup = RxLaunchdSupervisor::new(bootstrap);

    for i in 0..8usize {
        let xml = sample_plist(&format!("org.rxnu.w{}", i), &format!("org.rxnu.wsvc.{}", i));
        sup.load_plist_xml(&xml).expect("load daemon plist");
        sup.mark_job_running(&format!("org.rxnu.w{}", i), 100 + i as u32);
    }

    let threads = 8usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    let s_before = snapshot_lock_stats();

    for tid in 0..threads {
        let s = Arc::clone(&sup);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for round in 0..64usize {
                let idx = (tid + round) % 8;
                assert_eq!(s.job_count(), 8);
                let st = s
                    .job_status(&format!("org.rxnu.w{}", idx))
                    .expect("job must exist");
                assert_eq!(st.state, DaemonRunState::Running { pid: 100 + idx as u32 });
                if (round & 7) == 0 {
                    assert_eq!(s.list_jobs().len(), 8);
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("reader thread panicked");
    }

    let d = diff_stats(s_before, snapshot_lock_stats());
    assert_eq!(d.spin_fast, 0, "concurrent jobs reads must take 0 spin locks");
    assert_eq!(d.rw_write_fast, 0, "concurrent jobs reads must take 0 write locks");
    assert!(d.rw_read_fast > 0, "concurrent jobs reads must use shared .read()");
}
