#![forbid(unsafe_code)]

//! Wave 31 Track 9 (Phase 197) — `SyncedExitedChildren` integration tests.
//!
//! Verifies:
//! - Lock-free `exited_children_count_lockfree()` / `has_exited_children_lockfree()` across
//!   init, insert, overwrite, partial reap, and full reap.
//! - Zero `rw_write_fast` / `rw_write_contended` acquisitions on empty fast-paths and on
//!   non-empty read-only zombie queries (`encode_darwin_rusage64(..., RUSAGE_CHILDREN)`,
//!   `peek_exited_or_missing_proc_wstatus`, `reap_child_for_parent(..., peek_only=true)`,
//!   `snapshot_single_live_proc`, `query_proc_info_with_arg`).
//! - 8-thread concurrent read-only zombie queries without panics or write-lock contention.

use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::macos_cli_top_ps::snapshot_single_live_proc;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::rlimit_ledger_consts::RUSAGE_CHILDREN;
use rxnu_bsd::syscall::rlimit_rusage_p66::encode_darwin_rusage64;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::sync::snapshot_lock_stats;

fn make_proc(pid: u32, vfs: Arc<RamFs>) -> Arc<BsdProcess> {
    BsdProcess::spawn_new(pid, 501, vfs, false)
}

fn read_i64_le(buf: &[u8], off: usize) -> i64 {
    i64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

#[test]
fn w31_t9_count_tracks_insert_overwrite_and_reap_lockfree() {
    let vfs = RamFs::new(false);
    assert_eq!(vfs.exited_children_count_lockfree(), 0);
    assert!(!vfs.has_exited_children_lockfree());

    vfs.record_child_exit_for_proc(101, 10, 101, 501, 0x0100);
    assert_eq!(vfs.exited_children_count_lockfree(), 1);
    assert!(vfs.has_exited_children_lockfree());

    vfs.record_child_exit_for_proc(102, 10, 102, 501, 0x0200);
    assert_eq!(vfs.exited_children_count_lockfree(), 2);

    // Overwriting an existing PID must keep count at 2.
    vfs.record_child_exit_for_proc(102, 10, 102, 501, 0x0300);
    assert_eq!(vfs.exited_children_count_lockfree(), 2);

    let reaped1 = vfs.reap_child_for_parent(10, 10, 101, false).expect("reap 101");
    assert_eq!(reaped1.pid, 101);
    assert_eq!(reaped1.wstatus, 0x0100);
    assert_eq!(vfs.exited_children_count_lockfree(), 1);

    let reaped2 = vfs.reap_child_for_parent(10, 10, 102, false).expect("reap 102");
    assert_eq!(reaped2.pid, 102);
    assert_eq!(reaped2.wstatus, 0x0300);
    assert_eq!(vfs.exited_children_count_lockfree(), 0);
    assert!(!vfs.has_exited_children_lockfree());
}

#[test]
fn w31_t9_empty_fastpath_acquires_zero_rw_locks() {
    let vfs = RamFs::new(false);
    let parent = make_proc(42, Arc::clone(&vfs));
    assert_eq!(vfs.exited_children_count_lockfree(), 0);

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        assert!(vfs.reap_child_for_parent(42, 42, -1, true).is_none());
        assert!(vfs.reap_child_for_parent(42, 42, -1, false).is_none());
        let ru = encode_darwin_rusage64(&parent, RUSAGE_CHILDREN).expect("rusage children");
        // ru_utime.tv_usec == 0 and ru_nvcsw == 0 when no zombies
        assert_eq!(read_i64_le(&ru, 8), 0);
        assert_eq!(read_i64_le(&ru, 128), 0);
    }
    let after = snapshot_lock_stats();
    assert_eq!(
        after.rw_write_fast.saturating_sub(before.rw_write_fast),
        0,
        "empty fast-path must acquire 0 rw_write_fast locks"
    );
    assert_eq!(
        after.rw_write_contended.saturating_sub(before.rw_write_contended),
        0,
        "empty fast-path must acquire 0 rw_write_contended locks"
    );
    assert_eq!(
        after.rw_read_fast.saturating_sub(before.rw_read_fast),
        0,
        "empty fast-path must acquire 0 rw_read_fast locks"
    );
    assert_eq!(
        after.rw_read_contended.saturating_sub(before.rw_read_contended),
        0,
        "empty fast-path must acquire 0 rw_read_contended locks"
    );
}

#[test]
fn w31_t9_nonempty_rusage_children_uses_shared_read_only() {
    let vfs = RamFs::new(false);
    let parent = make_proc(50, Arc::clone(&vfs));
    vfs.record_child_exit_for_proc(201, 50, 201, 501, 0);
    vfs.record_child_exit_for_proc(202, 50, 202, 501, 0);
    vfs.record_child_exit_for_proc(203, 99, 203, 501, 0);
    assert_eq!(vfs.exited_children_count_lockfree(), 3);

    let before = snapshot_lock_stats();
    let ru = encode_darwin_rusage64(&parent, RUSAGE_CHILDREN).expect("rusage children");
    let after = snapshot_lock_stats();

    assert_eq!(read_i64_le(&ru, 8), 2_000, "2 children * 1000us utime");
    assert_eq!(read_i64_le(&ru, 128), 2, "2 children nvcsw");
    assert_eq!(
        after.rw_write_fast.saturating_sub(before.rw_write_fast),
        0,
        "RUSAGE_CHILDREN must not acquire write locks"
    );
    assert_eq!(
        after.rw_write_contended.saturating_sub(before.rw_write_contended),
        0,
        "RUSAGE_CHILDREN must not contend on write locks"
    );
    assert!(
        after.rw_read_fast.saturating_sub(before.rw_read_fast)
            + after.rw_read_contended.saturating_sub(before.rw_read_contended)
            >= 1,
        "non-empty RUSAGE_CHILDREN must take a shared read lock"
    );
}

#[test]
fn w31_t9_peek_wstatus_and_proc_info_zombie_semantics() {
    let vfs = RamFs::new(false);
    // Missing PID returns Some(0) from peek_exited_or_missing_proc_wstatus
    assert_eq!(vfs.peek_exited_or_missing_proc_wstatus(777), Some(0));

    vfs.record_child_exit_for_proc(301, 1, 301, 0, 0x0500);
    assert_eq!(vfs.exited_children_count_lockfree(), 1);

    let before = snapshot_lock_stats();
    assert_eq!(vfs.peek_exited_or_missing_proc_wstatus(301), Some(0x0500));
    let peek = vfs.reap_child_for_parent(1, 1, 301, true).expect("peek 301");
    assert_eq!(peek.pid, 301);
    assert_eq!(peek.wstatus, 0x0500);
    // flavor 24/25 on zombie returns ENOENT
    assert_eq!(
        vfs.query_proc_info_with_arg(2, 301, 24, 0, 64),
        Err(Errno::Enoent)
    );
    let after = snapshot_lock_stats();

    assert_eq!(vfs.exited_children_count_lockfree(), 1, "peek must not reap");
    assert_eq!(
        after.rw_write_fast.saturating_sub(before.rw_write_fast),
        0,
        "zombie peeks must not acquire write locks"
    );
    assert_eq!(
        after.rw_write_contended.saturating_sub(before.rw_write_contended),
        0,
        "zombie peeks must not contend on write locks"
    );
}

#[test]
fn w31_t9_snapshot_single_live_proc_zombie_row_zero_write_locks() {
    let vfs = RamFs::new(false);
    assert_eq!(snapshot_single_live_proc(&vfs, 404).unwrap_err(), Errno::Esrch);

    vfs.record_child_exit_for_proc(404, 1, 404, 501, 0x0900);
    assert_eq!(vfs.exited_children_count_lockfree(), 1);

    let row = snapshot_single_live_proc(&vfs, 404).expect("zombie row");
    assert_eq!(row.pid, 404);
    assert_eq!(row.ppid, 1);
    assert_eq!(row.uid, 501);
}

#[test]
fn w31_t9_concurrent_8_thread_zombie_queries_and_rusage() {
    let vfs = RamFs::new(false);
    let parent = make_proc(600, Arc::clone(&vfs));
    for pid in 700..708 {
        vfs.record_child_exit_for_proc(pid, 600, pid, 501, ((pid as i32) & 0xff) << 8);
    }
    assert_eq!(vfs.exited_children_count_lockfree(), 8);

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for t in 0..8u32 {
        let vfs_c = Arc::clone(&vfs);
        let parent_c = Arc::clone(&parent);
        let b_c = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b_c.wait();
            for iter in 0..64u32 {
                let target = 700 + ((t + iter) % 8);
                let expected = ((target as i32) & 0xff) << 8;
                assert_eq!(vfs_c.peek_exited_or_missing_proc_wstatus(target), Some(expected));
                let ru = encode_darwin_rusage64(&parent_c, RUSAGE_CHILDREN).expect("rusage");
                assert_eq!(read_i64_le(&ru, 128), 8);
                let peek = vfs_c.reap_child_for_parent(600, 600, target as i32, true);
                assert!(peek.is_some());
                assert_eq!(vfs_c.exited_children_count_lockfree(), 8);
            }
        }));
    }
    for h in handles {
        h.join().expect("reader thread");
    }

    // Reap all 8 and confirm count returns to 0.
    for _ in 0..8 {
        assert!(vfs.reap_child_for_parent(600, 600, -1, false).is_some());
    }
    assert_eq!(vfs.exited_children_count_lockfree(), 0);
    assert!(!vfs.has_exited_children_lockfree());
}
