#![forbid(unsafe_code)]

//! Wave 42 Track 9 (Phase 307): Multi-core hot-path shared-read verification across
//! `WorkloopKqueueTable`, `KqueueInstance`, `RamFs` dynamic HFS+ mount table,
//! and `console_capture`.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use std::sync::{Barrier, Mutex};
use std::thread;

use rxnu_bsd::kqueue::KqueueInstance;
use rxnu_bsd::proc::WorkloopKqueueTable;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::sync::snapshot_lock_stats;

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

fn stat_delta(before: u64, after: u64) -> u64 {
    after.saturating_sub(before)
}

#[test]
fn w42_t9_workloop_kqueue_table_read_zero_write_locks() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let table = WorkloopKqueueTable::new();
    let kq = KqueueInstance::new();
    table.insert(0xDEAD_BEEF, Arc::clone(&kq));

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        let g = table.read();
        let got = g.get(&0xDEAD_BEEF);
        assert!(got.is_some());
    }
    let after = snapshot_lock_stats();

    let reads = stat_delta(
        before.rw_read_fast + before.rw_read_contended,
        after.rw_read_fast + after.rw_read_contended,
    );
    let writes = stat_delta(
        before.rw_write_fast + before.rw_write_contended,
        after.rw_write_fast + after.rw_write_contended,
    );
    let spins = stat_delta(
        before.spin_fast + before.spin_contended,
        after.spin_fast + after.spin_contended,
    );
    assert!(reads >= 64, "expected >=64 rw_read acquires, got {reads}");
    assert_eq!(writes, 0, "expected 0 rw_write acquires, got {writes}");
    assert_eq!(spins, 0, "expected 0 spin acquires, got {spins}");
}

#[test]
fn w42_t9_kqueue_workloop_sync_wait_pending_zero_write_locks() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let kq = KqueueInstance::new();

    let before = snapshot_lock_stats();
    for i in 0..64u64 {
        assert!(!kq.is_workloop_sync_wait_pending(0x1000 + i));
    }
    let after = snapshot_lock_stats();

    let reads = stat_delta(
        before.rw_read_fast + before.rw_read_contended,
        after.rw_read_fast + after.rw_read_contended,
    );
    let writes = stat_delta(
        before.rw_write_fast + before.rw_write_contended,
        after.rw_write_fast + after.rw_write_contended,
    );
    let spins = stat_delta(
        before.spin_fast + before.spin_contended,
        after.spin_fast + after.spin_contended,
    );
    assert!(reads >= 64, "expected >=64 rw_read acquires, got {reads}");
    assert_eq!(writes, 0, "expected 0 rw_write acquires, got {writes}");
    assert_eq!(spins, 0, "expected 0 spin acquires, got {spins}");
}

#[test]
fn w42_t9_ramfs_console_capture_shared_read_zero_write_locks() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    vfs.write_console(b"wave42-console-ok\n");

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        let snap = vfs.captured_console_output();
        assert_eq!(snap.as_slice(), b"wave42-console-ok\n");
    }
    let after = snapshot_lock_stats();

    let reads = stat_delta(
        before.rw_read_fast + before.rw_read_contended,
        after.rw_read_fast + after.rw_read_contended,
    );
    let writes = stat_delta(
        before.rw_write_fast + before.rw_write_contended,
        after.rw_write_fast + after.rw_write_contended,
    );
    let spins = stat_delta(
        before.spin_fast + before.spin_contended,
        after.spin_fast + after.spin_contended,
    );
    assert!(reads >= 64, "expected >=64 rw_read acquires, got {reads}");
    assert_eq!(writes, 0, "expected 0 rw_write acquires, got {writes}");
    assert_eq!(spins, 0, "expected 0 spin acquires, got {spins}");
}

#[test]
fn w42_t9_ramfs_dynamic_hfs_lookup_zero_write_locks() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);

    let before = snapshot_lock_stats();
    for _ in 0..32 {
        assert!(vfs.mounted_hfsplus_root().is_none());
    }
    let after = snapshot_lock_stats();

    let writes = stat_delta(
        before.rw_write_fast + before.rw_write_contended,
        after.rw_write_fast + after.rw_write_contended,
    );
    let spins = stat_delta(
        before.spin_fast + before.spin_contended,
        after.spin_fast + after.spin_contended,
    );
    assert_eq!(writes, 0, "expected 0 rw_write acquires, got {writes}");
    assert_eq!(spins, 0, "expected 0 spin acquires, got {spins}");
}

#[test]
fn w42_t9_8thread_workloop_kqueue_table_shared_read_stress() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let table = Arc::new(WorkloopKqueueTable::new());
    for i in 0..16u64 {
        table.insert(0x2000 + i, KqueueInstance::new());
    }

    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(8);
    for tid in 0..8u64 {
        let tbl = Arc::clone(&table);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            for iter in 0..64u64 {
                let wl_id = 0x2000 + ((tid + iter) & 15);
                let g = tbl.read();
                let kq = g.get(&wl_id).expect("workloop kqueue present");
                assert!(!kq.is_workloop_sync_wait_pending(wl_id));
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }
    let after = snapshot_lock_stats();

    let reads = stat_delta(
        before.rw_read_fast + before.rw_read_contended,
        after.rw_read_fast + after.rw_read_contended,
    );
    let writes = stat_delta(
        before.rw_write_fast + before.rw_write_contended,
        after.rw_write_fast + after.rw_write_contended,
    );
    let spins = stat_delta(
        before.spin_fast + before.spin_contended,
        after.spin_fast + after.spin_contended,
    );
    assert!(reads >= 8 * 64 * 2, "expected >=1024 rw_read acquires, got {reads}");
    assert_eq!(writes, 0, "expected 0 rw_write acquires, got {writes}");
    assert_eq!(spins, 0, "expected 0 spin acquires, got {spins}");
}

#[test]
fn w42_t9_8thread_combined_workloop_kqueue_vfs_console_zero_write_locks() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let table = Arc::new(WorkloopKqueueTable::new());
    for i in 0..8u64 {
        table.insert(0x3000 + i, KqueueInstance::new());
    }
    let vfs = RamFs::new(false);
    vfs.write_console(b"smp8\n");

    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(8);
    for tid in 0..8u64 {
        let tbl = Arc::clone(&table);
        let v = Arc::clone(&vfs);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            for iter in 0..64u64 {
                let wl_id = 0x3000 + ((tid + iter) & 7);
                let g = tbl.read();
                let kq = g.get(&wl_id).expect("workloop kqueue present");
                assert!(!kq.is_workloop_sync_wait_pending(wl_id));
                assert!(v.mounted_hfsplus_root().is_none());
                assert_eq!(v.captured_console_output().as_slice(), b"smp8\n");
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }
    let after = snapshot_lock_stats();

    let reads = stat_delta(
        before.rw_read_fast + before.rw_read_contended,
        after.rw_read_fast + after.rw_read_contended,
    );
    let writes = stat_delta(
        before.rw_write_fast + before.rw_write_contended,
        after.rw_write_fast + after.rw_write_contended,
    );
    let spins = stat_delta(
        before.spin_fast + before.spin_contended,
        after.spin_fast + after.spin_contended,
    );
    assert!(reads >= 8 * 64 * 3, "expected >=1536 rw_read acquires, got {reads}");
    assert_eq!(writes, 0, "expected 0 rw_write acquires, got {writes}");
    assert_eq!(spins, 0, "expected 0 spin acquires, got {spins}");
}
