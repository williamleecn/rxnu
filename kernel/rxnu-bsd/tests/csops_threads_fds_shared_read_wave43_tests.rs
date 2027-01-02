#![forbid(unsafe_code)]

//! Wave 43 Track 9 (Phase 317): Multi-core hot-path shared-read verification across
//! `#169/#170 csops` (`proc.code_sig.read()`), `proc.threads.read()`, `proc.fds.read()`,
//! `proc.signals.read()`, `proc.shared_region.read()`, and `proc.task.ipc.read()`.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use std::sync::{Barrier, Mutex};
use std::thread;

use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::sync::snapshot_lock_stats;

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

fn stat_delta(before: u64, after: u64) -> u64 {
    after.saturating_sub(before)
}

#[test]
fn w43_t9_code_sig_shared_read_zero_write_locks() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(4301, 501, vfs, false);

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        let sig = proc.code_sig.read();
        let _st = sig.status_flags;
        let _cdh = sig.cdhash;
        let _blob_len = sig.raw_superblob.len();
        assert_eq!(_cdh.len(), 20);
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
fn w43_t9_threads_shared_read_zero_write_locks() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(4302, 501, vfs, false);

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        let tg = proc.threads.read();
        assert!(tg.iter().any(|t| t.active && t.is_main));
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
fn w43_t9_fds_and_shared_region_read_zero_write_locks() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(4303, 501, vfs, false);

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        let fg = proc.fds.read();
        assert!(fg.get_socket_id(99).is_err());
        drop(fg);
        let sr = proc.shared_region.read();
        assert!(!sr.disallow_map_with_linking);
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
    assert!(reads >= 128, "expected >=128 rw_read acquires, got {reads}");
    assert_eq!(writes, 0, "expected 0 rw_write acquires, got {writes}");
    assert_eq!(spins, 0, "expected 0 spin acquires, got {spins}");
}

#[test]
fn w43_t9_signals_and_ctty_shared_read_zero_write_locks() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(4304, 501, vfs, false);
    let main_tid = ((4304u64) << 16) | 1;

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        assert!(
            !proc
                .signals
                .read()
                .has_deliverable_for_thread(proc.pid, main_tid)
        );
        assert!(proc.ctty_dev.read().is_none());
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
    assert!(reads >= 128, "expected >=128 rw_read acquires, got {reads}");
    assert_eq!(writes, 0, "expected 0 rw_write acquires, got {writes}");
    assert_eq!(spins, 0, "expected 0 spin acquires, got {spins}");
}

#[test]
fn w43_t9_task_ipc_receive_lookup_shared_read_zero_write_locks() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(4305, 501, vfs, false);
    let recv_pn = proc.task.ipc.lock().allocate_receive_port();

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        let port = proc
            .task
            .ipc
            .read()
            .lookup_receive_only(recv_pn)
            .expect("lookup_receive_only");
        assert!(port.is_active());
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
fn w43_t9_eight_thread_concurrent_csops_threads_fds_ipc_zero_write_locks() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(4306, 501, vfs, false);
    let recv_pn = proc.task.ipc.lock().allocate_receive_port();
    let main_tid = ((4306u64) << 16) | 1;
    let barrier = Arc::new(Barrier::new(8));

    let before = snapshot_lock_stats();
    let mut handles: Vec<thread::JoinHandle<()>> = Vec::with_capacity(8);
    for _ in 0..8 {
        let p = Arc::clone(&proc);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..128 {
                let st = p.code_sig.read().status_flags;
                let _ = st;
                assert!(p.threads.read().first().is_some());
                assert!(p.fds.read().get_regular_file_backing(42).is_none());
                assert!(!p.signals.read().has_deliverable_for_thread(p.pid, main_tid));
                assert!(p.task.ipc.read().lookup_receive_only(recv_pn).is_ok());
            }
        }));
    }
    for h in handles {
        h.join().expect("worker panicked");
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
    assert!(
        reads >= 8 * 128 * 5,
        "expected >=5120 shared read acquires across 8 threads, got {reads}"
    );
    assert_eq!(writes, 0, "expected 0 rw_write acquires, got {writes}");
    assert_eq!(spins, 0, "expected 0 spin acquires, got {spins}");
}
