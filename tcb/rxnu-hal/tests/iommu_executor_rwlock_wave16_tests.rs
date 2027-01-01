//! Wave 16 Track 6 integration tests verifying `IrqRwLock` upgrades and zero-lock empty
//! atomic mirrors on `IntelVtdEngine` (`iommu.rs`) and `KernelExecutor` (`executor.rs`).

extern crate alloc;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Barrier, Mutex};
use std::thread;

use rxnu_hal::executor::{KernelExecutor, YieldOnce};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::snapshot_lock_stats;

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

#[test]
fn idle_executor_poll_and_queries_take_zero_locks() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let exec = KernelExecutor::new();

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        assert!(!exec.has_ready_tasks());
        assert_eq!(exec.ready_task_count(), 0);
        assert_eq!(exec.active_task_count(), 0);
        assert!(!exec.poll_once());
        assert_eq!(exec.run_ready(), 0);
        assert_eq!(exec.run_until_idle(), 0);
    }
    let after = snapshot_lock_stats();

    assert_eq!(after.spin_fast, before.spin_fast);
    assert_eq!(after.spin_contended, before.spin_contended);
    assert_eq!(after.rw_read_fast, before.rw_read_fast);
    assert_eq!(after.rw_read_contended, before.rw_read_contended);
    assert_eq!(after.rw_write_fast, before.rw_write_fast);
    assert_eq!(after.rw_write_contended, before.rw_write_contended);
}

#[test]
fn executor_mirrors_track_spawn_yield_completion_and_return_to_zero_lock() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let exec = KernelExecutor::new();
    let done = Arc::new(AtomicUsize::new(0));

    for i in 0..4usize {
        let d = Arc::clone(&done);
        exec.spawn(async move {
            YieldOnce::new().await;
            d.fetch_add(i + 1, Ordering::AcqRel);
        });
    }

    assert!(exec.has_ready_tasks());
    assert_eq!(exec.ready_task_count(), 4);
    assert_eq!(exec.active_task_count(), 4);

    assert!(exec.poll_once());
    assert_eq!(exec.active_task_count(), 4);
    assert!(exec.has_ready_tasks());

    let rest = exec.run_ready();
    assert_eq!(rest, 7);
    assert_eq!(done.load(Ordering::Acquire), 10);
    assert_eq!(exec.active_task_count(), 0);
    assert_eq!(exec.ready_task_count(), 0);
    assert!(!exec.has_ready_tasks());

    let before = snapshot_lock_stats();
    assert!(!exec.poll_once());
    assert_eq!(exec.run_ready(), 0);
    let after = snapshot_lock_stats();

    assert_eq!(after.spin_fast, before.spin_fast);
    assert_eq!(after.rw_read_fast, before.rw_read_fast);
    assert_eq!(after.rw_write_fast, before.rw_write_fast);
}

#[test]
fn empty_iommu_queries_take_zero_locks() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let Ok(vtd) = IntelVtdEngine::init_passthrough() else {
        return;
    };

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        assert_eq!(vtd.domain_count(), 0);
        assert_eq!(vtd.context_table_count(), 0);
        assert!(!vtd.is_device_attached(0, 3, 0));
        assert!(!vtd.has_context_table(0));
        assert_eq!(vtd.lookup_domain(0, 3, 0), None);
        assert!(vtd.attached_devices().is_empty());
    }
    let after = snapshot_lock_stats();

    assert_eq!(after.spin_fast, before.spin_fast);
    assert_eq!(after.spin_contended, before.spin_contended);
    assert_eq!(after.rw_read_fast, before.rw_read_fast);
    assert_eq!(after.rw_read_contended, before.rw_read_contended);
    assert_eq!(after.rw_write_fast, before.rw_write_fast);
    assert_eq!(after.rw_write_contended, before.rw_write_contended);
}

#[test]
fn eight_thread_concurrent_idle_executor_and_iommu_queries() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let exec = Arc::new(KernelExecutor::new());
    let Ok(vtd_raw) = IntelVtdEngine::init_passthrough() else {
        return;
    };
    let vtd = Arc::new(vtd_raw);
    let barrier = Arc::new(Barrier::new(8));

    let before = snapshot_lock_stats();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let e = Arc::clone(&exec);
        let v = Arc::clone(&vtd);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..256 {
                assert!(!e.has_ready_tasks());
                assert!(!e.poll_once());
                assert_eq!(e.active_task_count(), 0);
                assert_eq!(v.domain_count(), 0);
                assert!(!v.is_device_attached(0, 1, 0));
                assert_eq!(v.lookup_domain(0, 1, 0), None);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();

    assert_eq!(after.spin_fast, before.spin_fast);
    assert_eq!(after.spin_contended, before.spin_contended);
    assert_eq!(after.rw_read_fast, before.rw_read_fast);
    assert_eq!(after.rw_write_fast, before.rw_write_fast);
}
