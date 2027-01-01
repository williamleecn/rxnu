#![forbid(unsafe_code)]

//! Wave 17 Track 7 — `drv-ivshmem-pci` Inner `HwState` `IrqRwLock` Concurrent Shared-Read Tests.

extern crate alloc;

use alloc::sync::Arc;
use drv_ivshmem_pci::{encode_doorbell_reg, IvshmemPciController};
use rio_kit::ServiceInstance;
use rxnu_hal::sync::{snapshot_lock_stats, IrqRwLock};
use rxnu_osserialize::PropMap;
use std::sync::Barrier;
use std::thread;

#[test]
fn ivshmem_hwstate_eight_thread_shared_reads_use_rw_read_fast() {
    let ctrl = IvshmemPciController::from_simulated_for_test(42, 64 * 1024)
        .expect("simulated ivshmem controller");
    ctrl.write_intr_mask(0xA5A5_5A5A).expect("write intr mask");
    let expected_db = ctrl.ring_doorbell(3, 9).expect("ring doorbell");

    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let c = Arc::clone(&ctrl);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..2_000 {
                assert_eq!(c.last_vtd_fsts(), 0);
                assert_eq!(c.read_intr_mask().expect("read intr mask"), 0xA5A5_5A5A);
                let _ = c.read_intr_status().expect("read intr status");
                assert_eq!(c.read_doorbell_latch().expect("read doorbell"), expected_db);
            }
        }));
    }
    for h in handles {
        h.join().expect("reader thread must succeed");
    }
    let after = snapshot_lock_stats();
    let rw_read_fast = after.rw_read_fast.saturating_sub(before.rw_read_fast);
    let spin_fast = after.spin_fast.saturating_sub(before.spin_fast);
    assert!(rw_read_fast > 0, "expected rw_read_fast > 0, got {rw_read_fast}");
    assert_eq!(spin_fast, 0, "expected spin_fast == 0, got {spin_fast}");
}

#[test]
fn ivshmem_hwstate_concurrent_readers_and_writers_preserve_doorbell_mask() {
    let ctrl = IvshmemPciController::from_simulated_for_test(7, 64 * 1024)
        .expect("simulated ivshmem controller");
    ctrl.write_intr_mask(0x00FF_00FF).expect("init mask");

    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..6 {
        let c = Arc::clone(&ctrl);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..1_000 {
                let m = c.read_intr_mask().expect("read mask");
                assert!(m == 0x00FF_00FF || m == 0xFF00_FF00);
                let _ = c.read_doorbell_latch().expect("read doorbell");
                assert_eq!(c.last_vtd_fsts(), 0);
            }
        }));
    }
    for tid in 0..2u16 {
        let c = Arc::clone(&ctrl);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 0..100u16 {
                let mask = if (i + tid) % 2 == 0 { 0x00FF_00FF } else { 0xFF00_FF00 };
                c.write_intr_mask(mask).expect("write mask");
                let db = c.ring_doorbell(tid, i).expect("ring doorbell");
                assert_eq!(db, encode_doorbell_reg(tid, i));
            }
        }));
    }
    for h in handles {
        h.join().expect("stress thread must succeed");
    }
    let after = snapshot_lock_stats();
    let rw_read_fast = after.rw_read_fast.saturating_sub(before.rw_read_fast);
    let spin_fast = after.spin_fast.saturating_sub(before.spin_fast);
    assert!(rw_read_fast > 0, "expected rw_read_fast > 0, got {rw_read_fast}");
    // Only the 200 `ring_doorbell` calls hit `telemetry_seqlock.write()`'s internal spin lock;
    // the 6 reader threads on `IvshmemHwState` (`IrqRwLock`) contribute 0 `spin_fast`.
    assert!(spin_fast <= 200, "unexpected spin_fast from readers: {spin_fast}");
    assert_eq!(ctrl.telemetry_snapshot().doorbells_rung, 200);
}

#[test]
fn ivshmem_hwstate_shm_roundtrip_and_export_properties_rwlock() {
    let ctrl = IvshmemPciController::from_simulated_for_test(11, 32 * 1024)
        .expect("simulated ivshmem controller");
    let payload = b"wave17-track7-ivshmem-rwlock-ok";
    let written = ctrl.write_shm_at(128, payload).expect("write shm");
    assert_eq!(written, payload.len());

    let mut dst = [0u8; 31];
    let read = ctrl.read_shm_at(128, &mut dst).expect("read shm");
    assert_eq!(read, payload.len());
    assert_eq!(&dst, payload);

    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert!(props.get("IVPosition").is_some());
    assert!(props.get("ShmSizeBytes").is_some());
    assert!(props.get("ShmWrites").is_some());
    assert!(props.get("ShmReads").is_some());
}

#[test]
fn ivshmem_hwstate_bounds_check_preserved_under_rwlock() {
    let ctrl = IvshmemPciController::from_simulated_for_test(1, 4096)
        .expect("simulated ivshmem controller");
    let mut over = [0u8; 16];
    assert!(ctrl.read_shm_at(4096, &mut over).is_err());
    assert!(ctrl.write_shm_at(4090, &over).is_err());
    assert_eq!(ctrl.telemetry_snapshot().shm_reads, 0);
    assert_eq!(ctrl.telemetry_snapshot().shm_writes, 0);
}

#[test]
fn ivshmem_hwstate_try_write_nonblocking_semantics() {
    let lock = IrqRwLock::new(0u64);
    {
        let _r = lock.read();
        assert!(lock.try_write().is_none());
    }
    {
        let mut w = lock.try_write().expect("try_write must succeed when uncontended");
        *w = 99;
    }
    assert_eq!(*lock.read(), 99);
}

#[test]
fn ivshmem_hwstate_zero_spin_fast_on_sustained_shared_read_burst() {
    let ctrl = IvshmemPciController::from_simulated_for_test(5, 16 * 1024)
        .expect("simulated ivshmem controller");
    ctrl.write_intr_mask(0x1234_5678).expect("write mask");

    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let c = Arc::clone(&ctrl);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..500 {
                assert_eq!(c.read_intr_mask().expect("mask"), 0x1234_5678);
                assert_eq!(c.last_vtd_fsts(), 0);
            }
        }));
    }
    for h in handles {
        h.join().expect("burst reader must succeed");
    }
    let after = snapshot_lock_stats();
    assert!(after.rw_read_fast.saturating_sub(before.rw_read_fast) >= 4_000);
    assert_eq!(after.spin_fast.saturating_sub(before.spin_fast), 0);
}
