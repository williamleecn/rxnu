#![forbid(unsafe_code)]

//! Wave 44 Track 9 Integration Tests:
//! Zero-Lock `IOSURFACE_TASK_VA_CACHE` Process-Exit Fast-Path &
//! `IOPMrootDomain` Shared-Read Prune Pre-Check Fast-Path (8-Thread Stress).

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use std::sync::{Barrier, Mutex};
use std::thread;

use rio_kit::{IoPmRootDomainService, ServiceInstance, TaskCredentials};
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_mig_iokit::{
    cleanup_iosurface_va_cache_for_pid, iosurface_va_cache_count_for_pid,
};

static TEST_SERIAL: Mutex<()> = Mutex::new(());

fn lock_deltas(before: &LockStatSnapshot, after: &LockStatSnapshot) -> (u64, u64, u64) {
    let spin = after.spin_fast.saturating_sub(before.spin_fast)
        + after.spin_contended.saturating_sub(before.spin_contended);
    let rw_read = after.rw_read_fast.saturating_sub(before.rw_read_fast)
        + after.rw_read_contended.saturating_sub(before.rw_read_contended);
    let rw_write = after.rw_write_fast.saturating_sub(before.rw_write_fast)
        + after.rw_write_contended.saturating_sub(before.rw_write_contended);
    (spin, rw_read, rw_write)
}

#[test]
fn concurrent_8_thread_iosurface_exit_empty_table_zero_locks() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(8);
    for tid in 0..8u32 {
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 0..128u32 {
                let pid = 10_000 + tid * 1000 + i;
                cleanup_iosurface_va_cache_for_pid(pid);
                assert_eq!(iosurface_va_cache_count_for_pid(pid), 0);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();
    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);

    assert_eq!(spin, 0, "empty IOSurface VA cache exit must take 0 spinlocks");
    assert_eq!(rw_read, 0, "empty IOSurface VA cache exit must take 0 rw read locks");
    assert_eq!(rw_write, 0, "empty IOSurface VA cache exit must take 0 rw write locks");
}

#[test]
fn concurrent_8_thread_iopm_new_user_client_zero_writelock() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let pm = IoPmRootDomainService::new();
    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(8);
    for tid in 0..8u32 {
        let svc = Arc::clone(&pm);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let creds = TaskCredentials::KERNEL_SELF;
            let mut clients = Vec::with_capacity(64);
            b.wait();
            for _ in 0..64 {
                let uc = svc.new_user_client(&creds, tid & 3, None).unwrap();
                clients.push(uc);
            }
            clients
        }));
    }
    let mut all_clients = Vec::with_capacity(8 * 64);
    for h in handles {
        all_clients.extend(h.join().unwrap());
    }
    let after = snapshot_lock_stats();
    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);

    assert_eq!(pm.open_client_count(), (8 * 64) as u64);
    assert_eq!(spin, 0, "IOPM new_user_client steady-state must take 0 spinlocks");
    assert_eq!(rw_write, 0, "IOPM new_user_client steady-state must take 0 rw write locks");
    assert!(
        rw_read >= (8 * 64) as u64,
        "expected >= {} rw_read acquisitions, got {rw_read}",
        8 * 64
    );

    // Close all clients and verify zero write locks during client_close as well.
    let before_close = snapshot_lock_stats();
    for uc in all_clients {
        uc.client_close();
    }
    let after_close = snapshot_lock_stats();
    let (spin_c, rw_read_c, rw_write_c) = lock_deltas(&before_close, &after_close);
    assert_eq!(pm.open_client_count(), 0);
    assert_eq!(spin_c, 0, "IOPM client_close steady-state must take 0 spinlocks");
    assert_eq!(rw_write_c, 0, "IOPM client_close steady-state must take 0 rw write locks");
    assert!(rw_read_c >= (8 * 64) as u64);
}

#[test]
fn concurrent_8_thread_iopm_notify_port_count_zero_writelock() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let pm = IoPmRootDomainService::new();
    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let svc = Arc::clone(&pm);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..128 {
                assert_eq!(svc.notify_port_count(), 0);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();
    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);

    assert_eq!(spin, 0, "IOPM notify_port_count must take 0 spinlocks");
    assert_eq!(rw_write, 0, "IOPM notify_port_count must take 0 rw write locks");
    assert!(
        rw_read >= (8 * 128) as u64,
        "expected >= {} rw_read acquisitions, got {rw_read}",
        8 * 128
    );
}

#[test]
fn concurrent_8_thread_iopm_prune_inactive_notify_ports_zero_writelock() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let pm = IoPmRootDomainService::new();
    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let svc = Arc::clone(&pm);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..128 {
                assert_eq!(svc.prune_inactive_notify_ports(), 0);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();
    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);

    assert_eq!(spin, 0, "IOPM prune_inactive_notify_ports must take 0 spinlocks");
    assert_eq!(rw_write, 0, "IOPM prune_inactive_notify_ports must take 0 rw write locks");
    assert!(
        rw_read >= (8 * 128) as u64,
        "expected >= {} rw_read acquisitions, got {rw_read}",
        8 * 128
    );
}
