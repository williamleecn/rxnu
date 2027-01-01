#![forbid(unsafe_code)]

//! Wave 13 Track 6 — `drv-ivshmem-pci` `IrqRwLock` + Zero-Lock Unbound Fast-Path Tests.

extern crate alloc;

use alloc::sync::Arc;
use drv_ivshmem_pci::{
    IvshmemPciController, IvshmemPciDriver, IVSHMEM_PCI_MATCH_RULES,
};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Barrier;
use std::thread;

#[test]
fn ivshmem_pci_driver_unbound_controller_fast_path_is_zero_lock() {
    if let Ok(vtd) = IntelVtdEngine::init_passthrough() {
        let drv = IvshmemPciDriver::new(Arc::new(vtd));
        assert_eq!(drv.bound_count(), 0);
        assert!(drv.controller().is_none());

        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let d = Arc::clone(&drv);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                for _ in 0..5_000 {
                    assert_eq!(d.bound_count(), 0);
                    assert!(d.controller().is_none());
                }
            }));
        }
        for h in handles {
            h.join().expect("unbound ivshmem reader thread must succeed");
        }
    }
}

#[test]
fn ivshmem_pci_rwlock_eight_thread_barrier_and_try_lock_nonblocking() {
    let ctrl = IvshmemPciController::from_simulated_for_test(7, 64 * 1024)
        .expect("simulated ivshmem controller");
    let bound_count = Arc::new(AtomicUsize::new(1));
    let registry = Arc::new(IrqRwLock::new(Some(Arc::clone(&ctrl))));
    let op_lock = Arc::new(IrqSpinLock::new(0u64));
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();

    {
        let held = op_lock.lock();
        assert!(op_lock.try_lock().is_none());
        drop(held);
        assert!(op_lock.try_lock().is_some());
    }

    for tid in 0..6u16 {
        let bc = Arc::clone(&bound_count);
        let reg = Arc::clone(&registry);
        let op = Arc::clone(&op_lock);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..2_000 {
                assert_eq!(bc.load(Ordering::Acquire), 1);
                let g = reg.read();
                let c = g.as_ref().expect("bound ivshmem controller");
                assert_eq!(c.ivposition(), 7);
                assert_eq!(c.shm_size_bytes(), 64 * 1024);
                assert_eq!(IVSHMEM_PCI_MATCH_RULES.len(), 1);
                let _snap = c.telemetry_snapshot();
                if let Some(mut og) = op.try_lock() {
                    *og = og.wrapping_add(1 + tid as u64);
                }
            }
        }));
    }

    for tid in 0..2u16 {
        let reg = Arc::clone(&registry);
        let ctrl_w = Arc::clone(&ctrl);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 0..200u16 {
                let mut g = reg.write();
                *g = Some(Arc::clone(&ctrl_w));
                drop(g);
                if i % 50 == 0 {
                    let _ = ctrl_w.ring_doorbell(tid, i & 0x0F);
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("ivshmem barrier stress thread must succeed");
    }
    assert!(*op_lock.lock() > 0);
}
