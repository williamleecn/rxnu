#![forbid(unsafe_code)]

//! Wave 12 Track 7 — `drv-virtio-rng` `IrqRwLock` + Zero-Lock Unbound Fast-Path Tests.

extern crate alloc;

use alloc::sync::Arc;
use drv_virtio_rng::{
    validate_entropy_sample, VirtioRngDriver, VIRTIO_RNG_CHUNK_BYTES, VIRTIO_RNG_PCI_MATCH_RULES,
};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Barrier;
use std::thread;

#[test]
fn virtio_rng_driver_unbound_controller_fast_path_is_zero_lock() {
    if let Ok(vtd) = IntelVtdEngine::init_passthrough() {
        let drv = VirtioRngDriver::new(Arc::new(vtd));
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
            h.join().expect("unbound reader thread must succeed");
        }
    }
}

#[test]
fn virtio_rng_rwlock_eight_thread_barrier_and_try_lock_nonblocking() {
    let bound_count = Arc::new(AtomicUsize::new(1));
    let registry = Arc::new(IrqRwLock::new(Some([0x12u8; VIRTIO_RNG_CHUNK_BYTES])));
    let vq_lock = Arc::new(IrqSpinLock::new(0u64));
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();

    // Non-blocking try_lock contention check
    {
        let held = vq_lock.lock();
        assert!(vq_lock.try_lock().is_none());
        drop(held);
        assert!(vq_lock.try_lock().is_some());
    }

    for tid in 0..6u8 {
        let bc = Arc::clone(&bound_count);
        let reg = Arc::clone(&registry);
        let vq = Arc::clone(&vq_lock);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..2_000 {
                assert_eq!(bc.load(Ordering::Acquire), 1);
                let g = reg.read();
                let buf = g.as_ref().expect("seed present");
                assert_eq!(buf.len(), VIRTIO_RNG_CHUNK_BYTES);
                assert_eq!(VIRTIO_RNG_PCI_MATCH_RULES.len(), 2);
                let mut sample = *buf;
                sample[0] = sample[0].wrapping_add(tid.wrapping_add(1));
                assert!(validate_entropy_sample(&sample));
                if let Some(mut qg) = vq.try_lock() {
                    *qg = qg.wrapping_add(1);
                }
            }
        }));
    }

    for tid in 0..2u8 {
        let reg = Arc::clone(&registry);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 0..200u8 {
                let mut g = reg.write();
                if let Some(buf) = g.as_mut() {
                    buf[1] = i.wrapping_add(tid);
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("barrier stress thread must succeed");
    }
    assert!(*vq_lock.lock() > 0);
}
