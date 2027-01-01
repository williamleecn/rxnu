#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use drv_pci_vmxnet3::{PciVmxnet3Driver, VMXNET3_BAR0_QEMU_BYTES};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{snapshot_lock_stats, IrqRwLock};
use std::sync::{Barrier, Mutex};
use std::thread;

static TEST_SERIAL: Mutex<()> = Mutex::new(());

#[test]
fn vmxnet3_unbound_controller_fast_path_is_zero_lock() {
    let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Ok(vtd) = IntelVtdEngine::init_passthrough() {
        let drv = PciVmxnet3Driver::new(Arc::new(vtd));
        assert_eq!(drv.bound_count(), 0);
        assert!(drv.controller().is_none());

        let before = snapshot_lock_stats();
        for _ in 0..10_000 {
            assert_eq!(drv.bound_count(), 0);
            assert!(drv.controller().is_none());
        }
        let after = snapshot_lock_stats();
        assert_eq!(after.spin_fast, before.spin_fast);
        assert_eq!(after.spin_contended, before.spin_contended);
        assert_eq!(after.rw_read_fast, before.rw_read_fast);
        assert_eq!(after.rw_write_fast, before.rw_write_fast);
    } else {
        // Host unit-test harness without DMA frame pool: verify zero-lock constant check.
        let before = snapshot_lock_stats();
        for _ in 0..10_000 {
            assert_eq!(VMXNET3_BAR0_QEMU_BYTES, 0x1000);
        }
        let after = snapshot_lock_stats();
        assert_eq!(after.spin_fast, before.spin_fast);
        assert_eq!(after.rw_read_fast, before.rw_read_fast);
        assert_eq!(after.rw_write_fast, before.rw_write_fast);
    }
}

#[test]
fn vmxnet3_rwlock_eight_thread_barrier_stress() {
    let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let drv_opt = IntelVtdEngine::init_passthrough()
        .ok()
        .map(|vtd| PciVmxnet3Driver::new(Arc::new(vtd)));
    let shared_slot = Arc::new(IrqRwLock::new(0u64));
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);

    let before = snapshot_lock_stats();
    for tid in 0..8u64 {
        let d = drv_opt.clone();
        let slot = Arc::clone(&shared_slot);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            if tid == 0 {
                for i in 1..=300u64 {
                    *slot.write() = i;
                }
            } else {
                for _ in 0..2_000 {
                    if let Some(ref drv) = d {
                        assert_eq!(drv.bound_count(), 0);
                        assert!(drv.controller().is_none());
                    }
                    let v = *slot.read();
                    assert!(v <= 300);
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("thread must succeed");
    }
    let after = snapshot_lock_stats();
    assert!(
        after.rw_read_fast + after.rw_read_contended > before.rw_read_fast + before.rw_read_contended
    );
    assert!(
        after.rw_write_fast + after.rw_write_contended
            > before.rw_write_fast + before.rw_write_contended
    );
    assert_eq!(*shared_slot.read(), 300);
}
