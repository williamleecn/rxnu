#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use drv_intel_hda::{decode_hda_pcm_format, encode_hda_pcm_format, IntelHdaDriver};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{snapshot_lock_stats, IrqRwLock};
use std::sync::{Barrier, Mutex};
use std::thread;

static TEST_SERIAL: Mutex<()> = Mutex::new(());

#[test]
fn intel_hda_unbound_controller_fast_path_is_zero_lock() {
    let _serial = TEST_SERIAL.lock().unwrap();
    if let Ok(vtd) = IntelVtdEngine::init_passthrough() {
        let drv = IntelHdaDriver::new(Arc::new(vtd));
        assert_eq!(drv.bound_count(), 0);
        assert!(drv.controller().is_none());

        let inner_before = snapshot_lock_stats();
        for _ in 0..10_000 {
            assert_eq!(drv.bound_count(), 0);
            assert!(drv.controller().is_none());
        }
        let inner_after = snapshot_lock_stats();
        assert_eq!(inner_after.spin_fast, inner_before.spin_fast);
        assert_eq!(inner_after.spin_contended, inner_before.spin_contended);
        assert_eq!(inner_after.rw_read_fast, inner_before.rw_read_fast);
        assert_eq!(inner_after.rw_write_fast, inner_before.rw_write_fast);
    } else {
        // Host unit-test harness without DMA frame pool: verify zero-lock format codec path.
        let before = snapshot_lock_stats();
        for _ in 0..10_000 {
            let enc = encode_hda_pcm_format(48_000, 16, 2).expect("valid format");
            assert_eq!(decode_hda_pcm_format(enc), (48_000, 16, 2));
        }
        let after = snapshot_lock_stats();
        assert_eq!(after.spin_fast, before.spin_fast);
        assert_eq!(after.rw_read_fast, before.rw_read_fast);
        assert_eq!(after.rw_write_fast, before.rw_write_fast);
    }
}

#[test]
fn intel_hda_rwlock_eight_thread_barrier_stress() {
    let _serial = TEST_SERIAL.lock().unwrap();
    let drv_opt = IntelVtdEngine::init_passthrough()
        .ok()
        .map(|vtd| IntelHdaDriver::new(Arc::new(vtd)));
    let shared_fmt = Arc::new(IrqRwLock::new(
        encode_hda_pcm_format(48_000, 16, 2).expect("valid format"),
    ));
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);

    for tid in 0..8usize {
        let d = drv_opt.clone();
        let fmt = Arc::clone(&shared_fmt);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            if tid == 0 {
                for rate in [44_100u32, 48_000, 96_000].into_iter().cycle().take(300) {
                    let enc = encode_hda_pcm_format(rate, 16, 2).expect("valid format");
                    *fmt.write() = enc;
                }
            } else {
                for _ in 0..2_000 {
                    if let Some(ref drv) = d {
                        assert_eq!(drv.bound_count(), 0);
                        assert!(drv.controller().is_none());
                    }
                    let cur = *fmt.read();
                    let (rate, bits, ch) = decode_hda_pcm_format(cur);
                    assert!(rate == 44_100 || rate == 48_000 || rate == 96_000);
                    assert_eq!(bits, 16);
                    assert_eq!(ch, 2);
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("thread must succeed");
    }
}
