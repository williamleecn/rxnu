#![forbid(unsafe_code)]

//! Wave 9 Track 9 integration tests for lock-free empty `HidEventQueue` / `VirtioHidDriver`
//! fast-paths, `Drop`-synced `pending_count` invariants, and 8-thread concurrent stress.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use drv_hid_input::{
    HidEventQueue, HidEventWire, VirtioHidDriver, ABS_X, ABS_Y, HID_EV_ABS, HID_EV_KEY,
    HID_EV_SYN, KEY_R,
};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::snapshot_lock_stats;

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

#[test]
fn empty_hid_queue_and_driver_fastpaths_take_zero_locks() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let q = HidEventQueue::new();
    let drv_opt = IntelVtdEngine::init_passthrough()
        .ok()
        .map(|vtd| VirtioHidDriver::new(Arc::new(vtd), Arc::clone(&q)));

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        assert_eq!(q.len(), 0);
        assert!(q.is_empty());
        assert_eq!(q.readable_bytes(), 0);
        assert!(q.pop_event().is_none());
        assert!(q.drain_events().is_empty());
        let mut wire = [0u8; 64];
        assert_eq!(q.read_wire_bytes(&mut wire), 0);
        assert!(q.attached_hid_system().is_none());
        assert!(!q.flush_deferred_hid_notify());

        if let Some(ref drv) = drv_opt {
            assert_eq!(drv.device_count(), 0);
            assert!(drv.device().is_none());
            assert!(drv.devices().is_empty());
            assert_eq!(drv.poll_all_devices(), 0);
        }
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
fn pending_count_stays_exact_across_push_pop_wire_drain_and_overflow() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let q = HidEventQueue::new();

    q.push_event(HID_EV_KEY, KEY_R, 1);
    assert_eq!(q.len(), 1);
    assert!(!q.is_empty());
    assert_eq!(q.readable_bytes(), HidEventWire::SIZE);

    q.push_coalesced_abs_move(Some(1000), Some(2000));
    assert_eq!(q.len(), 3);
    assert_eq!(q.readable_bytes(), 3 * HidEventWire::SIZE);

    let first = q.pop_event().expect("expected key event");
    assert_eq!((first.ev_type, first.code, first.value), (HID_EV_KEY, KEY_R, 1));
    assert_eq!(q.len(), 2);

    let mut wire = [0u8; HidEventWire::SIZE];
    assert_eq!(q.read_wire_bytes(&mut wire), HidEventWire::SIZE);
    let second = HidEventWire::decode(&wire).expect("valid wire event");
    assert_eq!((second.ev_type, second.code, second.value), (HID_EV_ABS, ABS_X, 1000));
    assert_eq!(q.len(), 1);

    let rest = q.drain_events();
    assert_eq!(rest.len(), 1);
    assert_eq!((rest[0].ev_type, rest[0].code, rest[0].value), (HID_EV_ABS, ABS_Y, 2000));
    assert_eq!(q.len(), 0);
    assert!(q.is_empty());
    assert_eq!(q.readable_bytes(), 0);

    // Overflow cap at 256 events must keep `pending_count` strictly equal to 256.
    for i in 0..320 {
        q.push_event(HID_EV_KEY, KEY_R, i);
    }
    assert_eq!(q.len(), 256);
    assert_eq!(q.readable_bytes(), 256 * HidEventWire::SIZE);

    let drained = q.drain_events();
    assert_eq!(drained.len(), 256);
    assert_eq!(q.len(), 0);
    assert!(q.is_empty());
    assert_eq!(q.pop_event(), None);
}

#[test]
fn eight_thread_barrier_concurrent_hid_producer_consumer_stress() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let q = HidEventQueue::new();
    let barrier = Arc::new(Barrier::new(8));
    let produced = Arc::new(AtomicUsize::new(0));
    let consumed = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(8);

    const EVENTS_PER_PRODUCER: usize = 400;

    for tid in 0..4usize {
        let q = Arc::clone(&q);
        let barrier = Arc::clone(&barrier);
        let produced = Arc::clone(&produced);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..EVENTS_PER_PRODUCER {
                if i % 5 == 0 {
                    q.push_coalesced_abs_move(Some((i * 17) as i32), Some((tid * 31 + i) as i32));
                    produced.fetch_add(2, Ordering::Relaxed);
                } else {
                    q.push_event(HID_EV_KEY, KEY_R, (i & 1) as i32);
                    produced.fetch_add(1, Ordering::Relaxed);
                }
            }
            q.push_event(HID_EV_SYN, 0, 0);
            produced.fetch_add(1, Ordering::Relaxed);
        }));
    }

    for tid in 0..4usize {
        let q = Arc::clone(&q);
        let barrier = Arc::clone(&barrier);
        let consumed = Arc::clone(&consumed);
        handles.push(thread::spawn(move || {
            barrier.wait();
            let mut local = 0usize;
            for iter in 0..(EVENTS_PER_PRODUCER * 2) {
                if (iter + tid) % 3 == 0 {
                    local += q.drain_events().len();
                } else if q.pop_event().is_some() {
                    local += 1;
                }
            }
            consumed.fetch_add(local, Ordering::Relaxed);
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    let tail = q.drain_events().len();
    let total_consumed = consumed.fetch_add(tail, Ordering::Relaxed) + tail;
    let total_produced = produced.load(Ordering::Relaxed);

    assert_eq!(q.len(), 0);
    assert!(q.is_empty());
    assert_eq!(q.readable_bytes(), 0);
    assert!(q.pop_event().is_none());
    assert!(total_consumed <= total_produced);
    assert!(total_consumed > 0);
}
