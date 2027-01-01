#![forbid(unsafe_code)]

//! Wave 13 Track 4 integration tests for zero-lock empty `HidEventQueue` fast-paths
//! and `VirtioHidDevice` non-blocking `try_poll_events()`.

use std::sync::{Arc, Mutex};

use drv_hid_input::{
    HidEventQueue, HidEventWire, VirtioHidDriver, HID_EV_KEY, KEY_R,
};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::snapshot_lock_stats;

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

#[test]
fn empty_event_queue_operations_take_zero_locks() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let q = HidEventQueue::new();
    let mut wire = [0u8; 64];

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        assert_eq!(q.len(), 0);
        assert!(q.is_empty());
        assert_eq!(q.readable_bytes(), 0);
        assert!(q.pop_event().is_none());
        assert!(q.drain_events().is_empty());
        assert_eq!(q.read_wire_bytes(&mut wire), 0);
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
fn nonempty_queue_transitions_back_to_zero_lock_empty_fastpath() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let q = HidEventQueue::new();

    q.push_event(HID_EV_KEY, KEY_R, 1);
    assert_eq!(q.len(), 1);
    assert_eq!(q.readable_bytes(), HidEventWire::SIZE);
    let popped = q.pop_event().expect("expected queued event");
    assert_eq!((popped.ev_type, popped.code, popped.value), (HID_EV_KEY, KEY_R, 1));
    assert!(q.is_empty());

    let before = snapshot_lock_stats();
    let mut wire = [0u8; 32];
    assert!(q.pop_event().is_none());
    assert!(q.drain_events().is_empty());
    assert_eq!(q.readable_bytes(), 0);
    assert_eq!(q.read_wire_bytes(&mut wire), 0);
    let after = snapshot_lock_stats();

    assert_eq!(after.spin_fast, before.spin_fast);
    assert_eq!(after.rw_read_fast, before.rw_read_fast);
    assert_eq!(after.rw_write_fast, before.rw_write_fast);
}

#[test]
fn empty_driver_poll_all_devices_takes_zero_locks() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let q = HidEventQueue::new();
    let Ok(vtd) = IntelVtdEngine::init_passthrough() else {
        return;
    };
    let drv = VirtioHidDriver::new(Arc::new(vtd), q);

    let before = snapshot_lock_stats();
    for _ in 0..32 {
        assert_eq!(drv.poll_all_devices(), 0);
    }
    let after = snapshot_lock_stats();

    assert_eq!(after.spin_fast, before.spin_fast);
    assert_eq!(after.rw_read_fast, before.rw_read_fast);
    assert_eq!(after.rw_write_fast, before.rw_write_fast);
}
