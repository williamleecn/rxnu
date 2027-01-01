#![forbid(unsafe_code)]

//! Wave 16 Track 6 integration tests verifying `IrqRwLock` upgrades and zero-lock empty
//! atomic mirrors on `IoHidEventServiceUserClient` (`drv-hid-input`).

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use drv_hid_input::{
    HidEventQueue, IoHidEventServiceUserClient, HID_EVENT_SERVICE_QUEUE_DATA_SIZE,
    HID_EVENT_SERVICE_QUEUE_PAGES,
};
use rio_kit::{TaskCredentials, UserClient};
use rxnu_hal::sync::{snapshot_lock_stats, IrqRwLock};
use rxnu_osserialize::{OsValue, PropMap};

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

#[test]
fn empty_esuc_property_reads_take_zero_locks() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let q = HidEventQueue::new();
    let extra_props = Arc::new(IrqRwLock::new(PropMap::new()));
    let uc = IoHidEventServiceUserClient::new(q, extra_props);

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        assert_eq!(uc.extra_prop_count(), 0);
        assert!(!uc.is_queue_mapped());
        assert!(uc.get_property("HIDMouseAcceleration").is_none());
        assert!(uc.get_property("HIDPointerButtonMode").is_none());
        assert!(uc.notification_port().is_none());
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
fn esuc_set_properties_and_shared_read_mirrors_update_cleanly() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let q = HidEventQueue::new();
    let extra_props = Arc::new(IrqRwLock::new(PropMap::new()));
    let uc = IoHidEventServiceUserClient::new(q, extra_props);

    assert_eq!(uc.extra_prop_count(), 0);
    assert!(!uc.is_queue_mapped());
    assert_eq!(uc.queue_header_u32(0), Some(HID_EVENT_SERVICE_QUEUE_DATA_SIZE));

    let creds = TaskCredentials::KERNEL_SELF;
    let update = OsValue::Dict(vec![
        ("HIDPointerButtonMode".to_string(), OsValue::u64(2)),
        ("HIDMouseAcceleration".to_string(), OsValue::u64(131_072)),
    ]);
    uc.set_properties(&creds, &update).unwrap();

    assert_eq!(uc.extra_prop_count(), 2);
    assert_eq!(
        uc.get_property("HIDPointerButtonMode").and_then(|v| v.as_u64()),
        Some(2)
    );
    assert_eq!(
        uc.get_property("HIDMouseAcceleration").and_then(|v| v.as_u64()),
        Some(131_072)
    );

    let grant = uc.client_memory_for_type(0, 0).unwrap();
    assert_eq!(grant.phys_frames.len(), HID_EVENT_SERVICE_QUEUE_PAGES);
    assert!(grant.writable);
    assert!(uc.is_queue_mapped());
}

#[test]
fn eight_thread_concurrent_esuc_property_and_queue_reads_use_rwlock() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let q = HidEventQueue::new();
    let extra_props = Arc::new(IrqRwLock::new(PropMap::new()));
    let uc = Arc::new(IoHidEventServiceUserClient::new(q, extra_props));
    let creds = TaskCredentials::KERNEL_SELF;
    let update = OsValue::Dict(vec![
        ("HIDPointerButtonMode".to_string(), OsValue::u64(1)),
        ("HIDMouseAcceleration".to_string(), OsValue::u64(65_536)),
    ]);
    uc.set_properties(&creds, &update).unwrap();

    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let u = Arc::clone(&uc);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..128 {
                assert_eq!(u.extra_prop_count(), 2);
                assert_eq!(
                    u.get_property("HIDPointerButtonMode").and_then(|v| v.as_u64()),
                    Some(1)
                );
                assert_eq!(u.queue_header_u32(0), Some(HID_EVENT_SERVICE_QUEUE_DATA_SIZE));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();

    assert_eq!(after.spin_fast, before.spin_fast);
    assert_eq!(after.spin_contended, before.spin_contended);
    assert!(after.rw_read_fast > before.rw_read_fast);
    assert_eq!(after.rw_write_fast, before.rw_write_fast);
}

#[test]
fn esuc_shared_read_memory_lookup_uses_rwlock_not_spinlock() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let q = HidEventQueue::new();
    let extra_props = Arc::new(IrqRwLock::new(PropMap::new()));
    let uc = IoHidEventServiceUserClient::new(q, extra_props);

    let before = snapshot_lock_stats();
    for _ in 0..8 {
        let grant = uc.client_memory_for_type(0, 0).unwrap();
        assert_eq!(grant.phys_frames.len(), HID_EVENT_SERVICE_QUEUE_PAGES);
        assert!(uc.is_queue_mapped());
    }
    let after = snapshot_lock_stats();

    assert_eq!(after.spin_fast, before.spin_fast);
    assert_eq!(after.spin_contended, before.spin_contended);
    assert!(after.rw_read_fast >= before.rw_read_fast + 8);
    assert_eq!(after.rw_write_fast, before.rw_write_fast);
}
