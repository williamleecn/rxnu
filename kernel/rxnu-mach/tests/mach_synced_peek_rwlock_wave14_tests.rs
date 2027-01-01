#![forbid(unsafe_code)]

//! Wave 14 Track 7 Integration Tests:
//! `SyncedMsgQueue` / `TrackedNotifyOption` / `TrackedNotifyVec` `IrqRwLock` upgrades,
//! `0`-lock empty/absent fast-paths, shared `.read()` peeks, and 8-thread concurrent stress.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_mach::{IpcPort, MachMessage, PortName};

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

fn sample_msg(id: i32) -> MachMessage {
    MachMessage {
        msgh_bits: 0x13,
        msgh_id: id,
        remote_port: PortName(1),
        local_port: PortName(0),
        payload: vec![id as u8; 16],
    }
}

#[test]
fn empty_port_peek_and_watcher_count_take_zero_locks() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let port = IpcPort::new_message_queue();

    let before = snapshot_lock_stats();
    assert_eq!(port.peek_message(0), None);
    assert_eq!(port.peek_message(1), None);
    assert_eq!(port.dead_name_watcher_count(), 0);
    assert_eq!(port.notify_mask(), 0);
    assert_eq!(port.queued_msg_count(), 0);
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    assert_eq!(spin, 0, "empty port checks must take 0 spin locks");
    assert_eq!(rw_read, 0, "empty port checks must take 0 rw read locks");
    assert_eq!(rw_write, 0, "empty port checks must take 0 rw write locks");
}

#[test]
fn populated_peek_and_watcher_count_use_shared_rw_read_locks_only() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let port = IpcPort::new_message_queue();
    let watcher = IpcPort::new_message_queue();

    port.enqueue_message(sample_msg(42)).unwrap();
    port.enqueue_message(sample_msg(99)).unwrap();
    port.register_dead_name_watcher(Arc::clone(&watcher), PortName(7));

    let before = snapshot_lock_stats();
    let p0 = port.peek_message(0).expect("head message");
    assert_eq!(p0.2, 42);
    let p1 = port.peek_message(1).expect("second message");
    assert_eq!(p1.2, 99);
    assert_eq!(port.dead_name_watcher_count(), 1);
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    assert_eq!(spin, 0, "populated peek/watcher_count must take 0 spin locks");
    assert_eq!(rw_write, 0, "populated peek/watcher_count must take 0 rw write locks");
    assert!(rw_read >= 3, "expected at least 3 shared rw_read acquisitions, got {rw_read}");

    // Drain and verify Drop-synced atomic returns to 0-lock empty fast-path.
    assert!(port.dequeue_message().is_some());
    assert!(port.dequeue_message().is_some());
    let before2 = snapshot_lock_stats();
    assert_eq!(port.peek_message(0), None);
    let after2 = snapshot_lock_stats();
    assert_eq!(lock_deltas(&before2, &after2), (0, 0, 0));
}

#[test]
fn concurrent_8_thread_enqueue_peek_dequeue_and_notify_stress() {
    let port = Arc::new(IpcPort::new_message_queue());
    let watcher = IpcPort::new_message_queue();
    port.register_dead_name_watcher(Arc::clone(&watcher), PortName(11));

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for tid in 0..8usize {
        let p = Arc::clone(&port);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 0..100i32 {
                if tid % 2 == 0 {
                    p.enqueue_message(sample_msg((tid as i32) * 1000 + i)).unwrap();
                } else {
                    let _ = p.peek_message(0);
                    let _ = p.dead_name_watcher_count();
                    let _ = p.dequeue_message();
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    while port.dequeue_message().is_some() {}
    assert_eq!(port.queued_msg_count(), 0);
    assert_eq!(port.peek_message(0), None);
    assert_eq!(port.dead_name_watcher_count(), 1);
}
