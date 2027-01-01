#![forbid(unsafe_code)]

//! Wave 14 Track 7 Integration Tests:
//! `GuardedFdSubsystem::ring` `IrqRwLock` upgrade with `recorded_violations` `AtomicUsize`
//! `0`-lock empty fast-paths, shared `.read()` snapshots, and 8-thread concurrent stress.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_bsd::guarded_fd::GuardedFdSubsystem;
use rxnu_bsd::guarded_fd_consts::{GUARD_EXC_RING_CAP, KGUARD_EXC_CLOSE, KGUARD_EXC_WRITE};
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};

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
fn empty_violation_ring_queries_take_zero_locks() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let sub = GuardedFdSubsystem::new();

    let before = snapshot_lock_stats();
    assert_eq!(sub.violation_ring_len(), 0);
    assert!(sub.recent_violations().is_empty());
    assert_eq!(sub.last_violation(), None);
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    assert_eq!(spin, 0, "empty ring queries must take 0 spin locks");
    assert_eq!(rw_read, 0, "empty ring queries must take 0 rw read locks");
    assert_eq!(rw_write, 0, "empty ring queries must take 0 rw write locks");
}

#[test]
fn populated_violation_ring_reads_use_shared_rw_read_locks_only() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let sub = GuardedFdSubsystem::new();

    let ev1 = sub.record_violation(101, 3, KGUARD_EXC_CLOSE, 0xDEAD, 0);
    let ev2 = sub.record_violation(101, 4, KGUARD_EXC_WRITE, 0xBEEF, 0);
    assert_eq!(sub.violation_ring_len(), 2);

    let before = snapshot_lock_stats();
    assert_eq!(sub.violation_ring_len(), 2);
    let snap = sub.recent_violations();
    let last = sub.last_violation();
    let after = snapshot_lock_stats();

    assert_eq!(snap, vec![ev1, ev2]);
    assert_eq!(last, Some(ev2));
    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    assert_eq!(spin, 0, "populated ring reads must take 0 spin locks");
    assert_eq!(rw_write, 0, "populated ring reads must take 0 rw write locks");
    assert!(rw_read >= 2, "expected shared rw_read acquisitions for snapshot+last, got {rw_read}");
}

#[test]
fn concurrent_8_thread_violation_ring_rwlock_stress() {
    let sub = Arc::new(GuardedFdSubsystem::new());
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();

    for tid in 0..8usize {
        let s = Arc::clone(&sub);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 0..64u64 {
                if tid % 2 == 0 {
                    s.record_violation(
                        (tid as u32) + 1,
                        (i as i32) & 0xF,
                        KGUARD_EXC_CLOSE,
                        0x1000 + i,
                        i,
                    );
                } else {
                    let len = s.violation_ring_len();
                    let snap = s.recent_violations();
                    assert!(len <= GUARD_EXC_RING_CAP);
                    assert!(snap.len() <= GUARD_EXC_RING_CAP);
                    if let Some(last) = s.last_violation() {
                        assert!(last.pid >= 1 && last.pid <= 8);
                    }
                }
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(sub.violation_ring_len(), GUARD_EXC_RING_CAP);
    assert_eq!(sub.recent_violations().len(), GUARD_EXC_RING_CAP);
    assert_eq!(sub.total_violations(), 4 * 64);
}
