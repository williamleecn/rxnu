#![forbid(unsafe_code)]

//! Wave 12 Track 2 Integration Tests:
//! - `FsEventsWatcher` `IrqRwLock` + `Drop`-synced atomic mirrors (0-lock poll,
//!   `last_event_id`, empty `read_wire_packets`, and masked `enqueue_record`).
//! - `DiskImages2` `ACTIVE_DI2_UNITS` 16-shard 64B-aligned `IrqRwLock` table +
//!   `ACTIVE_DI2_UNIT_COUNT` 0-lock empty fast-paths.
//! - 8-thread `Barrier` concurrent stress across both subsystems.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::vfs::diskimages2_bridge::{
    active_di2_unit_count, di2_unit_shard_align, di2_unit_shard_index, is_di2_unit,
    try_eject_diskimages2_unit, DI2_UNIT_SHARDS,
};
use rxnu_bsd::vfs::fsevents::{FsEventRecord, FsEventsWatcher};
use rxnu_bsd::vfs::fsevents_consts::{
    FSE_CREATE_FILE, FSE_DELETE, FSE_IGNORE, FSE_MAX_EVENTS, FSE_REPORT,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};

static LOCK_STAT_SERIAL: Mutex<()> = Mutex::new(());

fn total_all_acqs(s: &LockStatSnapshot) -> u64 {
    s.spin_fast
        .saturating_add(s.spin_contended)
        .saturating_add(s.rw_read_fast)
        .saturating_add(s.rw_read_contended)
        .saturating_add(s.rw_write_fast)
        .saturating_add(s.rw_write_contended)
        .saturating_add(s.seqlock_reads)
}

fn assert_zero_locks(label: &str, f: impl FnOnce()) {
    let before = snapshot_lock_stats();
    f();
    let after = snapshot_lock_stats();
    let delta = total_all_acqs(&after).saturating_sub(total_all_acqs(&before));
    assert_eq!(delta, 0, "{label}: expected 0 lock acquisitions, got {delta}");
}

fn make_record(event_id: u64, event_type: i32, path: &str) -> FsEventRecord {
    FsEventRecord {
        event_id,
        event_type,
        pid: 42,
        primary_path: String::from(path),
        secondary_path: None,
        dev: 1,
        ino: event_id.wrapping_add(100),
        mode: 0o100644,
        uid: 0,
        gid: 0,
    }
}

#[test]
fn test_wave12_t2_di2_shard_alignment_and_distribution() {
    assert_eq!(DI2_UNIT_SHARDS, 16);
    assert!(
        di2_unit_shard_align() >= 64,
        "Di2UnitShard must be >= 64-byte cache-line aligned, got {}",
        di2_unit_shard_align()
    );
    let mut hits = [0usize; DI2_UNIT_SHARDS];
    for unit in 0..512u32 {
        let idx = di2_unit_shard_index(unit);
        assert!(idx < DI2_UNIT_SHARDS);
        hits[idx] += 1;
    }
    let non_empty = hits.iter().filter(|&&c| c > 0).count();
    assert_eq!(
        non_empty, DI2_UNIT_SHARDS,
        "SplitMix64 must spread 512 units across all 16 shards: {hits:?}"
    );
}

#[test]
fn test_wave12_t2_zero_lock_fast_paths() {
    let _serial = LOCK_STAT_SERIAL.lock().unwrap();

    // 1. FsEventsWatcher: report only FSE_CREATE_FILE; FSE_DELETE is ignored.
    let mut mask = [FSE_IGNORE; FSE_MAX_EVENTS];
    mask[FSE_CREATE_FILE as usize] = FSE_REPORT;
    let watcher = FsEventsWatcher::new(&mask, 64);

    let mut dst = [0u8; 256];
    let ignored_rec = make_record(1, FSE_DELETE, "/tmp/ignored.txt");

    assert_zero_locks("poll_readable_bytes empty", || {
        assert_eq!(watcher.poll_readable_bytes(), 0);
    });
    assert_zero_locks("last_event_id empty", || {
        assert_eq!(watcher.last_event_id(), 0);
    });
    assert_zero_locks("read_wire_packets empty", || {
        assert_eq!(watcher.read_wire_packets(&mut dst), Err(Errno::Eagain));
    });
    assert_zero_locks("enqueue_record masked out", || {
        assert!(!watcher.enqueue_record(&ignored_rec));
    });

    // Enqueue a reported event, then verify mirrors stay synced across enqueue + read drain.
    let reported_rec = make_record(7, FSE_CREATE_FILE, "/tmp/reported.txt");
    assert!(watcher.enqueue_record(&reported_rec));
    assert_zero_locks("last_event_id after enqueue", || {
        assert_eq!(watcher.last_event_id(), 7);
    });
    let expected_len = watcher.poll_readable_bytes();
    assert!(expected_len > 0);
    assert_zero_locks("poll_readable_bytes non-empty", || {
        assert_eq!(watcher.poll_readable_bytes(), expected_len);
    });

    let (written, count) = watcher.read_wire_packets(&mut dst).expect("read packet");
    assert_eq!(written, expected_len);
    assert_eq!(count, 1);

    assert_zero_locks("poll_readable_bytes after drain", || {
        assert_eq!(watcher.poll_readable_bytes(), 0);
    });
    assert_zero_locks("read_wire_packets after drain", || {
        assert_eq!(watcher.read_wire_packets(&mut dst), Err(Errno::Eagain));
    });

    // 2. DiskImages2 empty unit queries execute in 0 locks.
    let vfs = RamFs::new(false);
    let reg = Arc::new(IoRegistry::new());
    assert_eq!(active_di2_unit_count(), 0);
    assert_zero_locks("is_di2_unit empty", || {
        assert!(!is_di2_unit(999));
    });
    assert_zero_locks("try_eject_diskimages2_unit empty", || {
        assert_eq!(try_eject_diskimages2_unit(&vfs, Some(&reg), 999), Ok(false));
    });
}

#[test]
fn test_wave12_t2_eight_thread_barrier_concurrent_stress() {
    let mut mask = [FSE_IGNORE; FSE_MAX_EVENTS];
    mask[FSE_CREATE_FILE as usize] = FSE_REPORT;
    let watcher = FsEventsWatcher::new(&mask, 1024);
    let vfs = RamFs::new(false);
    let reg = Arc::new(IoRegistry::new());

    let threads = 8usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);

    for tid in 0..threads {
        let w = Arc::clone(&watcher);
        let v = Arc::clone(&vfs);
        let r = Arc::clone(&reg);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut buf = [0u8; 512];
            b.wait();
            for iter in 0..128u64 {
                let eid = (tid as u64) * 1000 + iter + 1;
                if tid % 2 == 0 {
                    let _ = w.enqueue_record(&make_record(eid, FSE_CREATE_FILE, "/tmp/s.txt"));
                    let _ = w.enqueue_record(&make_record(eid, FSE_DELETE, "/tmp/skip.txt"));
                } else {
                    let _ = w.poll_readable_bytes();
                    let _ = w.last_event_id();
                    let _ = w.read_wire_packets(&mut buf);
                }
                assert!(!is_di2_unit((iter as u32) + 100));
                assert_eq!(
                    try_eject_diskimages2_unit(&v, Some(&r), (iter as u32) + 100),
                    Ok(false)
                );
            }
        }));
    }

    for h in handles {
        h.join().expect("stress thread panicked");
    }

    // Drain any remaining queued packets and ensure mirrors return to 0.
    let mut drain = [0u8; 4096];
    while watcher.poll_readable_bytes() > 0 {
        if watcher.read_wire_packets(&mut drain).is_err() {
            break;
        }
    }
    assert_eq!(watcher.poll_readable_bytes(), 0);
    assert!(watcher.last_event_id() > 0);
    assert_eq!(active_di2_unit_count(), 0);
}
