#![forbid(unsafe_code)]

//! Wave 15 Track 7 — Integration Tests for:
//! - `ShardedScmRightsTable` 16-shard 64B `IrqRwLock` + global/per-shard `active_bundles` fast-path
//! - `ShardedPathOverrideMap` 16-shard 64B `IrqRwLock` + per-shard count & shared concurrent reads
//! - `RamFs::console_capture` `IrqRwLock` + atomic length mirror & concurrent reader snapshots
//! - `OsLogSubsystem::firehose_buf` `IrqRwLock` + atomic `firehose_len` / `firehose_events` mirrors

use std::sync::Arc;
use std::thread;

use rxnu_bsd::vfs::oslog_consts::{FIREHOSE_KERNEL_BUFFER_BYTES, OS_LOG_TYPE_DEFAULT};
use rxnu_bsd::vfs::sharded_overrides::{
    scm_rights_shard_align, vfs_override_path_shard_index, vfs_override_shard_align,
    vfs_scm_rights_shard_index, VFS_OVERRIDE_SHARDS,
};
use rxnu_bsd::vfs::{OpenFile, OsLogSubsystem, RamFs, VfsEntry};

fn dummy_file(vfs: &Arc<RamFs>) -> Arc<OpenFile> {
    OpenFile::new(VfsEntry::CharNull, 0, 0, vfs)
}

#[test]
fn test_shard_alignments_are_64_byte_cacheline_aligned() {
    assert_eq!(VFS_OVERRIDE_SHARDS, 16);
    assert!(
        vfs_override_shard_align() >= 64,
        "ShardedPathOverrideMap shard must be >= 64B aligned, got {}",
        vfs_override_shard_align()
    );
    assert!(
        scm_rights_shard_align() >= 64,
        "ShardedScmRightsTable shard must be >= 64B aligned, got {}",
        scm_rights_shard_align()
    );
}

#[test]
fn test_scm_rights_zero_lock_global_and_per_shard_transitions() {
    let vfs = RamFs::new(false);
    assert_eq!(vfs.scm_rights_active_queues(), 0);
    assert_eq!(vfs.scm_rights_active_bundles(), 0);
    for idx in 0..VFS_OVERRIDE_SHARDS {
        assert_eq!(vfs.scm_rights_shard_bundles(idx), 0);
    }

    // Empty fast-path returns immediately without altering counters.
    assert!(!vfs.peek_scm_rights(10));
    assert!(vfs.pop_scm_rights(10).is_none());
    vfs.pop_back_scm_rights(10);
    assert_eq!(vfs.clear_scm_rights_for_socket(10), 0);

    // Push two bundles to socket 42.
    let s1 = 42u32;
    let shard1 = vfs_scm_rights_shard_index(s1);
    vfs.push_scm_rights(s1, vec![dummy_file(&vfs)]);
    vfs.push_scm_rights(s1, vec![dummy_file(&vfs), dummy_file(&vfs)]);

    assert_eq!(vfs.scm_rights_active_queues(), 1);
    assert_eq!(vfs.scm_rights_active_bundles(), 2);
    assert_eq!(vfs.scm_rights_shard_bundles(shard1), 2);
    assert!(vfs.peek_scm_rights(s1));

    // Other 15 shards remain empty (0-lock fast-path).
    for idx in 0..VFS_OVERRIDE_SHARDS {
        if idx != shard1 {
            assert_eq!(vfs.scm_rights_shard_bundles(idx), 0);
        }
    }

    // Pick a socket guaranteed to hash to a different shard.
    let other_sid = (100u32..1000)
        .find(|&sid| vfs_scm_rights_shard_index(sid) != shard1)
        .expect("find distinct shard socket");
    assert!(!vfs.peek_scm_rights(other_sid));
    assert!(vfs.pop_scm_rights(other_sid).is_none());
    assert_eq!(vfs.clear_scm_rights_for_socket(other_sid), 0);

    // Pop front returns first bundle (1 fd).
    let popped = vfs.pop_scm_rights(s1).expect("pop first bundle");
    assert_eq!(popped.len(), 1);
    assert_eq!(vfs.scm_rights_active_queues(), 1);
    assert_eq!(vfs.scm_rights_active_bundles(), 1);
    assert_eq!(vfs.scm_rights_shard_bundles(shard1), 1);

    // Pop back drains remaining bundle and removes socket queue.
    vfs.pop_back_scm_rights(s1);
    assert_eq!(vfs.scm_rights_active_queues(), 0);
    assert_eq!(vfs.scm_rights_active_bundles(), 0);
    assert_eq!(vfs.scm_rights_shard_bundles(shard1), 0);
    assert!(!vfs.peek_scm_rights(s1));

    // Socket-close cleanup drains multiple bundles cleanly.
    vfs.push_scm_rights(s1, vec![dummy_file(&vfs)]);
    vfs.push_scm_rights(s1, vec![dummy_file(&vfs)]);
    vfs.push_scm_rights(s1, vec![dummy_file(&vfs)]);
    assert_eq!(vfs.scm_rights_active_bundles(), 3);
    assert_eq!(vfs.clear_scm_rights_for_socket(s1), 3);
    assert_eq!(vfs.scm_rights_active_bundles(), 0);
    assert_eq!(vfs.scm_rights_active_queues(), 0);
    assert_eq!(vfs.scm_rights_shard_bundles(shard1), 0);
}

#[test]
fn test_scm_rights_concurrent_multishard_stress() {
    let vfs = RamFs::new(false);
    let mut handles = Vec::new();
    for t in 0..8u32 {
        let v = Arc::clone(&vfs);
        handles.push(thread::spawn(move || {
            let sid = 500 + t * 17;
            for _ in 0..40 {
                assert!(!v.peek_scm_rights(99_999 + t));
                v.push_scm_rights(sid, vec![dummy_file(&v)]);
                assert!(v.peek_scm_rights(sid));
                let got = v.pop_scm_rights(sid);
                assert!(got.is_some());
            }
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }
    assert_eq!(vfs.scm_rights_active_bundles(), 0);
    assert_eq!(vfs.scm_rights_active_queues(), 0);
    for idx in 0..VFS_OVERRIDE_SHARDS {
        assert_eq!(vfs.scm_rights_shard_bundles(idx), 0);
    }
}

#[test]
fn test_path_override_map_per_shard_counts_and_concurrent_reads() {
    let vfs = RamFs::new(false);
    assert_eq!(vfs.path_override_active_counts(), (0, 0, 0, 0));

    let keys: Vec<String> = (0..32).map(|i| format!("/tmp/w15_flag_{i}")).collect();
    for (i, k) in keys.iter().enumerate() {
        assert!(vfs.set_bsd_flags_override(k.clone(), 0x100 + i as u32).is_none());
    }
    let (_, bsd_count, _, _) = vfs.path_override_active_counts();
    assert_eq!(bsd_count, keys.len());

    let shard_sum: usize = (0..VFS_OVERRIDE_SHARDS)
        .map(|idx| vfs.bsd_flags_shard_count(idx))
        .sum();
    assert_eq!(shard_sum, keys.len());

    // Updating an existing key must not double-count.
    let first = &keys[0];
    let first_shard = vfs_override_path_shard_index(first);
    let before_shard = vfs.bsd_flags_shard_count(first_shard);
    assert_eq!(vfs.set_bsd_flags_override(first.clone(), 0x999), Some(0x100));
    assert_eq!(vfs.bsd_flags_shard_count(first_shard), before_shard);

    // Concurrent shared reads across 4 threads.
    let mut readers = Vec::new();
    for _ in 0..4 {
        let v = Arc::clone(&vfs);
        let ks = keys.clone();
        readers.push(thread::spawn(move || {
            for _ in 0..50 {
                assert_eq!(v.get_bsd_flags_override(&ks[0]), Some(0x999));
                assert_eq!(v.get_bsd_flags_override("/tmp/does_not_exist_w15"), None);
                for (i, k) in ks.iter().enumerate().skip(1) {
                    assert_eq!(v.get_bsd_flags_override(k), Some(0x100 + i as u32));
                }
            }
        }));
    }
    for r in readers {
        r.join().expect("reader join");
    }

    for k in &keys {
        assert!(vfs.remove_bsd_flags_override(k).is_some());
    }
    assert_eq!(vfs.path_override_active_counts().1, 0);
    for idx in 0..VFS_OVERRIDE_SHARDS {
        assert_eq!(vfs.bsd_flags_shard_count(idx), 0);
    }
}

#[test]
fn test_console_capture_atomic_len_and_concurrent_readers() {
    let vfs = RamFs::new(false);
    assert!(vfs.console_capture_is_empty());
    assert_eq!(vfs.console_capture_len(), 0);
    assert!(vfs.console_capture_snapshot().is_empty());
    vfs.clear_console_capture(); // 0-lock no-op when empty

    vfs.append_console_capture(b"hello ");
    assert!(!vfs.console_capture_is_empty());
    assert_eq!(vfs.console_capture_len(), 6);

    vfs.append_console_capture(b"rxnu");
    assert_eq!(vfs.console_capture_len(), 10);
    assert_eq!(vfs.console_capture_snapshot(), b"hello rxnu");
    assert_eq!(vfs.captured_console_output(), b"hello rxnu");

    let mut handles = Vec::new();
    for _ in 0..4 {
        let v = Arc::clone(&vfs);
        handles.push(thread::spawn(move || {
            for _ in 0..64 {
                assert_eq!(v.console_capture_len(), 10);
                assert_eq!(v.console_capture_snapshot(), b"hello rxnu");
            }
        }));
    }
    for h in handles {
        h.join().expect("reader join");
    }

    vfs.clear_console_capture();
    assert!(vfs.console_capture_is_empty());
    assert_eq!(vfs.console_capture_len(), 0);
    assert!(vfs.console_capture_snapshot().is_empty());
}

#[test]
fn test_oslog_firehose_rwlock_atomic_mirrors_and_drain() {
    let oslog = Arc::new(OsLogSubsystem::new());
    assert!(!oslog.firehose_is_empty());
    assert_eq!(oslog.firehose_len(), FIREHOSE_KERNEL_BUFFER_BYTES);
    assert_eq!(oslog.firehose_events(), 0);
    // No events yet => 0-lock empty drain.
    assert!(oslog.drain_firehose_events_if_any().is_none());

    let src = oslog.firehose_page_source();
    assert_eq!(src.file_len() as usize, FIREHOSE_KERNEL_BUFFER_BYTES);

    // Append log record bumps firehose_events mirror.
    oslog
        .append_log_data(1, "launchd", 0, OS_LOG_TYPE_DEFAULT, b"boot ok")
        .expect("append_log_data");
    assert_eq!(oslog.firehose_events(), 1);

    // Write payload directly into firehose buffer.
    oslog
        .write_firehose_bytes(1024, b"FIREHOSE_TEST")
        .expect("write_firehose_bytes");
    assert_eq!(oslog.firehose_events(), 2);

    // Concurrent shared reads via both slice API and FilePageSource.
    let mut readers = Vec::new();
    for _ in 0..4 {
        let o = Arc::clone(&oslog);
        let ps = o.firehose_page_source();
        readers.push(thread::spawn(move || {
            let mut buf = [0u8; 13];
            for _ in 0..64 {
                assert_eq!(o.read_firehose_slice(1024, &mut buf), 13);
                assert_eq!(&buf, b"FIREHOSE_TEST");
                let mut pbuf = [0u8; 13];
                assert_eq!(ps.read_at(1024, &mut pbuf).expect("read_at"), 13);
                assert_eq!(&pbuf, b"FIREHOSE_TEST");
            }
        }));
    }
    for r in readers {
        r.join().expect("reader join");
    }

    // Drain snapshots buffer and clears event counter.
    let drained = oslog.drain_firehose_events_if_any().expect("drained snapshot");
    assert_eq!(&drained[1024..1037], b"FIREHOSE_TEST");
    assert_eq!(oslog.firehose_events(), 0);
    assert!(oslog.drain_firehose_events_if_any().is_none());

    // Truncate clears buffer and resets atomic length to 0.
    oslog.truncate_firehose();
    assert!(oslog.firehose_is_empty());
    assert_eq!(oslog.firehose_len(), 0);
    assert_eq!(src.file_len(), 0);
    assert!(oslog.snapshot_firehose_bytes().is_empty());
    let mut tiny = [0u8; 4];
    assert_eq!(oslog.read_firehose_slice(0, &mut tiny), 0);
    assert!(oslog.drain_firehose_events_if_any().is_none());
}
