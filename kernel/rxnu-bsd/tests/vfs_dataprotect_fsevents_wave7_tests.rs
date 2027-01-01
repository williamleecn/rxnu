#![forbid(unsafe_code)]

//! Wave 7 Track 6 — Concurrent Sharded `VfsDataProtectAttrTagEngine`,
//! `IrqRwLock` `FsctlApfsVolEngine`, & Lock-Free-Empty `FsEventsSubsystem` Fanout Tests.

use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::vfs::fsevents::FsEventsSubsystem;
use rxnu_bsd::vfs::fsevents_consts::{FSE_CONTENT_MODIFIED, FSE_CREATE_FILE, FSE_MAX_EVENTS, FSE_REPORT};
use rxnu_bsd::vfs::{
    compute_attribution_tag_fnv1a64, RamFs, VfsDataProtectAttrTagEngine,
    PROTECTION_CLASS_A, PROTECTION_CLASS_B, PROTECTION_CLASS_C, PROTECTION_CLASS_D,
    PROTECTION_CLASS_DEFAULT,
};
use rxnu_bsd::vfs::fsctl_apfs_vol_p64::DEFAULT_APFS_NEAR_LOW_DISK_BYTES;

#[test]
fn dataprotect_shard_alignment_and_lock_free_empty_fast_path() {
    assert_eq!(VfsDataProtectAttrTagEngine::shard_alignment_bytes(), 64);

    let engine = VfsDataProtectAttrTagEngine::new();
    assert_eq!(engine.protection_class_entry_count(), 0);
    assert_eq!(engine.attribution_tag_entry_count(), 0);

    // Default class and untagged queries return immediately when counts are 0.
    assert_eq!(
        engine.get_protection_class_for_canon("/private/tmp/never-touched-a"),
        PROTECTION_CLASS_D
    );
    assert_eq!(
        engine.query_attribution_tag_for_canon("/private/tmp/never-touched-b"),
        None
    );
    assert_eq!(
        engine.delete_attribution_tag_for_canon("/private/tmp/never-touched-b", "com.apple.test"),
        Err(Errno::Enoattr)
    );
    assert_eq!(
        engine.delete_attribution_tag_for_canon("/private/tmp/never-touched-b", ""),
        Ok(())
    );

    // PROTECTION_CLASS_DEFAULT normalizes to PROTECTION_CLASS_D and increments count once.
    engine
        .set_protection_class_for_canon("/private/tmp/default-norm", PROTECTION_CLASS_DEFAULT)
        .unwrap();
    assert_eq!(engine.protection_class_entry_count(), 1);
    assert_eq!(
        engine.get_protection_class_for_canon("/private/tmp/default-norm"),
        PROTECTION_CLASS_D
    );
    // Overwriting an existing entry must not double-count.
    engine
        .set_protection_class_for_canon("/private/tmp/default-norm", PROTECTION_CLASS_B)
        .unwrap();
    assert_eq!(engine.protection_class_entry_count(), 1);
    assert_eq!(
        engine.get_protection_class_for_canon("/private/tmp/default-norm"),
        PROTECTION_CLASS_B
    );
}

#[test]
fn dataprotect_attrtag_8_thread_concurrent_256_paths() {
    const THREADS: usize = 8;
    const PATHS_PER_THREAD: usize = 32; // 256 total distinct paths
    let engine = Arc::new(VfsDataProtectAttrTagEngine::new());
    let barrier = Arc::new(Barrier::new(THREADS));

    let mut handles = Vec::with_capacity(THREADS);
    for tid in 0..THREADS {
        let eng = Arc::clone(&engine);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            for i in 0..PATHS_PER_THREAD {
                let path = format!("/private/tmp/w7t6/t{tid}_f{i}");
                let cls = match (tid + i) % 3 {
                    0 => PROTECTION_CLASS_A,
                    1 => PROTECTION_CLASS_B,
                    _ => PROTECTION_CLASS_C,
                };
                eng.set_protection_class_for_canon(&path, cls).unwrap();
                assert_eq!(eng.get_protection_class_for_canon(&path), cls);

                let tag = format!("com.rxnu.wave7.t{tid}.f{i}");
                let expected_hash = compute_attribution_tag_fnv1a64(&tag);
                let hash = eng
                    .create_attribution_tag_for_canon(&path, &tag, (i & 1) == 0)
                    .unwrap();
                assert_eq!(hash, expected_hash);

                let stored = eng
                    .query_attribution_tag_for_canon(&path)
                    .expect("attribution tag must be present");
                assert_eq!(stored.name, tag);
                assert_eq!(stored.hash, expected_hash);
                assert_eq!(stored.no_inherit, (i & 1) == 0);
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }

    assert_eq!(engine.protection_class_entry_count(), THREADS * PATHS_PER_THREAD);
    assert_eq!(engine.attribution_tag_entry_count(), THREADS * PATHS_PER_THREAD);

    // Concurrent delete of all 256 attribution tags must bring count back to 0.
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut del_handles = Vec::with_capacity(THREADS);
    for tid in 0..THREADS {
        let eng = Arc::clone(&engine);
        let bar = Arc::clone(&barrier);
        del_handles.push(thread::spawn(move || {
            bar.wait();
            for i in 0..PATHS_PER_THREAD {
                let path = format!("/private/tmp/w7t6/t{tid}_f{i}");
                let tag = format!("com.rxnu.wave7.t{tid}.f{i}");
                assert_eq!(eng.delete_attribution_tag_for_canon(&path, &tag), Ok(()));
                assert_eq!(eng.query_attribution_tag_for_canon(&path), None);
            }
        }));
    }
    for h in del_handles {
        h.join().expect("delete worker panicked");
    }
    assert_eq!(engine.attribution_tag_entry_count(), 0);
}

#[test]
fn fsevents_zero_watcher_fast_path_and_concurrent_fanout_pruning() {
    let fse = Arc::new(FsEventsSubsystem::new());
    assert!(!fse.has_active_watchers());
    assert_eq!(fse.active_watcher_count(), 0);

    // Zero-watcher fast-path still bumps monotonic event IDs with zero lock acquisitions.
    for expected_eid in 1..=64u64 {
        let eid = fse.publish_event(
            FSE_CONTENT_MODIFIED,
            100,
            format!("/tmp/unwatched_{expected_eid}"),
            None,
            1,
            expected_eid,
            0o100644,
            0,
            0,
        );
        assert_eq!(eid, expected_eid);
    }
    assert_eq!(fse.current_event_id(), 64);

    // RamFs mutation/rename fast-path with zero active watchers.
    let vfs = RamFs::new(false);
    vfs.insert_file_with_mode("/tmp/w7t6_fast.txt", 0o100644, b"hello".to_vec())
        .unwrap();
    let base_eid = vfs.fsevents.current_event_id();
    vfs.emit_vfs_mutation_event("/tmp/w7t6_fast.txt", 0, 0, Some(FSE_CREATE_FILE));
    vfs.emit_vfs_rename_event("/tmp/w7t6_fast.txt", "/tmp/w7t6_fast_renamed.txt", false);
    assert!(!vfs.fsevents.has_active_watchers());
    assert_eq!(vfs.fsevents.current_event_id(), base_eid + 2);

    // Register 8 live watchers, then drop 4 of them before concurrent fanout.
    let mut mask = [0i8; FSE_MAX_EVENTS];
    mask[FSE_CREATE_FILE as usize] = FSE_REPORT;
    mask[FSE_CONTENT_MODIFIED as usize] = FSE_REPORT;

    let mut kept = Vec::new();
    for idx in 0..8 {
        let w = fse.create_clone_watcher(&mask, 256);
        if idx % 2 == 0 {
            kept.push(w);
        }
    }
    assert!(fse.has_active_watchers());
    assert_eq!(fse.active_watcher_count(), 4);

    // 8-thread concurrent fanout into the 4 surviving watchers.
    const THREADS: usize = 8;
    const EVENTS_PER_THREAD: usize = 16;
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);
    for tid in 0..THREADS {
        let sub = Arc::clone(&fse);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            for i in 0..EVENTS_PER_THREAD {
                let _ = sub.publish_event(
                    FSE_CREATE_FILE,
                    (1000 + tid) as u32,
                    format!("/tmp/w7t6_fanout/t{tid}_{i}"),
                    None,
                    1,
                    (tid * 100 + i) as u64,
                    0o100644,
                    0,
                    0,
                );
            }
        }));
    }
    for h in handles {
        h.join().expect("fanout thread panicked");
    }

    let total_events = (THREADS * EVENTS_PER_THREAD) as u64;
    for w in &kept {
        let mut buf = vec![0u8; 64 * 1024];
        let (written, count) = w.read_wire_packets(&mut buf).expect("watcher must have packets");
        assert!(written > 0);
        assert_eq!(count, total_events);
    }

    // Drop remaining watchers and confirm pruning resets active_watcher_hint to 0.
    drop(kept);
    assert_eq!(fse.active_watcher_count(), 0);
    assert!(!fse.has_active_watchers());
}

#[test]
fn fsctl_apfs_vol_engine_empty_fast_path_and_concurrent_queries() {
    let vfs = RamFs::new(false);
    vfs.insert_file_with_mode("/tmp/w7t6_vol.bin", 0o100644, b"0123456789abcdef".to_vec())
        .unwrap();
    let st = vfs.stat_path_ex("/tmp/w7t6_vol.bin", false).unwrap();

    // Empty fast-path queries.
    assert!(!vfs.is_path_cow_cloned("/tmp/w7t6_vol.bin", st.ino));
    assert!(!vfs.is_path_sparse("/tmp/w7t6_vol.bin", &st));
    assert_eq!(
        vfs.near_low_disk_watermark_for_path("/tmp/w7t6_vol.bin"),
        DEFAULT_APFS_NEAR_LOW_DISK_BYTES
    );

    // Populate markers and custom low-disk watermark.
    vfs.fsctl_apfs_vol.mark_path_cloned("/tmp/w7t6_vol.bin");
    vfs.fsctl_apfs_vol.mark_path_sparse("/tmp/w7t6_vol.bin");
    vfs.set_near_low_disk_watermark_for_path("/tmp/w7t6_vol.bin", 256 * 1024);

    // Concurrent read-mostly queries across 8 threads.
    const THREADS: usize = 8;
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);
    for _ in 0..THREADS {
        let v = Arc::clone(&vfs);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            for _ in 0..64 {
                assert!(v.is_path_cow_cloned("/tmp/w7t6_vol.bin", st.ino));
                assert!(v.is_path_sparse("/tmp/w7t6_vol.bin", &st));
                assert_eq!(v.near_low_disk_watermark_for_path("/tmp/w7t6_vol.bin"), 256 * 1024);
                let _ = v.evaluate_hfsioc_volume_status_for_path("/tmp/w7t6_vol.bin");
            }
        }));
    }
    for h in handles {
        h.join().expect("fsctl query thread panicked");
    }
}
