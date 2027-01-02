#![forbid(unsafe_code)]

use rxnu_bsd::codesign::MachOCodeSignature;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::signal::SignalTable;
use rxnu_bsd::vfs::posix_shm::{
    posix_shm_shard_align, posix_shm_shard_index, POSIX_SHM_SHARDS,
};
use rxnu_bsd::vfs::xattr_firmlink::{
    xattr_overlay_shard_align, xattr_overlay_shard_index, XATTR_OVERLAY_SHARDS,
};
use rxnu_bsd::vfs::{O_CREAT, O_EXCL, O_RDWR, RamFs};
use rxnu_hal::sync::IrqSpinLock;
use std::collections::BTreeSet;
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Barrier};
use std::thread;

#[test]
fn xattr_and_posix_shm_shards_are_64b_aligned_and_distributed() {
    assert_eq!(XATTR_OVERLAY_SHARDS, 16);
    assert_eq!(POSIX_SHM_SHARDS, 16);
    assert!(xattr_overlay_shard_align() >= 64);
    assert!(posix_shm_shard_align() >= 64);
    assert_eq!(xattr_overlay_shard_align() % 64, 0);
    assert_eq!(posix_shm_shard_align() % 64, 0);

    let mut xattr_seen = BTreeSet::new();
    let mut shm_seen = BTreeSet::new();
    for i in 0..256u32 {
        let path = format!("/private/var/db/wave7/file_{i}.plist");
        let shm = format!("apple.shm.wave7.{i}");
        xattr_seen.insert(xattr_overlay_shard_index(&path));
        shm_seen.insert(posix_shm_shard_index(&shm));
    }
    assert_eq!(xattr_seen.len(), XATTR_OVERLAY_SHARDS);
    assert_eq!(shm_seen.len(), POSIX_SHM_SHARDS);
}

#[test]
fn xattr_empty_fast_path_and_8_thread_concurrent_rw_with_tombstones() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/w7x").unwrap();
    let base = "/tmp/w7x/base.txt";
    vfs.insert_file(base, b"hello".to_vec()).unwrap();

    // Empty fast-path before any xattr is written.
    assert!(vfs.xattr_overlay_is_empty());
    assert_eq!(vfs.xattr_overlay_count(), 0);
    assert_eq!(
        vfs.get_xattr(base, "com.apple.FinderInfo", 0),
        Err(Errno::Enoattr)
    );
    assert!(vfs.list_xattrs_nul_blob(base, 0).unwrap().is_empty());
    assert!(vfs.xattr_overlay_is_empty());

    let nthreads = 8usize;
    let per_thread = 12usize;
    let mut paths = Vec::with_capacity(nthreads * per_thread);
    for t in 0..nthreads {
        for i in 0..per_thread {
            let p = format!("/tmp/w7x/t{t}_f{i}.dat");
            vfs.insert_file(&p, b"data".to_vec()).unwrap();
            paths.push(p);
        }
    }

    let barrier = Arc::new(Barrier::new(nthreads));
    let mut handles = Vec::new();
    for t in 0..nthreads {
        let v = Arc::clone(&vfs);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 0..per_thread {
                let p = format!("/tmp/w7x/t{t}_f{i}.dat");
                let attr = format!("user.w7.t{t}");
                let val = format!("val-{t}-{i}").into_bytes();
                v.set_xattr(&p, &attr, val.clone(), 0).unwrap();
                assert_eq!(v.get_xattr(&p, &attr, 0).unwrap(), val);
                let list = v.list_xattrs_nul_blob(&p, 0).unwrap();
                let list_str = String::from_utf8(list).unwrap();
                assert!(list_str.split('\0').any(|s| s == attr));

                // Keep every even file's attr, tombstone every odd file's attr.
                if i % 2 == 1 {
                    v.remove_xattr(&p, &attr, 0).unwrap();
                    assert_eq!(v.get_xattr(&p, &attr, 0), Err(Errno::Enoattr));
                    let list_after = v.list_xattrs_nul_blob(&p, 0).unwrap();
                    let s_after = String::from_utf8(list_after).unwrap();
                    assert!(!s_after.split('\0').any(|s| s == attr));
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    assert!(!vfs.xattr_overlay_is_empty());
    assert_eq!(vfs.xattr_overlay_count(), nthreads * per_thread);
    let counts = vfs.xattr_overlay_shard_counts();
    assert_eq!(counts.iter().sum::<usize>(), nthreads * per_thread);
    assert!(counts.iter().filter(|&&c| c > 0).count() >= 12);

    // Verify legacy compat .lock() path via rename keeps count & shards consistent.
    vfs.rename("/tmp/w7x/t0_f0.dat", "/tmp/w7x/t0_f0_moved.dat")
        .unwrap();
    assert_eq!(
        vfs.get_xattr("/tmp/w7x/t0_f0_moved.dat", "user.w7.t0", 0)
            .unwrap(),
        b"val-0-0"
    );
    assert_eq!(vfs.xattr_overlay_count(), nthreads * per_thread);
    let counts_after = vfs.xattr_overlay_shard_counts();
    assert_eq!(counts_after.iter().sum::<usize>(), nthreads * per_thread);
}

#[test]
fn posix_shm_16_shard_8_thread_concurrent_open_lookup_unlink() {
    let vfs = RamFs::new(false);
    // Pre-create shared notifyd-style segment for concurrent read-first lookups.
    let shared = vfs
        .shm_open("apple.shm.notification_center", O_CREAT | O_EXCL | O_RDWR, 0o600, false)
        .unwrap();
    assert_eq!(
        vfs.shm_open("apple.shm.notification_center", O_CREAT | O_EXCL | O_RDWR, 0o600, false)
            .err(),
        Some(Errno::Eexist)
    );

    let nthreads = 8usize;
    let per_thread = 16usize;
    let barrier = Arc::new(Barrier::new(nthreads));
    let mut handles = Vec::new();
    for t in 0..nthreads {
        let v = Arc::clone(&vfs);
        let b = Arc::clone(&barrier);
        let shared_ino = shared.ino();
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 0..per_thread {
                // Hot read-first lookup on shared notifyd segment.
                let hit = v
                    .shm_open("apple.shm.notification_center", O_RDWR, 0o600, false)
                    .unwrap();
                assert_eq!(hit.ino(), shared_ino);

                // Per-thread unique segment open + reopen + unlink.
                let name = format!("w7.shm.t{t}.s{i}");
                let created = v
                    .shm_open(&name, O_CREAT | O_EXCL | O_RDWR, 0o644, false)
                    .unwrap();
                let reopened = v.shm_open(&name, O_RDWR, 0o644, false).unwrap();
                assert_eq!(created.ino(), reopened.ino());
                if i % 2 == 1 {
                    v.shm_unlink(&name).unwrap();
                    assert_eq!(v.shm_open(&name, O_RDWR, 0o644, false).err(), Some(Errno::Enoent));
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let expected = 1 + nthreads * (per_thread / 2);
    assert_eq!(vfs.active_posix_shm_count(), expected);
    let counts = vfs.posix_shm_shard_counts();
    assert_eq!(counts.iter().sum::<usize>(), expected);
    assert!(counts.iter().filter(|&&c| c > 0).count() >= 12);
}

#[test]
fn proc_signals_and_exited_children_concurrent_8_thread_queries() {
    let vfs = RamFs::new(false);
    let nthreads = 8usize;
    let procs_per_thread = 8usize;
    let mut kept_sigs = Vec::new();

    for t in 0..nthreads {
        for i in 0..procs_per_thread {
            let pid = 100 + (t * 100 + i) as u32;
            let sigs = Arc::new(IrqSpinLock::new(SignalTable::new()));
            vfs.register_process_meta(
                pid,
                1,
                Arc::new(AtomicU32::new(501)),
                Arc::new(AtomicU32::new(20)),
                Arc::new(AtomicU32::new(pid)),
                Arc::new(AtomicU32::new(pid)),
                Arc::new(rxnu_bsd::proc::ProcRwField::new(MachOCodeSignature::default())),
                Arc::new(rxnu_bsd::proc::ProcRwField::new(format!("w7proc_{pid}"))),
                Arc::new(rxnu_bsd::proc::ProcRwField::new(format!("/usr/bin/w7proc_{pid}"))),
                Arc::new(rxnu_bsd::proc::ProcRwField::new(Vec::new())),
                &sigs,
            );
            kept_sigs.push((pid, sigs));
        }
    }

    let barrier = Arc::new(Barrier::new(nthreads));
    let mut handles = Vec::new();
    for t in 0..nthreads {
        let v = Arc::clone(&vfs);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 0..procs_per_thread {
                let pid = 100 + (t * 100 + i) as u32;
                // Concurrent read-locked kill(pid, 0), pgid/sid, and EVFILT_PROC peek.
                assert!(v.signal_pid(pid, 0).is_ok());
                assert_eq!(v.get_pid_pgid(pid).unwrap(), pid);
                assert_eq!(v.get_pid_sid(pid).unwrap(), pid);
                assert!(v.is_pgid_alive(pid));
                assert_eq!(v.peek_exited_or_missing_proc_wstatus(pid), None);

                if i % 2 == 1 {
                    let wstatus = (i as i32) << 8;
                    v.record_child_exit_for_proc(pid, 1, pid, 501, wstatus);
                    assert_eq!(v.peek_exited_or_missing_proc_wstatus(pid), Some(wstatus));
                    assert_eq!(v.signal_pid(pid, 0), Err(Errno::Esrch));
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // Verify all odd exited children remain peekable and reapable, and even remain live.
    for t in 0..nthreads {
        for i in 0..procs_per_thread {
            let pid = 100 + (t * 100 + i) as u32;
            if i % 2 == 1 {
                let expected = (i as i32) << 8;
                assert_eq!(vfs.peek_exited_or_missing_proc_wstatus(pid), Some(expected));
                let peek = vfs.reap_child_for_parent(1, 0, pid as i32, true).unwrap();
                assert_eq!(peek.wstatus, expected);
                let reaped = vfs.reap_child_for_parent(1, 0, pid as i32, false).unwrap();
                assert_eq!(reaped.pid, pid);
                assert_eq!(vfs.peek_exited_or_missing_proc_wstatus(pid), Some(0));
            } else {
                assert_eq!(vfs.peek_exited_or_missing_proc_wstatus(pid), None);
                assert!(vfs.signal_pid(pid, 0).is_ok());
            }
        }
    }
    drop(kept_sigs);
}
