#![forbid(unsafe_code)]

use rxnu_bsd::kqueue::KqueueInstance;
use rxnu_bsd::proc::{
    BsdProcess, WorkloopKqueueTable, CLUTCH_ROLE_DIRTY, WORKLOOP_KQUEUE_SHARDS,
};
use rxnu_bsd::sched::smp_preempt::{classify_bsd_process, classify_exec_basename, ClutchProcRole};
use rxnu_bsd::vfs::RamFs;
use std::sync::atomic::Ordering;
use std::sync::Arc;

#[test]
fn tahoe_aqua_desktop_apps_classified_as_foreground_aqua_utility() {
    let aqua_desktop_apps = [
        "Dock",
        "Finder",
        "ControlCenter",
        "WindowManager",
        "SystemUIServer",
        "loginwindow",
        "WallpaperAgent",
        "CoreServicesUIAgent",
        "Spotlight",
        "Calculator",
        "System Settings",
        "Preview",
        "Console",
        "Disk Utility",
        "Safari",
        "Terminal",
        "com.apple.WebKit.WebContent",
        "com.apple.dock.extra",
    ];
    for app in aqua_desktop_apps {
        assert_eq!(
            classify_exec_basename(app),
            ClutchProcRole::ForegroundAquaUtility,
            "expected {app} to be ForegroundAquaUtility"
        );
    }

    assert_eq!(
        classify_exec_basename("WindowServer"),
        ClutchProcRole::WindowServer
    );
    assert_eq!(
        classify_exec_basename("Recovery Springboard"),
        ClutchProcRole::RecoverySpringboard
    );
    assert_eq!(
        classify_exec_basename("Language Chooser"),
        ClutchProcRole::LanguageChooser
    );
    assert_eq!(
        classify_exec_basename("logd"),
        ClutchProcRole::IdleDaemon
    );
    assert_eq!(
        classify_exec_basename("bash"),
        ClutchProcRole::ConsoleShell
    );
    assert_eq!(
        classify_exec_basename("some-custom-tool"),
        ClutchProcRole::Normal
    );
    assert_eq!(
        classify_exec_basename(""),
        ClutchProcRole::Unclassified
    );
}

#[test]
fn cached_clutch_role_lock_free_hit_and_invalidation() {
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(42, 501, Arc::clone(&vfs), false);

    assert_eq!(
        proc.cached_clutch_role.load(Ordering::Acquire),
        CLUTCH_ROLE_DIRTY
    );
    // Default comm is "proc-42", so role is Unclassified and still recomputable.
    assert_eq!(classify_bsd_process(&proc), ClutchProcRole::Unclassified);
    assert_eq!(
        proc.cached_clutch_role.load(Ordering::Acquire),
        ClutchProcRole::Unclassified as u8
    );

    // Populating exec_path transitions Unclassified -> ForegroundAquaUtility.
    *proc.exec_path.lock() =
        String::from("/System/Library/CoreServices/Dock.app/Contents/MacOS/Dock");
    assert_eq!(
        classify_bsd_process(&proc),
        ClutchProcRole::ForegroundAquaUtility
    );
    assert_eq!(
        proc.cached_clutch_role.load(Ordering::Acquire),
        ClutchProcRole::ForegroundAquaUtility as u8
    );

    // Overwriting exec_path WITHOUT invalidating still hits the lock-free cache.
    *proc.exec_path.lock() = String::from("/usr/libexec/logd");
    assert_eq!(
        classify_bsd_process(&proc),
        ClutchProcRole::ForegroundAquaUtility
    );

    // Invalidating resets to dirty (0xFF) and triggers fresh classification.
    proc.invalidate_cached_clutch_role();
    assert_eq!(
        proc.cached_clutch_role.load(Ordering::Acquire),
        CLUTCH_ROLE_DIRTY
    );
    assert_eq!(classify_bsd_process(&proc), ClutchProcRole::IdleDaemon);
    assert_eq!(
        proc.cached_clutch_role.load(Ordering::Acquire),
        ClutchProcRole::IdleDaemon as u8
    );
}

#[test]
fn workloop_kqueue_table_shards_64b_aligned_and_guard_compat() {
    let table = WorkloopKqueueTable::new();
    assert_eq!(WORKLOOP_KQUEUE_SHARDS, 8);
    assert!(table.is_empty());
    assert_eq!(table.len(), 0);

    let mut addrs = Vec::with_capacity(WORKLOOP_KQUEUE_SHARDS);
    for i in 0..WORKLOOP_KQUEUE_SHARDS {
        let addr = table.shard_addr(i);
        assert_eq!(addr % 64, 0, "shard {i} addr {addr:#x} not 64B-aligned");
        assert!(!addrs.contains(&addr), "duplicate shard addr {addr:#x}");
        addrs.push(addr);
    }

    // Verify distribution across all 8 shards for pointer-aligned IDs.
    let mut hit = [false; WORKLOOP_KQUEUE_SHARDS];
    for i in 0u64..64 {
        hit[WorkloopKqueueTable::shard_index(0x6000_0000 + i * 64)] = true;
    }
    assert!(hit.iter().all(|&h| h), "expected all 8 shards used");

    // Backwards-compatible guard operations.
    let kq1 = KqueueInstance::new();
    let kq2 = KqueueInstance::new();
    {
        let mut g = table.lock();
        assert!(g.is_empty());
        assert!(g.get(&0x1001).is_none());
        g.insert(0x1001, Arc::clone(&kq1));
        assert!(Arc::ptr_eq(g.get(&0x1001).unwrap(), &kq1));
        assert!(g.contains_key(&0x1001));
        g.entry(0x1002).or_insert_with(|| Arc::clone(&kq2));
        // Second distinct key lookup on the same guard falls back cleanly.
        assert!(Arc::ptr_eq(g.get(&0x1001).unwrap(), &kq1));
        assert!(Arc::ptr_eq(g.get(&0x1002).unwrap(), &kq2));
        assert_eq!(g.len(), 2);
        assert_eq!(g.iter().count(), 2);
        assert_eq!(g.values().count(), 2);
        let removed = g.remove(&0x1001);
        assert!(removed.is_some());
        assert_eq!(g.len(), 1);
        g.clear();
        assert!(g.is_empty());
    }
}

#[test]
fn workloop_kqueue_table_8_thread_concurrent_128_ids() {
    let table = Arc::new(WorkloopKqueueTable::new());
    let total_ids = 128u64;
    let threads = 8usize;

    std::thread::scope(|s| {
        for t in 0..threads {
            let tbl = Arc::clone(&table);
            s.spawn(move || {
                // Phase 1: each thread inserts its own slice via backwards-compatible guard.
                for i in 0..(total_ids / threads as u64) {
                    let wl_id = 0xABCD_0000 + ((t as u64) * 16 + i) * 64;
                    let mut g = tbl.lock();
                    if g.get(&wl_id).is_none() {
                        g.insert(wl_id, KqueueInstance::new());
                    }
                }
            });
        }
    });

    assert_eq!(table.len(), total_ids as usize);

    // Phase 2: all 8 threads concurrently read all 128 IDs.
    std::thread::scope(|s| {
        for _ in 0..threads {
            let tbl = Arc::clone(&table);
            s.spawn(move || {
                for idx in 0..total_ids {
                    let wl_id = 0xABCD_0000 + idx * 64;
                    assert!(tbl.get_workloop(wl_id).is_some(), "missing {wl_id:#x}");
                    assert!(tbl.lock().get(&wl_id).is_some(), "guard missing {wl_id:#x}");
                }
            });
        }
    });
}
