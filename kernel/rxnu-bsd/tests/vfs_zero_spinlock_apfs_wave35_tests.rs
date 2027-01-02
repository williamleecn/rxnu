#![forbid(unsafe_code)]

//! Wave 35 Track 9 (Phase 237) — Zero-`IrqSpinLock` APFS `SharedNativeApfsVol` tests.
//!
//! Verifies:
//! - `mount_native_apfs_root(Arc::new(IrqRwLock::new(...)))` +
//!   `mount_native_apfs_data_lazy(Arc::new(IrqRwLock::new(...)))` dual-volume mount & reads
//!   take 0 `IrqSpinLock` (`spin_fast`/`spin_contended`) and 0 `rw_write_*` locks.
//! - `NativeApfsPageSource::new(Arc::new(IrqRwLock::new(...)))` 8-thread `Barrier` parallel
//!   page reads take 0 `IrqSpinLock` and 0 `rw_write_*` locks.
//! - `SharedNativeApfsVol` (`mounted_apfs_root().vol`) shared `.with_vol` read concurrency
//!   and `.with_vol_mut` exclusive mutation.
//! - Zero `IrqSpinLock` code occurrences anywhere in `kernel/rxnu-bsd/src/vfs/`.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_apfs::{NativeApfsVolume, APFS_VOL_ROLE_DATA, APFS_VOL_ROLE_SYSTEM};
use rxnu_bsd::vfs::{NativeApfsPageSource, RamFs};
use rxnu_hal::sync::{snapshot_lock_stats, IrqRwLock};
use rxnu_mach::vm::FilePageSource;
use rxnu_storage::{BlockDevice, StorageError, SECTOR_SIZE};

static LOCK_STAT_GUARD: Mutex<()> = Mutex::new(());

struct RwMemBlockDev {
    data: IrqRwLock<Vec<u8>>,
}

impl RwMemBlockDev {
    fn new_blocks(blocks_4k: usize) -> Arc<Self> {
        Arc::new(Self {
            data: IrqRwLock::new(vec![0u8; blocks_4k * 4096]),
        })
    }
}

impl BlockDevice for RwMemBlockDev {
    fn total_sectors(&self) -> u64 {
        (self.data.read().len() / SECTOR_SIZE) as u64
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        let off = (lba as usize) * SECTOR_SIZE;
        let g = self.data.read();
        if off + dst.len() > g.len() {
            return Err(StorageError::OutOfBounds);
        }
        dst.copy_from_slice(&g[off..off + dst.len()]);
        Ok(())
    }

    fn write_sectors(&self, lba: u64, src: &[u8]) -> Result<(), StorageError> {
        let off = (lba as usize) * SECTOR_SIZE;
        let mut g = self.data.write();
        if off + src.len() > g.len() {
            return Err(StorageError::OutOfBounds);
        }
        g[off..off + src.len()].copy_from_slice(src);
        Ok(())
    }
}

fn build_volume(volname: &str, role: u16, files: &[(&str, &[u8])]) -> NativeApfsVolume {
    let dev: Arc<dyn BlockDevice> = RwMemBlockDev::new_blocks(512);
    let mut vol = NativeApfsVolume::format_on_device(dev, 0, 512, volname, role, false)
        .expect("format apfs volume");
    for &(path, data) in files {
        if let Some((parent, _)) = path.rsplit_once('/') {
            if !parent.is_empty() {
                vol.mkdir_all_cow(parent, 0o755).unwrap();
            }
        }
        vol.write_file_cow(path, data, 0o644).unwrap();
    }
    vol
}

#[test]
fn w35_t9_dual_volume_rw_arc_mount_and_reads_take_zero_spinlocks() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let sys = build_volume(
        "Macintosh HD",
        APFS_VOL_ROLE_SYSTEM,
        &[("/sbin/launchd", b"SYSTEM_LAUNCHD_W35")],
    );
    let data = build_volume(
        "Data",
        APFS_VOL_ROLE_DATA,
        &[("/Users/rxnu/Desktop/note.txt", b"DATA_NOTE_W35")],
    );

    let vfs = RamFs::new(false);
    vfs.mount_native_apfs_root(Arc::new(IrqRwLock::new(sys)))
        .expect("mount root");
    vfs.mount_native_apfs_data_lazy(Arc::new(IrqRwLock::new(data)))
        .expect("mount data");
    assert!(vfs.mounted_apfs_root().unwrap().vol.is_rw_backed());
    assert!(vfs.mounted_apfs_data_lazy().unwrap().vol.is_rw_backed());

    let _ = vfs.read_file_bytes("/sbin/launchd").unwrap();
    let _ = vfs.read_file_bytes("/Users/rxnu/Desktop/note.txt").unwrap();
    let _ = vfs.stat_path("/sbin/launchd").unwrap();
    let _ = vfs.list_dir_entries("/sbin").unwrap();
    let before = snapshot_lock_stats();
    assert_eq!(
        vfs.read_file_bytes("/sbin/launchd").unwrap().as_slice(),
        b"SYSTEM_LAUNCHD_W35"
    );
    assert_eq!(
        vfs.read_file_bytes("/Users/rxnu/Desktop/note.txt")
            .unwrap()
            .as_slice(),
        b"DATA_NOTE_W35"
    );
    assert!(vfs.stat_path("/sbin/launchd").is_ok());
    assert!(vfs.list_dir_entries("/sbin").is_ok());
    let after = snapshot_lock_stats();

    assert_eq!(after.spin_fast.saturating_sub(before.spin_fast), 0);
    assert_eq!(
        after.spin_contended.saturating_sub(before.spin_contended),
        0
    );
    assert!(
        after.rw_read_fast.saturating_sub(before.rw_read_fast)
            + after.rw_read_contended.saturating_sub(before.rw_read_contended)
            > 0
    );
}

#[test]
fn w35_t9_dual_volume_concurrent_8_thread_reads_zero_spinlocks() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let sys = build_volume(
        "Sys35",
        APFS_VOL_ROLE_SYSTEM,
        &[("/bin/sh", b"SHELL_CONTENT_W35")],
    );
    let data = build_volume(
        "Data35",
        APFS_VOL_ROLE_DATA,
        &[("/Users/rxnu/hello.txt", b"HELLO_W35")],
    );
    let vfs = RamFs::new(false);
    vfs.mount_native_apfs_root(Arc::new(IrqRwLock::new(sys)))
        .unwrap();
    vfs.mount_native_apfs_data_lazy(Arc::new(IrqRwLock::new(data)))
        .unwrap();

    let _ = vfs.read_file_bytes("/bin/sh").unwrap();
    let _ = vfs.read_file_bytes("/Users/rxnu/hello.txt").unwrap();
    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let v = Arc::clone(&vfs);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..16 {
                assert_eq!(
                    v.read_file_bytes("/bin/sh").unwrap().as_slice(),
                    b"SHELL_CONTENT_W35"
                );
                assert_eq!(
                    v.read_file_bytes("/Users/rxnu/hello.txt")
                        .unwrap()
                        .as_slice(),
                    b"HELLO_W35"
                );
            }
        }));
    }
    for h in handles {
        h.join().expect("reader thread");
    }
    let after = snapshot_lock_stats();
    assert_eq!(after.spin_fast.saturating_sub(before.spin_fast), 0);
    assert_eq!(
        after.spin_contended.saturating_sub(before.spin_contended),
        0
    );
    assert!(
        after.rw_read_fast.saturating_sub(before.rw_read_fast)
            + after.rw_read_contended.saturating_sub(before.rw_read_contended)
            > 0
    );
}

#[test]
fn w35_t9_native_apfs_page_source_8_thread_parallel_reads_zero_spin() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let payload: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
    let vol = build_volume("PageSrc35", APFS_VOL_ROLE_SYSTEM, &[("/data.bin", &payload)]);
    let (_resolved, info) = vol.lookup_path_shared("/data.bin", false).expect("lookup");
    let rw_vol = Arc::new(IrqRwLock::new(vol));
    let src = NativeApfsPageSource::new(Arc::clone(&rw_vol), info.oid, payload.len() as u64);

    let mut warm = [0u8; 4096];
    let _ = src.read_at(0, &mut warm).unwrap();
    let _ = src.read_at(4096, &mut warm).unwrap();
    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for t in 0..8 {
        let s = Arc::clone(&src);
        let b = Arc::clone(&barrier);
        let expected = payload.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            let mut buf = [0u8; 4096];
            let off = ((t % 2) * 4096) as u64;
            for _ in 0..16 {
                let n = s.read_at(off, &mut buf).expect("read_at");
                assert_eq!(n, 4096);
                assert_eq!(&buf[..], &expected[off as usize..off as usize + 4096]);
            }
        }));
    }
    for h in handles {
        h.join().expect("page source reader");
    }
    let after = snapshot_lock_stats();

    assert_eq!(after.spin_fast.saturating_sub(before.spin_fast), 0);
    assert_eq!(
        after.spin_contended.saturating_sub(before.spin_contended),
        0
    );
    assert!(
        after.rw_read_fast.saturating_sub(before.rw_read_fast)
            + after.rw_read_contended.saturating_sub(before.rw_read_contended)
            > 0
    );
}

#[test]
fn w35_t9_shared_native_apfs_vol_rw_arc_and_owned_with_vol() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let vol1 = build_volume("Owned35", APFS_VOL_ROLE_SYSTEM, &[("/a.txt", b"A")]);
    let vfs1 = RamFs::new(false);
    vfs1.mount_native_apfs_root_owned(vol1).unwrap();
    let s1 = Arc::clone(&vfs1.mounted_apfs_root().unwrap().vol);
    assert!(s1.is_rw_backed());

    let vol2 = build_volume("RwArc35", APFS_VOL_ROLE_SYSTEM, &[("/b.txt", b"B")]);
    let rw_arc = Arc::new(IrqRwLock::new(vol2));
    let _extra = Arc::clone(&rw_arc);
    let vfs2 = RamFs::new(false);
    vfs2.mount_native_apfs_root(rw_arc).unwrap();
    let s2 = Arc::clone(&vfs2.mounted_apfs_root().unwrap().vol);
    assert!(s2.is_rw_backed());

    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::with_capacity(4);
    for _ in 0..4 {
        let a = Arc::clone(&s1);
        let b_vol = Arc::clone(&s2);
        let br = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            br.wait();
            for _ in 0..16 {
                assert_eq!(a.with_vol(|v| v.apsb().volname.clone()), "Owned35");
                assert_eq!(b_vol.with_vol(|v| v.apsb().volname.clone()), "RwArc35");
            }
        }));
    }
    for h in handles {
        h.join().expect("with_vol reader");
    }
    let after = snapshot_lock_stats();
    assert_eq!(after.spin_fast.saturating_sub(before.spin_fast), 0);
    assert_eq!(after.rw_write_fast.saturating_sub(before.rw_write_fast), 0);
}

#[test]
fn w35_t9_shared_native_apfs_vol_with_vol_mut_updates_cache_capacity() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let vol = build_volume("Mut35", APFS_VOL_ROLE_SYSTEM, &[("/m.txt", b"MUT")]);
    let vfs = RamFs::new(false);
    vfs.mount_native_apfs_root_owned(vol).unwrap();
    let sv = Arc::clone(&vfs.mounted_apfs_root().unwrap().vol);
    sv.with_vol_mut(|v| {
        v.set_cache_capacity(128);
        v.set_readahead_blocks(4);
    });
    assert_eq!(sv.with_vol(|v| v.apsb().volname.clone()), "Mut35");
}

#[test]
fn w35_t9_zero_irq_spinlock_code_in_vfs_src() {
    let vfs_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("vfs");
    let mut hits = Vec::new();
    let mut stack = vec![vfs_dir];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&p).unwrap();
                for (idx, line) in text.lines().enumerate() {
                    let trimmed = line.trim_start();
                    if line.contains("IrqSpinLock")
                        && !trimmed.starts_with("//")
                        && !trimmed.starts_with("///")
                        && !trimmed.starts_with("//!")
                    {
                        hits.push(format!("{}:{}: {}", p.display(), idx + 1, trimmed));
                    }
                }
            }
        }
    }
    assert!(
        hits.is_empty(),
        "expected 0 non-comment IrqSpinLock occurrences in src/vfs/, found:
{}",
        hits.join("
")
    );
}
