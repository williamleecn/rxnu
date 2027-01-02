#![forbid(unsafe_code)]

//! Wave 40 Track 9 (Phase 287): Workspace-wide `kernel/` + `drivers/` audit confirming
//! only the 2 core architectural L2/L3 spinlocks (`TaskVmLock`, `GLOBAL_PREEMPT_SCHED`)
//! remain, plus 8-thread concurrent `IrqRwLock`-backed `RamBlock` + dual-volume APFS
//! shared-read stress verification.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_apfs::{NativeApfsVolume, APFS_VOL_ROLE_DATA, APFS_VOL_ROLE_SYSTEM};
use rxnu_hal::sync::{snapshot_lock_stats, IrqRwLock};
use rxnu_storage::{BlockDevice, StorageError, SECTOR_SIZE};

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

fn stat_delta(before: u64, after: u64) -> u64 {
    after.saturating_sub(before)
}

struct RamBlock {
    data: IrqRwLock<Vec<u8>>,
}

impl RamBlock {
    fn new_blocks(blocks_4k: usize) -> Arc<Self> {
        Arc::new(Self {
            data: IrqRwLock::new(vec![0u8; blocks_4k * 4096]),
        })
    }
}

impl BlockDevice for RamBlock {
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

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn strip_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'"' {
            out.push(' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("kernel/")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn scan_spinlock_new_files(roots: &[&str]) -> BTreeSet<String> {
    let ws = workspace_root();
    let needle = concat!("IrqSpinLock", "::new");
    let mut found = BTreeSet::new();
    for root in roots {
        let dir = ws.join(root);
        let mut files = Vec::new();
        collect_rs_files(&dir, &mut files);
        for file in files {
            let content = fs::read_to_string(&file).expect("read rs file");
            let code = strip_comments_and_strings(&content);
            if code.contains(needle) {
                let rel = file
                    .strip_prefix(&ws)
                    .expect("relative path")
                    .to_string_lossy()
                    .replace('\\', "/");
                found.insert(rel);
            }
        }
    }
    found
}

fn build_dual_volume_apfs() -> (
    Arc<RamBlock>,
    Arc<RamBlock>,
    Arc<IrqRwLock<NativeApfsVolume>>,
    Arc<IrqRwLock<NativeApfsVolume>>,
) {
    let sys_dev = RamBlock::new_blocks(512);
    let data_dev = RamBlock::new_blocks(512);

    let mut sys = NativeApfsVolume::format_on_device(
        Arc::clone(&sys_dev) as Arc<dyn BlockDevice>,
        0,
        512,
        "Macintosh HD",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .expect("format system volume");
    sys.mkdir_all_cow("/sbin", 0o755).unwrap();
    sys.write_file_cow("/sbin/launchd", b"W40_SYSTEM_LAUNCHD", 0o755)
        .unwrap();
    sys.mkdir_all_cow("/System/Library", 0o755).unwrap();
    sys.write_file_cow("/System/Library/Core.plist", b"W40_CORE_PLIST", 0o644)
        .unwrap();

    let mut data = NativeApfsVolume::format_on_device(
        Arc::clone(&data_dev) as Arc<dyn BlockDevice>,
        0,
        512,
        "Macintosh HD - Data",
        APFS_VOL_ROLE_DATA,
        false,
    )
    .expect("format data volume");
    data.mkdir_all_cow("/Users/shared", 0o755).unwrap();
    data.write_file_cow("/Users/shared/state.bin", b"W40_DATA_PAYLOAD_0123456789", 0o644)
        .unwrap();

    (
        sys_dev,
        data_dev,
        Arc::new(IrqRwLock::new(sys)),
        Arc::new(IrqRwLock::new(data)),
    )
}

#[test]
fn w40_t9_workspace_kernel_and_drivers_only_2_core_spinlock_news() {
    let found = scan_spinlock_new_files(&["kernel", "drivers"]);
    let expected: BTreeSet<String> = [
        "kernel/rxnu-mach/src/vm/task_ctx/mod.rs",
        "kernel/rxnu-bsd/src/sched/mod.rs",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(
        found, expected,
        "unexpected spinlock constructor sites across kernel/ + drivers/: {found:?}"
    );
}

#[test]
fn w40_t9_all_drivers_zero_spinlock_new() {
    let found = scan_spinlock_new_files(&["drivers"]);
    assert!(
        found.is_empty(),
        "expected 0 spinlock constructors across drivers/: {found:?}"
    );
}

#[test]
fn w40_t9_strip_helper_handles_comments_and_strings() {
    let needle = concat!("IrqSpinLock", "::new");
    let sample = format!(
        "// {needle}(0)\n/* {needle}(1) */\nlet s = \"{needle}(2)\";\nlet ok = 1;\n"
    );
    let cleaned = strip_comments_and_strings(&sample);
    assert!(!cleaned.contains(needle));
    assert!(cleaned.contains("let ok = 1;"));
}

#[test]
fn w40_t9_ramblock_rwlock_read_write_roundtrip_zero_spin() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let blk = RamBlock::new_blocks(4);
    let src = [0x5Au8; SECTOR_SIZE];
    blk.write_sectors(2, &src).unwrap();

    let before = snapshot_lock_stats();
    let mut dst = [0u8; SECTOR_SIZE];
    for _ in 0..16 {
        assert_eq!(blk.total_sectors(), (4 * 4096 / SECTOR_SIZE) as u64);
        blk.read_sectors(2, &mut dst).unwrap();
        assert_eq!(dst, src);
    }
    let after = snapshot_lock_stats();

    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.spin_contended, after.spin_contended), 0);
    assert_eq!(stat_delta(before.rw_write_fast, after.rw_write_fast), 0);
    assert!(
        stat_delta(
            before.rw_read_fast + before.rw_read_contended,
            after.rw_read_fast + after.rw_read_contended
        ) >= 32
    );
}

#[test]
fn w40_t9_dual_volume_apfs_mount_and_lookup_fidelity() {
    let (_sys_dev, _data_dev, sys_vol, data_vol) = build_dual_volume_apfs();
    assert_eq!(
        sys_vol.write().read_file("/sbin/launchd").unwrap(),
        b"W40_SYSTEM_LAUNCHD"
    );
    assert_eq!(
        sys_vol.write().read_file("/System/Library/Core.plist").unwrap(),
        b"W40_CORE_PLIST"
    );
    assert_eq!(
        data_vol.write().read_file("/Users/shared/state.bin").unwrap(),
        b"W40_DATA_PAYLOAD_0123456789"
    );
}

#[test]
fn w40_t9_8thread_barrier_dual_volume_apfs_ramblock_shared_read_stress() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (sys_dev, data_dev, sys_vol, data_vol) = build_dual_volume_apfs();
    let mut expected_sys_hdr = [0u8; SECTOR_SIZE];
    sys_dev.read_sectors(0, &mut expected_sys_hdr).unwrap();
    let mut expected_data_hdr = [0u8; SECTOR_SIZE];
    data_dev.read_sectors(0, &mut expected_data_hdr).unwrap();

    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();
    let mut handles = Vec::new();

    for _ in 0..8 {
        let sd = Arc::clone(&sys_dev);
        let dd = Arc::clone(&data_dev);
        let sv = Arc::clone(&sys_vol);
        let dv = Arc::clone(&data_vol);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut sbuf = [0u8; SECTOR_SIZE];
            let mut dbuf = [0u8; SECTOR_SIZE];
            bar.wait();
            for _ in 0..32 {
                sd.read_sectors(0, &mut sbuf).unwrap();
                assert_eq!(sbuf, expected_sys_hdr);
                dd.read_sectors(0, &mut dbuf).unwrap();
                assert_eq!(dbuf, expected_data_hdr);

                assert_eq!(
                    sv.write().read_file("/sbin/launchd").unwrap(),
                    b"W40_SYSTEM_LAUNCHD"
                );
                assert_eq!(
                    dv.write().read_file("/Users/shared/state.bin").unwrap(),
                    b"W40_DATA_PAYLOAD_0123456789"
                );
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }
    let after = snapshot_lock_stats();

    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.spin_contended, after.spin_contended), 0);
    assert!(
        stat_delta(
            before.rw_read_fast + before.rw_read_contended,
            after.rw_read_fast + after.rw_read_contended
        ) >= 1024
    );
}
