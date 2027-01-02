#![forbid(unsafe_code)]

//! Wave 19 Track 4 — Direct `IrqRwLock<NativeApfsVolume>` Dual-Volume System/Data Mounts
//! in `apfs_root_mount.rs` & `apfs_data_lazy.rs`.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_apfs::{NativeApfsVolume, APFS_VOL_ROLE_DATA, APFS_VOL_ROLE_SYSTEM};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::sync::{snapshot_lock_stats, IrqRwLock, IrqSpinLock};
use rxnu_storage::{BlockDevice, StorageError, SECTOR_SIZE};

static STATS_LOCK: Mutex<()> = Mutex::new(());

/// Lock-free-friendly atomic/RwLock-backed block device so 8-thread concurrent APFS reads
/// do not record spurious `IrqSpinLock` acquisitions inside the test backing store itself.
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

fn build_system_and_data_volumes() -> (NativeApfsVolume, NativeApfsVolume) {
    let sys_dev: Arc<dyn BlockDevice> = RwMemBlockDev::new_blocks(512);
    let mut sys = NativeApfsVolume::format_on_device(
        sys_dev,
        0,
        512,
        "Macintosh HD",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .expect("format System APFS volume");
    sys.mkdir_all_cow("/sbin", 0o755).unwrap();
    sys.write_file_cow("/sbin/launchd", b"SYSTEM_LAUNCHD", 0o755)
        .unwrap();
    sys.mkdir_all_cow("/Applications/Safari.app", 0o755).unwrap();
    sys.write_file_cow("/Applications/Safari.app/Info.plist", b"SAFARI_SYS", 0o644)
        .unwrap();
    sys.mkdir_all_cow("/Library/Apple", 0o755).unwrap();
    sys.write_file_cow("/Library/Apple/sys_only.txt", b"FROM_SYSTEM", 0o644)
        .unwrap();
    sys.write_file_cow("/Library/shared.txt", b"SYSTEM_VERSION", 0o644)
        .unwrap();
    sys.mkdir_all_cow("/private/etc", 0o755).unwrap();
    sys.symlink_cow("/etc", "private/etc").unwrap();
    sys.symlink_cow("/tmp", "private/tmp").unwrap();

    let data_dev: Arc<dyn BlockDevice> = RwMemBlockDev::new_blocks(512);
    let mut data = NativeApfsVolume::format_on_device(
        data_dev,
        0,
        512,
        "Macintosh HD - Data",
        APFS_VOL_ROLE_DATA,
        false,
    )
    .expect("format Data APFS volume");
    data.mkdir_all_cow("/Users/rxnu/Desktop", 0o755).unwrap();
    data.write_file_cow(
        "/Users/rxnu/Desktop/Welcome_RXNU_26.txt",
        b"HELLO_MACOS_26_DESKTOP",
        0o644,
    )
    .unwrap();
    data.mkdir_all_cow("/Applications/UserApp.app", 0o755)
        .unwrap();
    data.write_file_cow("/Applications/UserApp.app/Info.plist", b"USER_APP", 0o644)
        .unwrap();
    data.mkdir_all_cow("/Library/Preferences", 0o755).unwrap();
    data.write_file_cow("/Library/shared.txt", b"DATA_OVERRIDES_SYSTEM", 0o644)
        .unwrap();
    data.mkdir_all_cow("/private/etc", 0o755).unwrap();
    data.write_file_cow(
        "/private/etc/passwd",
        b"rxnu:*:501:20::/Users/rxnu:/bin/zsh\n",
        0o644,
    )
    .unwrap();
    data.write_file_cow("/data_root_only.txt", b"DATA_ROOT_ONLY", 0o644)
        .unwrap();

    (sys, data)
}

#[test]
fn test_wave19_shared_native_apfs_vol_rw_vs_shared_spin_backing() {
    let (sys, data) = build_system_and_data_volumes();
    let vfs_owned = RamFs::new(false);
    vfs_owned.mount_native_apfs_root_owned(sys).unwrap();
    vfs_owned.mount_native_apfs_data_lazy_owned(data).unwrap();
    assert!(vfs_owned.mounted_apfs_root().unwrap().vol.is_rw_backed());
    assert!(vfs_owned.mounted_apfs_data_lazy().unwrap().vol.is_rw_backed());

    // A cloned Arc<IrqSpinLock<_>> cannot be unwrapped, so it stays Spin-backed.
    let (sys2, data2) = build_system_and_data_volumes();
    let sys_spin = Arc::new(IrqSpinLock::new(sys2));
    let _sys_extra = Arc::clone(&sys_spin);
    let data_spin = Arc::new(IrqSpinLock::new(data2));
    let _data_extra = Arc::clone(&data_spin);

    let vfs_spin = RamFs::new(false);
    vfs_spin.mount_native_apfs_root(sys_spin).unwrap();
    vfs_spin.mount_native_apfs_data_lazy(data_spin).unwrap();
    assert!(!vfs_spin.mounted_apfs_root().unwrap().vol.is_rw_backed());
    assert!(!vfs_spin.mounted_apfs_data_lazy().unwrap().vol.is_rw_backed());
}

#[test]
fn test_wave19_owned_dual_volume_mounts_are_rw_backed_and_resolve_paths() {
    let (sys, data) = build_system_and_data_volumes();
    let vfs = RamFs::new(false);

    let (sys_files, sys_dirs) = vfs.mount_native_apfs_root_owned(sys).unwrap();
    assert!(sys_files >= 4 && sys_dirs >= 4);
    let (data_files, data_dirs) = vfs.mount_native_apfs_data_lazy_owned(data).unwrap();
    assert!(data_files >= 4 && data_dirs >= 4);

    let sys_mount = vfs.mounted_apfs_root().expect("system mount present");
    let data_mount = vfs.mounted_apfs_data_lazy().expect("data mount present");
    assert!(sys_mount.vol.is_rw_backed());
    assert!(data_mount.vol.is_rw_backed());
    assert_ne!(sys_mount.volume_cache_ns, data_mount.volume_cache_ns);

    assert_eq!(
        vfs.read_file_bytes("/sbin/launchd").unwrap().as_slice(),
        b"SYSTEM_LAUNCHD"
    );
    assert_eq!(
        vfs.read_file_bytes("/Users/rxnu/Desktop/Welcome_RXNU_26.txt")
            .unwrap()
            .as_slice(),
        b"HELLO_MACOS_26_DESKTOP"
    );
    assert_eq!(
        vfs.read_file_bytes("/Library/shared.txt").unwrap().as_slice(),
        b"DATA_OVERRIDES_SYSTEM"
    );
    assert_eq!(
        vfs.read_file_bytes("/System/Volumes/Data/data_root_only.txt")
            .unwrap()
            .as_slice(),
        b"DATA_ROOT_ONLY"
    );
    assert!(vfs.read_file_bytes("/System/Volumes/Data/sbin/launchd").is_err());
    assert!(vfs
        .read_file_bytes("/etc/passwd")
        .unwrap()
        .starts_with(b"rxnu:*:501:20:"));
}

#[test]
fn test_wave19_tmp_symlink_cleanup_on_owned_root_mount() {
    let (sys, _) = build_system_and_data_volumes();
    let vfs = RamFs::new(false);
    vfs.mount_native_apfs_root_owned(sys).unwrap();

    // Ensure `/private/tmp`, `/private/var`, and `/private/var/run` exist after owned mount.
    assert!(vfs.list_dir_entries("/private").is_ok());
    assert!(vfs.list_dir_entries("/private/tmp").is_ok());
    assert!(vfs.list_dir_entries("/private/var").is_ok());
    assert!(vfs.list_dir_entries("/private/var/run").is_ok());
}

#[test]
fn test_wave19_concurrent_8_thread_dual_volume_shared_reads_zero_spinlocks() {
    let _guard = STATS_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let (sys, data) = build_system_and_data_volumes();
    let vfs = RamFs::new(false);
    vfs.mount_native_apfs_root_owned(sys).unwrap();
    vfs.mount_native_apfs_data_lazy_owned(data).unwrap();

    let sys_vol = vfs.mounted_apfs_root().unwrap().vol.clone();
    let data_vol = vfs.mounted_apfs_data_lazy().unwrap().vol.clone();
    assert!(sys_vol.is_rw_backed());
    assert!(data_vol.is_rw_backed());

    // Warm up lookups once before measuring steady-state lock stats.
    let _ = sys_vol.with_shared(|v| v.lookup_path_shared("/sbin/launchd", false).unwrap());
    let _ = data_vol.with_shared(|v| {
        v.lookup_path_shared("/Users/rxnu/Desktop/Welcome_RXNU_26.txt", false)
            .unwrap()
    });

    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for tid in 0..8 {
        let b = Arc::clone(&barrier);
        let sv = Arc::clone(&sys_vol);
        let dv = Arc::clone(&data_vol);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..64 {
                if tid % 2 == 0 {
                    let (_, info) =
                        sv.with_shared(|v| v.lookup_path_shared("/sbin/launchd", false).unwrap());
                    assert_eq!(info.size, b"SYSTEM_LAUNCHD".len() as u64);
                } else {
                    let (_, info) = dv.with_shared(|v| {
                        v.lookup_path_shared("/Users/rxnu/Desktop/Welcome_RXNU_26.txt", false)
                            .unwrap()
                    });
                    assert_eq!(info.size, b"HELLO_MACOS_26_DESKTOP".len() as u64);
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();

    let spin_delta = after.spin_fast.saturating_sub(before.spin_fast);
    let rw_read_delta = after.rw_read_fast.saturating_sub(before.rw_read_fast);
    assert_eq!(
        spin_delta, 0,
        "expected 0 IrqSpinLock acquisitions on owned dual-volume reads, got {spin_delta}"
    );
    assert!(
        rw_read_delta > 0,
        "expected rw_read_fast > 0 on owned dual-volume reads, got {rw_read_delta}"
    );
}

#[test]
fn test_wave19_legacy_spin_arc_mount_remains_compatible() {
    let (sys, data) = build_system_and_data_volumes();
    let vfs = RamFs::new(false);
    vfs.mount_native_apfs_root(Arc::new(IrqSpinLock::new(sys)))
        .unwrap();
    vfs.mount_native_apfs_data_lazy(Arc::new(IrqSpinLock::new(data)))
        .unwrap();

    // Unique Arc<IrqSpinLock<_>> gets unwrapped to RwLock by from_spin_arc.
    assert!(vfs.mounted_apfs_root().unwrap().vol.is_rw_backed());
    assert!(vfs.mounted_apfs_data_lazy().unwrap().vol.is_rw_backed());

    assert_eq!(
        vfs.read_file_bytes("/sbin/launchd").unwrap().as_slice(),
        b"SYSTEM_LAUNCHD"
    );
    assert_eq!(
        vfs.read_file_bytes("/Users/rxnu/Desktop/Welcome_RXNU_26.txt")
            .unwrap()
            .as_slice(),
        b"HELLO_MACOS_26_DESKTOP"
    );
}
