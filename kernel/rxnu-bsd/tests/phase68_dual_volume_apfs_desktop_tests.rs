#![forbid(unsafe_code)]

//! Phase LXVIII — Dual-Volume Same-Container Native APFS (`Macintosh HD` System +
//! `Macintosh HD - Data` Lazy Data), Expanded macOS 26 Firmlinks, Cross-Volume Symlinks,
//! Union `readdir`, `statfs64` Dual-Volume Telemetry, and >4 GiB LBA48 Partition Slicing.

use std::sync::Arc;

use rxnu_apfs::{NativeApfsVolume, APFS_VOL_ROLE_DATA, APFS_VOL_ROLE_SYSTEM};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_storage::{BlockDevice, PartitionSlice, StorageError, SECTOR_SIZE};

struct MemBlockDev {
    data: IrqSpinLock<Vec<u8>>,
}

impl MemBlockDev {
    fn new_blocks(blocks_4k: usize) -> Arc<Self> {
        Arc::new(Self {
            data: IrqSpinLock::new(vec![0u8; blocks_4k * 4096]),
        })
    }
}

impl BlockDevice for MemBlockDev {
    fn total_sectors(&self) -> u64 {
        (self.data.lock().len() / SECTOR_SIZE) as u64
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        let off = (lba as usize) * SECTOR_SIZE;
        let g = self.data.lock();
        if off + dst.len() > g.len() {
            return Err(StorageError::OutOfBounds);
        }
        dst.copy_from_slice(&g[off..off + dst.len()]);
        Ok(())
    }

    fn write_sectors(&self, lba: u64, src: &[u8]) -> Result<(), StorageError> {
        let off = (lba as usize) * SECTOR_SIZE;
        let mut g = self.data.lock();
        if off + src.len() > g.len() {
            return Err(StorageError::OutOfBounds);
        }
        g[off..off + src.len()].copy_from_slice(src);
        Ok(())
    }
}

struct SparseHighLbaDev {
    sectors: u64,
    window_lba: u64,
    window: Vec<u8>,
}

impl BlockDevice for SparseHighLbaDev {
    fn total_sectors(&self) -> u64 {
        self.sectors
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        let secs = (dst.len() / SECTOR_SIZE) as u64;
        if lba.saturating_add(secs) > self.sectors {
            return Err(StorageError::OutOfBounds);
        }
        dst.fill(0);
        if lba >= self.window_lba {
            let rel = ((lba - self.window_lba) as usize) * SECTOR_SIZE;
            if rel < self.window.len() {
                let take = dst.len().min(self.window.len() - rel);
                dst[..take].copy_from_slice(&self.window[rel..rel + take]);
            }
        }
        Ok(())
    }

    fn write_sectors(&self, _lba: u64, _src: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::IoError)
    }
}

fn build_system_and_data_volumes() -> (NativeApfsVolume, NativeApfsVolume) {
    let sys_dev: Arc<dyn BlockDevice> = MemBlockDev::new_blocks(512);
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

    let data_dev: Arc<dyn BlockDevice> = MemBlockDev::new_blocks(512);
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
    data.set_xattr_cow(
        "/Users/rxnu/Desktop/Welcome_RXNU_26.txt",
        "com.apple.quarantine",
        b"0081;rxnu",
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
    data.write_file_cow("/private/etc/passwd", b"rxnu:*:501:20::/Users/rxnu:/bin/zsh\n", 0o644)
        .unwrap();
    data.mkdir_all_cow("/usr/local/bin", 0o755).unwrap();
    data.write_file_cow("/usr/local/bin/clang", b"CLANG_21", 0o755)
        .unwrap();
    data.symlink_cow("/usr/local/bin/cc", "clang").unwrap();
    data.mkdir_all_cow("/opt/homebrew", 0o755).unwrap();
    data.write_file_cow("/opt/homebrew/README", b"BREW_OK", 0o644)
        .unwrap();
    data.mkdir_all_cow("/System/Library/Caches", 0o755).unwrap();
    data.write_file_cow("/System/Library/Caches/cache.dat", b"CACHE_DATA", 0o644)
        .unwrap();
    data.write_file_cow("/data_root_only.txt", b"DATA_ROOT_ONLY", 0o644)
        .unwrap();

    (sys, data)
}

#[test]
fn test_phase68_dual_volume_lazy_apfs_firmlinks_and_precedence() {
    let (sys, data) = build_system_and_data_volumes();
    let vfs = RamFs::new(false);
    vfs.mount_native_apfs_root(Arc::new(IrqSpinLock::new(sys)))
        .unwrap();
    vfs.mount_native_apfs_data_lazy(Arc::new(IrqSpinLock::new(data)))
        .unwrap();

    // 1. System-only, Data-only, and expanded firmlink paths resolve lazily.
    assert_eq!(vfs.read_file_bytes("/sbin/launchd").unwrap().as_slice(), b"SYSTEM_LAUNCHD");
    assert_eq!(
        vfs.read_file_bytes("/Users/rxnu/Desktop/Welcome_RXNU_26.txt")
            .unwrap()
            .as_slice(),
        b"HELLO_MACOS_26_DESKTOP"
    );
    assert_eq!(
        vfs.read_file_bytes("/System/Volumes/Data/Users/rxnu/Desktop/Welcome_RXNU_26.txt")
            .unwrap()
            .as_slice(),
        b"HELLO_MACOS_26_DESKTOP"
    );
    assert_eq!(
        vfs.read_file_bytes("/opt/homebrew/README").unwrap().as_slice(),
        b"BREW_OK"
    );
    assert_eq!(
        vfs.read_file_bytes("/System/Library/Caches/cache.dat")
            .unwrap()
            .as_slice(),
        b"CACHE_DATA"
    );

    // 2. Cross-volume symlinks: System `/etc -> private/etc` -> Data `/private/etc/passwd`,
    //    and Data-internal symlink `/usr/local/bin/cc -> clang`.
    assert!(vfs
        .read_file_bytes("/etc/passwd")
        .unwrap()
        .starts_with(b"rxnu:*:501:20:"));
    assert_eq!(
        vfs.read_file_bytes("/usr/local/bin/cc").unwrap().as_slice(),
        b"CLANG_21"
    );

    // 3. Precedence: RamFs overlay > Data volume > System volume.
    assert_eq!(
        vfs.read_file_bytes("/Library/shared.txt").unwrap().as_slice(),
        b"DATA_OVERRIDES_SYSTEM"
    );
    assert_eq!(
        vfs.read_file_bytes("/Library/Apple/sys_only.txt")
            .unwrap()
            .as_slice(),
        b"FROM_SYSTEM"
    );
    vfs.insert_file("/Library/shared.txt", b"OVERLAY_WINS".to_vec())
        .unwrap();
    assert_eq!(
        vfs.read_file_bytes("/Library/shared.txt").unwrap().as_slice(),
        b"OVERLAY_WINS"
    );

    // 4. Union `readdir` on `/Applications` sees both System & Data apps;
    //    explicit `/System/Volumes/Data` stays isolated and does NOT leak `/sbin`.
    let apps = vfs.list_dir_entries("/Applications").unwrap();
    let app_names: Vec<&str> = apps.iter().map(|(n, _, _)| n.as_str()).collect();
    assert!(app_names.contains(&"Safari.app"));
    assert!(app_names.contains(&"UserApp.app"));
    assert_eq!(
        vfs.read_file_bytes("/System/Volumes/Data/data_root_only.txt")
            .unwrap()
            .as_slice(),
        b"DATA_ROOT_ONLY"
    );
    assert!(vfs.read_file_bytes("/System/Volumes/Data/sbin/launchd").is_err());

    // 5. Data volume xattrs and `statfs` dual-volume mount table entries.
    assert_eq!(
        vfs.get_xattr("/Users/rxnu/Desktop/Welcome_RXNU_26.txt", "com.apple.quarantine", 0)
            .unwrap(),
        b"0081;rxnu"
    );
    let data_st = vfs.statfs_for_path("/Users/rxnu/Desktop/Welcome_RXNU_26.txt");
    assert_eq!(data_st.mnton, "/System/Volumes/Data");
    assert_eq!(data_st.mntfrom, "/dev/disk4s2");
    assert_eq!(data_st.vol_name.as_deref(), Some("Macintosh HD - Data"));
    let sys_st = vfs.statfs_for_path("/sbin/launchd");
    assert_eq!(sys_st.mnton, "/");
    assert_eq!(sys_st.mntfrom, "/dev/disk4s1");
}

#[test]
fn test_phase68_partition_slice_above_4gib_lba48() {
    // 20 GiB disk = 41_943_040 sectors (> 4 GiB 8_388_608 cap); RXNUOVL1 at LBA 38_495_576.
    let ovl_lba = 38_495_576u64;
    let mut payload = vec![0u8; SECTOR_SIZE * 2];
    payload[0..8].copy_from_slice(b"RXNUOVL1");
    let dev: Arc<dyn BlockDevice> = Arc::new(SparseHighLbaDev {
        sectors: 41_943_040,
        window_lba: ovl_lba,
        window: payload,
    });
    let slice = PartitionSlice::new(dev, ovl_lba, ovl_lba + 66_492).expect("slice > 4 GiB");
    let mut sb = [0u8; SECTOR_SIZE];
    slice.read_sectors(0, &mut sb).unwrap();
    assert_eq!(&sb[0..8], b"RXNUOVL1");
}
