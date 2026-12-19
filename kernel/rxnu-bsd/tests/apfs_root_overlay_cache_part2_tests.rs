#![forbid(unsafe_code)]

//! APFS Root VFS Whiteout/Copy-Up Invalidation, Transient `IoError` Resilience, and Volume
//! Namespace Isolation Tests (Part 2).

use std::sync::{Arc, Mutex};

use rxnu_apfs::{NativeApfsVolume, APFS_VOL_ROLE_SYSTEM};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::consts::O_RDONLY;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_storage::{BlockDevice, StorageError, SECTOR_SIZE};

struct RwMemBlockDevice {
    data: Mutex<Vec<u8>>,
}

impl RwMemBlockDevice {
    fn new(sectors: u64) -> Arc<Self> {
        Arc::new(Self {
            data: Mutex::new(vec![0u8; (sectors as usize) * SECTOR_SIZE]),
        })
    }
}

impl BlockDevice for RwMemBlockDevice {
    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        let g = self.data.lock().unwrap();
        let start = (lba as usize) * SECTOR_SIZE;
        let end = start + buf.len();
        if end > g.len() {
            return Err(StorageError::OutOfBounds);
        }
        buf.copy_from_slice(&g[start..end]);
        Ok(())
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), StorageError> {
        let mut g = self.data.lock().unwrap();
        let start = (lba as usize) * SECTOR_SIZE;
        let end = start + buf.len();
        if end > g.len() {
            return Err(StorageError::OutOfBounds);
        }
        g[start..end].copy_from_slice(buf);
        Ok(())
    }

    fn total_sectors(&self) -> u64 {
        (self.data.lock().unwrap().len() / SECTOR_SIZE) as u64
    }
}

struct ToggleCountingBlockDevice {
    inner: Arc<RwMemBlockDevice>,
    fail_reads: std::sync::atomic::AtomicBool,
}

impl ToggleCountingBlockDevice {
    fn new(sectors: u64) -> Arc<Self> {
        Arc::new(Self {
            inner: RwMemBlockDevice::new(sectors),
            fail_reads: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn set_fail_reads(&self, fail: bool) {
        self.fail_reads
            .store(fail, std::sync::atomic::Ordering::SeqCst);
    }
}

impl BlockDevice for ToggleCountingBlockDevice {
    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        if self.fail_reads.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StorageError::IoError);
        }
        self.inner.read_sectors(lba, buf)
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), StorageError> {
        self.inner.write_sectors(lba, buf)
    }

    fn total_sectors(&self) -> u64 {
        self.inner.total_sectors()
    }
}

#[test]
fn test_apfs_root_whiteout_and_copyup_invalidation_after_cache_warm() {
    use rxnu_bsd::dylib_cache::{lookup_cached_hfs_entry, lookup_cached_hfs_stat};
    use rxnu_bsd::errno::Errno;
    use rxnu_bsd::vfs::consts::O_RDWR;

    let dev: Arc<dyn BlockDevice> = RwMemBlockDevice::new(4096);
    let mut vol = NativeApfsVolume::format_on_device(
        Arc::clone(&dev),
        0,
        512,
        "RXNU APFS Whiteout",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .expect("format native APFS root");

    vol.mkdir_all_cow("/System/Library/LaunchDaemons", 0o755)
        .unwrap();
    vol.mkdir_all_cow("/sbin", 0o755).unwrap();
    vol.write_file_cow(
        "/System/Library/LaunchDaemons/com.apple.pruned.plist",
        b"<plist>pruned</plist>",
        0o644,
    )
    .unwrap();
    vol.write_file_cow("/sbin/copyup_tool", b"orig-bin", 0o755)
        .unwrap();

    let vfs = RamFs::new(false);
    vfs.mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol)))
        .expect("mount native APFS root");
    let vol_key = vfs.mounted_apfs_root().unwrap().dylib_cache_vol_key();
    let proc = BsdProcess::spawn_new(9103, 0, Arc::clone(&vfs), false);

    let daemon_plist = "/System/Library/LaunchDaemons/com.apple.pruned.plist";

    // 1. Query twice to warm positive stat, source, and fsgetpath OID caches
    let st_warm = vfs.stat_path_ex(daemon_plist, true).unwrap();
    let fd_warm = proc.fds.lock().open(daemon_plist, O_RDONLY).unwrap();
    proc.fds.lock().close(fd_warm).unwrap();
    assert_eq!(vfs.stat_path_ex(daemon_plist, true).unwrap().ino, st_warm.ino);
    assert_eq!(vfs.resolve_fsgetpath(st_warm.ino).unwrap(), daemon_plist);
    assert!(lookup_cached_hfs_stat(vol_key, daemon_plist).is_some());
    assert!(lookup_cached_hfs_entry(vol_key, daemon_plist).is_some());

    // 2. Unlink (whiteout) the warm-cached APFS path -> must immediately return ENOENT everywhere
    vfs.unlink(daemon_plist).expect("whiteout APFS daemon plist");
    assert!(lookup_cached_hfs_stat(vol_key, daemon_plist).is_none());
    assert!(lookup_cached_hfs_entry(vol_key, daemon_plist).is_none());
    assert_eq!(vfs.stat_path_ex(daemon_plist, true), Err(Errno::Enoent));
    assert!(matches!(vfs.lookup_ex(daemon_plist, false), Err(Errno::Enoent)));
    assert_eq!(
        proc.fds.lock().open(daemon_plist, O_RDONLY),
        Err(Errno::Enoent)
    );
    assert_eq!(vfs.resolve_fsgetpath(st_warm.ino), Err(Errno::Enoent));
    let listing = vfs
        .list_dir_entries_typed("/System/Library/LaunchDaemons")
        .unwrap();
    assert!(listing.iter().all(|(name, _, _)| name != "com.apple.pruned.plist"));

    // 3. Warm `/sbin/copyup_tool` in positive caches, then open `O_RDWR` (copy-up) and extend it
    let st_orig = vfs.stat_path_ex("/sbin/copyup_tool", true).unwrap();
    assert_eq!(st_orig.size, 8);
    let fd_ro = proc.fds.lock().open("/sbin/copyup_tool", O_RDONLY).unwrap();
    proc.fds.lock().close(fd_ro).unwrap();

    let fd_rw = proc.fds.lock().open("/sbin/copyup_tool", O_RDWR).unwrap();
    proc.fds
        .lock()
        .write(fd_rw, b"mutated-copyup-payload")
        .unwrap();
    proc.fds.lock().close(fd_rw).unwrap();

    let st_after = vfs.stat_path_ex("/sbin/copyup_tool", true).unwrap();
    assert_eq!(st_after.size, 22);
    assert_eq!(
        vfs.read_file_bytes("/sbin/copyup_tool").unwrap().as_slice(),
        b"mutated-copyup-payload"
    );
}

#[test]
fn test_apfs_root_io_error_does_not_pollute_negative_cache_and_volume_ns_isolation() {
    use rxnu_bsd::dylib_cache::is_cached_hfs_negative_path;

    // 1. Transient `IoError` must NOT insert false `ENOENT` into negative cache
    let toggle_dev = ToggleCountingBlockDevice::new(4096);
    let dev_a: Arc<dyn BlockDevice> = Arc::clone(&toggle_dev) as Arc<dyn BlockDevice>;
    let mut vol_a = NativeApfsVolume::format_on_device(
        dev_a,
        0,
        512,
        "RXNU APFS VolA",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .unwrap();
    vol_a.mkdir_all_cow("/usr/lib", 0o755).unwrap();
    vol_a
        .write_file_cow("/usr/lib/libTransient.dylib", b"vol-a-transient", 0o755)
        .unwrap();

    let vfs_a = RamFs::new(false);
    vfs_a
        .mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol_a)))
        .unwrap();
    let apfs_a = vfs_a.mounted_apfs_root().unwrap();
    let key_a = apfs_a.dylib_cache_vol_key();

    *apfs_a.vol.lock() =
        NativeApfsVolume::open(Arc::clone(&toggle_dev) as Arc<dyn BlockDevice>, 0, 0).unwrap();
    toggle_dev.set_fail_reads(true);
    assert!(vfs_a.stat_path_ex("/usr/lib/libTransient.dylib", true).is_err());
    assert!(
        !is_cached_hfs_negative_path(key_a, "/usr/lib/libTransient.dylib"),
        "transient IoError must never be cached as negative ENOENT"
    );

    toggle_dev.set_fail_reads(false);
    let st_a = vfs_a
        .stat_path_ex("/usr/lib/libTransient.dylib", true)
        .expect("stat must succeed once transient IoError clears");
    assert_eq!(st_a.size, 15);

    // 2. Separate `RamFs` + `MountedApfsRoot` instance gets a disjoint `volume_cache_ns`
    // so identical APFS object IDs (`oid`) and negative/positive caches never collide!
    let dev_b: Arc<dyn BlockDevice> = RwMemBlockDevice::new(4096);
    let mut vol_b = NativeApfsVolume::format_on_device(
        dev_b,
        0,
        512,
        "RXNU APFS VolB",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .unwrap();
    vol_b.mkdir_all_cow("/usr/lib", 0o755).unwrap();
    vol_b
        .write_file_cow("/usr/lib/libOnlyOnB.dylib", b"vol-b-distinct", 0o755)
        .unwrap();

    let vfs_b = RamFs::new(false);
    vfs_b
        .mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol_b)))
        .unwrap();
    let key_b = vfs_b.mounted_apfs_root().unwrap().dylib_cache_vol_key();
    assert_ne!(key_a, key_b);

    let st_b = vfs_b
        .stat_path_ex("/usr/lib/libOnlyOnB.dylib", true)
        .unwrap();
    assert_eq!(st_a.ino, st_b.ino, "freshly formatted APFS volumes assign identical first file OID");
    assert_eq!(
        vfs_a.resolve_fsgetpath(st_a.ino).unwrap(),
        "/usr/lib/libTransient.dylib"
    );
    assert_eq!(
        vfs_b.resolve_fsgetpath(st_b.ino).unwrap(),
        "/usr/lib/libOnlyOnB.dylib"
    );
    assert!(vfs_b.stat_path_ex("/usr/lib/libTransient.dylib", true).is_err());
}
