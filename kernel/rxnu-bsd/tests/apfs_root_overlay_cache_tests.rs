#![forbid(unsafe_code)]

//! APFS Root VFS Positive `stat`/`open` + Negative `ENOENT` Fast-Path Cache, Whiteout/Copy-Up
//! Invalidation, Transient `IoError` Resilience, and Volume Namespace Isolation Tests.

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
    read_calls: std::sync::atomic::AtomicU64,
}

impl ToggleCountingBlockDevice {
    fn new(sectors: u64) -> Arc<Self> {
        Arc::new(Self {
            inner: RwMemBlockDevice::new(sectors),
            fail_reads: std::sync::atomic::AtomicBool::new(false),
            read_calls: std::sync::atomic::AtomicU64::new(0),
        })
    }

    fn set_fail_reads(&self, fail: bool) {
        self.fail_reads
            .store(fail, std::sync::atomic::Ordering::SeqCst);
    }

    fn read_count(&self) -> u64 {
        self.read_calls.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl BlockDevice for ToggleCountingBlockDevice {
    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        self.read_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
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
fn test_apfs_root_positive_stat_and_open_fastpath_cache_and_fsgetpath() {
    use rxnu_bsd::dylib_cache::{
        dylib_cache_stats, is_cacheable_immutable_hfs_path, lookup_cached_hfs_entry,
        lookup_cached_hfs_stat,
    };

    // 1. Verify macOS 26.7.3 (`dyld-1387.2`) immutable system prefixes vs mutable exclusions
    for cacheable in [
        "/usr/lib/libSystem.B.dylib",
        "/usr/local/lib/libCustom.dylib",
        "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation",
        "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
        "/System/Cryptexes/OS/System/Library/Frameworks/WebKit.framework/WebKit",
        "/Library/Frameworks/Plugin.framework/Plugin",
        "/Applications/Safari.app/Contents/MacOS/Safari",
        "/bin/zsh",
        "/sbin/launchd",
    ] {
        assert!(
            is_cacheable_immutable_hfs_path(cacheable),
            "expected cacheable immutable path: {cacheable}"
        );
    }
    for non_cacheable in [
        "/dev/null",
        "/dev/disk0s1",
        "/private/tmp/scratch.txt",
        "/private/var/db/dyld/cache",
        "/Volumes/External/file.dylib",
        "/tmp",
        "/tmp/foo.txt",
        "/tmp_extra",
        "/System/Volumes/Data/Library/Preferences/foo.plist",
    ] {
        assert!(
            !is_cacheable_immutable_hfs_path(non_cacheable),
            "mutable/device path must NEVER be cached as immutable: {non_cacheable}"
        );
    }

    // 2. Format and populate a native APFS root volume
    let toggle_dev = ToggleCountingBlockDevice::new(4096);
    let dev_dyn: Arc<dyn BlockDevice> = Arc::clone(&toggle_dev) as Arc<dyn BlockDevice>;
    let mut vol = NativeApfsVolume::format_on_device(
        dev_dyn,
        0,
        512,
        "RXNU APFS FastCache",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .expect("format native APFS root");

    vol.mkdir_all_cow("/usr/lib", 0o755).unwrap();
    vol.mkdir_all_cow("/usr/local/lib", 0o755).unwrap();
    vol.mkdir_all_cow(
        "/System/Library/Frameworks/CoreTest.framework/Versions/A",
        0o755,
    )
    .unwrap();
    vol.mkdir_all_cow("/Library/Frameworks", 0o755).unwrap();
    vol.mkdir_all_cow("/private/tmp", 0o755).unwrap();

    let dylib_payload = b"macho-fast-dylib-payload-26.7.3";
    let fw_payload = b"coretest-framework-binary-payload";
    vol.write_file_cow("/usr/lib/libFast.dylib", dylib_payload, 0o755)
        .unwrap();
    vol.write_file_cow(
        "/System/Library/Frameworks/CoreTest.framework/Versions/A/CoreTest",
        fw_payload,
        0o755,
    )
    .unwrap();
    vol.symlink_cow(
        "/System/Library/Frameworks/CoreTest.framework/CoreTest",
        "Versions/A/CoreTest",
    )
    .unwrap();
    vol.write_file_cow("/Library/Frameworks/LibItem.dylib", b"lib-tree-ok", 0o644)
        .unwrap();
    vol.write_file_cow("/private/tmp/not_cached.txt", b"mutable-private", 0o644)
        .unwrap();

    let vfs = RamFs::new(false);
    vfs.mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol)))
        .expect("mount native APFS root");
    let apfs = vfs.mounted_apfs_root().unwrap();
    let vol_key = apfs.dylib_cache_vol_key();
    assert_ne!(vol_key, 0);

    // Cold lookup + stat + open populates positive stat, entry, resolve-hit, and fsgetpath caches
    let st1 = vfs.stat_path_ex("/usr/lib/libFast.dylib", true).unwrap();
    assert_eq!(st1.size, dylib_payload.len() as u64);
    assert_eq!(st1.mode & 0o777, 0o755);

    let fw_st1 = vfs
        .stat_path_ex(
            "/System/Library/Frameworks/CoreTest.framework/CoreTest",
            true,
        )
        .unwrap();
    assert_eq!(fw_st1.size, fw_payload.len() as u64);

    let lib_st1 = vfs
        .stat_path_ex("/Library/Frameworks/LibItem.dylib", true)
        .unwrap();
    assert_eq!(lib_st1.size, 11);

    let priv_st = vfs.stat_path_ex("/private/tmp/not_cached.txt", true).unwrap();
    assert_eq!(priv_st.size, 15);
    assert!(
        lookup_cached_hfs_stat(vol_key, "/private/tmp/not_cached.txt").is_none(),
        "/private/* must never enter immutable stat cache"
    );

    let proc = BsdProcess::spawn_new(9101, 0, Arc::clone(&vfs), false);
    let fd1 = proc
        .fds
        .lock()
        .open("/usr/lib/libFast.dylib", O_RDONLY)
        .expect("cold open /usr/lib/libFast.dylib");
    let mut read_buf = vec![0u8; dylib_payload.len()];
    assert_eq!(
        proc.fds.lock().read(fd1, &mut read_buf).unwrap(),
        dylib_payload.len()
    );
    assert_eq!(read_buf.as_slice(), dylib_payload);
    proc.fds.lock().close(fd1).unwrap();

    assert!(lookup_cached_hfs_stat(vol_key, "/usr/lib/libFast.dylib").is_some());
    assert!(lookup_cached_hfs_entry(vol_key, "/usr/lib/libFast.dylib").is_some());

    // Clear NativeApfsVolume internal caches AND block all sector I/O to prove 100% O(1) cache hits!
    *apfs.vol.lock() =
        NativeApfsVolume::open(Arc::clone(&toggle_dev) as Arc<dyn BlockDevice>, 0, 0).unwrap();
    toggle_dev.set_fail_reads(true);
    let reads_before = toggle_dev.read_count();
    let stats_before = dylib_cache_stats();

    let st2 = vfs.stat_path_ex("/usr/lib/libFast.dylib", true).unwrap();
    assert_eq!(st2.ino, st1.ino);
    assert_eq!(st2.size, st1.size);
    assert_eq!(st2.mode, st1.mode);

    let fw_st2 = vfs
        .stat_path_ex(
            "/System/Library/Frameworks/CoreTest.framework/CoreTest",
            true,
        )
        .unwrap();
    assert_eq!(fw_st2.ino, fw_st1.ino);
    assert_eq!(fw_st2.size, fw_st1.size);
    assert_eq!(fw_st2.mode, fw_st1.mode);

    let src_cached = vfs
        .open_file_page_source("/usr/lib/libFast.dylib")
        .expect("cached open_file_page_source without B-Tree I/O");
    assert_eq!(src_cached.file_len(), st1.size);
    assert_eq!(src_cached.cache_id(), apfs.cache_id_for_oid(st1.ino));

    // Verify `GLOBAL_APFS_OID_PATH_MAP` serves `resolve_fsgetpath` with zero disk I/O
    assert_eq!(
        vfs.resolve_fsgetpath(st1.ino).unwrap(),
        "/usr/lib/libFast.dylib"
    );
    assert_eq!(
        vfs.resolve_fsgetpath(fw_st1.ino).unwrap(),
        "/System/Library/Frameworks/CoreTest.framework/Versions/A/CoreTest"
    );
    assert_eq!(
        vfs.resolve_fsgetpath(lib_st1.ino).unwrap(),
        "/Library/Frameworks/LibItem.dylib"
    );

    assert_eq!(
        toggle_dev.read_count(),
        reads_before,
        "positive stat/open/fsgetpath hits must perform zero disk block reads"
    );
    let stats_after = dylib_cache_stats();
    assert!(stats_after.hfs_stat_hits > stats_before.hfs_stat_hits);
    assert!(stats_after.hfs_source_hits > stats_before.hfs_source_hits);

    // Verify `effective_mtime` overlay applies cleanly over cached APFS `VfsStatInfo`
    vfs.set_path_mtime("/usr/lib/libFast.dylib", 1_850_123_456, true)
        .unwrap();
    let st_mtime = vfs.stat_path_ex("/usr/lib/libFast.dylib", true).unwrap();
    assert_eq!(st_mtime.mtime_sec, 1_850_123_456);
    assert_eq!(st_mtime.ino, st1.ino);

    toggle_dev.set_fail_reads(false);
}

#[test]
fn test_apfs_root_negative_enoent_cache_and_ramfs_overlay_write_shadowing() {
    use rxnu_bsd::dylib_cache::{dylib_cache_stats, is_cached_hfs_negative_path};
    use rxnu_bsd::errno::Errno;
    use rxnu_bsd::vfs::consts::{O_CREAT, O_RDWR};

    let toggle_dev = ToggleCountingBlockDevice::new(4096);
    let dev_dyn: Arc<dyn BlockDevice> = Arc::clone(&toggle_dev) as Arc<dyn BlockDevice>;
    let mut vol = NativeApfsVolume::format_on_device(
        dev_dyn,
        0,
        512,
        "RXNU APFS NegCache",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .expect("format native APFS root");

    vol.mkdir_all_cow("/System/Library", 0o755).unwrap();
    vol.mkdir_all_cow("/usr/lib", 0o755).unwrap();
    vol.mkdir_all_cow("/usr/local/lib", 0o755).unwrap();
    vol.symlink_cow("/System/Library/LoopA", "/System/Library/LoopB")
        .unwrap();
    vol.symlink_cow("/System/Library/LoopB", "/System/Library/LoopA")
        .unwrap();

    let vfs = RamFs::new(false);
    vfs.mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol)))
        .expect("mount native APFS root");
    let apfs = vfs.mounted_apfs_root().unwrap();
    let vol_key = apfs.dylib_cache_vol_key();
    let proc = BsdProcess::spawn_new(9102, 0, Arc::clone(&vfs), false);

    let missing_fw = "/System/Library/NonExistentFramework.framework/Foo";
    let missing_dylib = "/usr/lib/libMissing.dylib";

    // 1. Cold probes return ENOENT and populate negative cache
    assert_eq!(vfs.stat_path_ex(missing_fw, true), Err(Errno::Enoent));
    assert_eq!(
        proc.fds.lock().open(missing_dylib, O_RDONLY),
        Err(Errno::Enoent)
    );
    assert!(is_cached_hfs_negative_path(vol_key, missing_fw));
    assert!(is_cached_hfs_negative_path(vol_key, missing_dylib));

    // Symlink loop (`InvalidPath` -> `ELOOP`) must NOT be recorded as negative `ENOENT`
    assert_eq!(
        vfs.stat_path_ex("/System/Library/LoopA", true),
        Err(Errno::Eloop)
    );
    assert!(!is_cached_hfs_negative_path(vol_key, "/System/Library/LoopA"));

    // 2. Repeated `stat` and `open` hit O(1) negative cache with zero B-Tree / block device reads
    *apfs.vol.lock() =
        NativeApfsVolume::open(Arc::clone(&toggle_dev) as Arc<dyn BlockDevice>, 0, 0).unwrap();
    toggle_dev.set_fail_reads(true);
    let reads_before = toggle_dev.read_count();
    let neg_before = dylib_cache_stats().hfs_negative_hits;

    for _ in 0..4 {
        assert_eq!(vfs.stat_path_ex(missing_fw, true), Err(Errno::Enoent));
        assert_eq!(vfs.stat_path_ex(missing_dylib, true), Err(Errno::Enoent));
        assert_eq!(
            proc.fds.lock().open(missing_fw, O_RDONLY),
            Err(Errno::Enoent)
        );
        assert_eq!(
            proc.fds.lock().open(missing_dylib, O_RDONLY),
            Err(Errno::Enoent)
        );
    }
    assert_eq!(
        toggle_dev.read_count(),
        reads_before,
        "negative ENOENT cache hits must short-circuit without touching APFS B-Tree"
    );
    assert!(dylib_cache_stats().hfs_negative_hits > neg_before);
    toggle_dev.set_fail_reads(false);

    // 3. Subsequent `RamFs` overlay writes (`insert_file` & `open(O_CREAT|O_RDWR)` + `write`)
    // cleanly invalidate and shadow the negative cache!
    vfs.insert_file(missing_dylib, b"shadowed-dylib-bytes".to_vec())
        .expect("overlay write at previously negative-cached dylib path");
    assert!(!is_cached_hfs_negative_path(vol_key, missing_dylib));
    let st_dylib = vfs.stat_path_ex(missing_dylib, true).unwrap();
    assert_eq!(st_dylib.size, 20);
    assert_eq!(
        vfs.read_file_bytes(missing_dylib).unwrap().as_slice(),
        b"shadowed-dylib-bytes"
    );

    vfs.mkdir("/System/Library/NonExistentFramework.framework")
        .unwrap();
    let fd_creat = proc
        .fds
        .lock()
        .open_with_mode(missing_fw, O_CREAT | O_RDWR, 0o755, 0)
        .expect("O_CREAT over previously negative-cached framework path");
    proc.fds
        .lock()
        .write(fd_creat, b"created-via-fd-overlay")
        .unwrap();
    proc.fds.lock().close(fd_creat).unwrap();

    assert!(!is_cached_hfs_negative_path(vol_key, missing_fw));
    let st_fw = vfs.stat_path_ex(missing_fw, true).unwrap();
    assert_eq!(st_fw.size, 22);
    assert_eq!(
        vfs.read_file_bytes(missing_fw).unwrap().as_slice(),
        b"created-via-fd-overlay"
    );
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
