use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rxnu_apfs::{NativeApfsContainer, NativeApfsVolume, APFS_VOL_ROLE_SYSTEM};
use rxnu_bsd::codesign::MachOCodeSignature;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::rootfs_overlay::mount_gpt_rootfs_overlay;
use rxnu_bsd::shared_region::{
    SF_FD_DYNAMIC_CONFIG, SHARED_REGION_BASE_X86_64, SHARED_REGION_NESTING_MIN_X86_64,
    VM_PROT_COW, VM_PROT_NOAUTH, VM_PROT_SLIDE,
};
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_SHARED_REGION_CHECK_NP,
    SYS_SHARED_REGION_MAP_AND_SLIDE_2_NP,
};
use rxnu_bsd::vfs::consts::O_RDONLY;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::arch::{SyscallAction, SyscallFrame};
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rio_kit::IoRegistry;
use rxnu_storage::{
    parse_gpt_from_device, BlockDevice, PartitionSlice, StorageError, SECTOR_SIZE,
};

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

struct FileBlockDevice {
    file: Mutex<File>,
    total_sectors: u64,
}

impl FileBlockDevice {
    fn open(path: &std::path::Path) -> Option<Arc<Self>> {
        let f = File::open(path).ok()?;
        let len = f.metadata().ok()?.len();
        Some(Arc::new(Self {
            file: Mutex::new(f),
            total_sectors: len / (SECTOR_SIZE as u64),
        }))
    }
}

impl BlockDevice for FileBlockDevice {
    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        let mut g = self.file.lock().unwrap();
        g.seek(SeekFrom::Start(lba * (SECTOR_SIZE as u64)))
            .map_err(|_| StorageError::IoError)?;
        g.read_exact(buf).map_err(|_| StorageError::IoError)
    }

    fn write_sectors(&self, _lba: u64, _buf: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
    }

    fn total_sectors(&self) -> u64 {
        self.total_sectors
    }
}

#[test]
fn test_lazy_native_apfs_root_vfs_overlay_whiteouts_and_statfs() {
    let dev: Arc<dyn BlockDevice> = RwMemBlockDevice::new(4096);
    let mut vol = NativeApfsVolume::format_on_device(
        Arc::clone(&dev),
        0,
        512,
        "RXNU System APFS",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .expect("format native APFS root");
    vol.mkdir_all_cow("/sbin", 0o755).unwrap();
    vol.mkdir_all_cow("/private/tmp", 0o755).unwrap();
    vol.write_file_cow("/sbin/hello", b"hello-apfs-root", 0o755)
        .unwrap();
    vol.symlink_cow("/tmp", "private/tmp").unwrap();
    vol.set_xattr_cow("/sbin/hello", "user.rxnu", b"ok").unwrap();

    let vfs = RamFs::new(false);
    let (files, dirs) = vfs
        .mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol)))
        .expect("mount lazy APFS root");
    assert!(files >= 1 && dirs >= 2);
    assert!(vfs.has_mounted_disk_root());
    assert!(vfs.mounted_apfs_root().is_some());

    // 1. Lazy lookup, read, stat, symlink, xattr, fsgetpath
    assert_eq!(
        vfs.read_file_bytes("/sbin/hello").unwrap().as_slice(),
        b"hello-apfs-root"
    );
    let st = vfs.stat_path_ex("/sbin/hello", true).unwrap();
    assert_eq!(st.size, 15);
    assert_eq!(
        vfs.resolve_fsgetpath(st.ino).unwrap(),
        "/sbin/hello"
    );
    assert_eq!(vfs.readlink("/tmp").unwrap(), "private/tmp");
    assert_eq!(
        vfs.get_xattr("/sbin/hello", "user.rxnu", 0).unwrap(),
        b"ok"
    );

    // 2. Writable RamFs overlay over `/tmp` -> `/private/tmp` and copy-up + whiteouts
    vfs.insert_file("/tmp/scratch.txt", b"mutable".to_vec())
        .unwrap();
    assert_eq!(
        vfs.read_file_bytes("/private/tmp/scratch.txt")
            .unwrap()
            .as_slice(),
        b"mutable"
    );
    vfs.unlink("/sbin/hello").unwrap();
    assert!(vfs.stat_path_ex("/sbin/hello", true).is_err());

    // 3. statfs reports real APFS root
    let mnt = vfs.statfs_for_path("/");
    assert_eq!(mnt.fstype_name, b"apfs");
    assert_eq!(mnt.mntfrom, "/dev/disk0s1");
    assert_eq!(mnt.blocks, 512);
}

#[test]
fn test_real_macos_26_7_3_lazy_apfs_root_and_rxnuovl1_overlay() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let img_path = manifest_dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("target/BaseSystem_26.7.3_rxnu.img");
    let Some(disk) = FileBlockDevice::open(&img_path) else {
        return;
    };

    let gpt = parse_gpt_from_device(disk.as_ref()).expect("parse GPT");
    let apfs_part = gpt
        .partitions
        .iter()
        .find(|p| p.is_apple_apfs())
        .expect("Apple_APFS partition");
    let part_dev: Arc<dyn BlockDevice> =
        PartitionSlice::new(Arc::clone(&disk) as Arc<dyn BlockDevice>, apfs_part.first_lba, apfs_part.last_lba)
            .unwrap();
    let nvol = NativeApfsContainer::open(part_dev, 0)
        .unwrap()
        .open_volume_by_role_or_first(APFS_VOL_ROLE_SYSTEM)
        .unwrap();

    let vfs = RamFs::new(false);
    let (files, dirs) = vfs
        .mount_native_apfs_root(Arc::new(IrqSpinLock::new(nvol)))
        .expect("mount 26.7.3 lazy APFS root");
    assert!(files > 40_000 && dirs > 5_000);

    // Mount Partition 2 `RXNUOVL1` overlay (CLI profile) directly over lazy APFS root!
    let disk_dyn: Arc<dyn BlockDevice> = disk;
    let stats = mount_gpt_rootfs_overlay(&vfs, &disk_dyn, false).expect("mount RXNUOVL1 overlay");
    assert!(stats.eager_files > 0, "expected eager files from RXNUOVL1");
    assert!(
        stats.pruned_entries > 0,
        "expected LaunchDaemons pruned on APFS root"
    );

    // Verify compressed `/sbin/launchd` opens as a valid Mach-O with verified Page 0 code signature!
    let launchd_src = vfs
        .open_file_page_source("/sbin/launchd")
        .expect("open /sbin/launchd");
    assert!(launchd_src.file_len() > 100_000);
    let mut head = [0u8; 4];
    launchd_src.read_at(0, &mut head).unwrap();
    let magic = u32::from_le_bytes(head);
    assert!(magic == 0xFEED_FACF || magic == 0xBEBA_FECA);
    let cs = MachOCodeSignature::verify_page0_and_extract(&launchd_src, true)
        .expect("verify /sbin/launchd code signature");
    assert!(!cs.identity.is_empty());

    // Verify `/usr/lib/dyld` opens cleanly too
    let dyld_src = vfs
        .open_file_page_source("/usr/lib/dyld")
        .expect("open /usr/lib/dyld");
    assert!(dyld_src.file_len() > 100_000);

    // Verify RXNUOVL1 overlaid files exist alongside APFS files
    assert!(vfs.stat_path_ex("/bin/zsh", true).is_ok());
    assert!(vfs.stat_path_ex("/etc/hosts", true).is_ok());
    let daemons = vfs
        .list_dir_entries_typed("/System/Library/LaunchDaemons")
        .expect("readdir LaunchDaemons");
    assert!(
        !daemons.is_empty() && daemons.len() < 40,
        "LaunchDaemons should be pruned by RXNUOVL1, got {}",
        daemons.len()
    );

    // Exercise exact `dyld-1387.2` split-cache `#536` + `#294` flow against the real 947 MiB cache!
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let proc1 = BsdProcess::spawn_new(1, 0, Arc::clone(&vfs), false);
    proc1.task.set_single_user_null_bootstrap(true);
    let scratch_va = 0x2000_0000u64;
    proc1
        .task
        .vm
        .lock()
        .map_fixed_range(scratch_va, 0x8000, &[0u8; 0x8000], VmProt::RW)
        .unwrap();

    let make_frame = |num: u32, a0: u64, a1: u64, a2: u64, a3: u64| SyscallFrame {
        raw_rax: 0x0200_0000 | (num as u64),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000,
        user_rsp: 0x7000_0000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    };

    // Before #536: #294 returns EINVAL
    let pre = router.dispatch(
        &proc1,
        &make_frame(SYS_SHARED_REGION_CHECK_NP, scratch_va, 0, 0, 0),
        &mut stats,
    );
    assert!(
        !matches!(pre, SyscallAction::ReturnToUser(0)),
        "expected EINVAL before #536, got {:?}",
        pre
    );

    let dsc0_path = "/System/Library/dyld/dyld_shared_cache_x86_64";
    let dsc1_path = "/System/Library/dyld/dyld_shared_cache_x86_64.01";
    let fd0 = proc1.fds.lock().open(dsc0_path, O_RDONLY).expect("open dsc0");
    let fd1 = proc1.fds.lock().open(dsc1_path, O_RDONLY).expect("open dsc1");

    let parse_cache_mappings = |path: &str| -> (u64, u64, u64, Vec<[u8; 48]>, u64) {
        let src = vfs.open_file_page_source(path).unwrap();
        let mut hdr = [0u8; 0x210];
        src.read_at(0, &mut hdr).unwrap();
        let sr_start = u64::from_le_bytes(hdr[0xe0..0xe8].try_into().unwrap());
        let max_slide = u64::from_le_bytes(hdr[0xf0..0xf8].try_into().unwrap());
        let dyn_off = u64::from_le_bytes(hdr[0x1f0..0x1f8].try_into().unwrap());
        let mws_off = u32::from_le_bytes(hdr[0x138..0x13c].try_into().unwrap()) as u64;
        let mws_cnt = u32::from_le_bytes(hdr[0x13c..0x140].try_into().unwrap()) as usize;
        let mut raw = vec![0u8; mws_cnt * 56];
        src.read_at(mws_off, &mut raw).unwrap();
        // Last mapping is __LINKEDIT
        let le_base = (mws_cnt - 1) * 56;
        let le_addr = u64::from_le_bytes(raw[le_base..le_base + 8].try_into().unwrap());
        let le_foff = u64::from_le_bytes(raw[le_base + 16..le_base + 24].try_into().unwrap());
        let mut out = Vec::new();
        let mut rw_data_addr = 0u64;
        for i in 0..mws_cnt {
            let b = i * 56;
            let addr = u64::from_le_bytes(raw[b..b + 8].try_into().unwrap());
            let sz = u64::from_le_bytes(raw[b + 8..b + 16].try_into().unwrap());
            let foff = u64::from_le_bytes(raw[b + 16..b + 24].try_into().unwrap());
            let sioff = u64::from_le_bytes(raw[b + 24..b + 32].try_into().unwrap());
            let sisz = u64::from_le_bytes(raw[b + 32..b + 40].try_into().unwrap());
            let mut maxp = i32::from_le_bytes(raw[b + 48..b + 52].try_into().unwrap());
            let mut initp = i32::from_le_bytes(raw[b + 52..b + 56].try_into().unwrap());
            let mut sstart = 0u64;
            if sisz > 0 {
                sstart = le_addr + (sioff - le_foff);
                maxp |= VM_PROT_SLIDE | VM_PROT_NOAUTH | VM_PROT_COW;
                initp |= VM_PROT_SLIDE | VM_PROT_NOAUTH;
                if (initp & 0x03) == 0x03 && rw_data_addr == 0 {
                    rw_data_addr = addr;
                }
            }
            let mut rec = [0u8; 48];
            rec[0..8].copy_from_slice(&addr.to_le_bytes());
            rec[8..16].copy_from_slice(&sz.to_le_bytes());
            rec[16..24].copy_from_slice(&foff.to_le_bytes());
            rec[24..32].copy_from_slice(&sisz.to_le_bytes());
            rec[32..40].copy_from_slice(&sstart.to_le_bytes());
            rec[40..44].copy_from_slice(&maxp.to_le_bytes());
            rec[44..48].copy_from_slice(&initp.to_le_bytes());
            out.push(rec);
        }
        (sr_start, max_slide, dyn_off, out, rw_data_addr)
    };

    let (sr_start, max_slide, dyn_off, maps0, rw_data0) = parse_cache_mappings(dsc0_path);
    let (_, _, _, maps1, _) = parse_cache_mappings(dsc1_path);
    assert_eq!(sr_start, SHARED_REGION_BASE_X86_64);
    assert!(rw_data0 != 0);

    // Prepare DynamicRegion user buffer (matching dyld_data magic)
    let dyn_buf_va = scratch_va + 0x2000;
    let mut dyn_page = vec![0u8; 4096];
    dyn_page[0..14].copy_from_slice(b"dyld_data    v");
    let dyn_target_addr = sr_start + dyn_off;
    let mut dyn_map = [0u8; 48];
    dyn_map[0..8].copy_from_slice(&dyn_target_addr.to_le_bytes());
    dyn_map[8..16].copy_from_slice(&4096u64.to_le_bytes());
    dyn_map[16..24].copy_from_slice(&dyn_buf_va.to_le_bytes());
    dyn_map[40..44].copy_from_slice(&1i32.to_le_bytes());
    dyn_map[44..48].copy_from_slice(&1i32.to_le_bytes());

    let mut sf_wire = Vec::new();
    for (fd, cnt, sl) in [
        (fd0, maps0.len() as u32, max_slide as u32),
        (fd1, maps1.len() as u32, 0u32),
        (SF_FD_DYNAMIC_CONFIG, 1u32, 0u32),
    ] {
        sf_wire.extend_from_slice(&fd.to_le_bytes());
        sf_wire.extend_from_slice(&cnt.to_le_bytes());
        sf_wire.extend_from_slice(&sl.to_le_bytes());
    }
    let mut all_maps = Vec::new();
    for m in &maps0 {
        all_maps.extend_from_slice(m);
    }
    for m in &maps1 {
        all_maps.extend_from_slice(m);
    }
    all_maps.extend_from_slice(&dyn_map);
    let total_maps = (maps0.len() + maps1.len() + 1) as u32;

    let sf_va = scratch_va + 0x400;
    let maps_va = scratch_va + 0x800;
    {
        let mut vm = proc1.task.vm.lock();
        vm.write_user_bytes(dyn_buf_va, &dyn_page).unwrap();
        vm.write_user_bytes(sf_va, &sf_wire).unwrap();
        vm.write_user_bytes(maps_va, &all_maps).unwrap();
    }

    let r_map = router.dispatch(
        &proc1,
        &make_frame(
            SYS_SHARED_REGION_MAP_AND_SLIDE_2_NP,
            3,
            sf_va,
            total_maps as u64,
            maps_va,
        ),
        &mut stats,
    );
    assert!(matches!(r_map, SyscallAction::ReturnToUser(0)), "map failed: {:?}", r_map);

    // #294 check on proc1 returns mapped base
    let r_chk1 = router.dispatch(
        &proc1,
        &make_frame(SYS_SHARED_REGION_CHECK_NP, scratch_va, 0, 0, 0),
        &mut stats,
    );
    assert!(matches!(r_chk1, SyscallAction::ReturnToUser(0)));
    let base1 = u64::from_le_bytes(
        proc1
            .task
            .vm
            .lock()
            .read_user_bytes(scratch_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let expected_slide = if max_slide >= SHARED_REGION_NESTING_MIN_X86_64 {
        SHARED_REGION_NESTING_MIN_X86_64
    } else {
        max_slide & !0xFFFu64
    };
    assert_eq!(base1, SHARED_REGION_BASE_X86_64 + expected_slide);

    // Verify mapped header, DynamicRegion, and lazily slid __DATA page on proc1!
    {
        let mut vm = proc1.task.vm.lock();
        let hdr_read = vm.read_user_bytes(base1, 16).unwrap();
        assert_eq!(&hdr_read[..8], b"dyld_v1 ");
        let dyn_read = vm.read_user_bytes(base1 + dyn_off, 14).unwrap();
        assert_eq!(&dyn_read, b"dyld_data    v");
        let slid_data_va = rw_data0 + expected_slide;
        let orig_word = vm.read_user_u64(slid_data_va).unwrap();
        // Verify CoW write isolation on proc1 vs proc2
        vm.write_user_bytes(slid_data_va, &0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes())
            .unwrap();
        assert_eq!(vm.read_user_u64(slid_data_va).unwrap(), 0xDEAD_BEEF_CAFE_BABE);

        // Spawn proc2 on same APFS VFS -> #294 attaches global lazy shared region with clean CoW template!
        drop(vm);
        let proc2 = BsdProcess::spawn_new(2, 1, Arc::clone(&vfs), false);
        proc2.task.set_single_user_null_bootstrap(true);
        proc2
            .task
            .vm
            .lock()
            .map_fixed_range(scratch_va, 0x1000, &[0u8; 0x1000], VmProt::RW)
            .unwrap();
        let r_chk2 = router.dispatch(
            &proc2,
            &make_frame(SYS_SHARED_REGION_CHECK_NP, scratch_va, 0, 0, 0),
            &mut stats,
        );
        assert!(matches!(r_chk2, SyscallAction::ReturnToUser(0)));
        let base2 = proc2.task.vm.lock().read_user_u64(scratch_va).unwrap();
        assert_eq!(base2, base1);
        assert_eq!(
            proc2.task.vm.lock().read_user_u64(slid_data_va).unwrap(),
            orig_word,
            "proc2 must see untouched shared slid template via CoW"
        );
    }
}

// ============================================================================
// APFS Root VFS Positive `stat`/`open` + Negative `ENOENT` Fast-Path Cache Tests
// ============================================================================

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
