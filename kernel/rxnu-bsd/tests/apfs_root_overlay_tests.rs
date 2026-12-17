#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rio_kit::IoRegistry;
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
use rxnu_hal::arch::{SyscallAction, SyscallFrame};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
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
    assert_eq!(mnt.mntfrom, "/dev/disk4s1");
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
