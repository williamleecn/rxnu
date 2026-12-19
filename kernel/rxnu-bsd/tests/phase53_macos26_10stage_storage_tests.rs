//! Phase LIII (`M261`–`M264`, `v52.0.0`) — macOS 26.7.3 Tahoe / Darwin 25.6.0 10-Stage GUI &
//! Dual-OS Storage Parity Host Integration Tests:
//! 1. Track A (`M261`): Dual-OS APFS (`disk0s2 -> AppleAPFSContainerScheme -> AppleAPFSMedia (disk4, minor=64)
//!    -> AppleAPFSContainer -> AppleAPFSVolume (disk4s1, minor=65, Role=["System"], RoleValue=0x01)`) vs
//!    macOS 15.2 HFS+ (`disk0s2` `Apple_HFS`, `Leaf=true`, no `disk4`), exact uninflated `3,686,400`-sector
//!    `BaseSystem_26.7.3_rxnu.img` sizing, `/dev/[r]disk4{,s1}` `DKIOC*` device nodes, `statfs("/")`, and
//!    `fsctl(APFSIOC_GET_DEV_BY_ROLE, APFS_VOL_ROLE_SYSTEM)` returning `"/dev/disk4s1"`.
//! 2. Track C (`M263`): Pure-Rust multi-symbol `build_adhoc_signed_nil_recap_dylib()` &
//!    `build_adhoc_signed_nil_safeejectgpu_dylib()` ad-hoc SHA-256 `CS_CodeDirectory` verification,
//!    `LC_DYLD_EXPORTS_TRIE` & `LC_SYMTAB` `KIND_ABSOLUTE = 0` (`nil`) exports for all 6 `RPT*` symbols,
//!    and `classify_exec_basename` `ClutchProcRole::ForegroundAquaUtility` classification.
//! 3. Track B (`M264`): `kern.tty_nin` (`[1, 297]`) and `kern.tty_nout` (`[1, 298]`) 8-byte `u64` sysctls.

#![forbid(unsafe_code)]

use rio_kit::{IoRegistry, RegistryEntry};
use rxnu_apfs::{APFS_VOL_ROLE_SYSTEM, NativeApfsVolume};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::syscall::consts::{SYS_CLOSE, SYS_FSCTL, SYS_IOCTL, SYS_OPEN, SYS_STATFS64};
use rxnu_bsd::syscall::fsctl_consts::APFSIOC_GET_DEV_BY_ROLE;
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vfs::consts::O_RDONLY;
use rxnu_bsd::vfs::disk_consts::{
    DKIOCGETBLOCKCOUNT, DKIOCGETBLOCKSIZE, DKIOCGETBSDUNIT, DKIOCISVIRTUAL, DKIOCISWRITABLE,
    UUID_STR_APFS, UUID_STR_HFS_PLUS, UUID_STR_RXNU_DISK0S2_STORE,
};
use rxnu_bsd::vfs::disk_dev::register_iostorage_hierarchy_for_root;
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_osserialize::{OsValue, PropMap};
use rxnu_storage::{BlockDevice, SECTOR_SIZE, StorageError};
use std::sync::{Arc, Mutex};

struct RwMemBlockDevice {
    data: Mutex<Vec<u8>>,
}

impl RwMemBlockDevice {
    fn new(sectors: u64) -> Arc<Self> {
        Arc::new(Self { data: Mutex::new(vec![0u8; (sectors as usize) * SECTOR_SIZE]) })
    }
}

impl BlockDevice for RwMemBlockDevice {
    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        let g = self.data.lock().unwrap();
        let (s, e) = ((lba as usize) * SECTOR_SIZE, (lba as usize) * SECTOR_SIZE + buf.len());
        if e > g.len() { return Err(StorageError::OutOfBounds); }
        buf.copy_from_slice(&g[s..e]);
        Ok(())
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), StorageError> {
        let mut g = self.data.lock().unwrap();
        let (s, e) = ((lba as usize) * SECTOR_SIZE, (lba as usize) * SECTOR_SIZE + buf.len());
        if e > g.len() { return Err(StorageError::OutOfBounds); }
        g[s..e].copy_from_slice(buf);
        Ok(())
    }

    fn total_sectors(&self) -> u64 {
        (self.data.lock().unwrap().len() / SECTOR_SIZE) as u64
    }
}

fn bsd(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
        user_rip: 0x1000_0100, user_rsp: 0x7FFF_5FBF_F000, user_rflags: 0x202,
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}

fn call_ok(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> i64 {
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {other:?}"),
    }
}

fn new_router_and_proc(vfs: Arc<RamFs>, pid: u32) -> (Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(pid, 1, vfs, false);
    proc.task.set_single_user_null_bootstrap(true);
    let sc = proc.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 0x8000, 0, VmProt::RW).unwrap();
    (router, proc, sc)
}

fn vm_write(proc: &BsdProcess, va: u64, bytes: &[u8]) {
    proc.task.vm.lock().write_user_bytes(va, bytes).unwrap();
}

fn vm_read(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    proc.task.vm.lock().read_user_bytes(va, len).unwrap()
}

fn write_cstr(proc: &BsdProcess, va: u64, s: &str) {
    let mut b = s.as_bytes().to_vec();
    b.push(0);
    vm_write(proc, va, &b);
}

fn find_iomedia_by_bsd_name(reg: &Arc<IoRegistry>, target_bsd: &str) -> Option<Arc<RegistryEntry>> {
    let mut mm = PropMap::new();
    mm.insert("IOProviderClass", OsValue::sym("IOMedia"));
    let it = reg.find_matching_services(&mm.into_os_value());
    while let Some(ent) = it.next() {
        if ent.snapshot_properties().get("BSD Name").and_then(|v| v.as_str()) == Some(target_bsd) {
            return Some(ent);
        }
    }
    None
}

#[test]
fn test_p53_01_track_a_dual_os_apfs_vs_hfs_iostorage_disk4_statfs_and_fsctl() {
    const ROOT_LBAS_26: u64 = 3_686_400;
    const ROOT_BYTES_26: u64 = ROOT_LBAS_26 * 512;
    const DATA_LBAS: u64 = 4_194_304;
    const DATA_BYTES: u64 = DATA_LBAS * 512;

    // 1. APFS root (`is_apfs_root == true`): macOS 26.7.3 `disk0s2 -> disk4 -> disk4s1`
    let reg_apfs = IoRegistry::new();
    register_iostorage_hierarchy_for_root(&reg_apfs, ROOT_BYTES_26, DATA_BYTES, true);

    let d0s2 = find_iomedia_by_bsd_name(&reg_apfs, "disk0s2").expect("disk0s2 IOMedia");
    let p_d0s2 = d0s2.snapshot_properties();
    assert_eq!(p_d0s2.get("Content").and_then(|v| v.as_str()), Some(UUID_STR_APFS));
    assert_eq!(p_d0s2.get("UUID").and_then(|v| v.as_str()), Some(UUID_STR_RXNU_DISK0S2_STORE));
    assert_eq!(p_d0s2.get("Leaf"), Some(&OsValue::Bool(false)));
    assert_eq!(p_d0s2.get("Size").and_then(|v| v.as_u64()), Some(ROOT_BYTES_26));

    let scheme = &d0s2.children()[0];
    assert_eq!(scheme.class_name(), "AppleAPFSContainerScheme");

    let disk4_media = &scheme.children()[0];
    assert_eq!(disk4_media.class_name(), "AppleAPFSMedia");
    let p_d4 = disk4_media.snapshot_properties();
    assert_eq!(p_d4.get("BSD Name").and_then(|v| v.as_str()), Some("disk4"));
    assert_eq!(p_d4.get("BSD Unit").and_then(|v| v.as_u64()), Some(4));
    assert_eq!(p_d4.get("BSD Minor").and_then(|v| v.as_u64()), Some(64));
    assert_eq!(p_d4.get("Virtual"), Some(&OsValue::Bool(true)));
    assert_eq!(p_d4.get("Writable"), Some(&OsValue::Bool(false)));
    assert_eq!(p_d4.get("Size").and_then(|v| v.as_u64()), Some(ROOT_BYTES_26));

    let cont = &disk4_media.children()[0];
    assert_eq!(cont.class_name(), "AppleAPFSContainer");
    assert_eq!(
        cont.snapshot_properties().get("DesignatedPhysicalStore").and_then(|v| v.as_str()),
        Some(UUID_STR_RXNU_DISK0S2_STORE)
    );

    let d4s1_vol = &cont.children()[0];
    assert_eq!(d4s1_vol.name(), "macOS Base System@1");
    assert_eq!(d4s1_vol.class_name(), "AppleAPFSVolume");
    let p_v = d4s1_vol.snapshot_properties();
    assert_eq!(p_v.get("BSD Name").and_then(|v| v.as_str()), Some("disk4s1"));
    assert_eq!(p_v.get("BSD Unit").and_then(|v| v.as_u64()), Some(4));
    assert_eq!(p_v.get("BSD Minor").and_then(|v| v.as_u64()), Some(65));
    assert_eq!(p_v.get("Partition ID").and_then(|v| v.as_u64()), Some(1));
    assert_eq!(p_v.get("IOLocation").and_then(|v| v.as_str()), Some("1"));
    assert_eq!(p_v.get("Role"), Some(&OsValue::Array(vec![OsValue::string("System")])));
    assert_eq!(p_v.get("RoleValue").and_then(|v| v.as_u64()), Some(0x01));
    assert_eq!(p_v.get("VolBootable"), Some(&OsValue::Bool(true)));
    assert_eq!(p_v.get("Writable"), Some(&OsValue::Bool(false)));
    assert_eq!(p_v.get("Status").and_then(|v| v.as_str()), Some("Online"));
    assert_eq!(p_v.get("FullName").and_then(|v| v.as_str()), Some("macOS Base System"));

    // Provision `/dev/[r]disk4{,s1}` + mount native APFS `/` and verify `DKIOC*`, `statfs("/")`, & `fsctl`
    let dev: Arc<dyn BlockDevice> = RwMemBlockDevice::new(4096);
    let vol = NativeApfsVolume::format_on_device(dev, 0, 512, "macOS Base System", APFS_VOL_ROLE_SYSTEM, false).unwrap();
    let vfs_apfs = RamFs::new(false);
    vfs_apfs.mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol))).unwrap();
    vfs_apfs.provision_disk_devices_for_root(None, ROOT_LBAS_26, None, DATA_LBAS, true);

    for path in ["/dev/disk4", "/dev/rdisk4", "/dev/disk4s1", "/dev/rdisk4s1"] {
        assert!(vfs_apfs.stat_path_ex(path, false).is_ok(), "missing {path}");
    }

    let mut st = SyscallStats::default();
    let (router, proc, sc) = new_router_and_proc(Arc::clone(&vfs_apfs), 5301);
    write_cstr(&proc, sc, "/dev/rdisk4s1");
    let fd = call_ok(&router, &proc, bsd(SYS_OPEN, sc, O_RDONLY as u64, 0, 0, 0, 0), &mut st);
    assert!(fd >= 0);
    for (cmd, off, exp_u32) in [
        (DKIOCGETBLOCKSIZE, 0x100, 4096u32),
        (DKIOCISWRITABLE, 0x110, 0u32),
        (DKIOCISVIRTUAL, 0x114, 1u32),
        (DKIOCGETBSDUNIT, 0x118, 4u32),
    ] {
        assert_eq!(call_ok(&router, &proc, bsd(SYS_IOCTL, fd as u64, cmd, sc + off, 0, 0, 0), &mut st), 0);
        assert_eq!(u32::from_le_bytes(vm_read(&proc, sc + off, 4).try_into().unwrap()), exp_u32);
    }
    assert_eq!(call_ok(&router, &proc, bsd(SYS_IOCTL, fd as u64, DKIOCGETBLOCKCOUNT, sc + 0x108, 0, 0, 0), &mut st), 0);
    assert_eq!(u64::from_le_bytes(vm_read(&proc, sc + 0x108, 8).try_into().unwrap()), ROOT_LBAS_26 / 8);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0), &mut st), 0);

    write_cstr(&proc, sc, "/");
    assert_eq!(call_ok(&router, &proc, bsd(SYS_STATFS64, sc, sc + 0x400, 0, 0, 0, 0), &mut st), 0);
    let statfs_buf = vm_read(&proc, sc + 0x400, 2168);
    let mntfrom_end = statfs_buf[1112..].iter().position(|&b| b == 0).unwrap();
    assert_eq!(&statfs_buf[1112..1112 + mntfrom_end], b"/dev/disk4s1");

    vm_write(&proc, sc + 0x200, &[0u8; 72]);
    vm_write(&proc, sc + 0x200, &APFS_VOL_ROLE_SYSTEM.to_le_bytes());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_FSCTL, sc, APFSIOC_GET_DEV_BY_ROLE, sc + 0x200, 0, 0, 0), &mut st), 0);
    let role_buf = vm_read(&proc, sc + 0x200, 68);
    let nul = role_buf[4..].iter().position(|&b| b == 0).unwrap();
    assert_eq!(&role_buf[4..4 + nul], b"/dev/disk4s1");

    // 2. HFS+ baseline (`is_apfs_root == false`): macOS 15.2 `Apple_HFS`, `Leaf == true`, no `disk4`
    let reg_hfs = IoRegistry::new();
    register_iostorage_hierarchy_for_root(&reg_hfs, ROOT_BYTES_26, DATA_BYTES, false);
    let hfs_d0s2 = find_iomedia_by_bsd_name(&reg_hfs, "disk0s2").expect("HFS+ disk0s2");
    let p_hfs = hfs_d0s2.snapshot_properties();
    assert_eq!(p_hfs.get("Content").and_then(|v| v.as_str()), Some(UUID_STR_HFS_PLUS));
    assert_eq!(p_hfs.get("Leaf"), Some(&OsValue::Bool(true)));
    assert_eq!(p_hfs.get("Size").and_then(|v| v.as_u64()), Some(2_147_483_648));
    assert!(hfs_d0s2.children().is_empty());
    assert!(find_iomedia_by_bsd_name(&reg_hfs, "disk4").is_none());
    assert!(find_iomedia_by_bsd_name(&reg_hfs, "disk4s1").is_none());

    let vfs_hfs = RamFs::new(false);
    vfs_hfs.provision_disk_devices_for_root(None, ROOT_LBAS_26, None, DATA_LBAS, false);
    assert!(vfs_hfs.stat_path_ex("/dev/disk0s2", false).is_ok());
    assert!(vfs_hfs.stat_path_ex("/dev/disk4", false).is_err());
    assert!(vfs_hfs.stat_path_ex("/dev/disk4s1", false).is_err());
}
