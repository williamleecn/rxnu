//! Dynamic Darwin 25 (`macOS 26.7.3` / `25G342`) vs Darwin 24 (`macOS 15.2` / `24C101`)
//! `sysctl` (`CTL_KERN` numeric MIB, `sysctlbyname`, and `CTL_SYSCTL` `[0, 3]` `name2oid`)
//! & `uname` / `sw_vers` OS Identity Integration Tests.
#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rio_kit::IoRegistry;
use rxnu_apfs::{NativeApfsContainer, NativeApfsVolume, APFS_VOL_ROLE_SYSTEM};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_SYSCTL, SYS_SYSCTLBYNAME};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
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

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0100,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn new_router_and_proc(vfs: Arc<RamFs>, pid: u32, native: bool) -> (Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(pid, 0, vfs, false);
    proc.task.set_single_user_null_bootstrap(native);
    let scratch_va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x2000, 0, VmProt::RW)
        .unwrap();
    (router, proc, scratch_va)
}

fn query_sysctlbyname_cstr(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    sc: u64,
    name: &str,
) -> String {
    let mut stats = SyscallStats::default();
    let mut name_nul = name.as_bytes().to_vec();
    name_nul.push(0);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(sc, &name_nul).unwrap();
        vm.write_user_bytes(sc + 0x100, &512u64.to_le_bytes()).unwrap();
    }
    let res = router.dispatch(
        proc,
        &bsd_frame(SYS_SYSCTLBYNAME, sc, name.len() as u64, sc + 0x200, sc + 0x100, 0, 0),
        &mut stats,
    );
    assert!(matches!(res, SyscallAction::ReturnToUser(0)), "sysctlbyname({name}) failed: {res:?}");
    let out_len = u64::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(sc + 0x100, 8).unwrap().try_into().unwrap(),
    ) as usize;
    assert!(out_len >= 1, "expected NUL-terminated string for {name}");
    let raw = proc.task.vm.lock().read_user_bytes(sc + 0x200, out_len).unwrap();
    assert_eq!(raw[out_len - 1], 0, "expected trailing NUL byte for {name}");
    String::from_utf8(raw[..out_len - 1].to_vec()).unwrap()
}

fn query_sysctl_numeric_cstr(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    sc: u64,
    mib: &[i32],
) -> String {
    let mut stats = SyscallStats::default();
    let mut mib_bytes = Vec::with_capacity(mib.len() * 4);
    for &v in mib {
        mib_bytes.extend_from_slice(&v.to_le_bytes());
    }
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(sc + 0x400, &mib_bytes).unwrap();
        vm.write_user_bytes(sc + 0x480, &512u64.to_le_bytes()).unwrap();
    }
    let res = router.dispatch(
        proc,
        &bsd_frame(SYS_SYSCTL, sc + 0x400, mib.len() as u64, sc + 0x500, sc + 0x480, 0, 0),
        &mut stats,
    );
    assert!(matches!(res, SyscallAction::ReturnToUser(0)), "sysctl({mib:?}) failed: {res:?}");
    let out_len = u64::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(sc + 0x480, 8).unwrap().try_into().unwrap(),
    ) as usize;
    assert!(out_len >= 1);
    let raw = proc.task.vm.lock().read_user_bytes(sc + 0x500, out_len).unwrap();
    assert_eq!(raw[out_len - 1], 0);
    String::from_utf8(raw[..out_len - 1].to_vec()).unwrap()
}

fn query_via_name2oid_cstr(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    sc: u64,
    name: &str,
) -> (Vec<i32>, String) {
    let mut stats = SyscallStats::default();
    let ctl_name2oid = [0i32, 3i32];
    let mut ctl_bytes = Vec::with_capacity(8);
    for v in ctl_name2oid {
        ctl_bytes.extend_from_slice(&v.to_le_bytes());
    }
    let mut name_nul = name.as_bytes().to_vec();
    name_nul.push(0);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(sc + 0x800, &ctl_bytes).unwrap();
        vm.write_user_bytes(sc + 0x840, &64u64.to_le_bytes()).unwrap();
        vm.write_user_bytes(sc + 0x880, &name_nul).unwrap();
    }
    let r_oid = router.dispatch(
        proc,
        &bsd_frame(
            SYS_SYSCTL,
            sc + 0x800,
            2,
            sc + 0x900,
            sc + 0x840,
            sc + 0x880,
            name.len() as u64,
        ),
        &mut stats,
    );
    assert!(matches!(r_oid, SyscallAction::ReturnToUser(0)), "name2oid({name}) failed: {r_oid:?}");
    let oid_byte_len = u64::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(sc + 0x840, 8).unwrap().try_into().unwrap(),
    ) as usize;
    assert!(oid_byte_len >= 8 && oid_byte_len % 4 == 0);
    let oid_raw = proc.task.vm.lock().read_user_bytes(sc + 0x900, oid_byte_len).unwrap();
    let oid: Vec<i32> = oid_raw
        .chunks_exact(4)
        .map(|c| i32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let val = query_sysctl_numeric_cstr(router, proc, sc, &oid);
    (oid, val)
}

#[test]
fn test_default_diskless_and_synthetic_apfs_preserve_darwin24_v40_identity() {
    // 1. Default diskless / HFS+-equivalent VFS (`mounted_apfs_root().is_none()`)
    let vfs_default = RamFs::new(true);
    let (router, proc, sc) = new_router_and_proc(vfs_default, 100, true);

    assert_eq!(query_sysctlbyname_cstr(&router, &proc, sc, "kern.ostype"), "Darwin");
    assert_eq!(query_sysctlbyname_cstr(&router, &proc, sc, "kern.osrelease"), "24.2.0");
    assert_eq!(query_sysctlbyname_cstr(&router, &proc, sc, "kern.osversion"), "24C101");
    assert_eq!(query_sysctlbyname_cstr(&router, &proc, sc, "kern.osproductversion"), "15.2");
    assert_eq!(query_sysctlbyname_cstr(&router, &proc, sc, "kern.osproductversioncompat"), "15.2");
    assert_eq!(
        query_sysctlbyname_cstr(&router, &proc, sc, "kern.version"),
        "Darwin Kernel Version 24.2.0: RXNU v40.0.0 Pure-Rust x86_64 Framekernel"
    );

    assert_eq!(query_sysctl_numeric_cstr(&router, &proc, sc, &[1, 1]), "Darwin");
    assert_eq!(query_sysctl_numeric_cstr(&router, &proc, sc, &[1, 2]), "24.2.0");
    assert_eq!(
        query_sysctl_numeric_cstr(&router, &proc, sc, &[1, 4]),
        "Darwin Kernel Version 24.2.0: RXNU v40.0.0 Pure-Rust x86_64 Framekernel"
    );
    assert_eq!(query_sysctl_numeric_cstr(&router, &proc, sc, &[1, 65]), "24C101");
    assert_eq!(query_sysctl_numeric_cstr(&router, &proc, sc, &[1, 101]), "15.2");

    // 2. Synthetic mounted NativeApfsVolume WITHOUT SystemVersion.plist falls back to Darwin 24
    let dev_empty: Arc<dyn BlockDevice> = RwMemBlockDevice::new(2048);
    let mut vol_empty = NativeApfsVolume::format_on_device(
        dev_empty,
        0,
        256,
        "Synthetic Test APFS",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .unwrap();
    vol_empty.mkdir_all_cow("/sbin", 0o755).unwrap();
    vol_empty.write_file_cow("/sbin/init", b"stub", 0o755).unwrap();
    let vfs_synth = RamFs::new(false);
    vfs_synth
        .mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol_empty)))
        .unwrap();
    let (router_s, proc_s, sc_s) = new_router_and_proc(vfs_synth, 101, true);
    assert_eq!(query_sysctlbyname_cstr(&router_s, &proc_s, sc_s, "kern.osrelease"), "24.2.0");
    assert_eq!(query_sysctlbyname_cstr(&router_s, &proc_s, sc_s, "kern.osversion"), "24C101");
    assert_eq!(query_sysctlbyname_cstr(&router_s, &proc_s, sc_s, "kern.osproductversion"), "15.2");

    // 3. Mounted NativeApfsVolume WITH a macOS 15.x SystemVersion.plist ALSO falls back to Darwin 24
    let dev_15: Arc<dyn BlockDevice> = RwMemBlockDevice::new(2048);
    let mut vol_15 = NativeApfsVolume::format_on_device(
        dev_15,
        0,
        256,
        "macOS 15 APFS",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .unwrap();
    vol_15
        .mkdir_all_cow("/System/Library/CoreServices", 0o755)
        .unwrap();
    let plist_15 = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>ProductBuildVersion</key>
	<string>24C101</string>
	<key>ProductName</key>
	<string>macOS</string>
	<key>ProductVersion</key>
	<string>15.2</string>
</dict>
</plist>
"#;
    vol_15
        .write_file_cow("/System/Library/CoreServices/SystemVersion.plist", plist_15, 0o644)
        .unwrap();
    let vfs_15 = RamFs::new(false);
    vfs_15
        .mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol_15)))
        .unwrap();
    let (router_15, proc_15, sc_15) = new_router_and_proc(vfs_15, 102, true);
    assert_eq!(query_sysctlbyname_cstr(&router_15, &proc_15, sc_15, "kern.osrelease"), "24.2.0");
    assert_eq!(query_sysctlbyname_cstr(&router_15, &proc_15, sc_15, "kern.osversion"), "24C101");
    assert_eq!(query_sysctlbyname_cstr(&router_15, &proc_15, sc_15, "kern.osproductversion"), "15.2");
}

#[test]
fn test_mounted_apfs_macos_26_7_3_25g342_dynamically_reports_darwin_25_6_0() {
    let dev: Arc<dyn BlockDevice> = RwMemBlockDevice::new(4096);
    let mut vol = NativeApfsVolume::format_on_device(
        dev,
        0,
        512,
        "macOS Base System",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .expect("format APFS root");
    vol.mkdir_all_cow("/System/Library/CoreServices", 0o755)
        .unwrap();
    let plist_26 = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>BuildID</key>
	<string>A1A10DE2-D9A0-11F1-98FF-83F88BD5916F</string>
	<key>ProductBuildVersion</key>
	<string>25G342</string>
	<key>ProductCopyright</key>
	<string>1983-2026 Apple Inc.</string>
	<key>ProductName</key>
	<string>macOS</string>
	<key>ProductUserVisibleVersion</key>
	<string>26.7.3</string>
	<key>ProductVersion</key>
	<string>26.7.3</string>
	<key>iOSSupportVersion</key>
	<string>26.7</string>
</dict>
</plist>
"#;
    vol.write_file_cow(
        "/System/Library/CoreServices/SystemVersion.plist",
        plist_26,
        0o644,
    )
    .unwrap();

    let vfs = RamFs::new(false);
    vfs.mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol)))
        .expect("mount 26.7.3 APFS root");
    let (router, proc, sc) = new_router_and_proc(Arc::clone(&vfs), 200, true);

    // 1. Direct `SYS_SYSCTLBYNAME` (`#274`)
    assert_eq!(query_sysctlbyname_cstr(&router, &proc, sc, "kern.ostype"), "Darwin");
    assert_eq!(query_sysctlbyname_cstr(&router, &proc, sc, "kern.osrelease"), "25.6.0");
    assert_eq!(query_sysctlbyname_cstr(&router, &proc, sc, "kern.osversion"), "25G342");
    assert_eq!(query_sysctlbyname_cstr(&router, &proc, sc, "kern.osproductversion"), "26.7.3");
    assert_eq!(query_sysctlbyname_cstr(&router, &proc, sc, "kern.osproductversioncompat"), "26.7.3");
    assert_eq!(query_sysctlbyname_cstr(&router, &proc, sc, "kern.iossupportversion"), "26.7");
    let kver = query_sysctlbyname_cstr(&router, &proc, sc, "kern.version");
    assert!(
        kver.starts_with("Darwin Kernel Version 25.6.0:"),
        "unexpected kern.version: {kver}"
    );
    assert_eq!(
        kver,
        "Darwin Kernel Version 25.6.0: RXNU v40.0.0 Pure-Rust x86_64 Framekernel"
    );

    // 2. Numeric `CTL_KERN` MIBs (`uname(3)` in `libsystem_c`: `[1, 1]`, `[1, 2]`, `[1, 4]`, `[1, 65]`, `[1, 101]`)
    assert_eq!(query_sysctl_numeric_cstr(&router, &proc, sc, &[1, 1]), "Darwin");
    assert_eq!(query_sysctl_numeric_cstr(&router, &proc, sc, &[1, 2]), "25.6.0");
    assert_eq!(
        query_sysctl_numeric_cstr(&router, &proc, sc, &[1, 4]),
        "Darwin Kernel Version 25.6.0: RXNU v40.0.0 Pure-Rust x86_64 Framekernel"
    );
    assert_eq!(query_sysctl_numeric_cstr(&router, &proc, sc, &[1, 65]), "25G342");
    assert_eq!(query_sysctl_numeric_cstr(&router, &proc, sc, &[1, 101]), "26.7.3");

    // 3. Two-step `CTL_SYSCTL` `[0, 3]` (`name2oid`) + numeric `SYS_SYSCTL` (`sw_vers`, `_os_feature_enabled_impl`, `RunningBoard`)
    assert_eq!(
        query_via_name2oid_cstr(&router, &proc, sc, "kern.osrelease"),
        (vec![1, 2], String::from("25.6.0"))
    );
    assert_eq!(
        query_via_name2oid_cstr(&router, &proc, sc, "kern.version"),
        (
            vec![1, 4],
            String::from("Darwin Kernel Version 25.6.0: RXNU v40.0.0 Pure-Rust x86_64 Framekernel")
        )
    );
    assert_eq!(
        query_via_name2oid_cstr(&router, &proc, sc, "kern.osversion"),
        (vec![1, 65], String::from("25G342"))
    );
    assert_eq!(
        query_via_name2oid_cstr(&router, &proc, sc, "kern.osproductversion"),
        (vec![1, 101], String::from("26.7.3"))
    );

    // 4. Verify `volume_cache_ns` isolation: a diskless router alongside still reports Darwin 24 (`24.2.0`)
    let (router_d24, proc_d24, sc_d24) = new_router_and_proc(RamFs::new(true), 201, true);
    assert_eq!(query_sysctlbyname_cstr(&router_d24, &proc_d24, sc_d24, "kern.osrelease"), "24.2.0");
    assert_eq!(query_sysctlbyname_cstr(&router_d24, &proc_d24, sc_d24, "kern.osversion"), "24C101");
    assert_eq!(query_sysctlbyname_cstr(&router_d24, &proc_d24, sc_d24, "kern.osproductversion"), "15.2");
}

#[test]
fn test_real_basesystem_26_7_3_rxnu_img_darwin25_sysctl_identity_if_present() {
    let img_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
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
    let part_dev: Arc<dyn BlockDevice> = PartitionSlice::new(
        disk as Arc<dyn BlockDevice>,
        apfs_part.first_lba,
        apfs_part.last_lba,
    )
    .unwrap();
    let nvol = NativeApfsContainer::open(part_dev, 0)
        .unwrap()
        .open_volume_by_role_or_first(APFS_VOL_ROLE_SYSTEM)
        .unwrap();

    let vfs = RamFs::new(false);
    vfs.mount_native_apfs_root(Arc::new(IrqSpinLock::new(nvol)))
        .expect("mount real 26.7.3 APFS root");
    let (router, proc, sc) = new_router_and_proc(vfs, 300, true);

    assert_eq!(query_sysctlbyname_cstr(&router, &proc, sc, "kern.osrelease"), "25.6.0");
    assert_eq!(query_sysctlbyname_cstr(&router, &proc, sc, "kern.osversion"), "25G342");
    assert_eq!(query_sysctlbyname_cstr(&router, &proc, sc, "kern.osproductversion"), "26.7.3");
    assert!(query_sysctlbyname_cstr(&router, &proc, sc, "kern.version")
        .starts_with("Darwin Kernel Version 25.6.0:"));
}

#[test]
fn test_darwin25_extended_conclave_posix_spawnattr_and_args_desc_tolerance() {
    use rxnu_bsd::macos_cli_clang_git::{
        apply_darwin24_posix_spawn_to_child, decode_darwin24_posix_spawn_args_desc,
        parse_posix_spawnattr_bytes, POSIX_SPAWN_CLOEXEC_DEFAULT, POSIX_SPAWN_SETPGROUP,
        POSIX_SPAWN_SETSIGMASK, PSA_MAX_BYTES, PSA_OFF_APPTYPE, PSA_OFF_BINPREFS, PSA_OFF_FLAGS,
        PSA_OFF_PCONTROL, PSA_OFF_PGROUP, PSA_OFF_SIGDEFAULT, PSA_OFF_SIGMASK, PSAD_OFF_ATTRP,
        PSAD_OFF_ATTR_SIZE,
    };

    // 1. Short prefix (< 16B) and extended Darwin 25 Conclave `_posix_spawnattr` buffers never return EINVAL
    let short_parsed = parse_posix_spawnattr_bytes(&[0x40, 0x80]).expect("short spawnattr");
    assert_eq!(short_parsed.flags, 0x8040);

    let darwin25_flags: u16 =
        POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETPGROUP | 0x8800;
    let mut ext_attr = vec![0u8; 2048];
    ext_attr[PSA_OFF_FLAGS..PSA_OFF_FLAGS + 2].copy_from_slice(&darwin25_flags.to_le_bytes());
    ext_attr[PSA_OFF_SIGDEFAULT..PSA_OFF_SIGDEFAULT + 4].copy_from_slice(&0x0000_0002u32.to_le_bytes());
    ext_attr[PSA_OFF_SIGMASK..PSA_OFF_SIGMASK + 4].copy_from_slice(&0x0000_0100u32.to_le_bytes());
    ext_attr[PSA_OFF_PGROUP..PSA_OFF_PGROUP + 4].copy_from_slice(&4242i32.to_le_bytes());
    ext_attr[PSA_OFF_BINPREFS..PSA_OFF_BINPREFS + 4].copy_from_slice(&0x0100_0007i32.to_le_bytes());
    ext_attr[PSA_OFF_PCONTROL..PSA_OFF_PCONTROL + 4].copy_from_slice(&1i32.to_le_bytes());
    ext_attr[PSA_OFF_APPTYPE..PSA_OFF_APPTYPE + 4].copy_from_slice(&4i32.to_le_bytes());
    // Populate extended Darwin 25 `_posix_spawnattr_set_conclave_id_np` payload & MAC tail bytes
    let conclave_id = b"com.apple.conclave.shared.webcontent\0";
    ext_attr[0x160..0x160 + conclave_id.len()].copy_from_slice(conclave_id);
    ext_attr[0x400..0x410].copy_from_slice(&[0xAA; 16]);

    let parsed = parse_posix_spawnattr_bytes(&ext_attr).expect("extended Darwin 25 spawnattr");
    assert_eq!(parsed.flags, darwin25_flags);
    assert_eq!(parsed.sigdefault, 0x2);
    assert_eq!(parsed.sigmask, 0x100);
    assert_eq!(parsed.pgroup, 4242);
    assert_eq!(parsed.binprefs[0], 0x0100_0007);
    assert_eq!(parsed.pcontrol, 1);
    assert_eq!(parsed.apptype, 4);

    // 2. `decode_darwin24_posix_spawn_args_desc` tolerates 144-byte Darwin 25 `_posix_spawn_args_desc`
    //    (with Conclave descriptor fields at +0x80..+0x90) AND `attr_size > PSA_MAX_BYTES` without EINVAL!
    let vfs = RamFs::new(false);
    let (_router, proc, sc) = new_router_and_proc(Arc::clone(&vfs), 500, true);
    let desc_va = sc;
    let conclave_str_va = sc + 0x200;
    let attr_va = sc + 0x800;

    let mut desc_d25 = [0u8; 144];
    let oversized_attr_len = (PSA_MAX_BYTES + 65_536) as u64;
    desc_d25[PSAD_OFF_ATTR_SIZE..PSAD_OFF_ATTR_SIZE + 8]
        .copy_from_slice(&oversized_attr_len.to_le_bytes());
    desc_d25[PSAD_OFF_ATTRP..PSAD_OFF_ATTRP + 8].copy_from_slice(&attr_va.to_le_bytes());
    // Darwin 25 `conclave_id_size` (+0x80) & `conclave_id` (+0x88)
    desc_d25[0x80..0x88].copy_from_slice(&(conclave_id.len() as u64).to_le_bytes());
    desc_d25[0x88..0x90].copy_from_slice(&conclave_str_va.to_le_bytes());

    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(desc_va, &desc_d25).unwrap();
        vm.write_user_bytes(conclave_str_va, conclave_id).unwrap();
        vm.write_user_bytes(attr_va, &ext_attr).unwrap();
    }

    let decoded = decode_darwin24_posix_spawn_args_desc(&mut proc.task.vm.lock(), desc_va)
        .expect("decode extended Darwin 25 _posix_spawn_args_desc without EINVAL");
    assert_eq!(decoded.attr, parsed);

    let child = BsdProcess::spawn_new_with_ppid(501, proc.pid, 0, vfs, false);
    apply_darwin24_posix_spawn_to_child(&proc, &child, &decoded, 0o022)
        .expect("apply extended Darwin 25 spawnattr to child");
    assert_eq!(child.pgid.load(core::sync::atomic::Ordering::Acquire), 4242);
}
