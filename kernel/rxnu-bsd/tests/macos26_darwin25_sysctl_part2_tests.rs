#![forbid(unsafe_code)]

//! Dynamic Darwin 25 (`macOS 26.7.3` / `25G342`) Real `BaseSystem` Image Identity & Extended
//! Conclave `_posix_spawnattr` / `_posix_spawn_args_desc` Tolerance Tests (Part 2: `03..04`).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rio_kit::IoRegistry;
use rxnu_apfs::{NativeApfsContainer, APFS_VOL_ROLE_SYSTEM};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::SYS_SYSCTLBYNAME;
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
