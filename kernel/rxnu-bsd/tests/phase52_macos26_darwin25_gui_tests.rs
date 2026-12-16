//! Phase LII (`Wave 16` — macOS 26.7.3 / Darwin 25.6.0 / `25G342` Desktop GUI Parity)
//! Host Integration Test Suite:
//! 1. Dynamic Darwin 25 (`26.7.3` / `25G342` / `25.6.0` / `iossupportversion 26.7`) vs Darwin 24
//!    (`15.2` / `24C101` / `24.2.0`) `sysctl` identity, `sysctl.proc_cputype` (`[1, 295]` & `[1, 295, pid]`),
//!    `kern.memorystatus_vm_pressure_level` (`[1, 296]`), & `[CTL_VM, VM_SWAPUSAGE]` (`[2, 5]`);
//! 2. `Activity Monitor.app` & `sysmond` BSD syscalls (`#336 proc_info` `LISTPIDS`, `PIDTBSDINFO`,
//!    `PIDTASKINFO`, `PIDPATHINFO`, `PIDRUSAGE`, `DIRTYCONTROL`; `#453 memorystatus_get_level`;
//!    `#169 csops`; `#381 __mac_syscall("Sandbox", 2)` & `22`);
//! 3. `launchd-3102` `0x337` guarded directory scan (`SYS_GUARDED_OPEN_NP` `0x1f` -> `fcntl(F_GETPATH=50)`
//!    -> `SYS_GUARDED_CLOSE_NP`), `Terminal.app` `/dev/ptmx` (`TIOCPTYGRANT`/`TIOCPTYUNLK`/`TIOCPTYGNAME`),
//!    and APFS root VFS positive/negative cache + whiteout coherence;
//! 4. Pure-Rust `build_adhoc_signed_nil_safeejectgpu_dylib()` `MH_DYLIB` synthesis, SHA-256 `CS_CodeDirectory`
//!    all-page verification, `LC_DYLD_EXPORTS_TRIE` `EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE = 0` (`nil`) lookup for
//!    `_OBJC_CLASS_$_SafeEjectGPU` / `_OBJC_METACLASS_$_SafeEjectGPU`, and GUI-only APFS `RamFs` overlay hook.
#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};

use rio_kit::IoRegistry;
use rxnu_apfs::{NativeApfsVolume, APFS_VOL_ROLE_SYSTEM};
use rxnu_bsd::amfi::{build_adhoc_signed_nil_safeejectgpu_dylib, verify_and_cache_macho_path};
use rxnu_bsd::codesign_consts::{CS_ADHOC, CS_OPS_IDENTITY, CS_OPS_STATUS, CS_VALID};
use rxnu_bsd::dylib_cache::{
    dylib_cache_stats, is_cached_hfs_negative_path, lookup_cached_hfs_entry, lookup_cached_hfs_stat,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::ipc_tty::{TIOCPTYGNAME, TIOCPTYGRANT, TIOCPTYUNLK};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::rootfs_overlay::{
    fnv1a64, mount_gpt_rootfs_overlay, RXNU_OVERLAY_MAGIC, RXNU_OVERLAY_VERSION_V1,
};
use rxnu_bsd::sandbox_consts::{SANDBOX_FILTER_PATH, SANDBOX_SYSCALL_APPLY, SANDBOX_SYSCALL_CHECK};
use rxnu_bsd::syscall::consts::{
    F_GETFD, F_GETPATH, SYS_CLOSE, SYS_CSOPS, SYS_FCNTL, SYS_GETDIRENTRIES64,
    SYS_GUARDED_CLOSE_NP, SYS_GUARDED_OPEN_NP, SYS_IOCTL, SYS_MAC_SYSCALL,
    SYS_MEMORYSTATUS_GET_LEVEL, SYS_OPEN, SYS_PROC_INFO, SYS_READ, SYS_SYSCTL, SYS_SYSCTLBYNAME,
    SYS_UNLINK, SYS_WRITE,
};
use rxnu_bsd::syscall::proc_info_consts::{
    PROC_DIRTYCONTROL_CLEAR, PROC_DIRTYCONTROL_GET, PROC_DIRTYCONTROL_SET,
    PROC_DIRTYCONTROL_TRACK, PROC_DIRTY_ALLOWS_IDLE_EXIT, PROC_DIRTY_ALLOW_IDLE_EXIT,
    PROC_DIRTY_IS_DIRTY, PROC_DIRTY_TRACK, PROC_DIRTY_TRACKED, PROC_INFO_CALL_DIRTYCONTROL,
    PROC_INFO_CALL_LISTPIDS, PROC_INFO_CALL_PIDINFO, PROC_INFO_CALL_PIDRUSAGE, PROC_PIDPATHINFO,
    PROC_PIDTASKINFO, PROC_PIDTBSDINFO,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::consts::{O_CLOEXEC, O_DIRECTORY, O_RDONLY, O_RDWR};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_storage::{
    build_multi_partition_gpt_disk, parse_gpt_from_device, BlockDevice, GptPartitionBuildSpec,
    PartitionSlice, RamBlockDevice, StorageError, APPLE_APFS_PART_TYPE_GUID,
    RXNU_OVERLAY_PART_TYPE_GUID, SECTOR_SIZE,
};

const O_NOCTTY_DARWIN: i32 = 0x0002_0000;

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
        let (start, end) = ((lba as usize) * SECTOR_SIZE, (lba as usize) * SECTOR_SIZE + buf.len());
        if end > g.len() {
            return Err(StorageError::OutOfBounds);
        }
        buf.copy_from_slice(&g[start..end]);
        Ok(())
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), StorageError> {
        let mut g = self.data.lock().unwrap();
        let (start, end) = ((lba as usize) * SECTOR_SIZE, (lba as usize) * SECTOR_SIZE + buf.len());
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

fn bsd(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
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

fn call_ok(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> i64 {
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {other:?}"),
    }
}

fn call_err(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> u32 {
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnBsdError(code) => code,
        other => panic!("expected ReturnBsdError, got {other:?}"),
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

fn sysctlbyname_raw(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, st: &mut SyscallStats, sc: u64, name: &str) -> Vec<u8> {
    write_cstr(p, sc, name);
    vm_write(p, sc + 0x100, &512u64.to_le_bytes());
    assert_eq!(call_ok(r, p, bsd(SYS_SYSCTLBYNAME, sc, name.len() as u64, sc + 0x200, sc + 0x100, 0, 0), st), 0);
    let n = u64::from_le_bytes(vm_read(p, sc + 0x100, 8).try_into().unwrap()) as usize;
    vm_read(p, sc + 0x200, n)
}

fn sysctlbyname_cstr(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, st: &mut SyscallStats, sc: u64, name: &str) -> String {
    let raw = sysctlbyname_raw(r, p, st, sc, name);
    assert_eq!(raw.last().copied(), Some(0));
    String::from_utf8(raw[..raw.len() - 1].to_vec()).unwrap()
}

fn sysctl_mib_raw(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, st: &mut SyscallStats, sc: u64, mib: &[i32]) -> Vec<u8> {
    let mut mib_bytes = Vec::with_capacity(mib.len() * 4);
    for &v in mib {
        mib_bytes.extend_from_slice(&v.to_le_bytes());
    }
    vm_write(p, sc + 0x400, &mib_bytes);
    vm_write(p, sc + 0x480, &512u64.to_le_bytes());
    assert_eq!(call_ok(r, p, bsd(SYS_SYSCTL, sc + 0x400, mib.len() as u64, sc + 0x500, sc + 0x480, 0, 0), st), 0);
    let n = u64::from_le_bytes(vm_read(p, sc + 0x480, 8).try_into().unwrap()) as usize;
    vm_read(p, sc + 0x500, n)
}

fn sysctl_name2oid(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, st: &mut SyscallStats, sc: u64, name: &str) -> Vec<i32> {
    vm_write(p, sc + 0x700, &[0, 0, 0, 0, 3, 0, 0, 0]);
    vm_write(p, sc + 0x720, &64u64.to_le_bytes());
    write_cstr(p, sc + 0x740, name);
    assert_eq!(call_ok(r, p, bsd(SYS_SYSCTL, sc + 0x700, 2, sc + 0x780, sc + 0x720, sc + 0x740, name.len() as u64), st), 0);
    let n = u64::from_le_bytes(vm_read(p, sc + 0x720, 8).try_into().unwrap()) as usize;
    assert!(n >= 8 && n % 4 == 0);
    vm_read(p, sc + 0x780, n).chunks_exact(4).map(|c| i32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect()
}

#[test]
fn test_p52_01_darwin25_vs_darwin24_sysctl_identity_cputype_pressure_and_swapusage() {
    let mut st = SyscallStats::default();

    // 1. Darwin 24 (`15.2` / `24C101` / `24.2.0`) default VFS baseline
    let (router_d24, proc_d24, sc24) = new_router_and_proc(RamFs::new(true), 5200);
    assert_eq!(sysctlbyname_cstr(&router_d24, &proc_d24, &mut st, sc24, "kern.ostype"), "Darwin");
    assert_eq!(sysctlbyname_cstr(&router_d24, &proc_d24, &mut st, sc24, "kern.osrelease"), "24.2.0");
    assert_eq!(sysctlbyname_cstr(&router_d24, &proc_d24, &mut st, sc24, "kern.osversion"), "24C101");
    assert_eq!(sysctlbyname_cstr(&router_d24, &proc_d24, &mut st, sc24, "kern.osproductversion"), "15.2");
    assert!(sysctlbyname_cstr(&router_d24, &proc_d24, &mut st, sc24, "kern.version")
        .starts_with("Darwin Kernel Version 24.2.0:"));

    // 2. Darwin 25 (`26.7.3` / `25G342` / `25.6.0` / `iossupportversion 26.7`) mounted APFS root
    let dev: Arc<dyn BlockDevice> = RwMemBlockDevice::new(4096);
    let mut vol = NativeApfsVolume::format_on_device(dev, 0, 512, "macOS Base System", APFS_VOL_ROLE_SYSTEM, false).unwrap();
    vol.mkdir_all_cow("/System/Library/CoreServices", 0o755).unwrap();
    let sysver_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>ProductBuildVersion</key>
	<string>25G342</string>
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
    vol.write_file_cow("/System/Library/CoreServices/SystemVersion.plist", sysver_xml, 0o644).unwrap();

    let vfs25 = RamFs::new(false);
    vfs25.mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol))).unwrap();
    let (router, proc, sc) = new_router_and_proc(vfs25, 5201);

    assert_eq!(sysctlbyname_cstr(&router, &proc, &mut st, sc, "kern.osrelease"), "25.6.0");
    assert_eq!(sysctlbyname_cstr(&router, &proc, &mut st, sc, "kern.osversion"), "25G342");
    assert_eq!(sysctlbyname_cstr(&router, &proc, &mut st, sc, "kern.osproductversion"), "26.7.3");
    assert_eq!(sysctlbyname_cstr(&router, &proc, &mut st, sc, "kern.osproductversioncompat"), "26.7.3");
    assert_eq!(sysctlbyname_cstr(&router, &proc, &mut st, sc, "kern.iossupportversion"), "26.7");
    assert_eq!(sysctl_mib_raw(&router, &proc, &mut st, sc, &[1, 2]), b"25.6.0\0");
    assert_eq!(sysctl_mib_raw(&router, &proc, &mut st, sc, &[1, 65]), b"25G342\0");
    assert_eq!(sysctl_mib_raw(&router, &proc, &mut st, sc, &[1, 101]), b"26.7.3\0");

    // 3. `sysctl.proc_cputype` (`[1, 295]` & `[1, 295, pid]` -> `0x0100_0007` `CPU_TYPE_X86_64`)
    assert_eq!(sysctl_name2oid(&router, &proc, &mut st, sc, "sysctl.proc_cputype"), vec![1, 295]);
    assert_eq!(u32::from_le_bytes(sysctlbyname_raw(&router, &proc, &mut st, sc, "sysctl.proc_cputype").try_into().unwrap()), 0x0100_0007);
    assert_eq!(u32::from_le_bytes(sysctl_mib_raw(&router, &proc, &mut st, sc, &[1, 295]).try_into().unwrap()), 0x0100_0007);
    assert_eq!(u32::from_le_bytes(sysctl_mib_raw(&router, &proc, &mut st, sc, &[1, 295, 5201]).try_into().unwrap()), 0x0100_0007);
    for (off, &v) in [1i32, 295, -1].iter().enumerate() {
        vm_write(&proc, sc + 0x400 + (off as u64) * 4, &v.to_le_bytes());
    }
    vm_write(&proc, sc + 0x480, &16u64.to_le_bytes());
    assert_eq!(call_err(&router, &proc, bsd(SYS_SYSCTL, sc + 0x400, 3, sc + 0x500, sc + 0x480, 0, 0), &mut st), Errno::Esrch as u32);

    // 4. `kern.memorystatus_vm_pressure_level` (`[1, 296]` -> `1`) & `[CTL_VM, VM_SWAPUSAGE]` (`[2, 5]`)
    assert_eq!(sysctl_name2oid(&router, &proc, &mut st, sc, "kern.memorystatus_vm_pressure_level"), vec![1, 296]);
    assert_eq!(i32::from_le_bytes(sysctlbyname_raw(&router, &proc, &mut st, sc, "kern.memorystatus_vm_pressure_level").try_into().unwrap()), 1);
    assert_eq!(i32::from_le_bytes(sysctl_mib_raw(&router, &proc, &mut st, sc, &[1, 296]).try_into().unwrap()), 1);

    let sw = sysctl_mib_raw(&router, &proc, &mut st, sc, &[2, 5]);
    assert_eq!(sw.len(), 32, "expected 32-byte xsw_usage");
    assert_eq!(u32::from_le_bytes(sw[24..28].try_into().unwrap()), 4096);
    assert_eq!(u32::from_le_bytes(sw[28..32].try_into().unwrap()), 1);
    assert_eq!(sysctlbyname_raw(&router, &proc, &mut st, sc, "vm.swapusage"), sw);
}

#[test]
fn test_p52_02_activity_monitor_and_sysmond_proc_info_memorystatus_csops_and_sandbox() {
    let vfs = RamFs::new(true);
    let (router, proc, sc) = new_router_and_proc(vfs, 5202);
    let exec_p = "/Applications/Utilities/Activity Monitor.app/Contents/MacOS/Activity Monitor";
    *proc.comm.lock() = String::from("Activity Monito");
    *proc.exec_path.lock() = String::from(exec_p);
    proc.code_sig.lock().status_flags |= CS_VALID;
    proc.code_sig.lock().identity = String::from("com.apple.ActivityMonitor");
    let mut st = SyscallStats::default();

    // 1. `#336 proc_info` — `LISTPIDS`, `PIDTBSDINFO`, `PIDTASKINFO`, `PIDPATHINFO`, `PIDRUSAGE`, `DIRTYCONTROL`
    assert!(call_ok(&router, &proc, bsd(SYS_PROC_INFO, PROC_INFO_CALL_LISTPIDS as u64, 1, 0, 0, 0, 0), &mut st) >= 4);
    let got_list = call_ok(&router, &proc, bsd(SYS_PROC_INFO, PROC_INFO_CALL_LISTPIDS as u64, 1, 0, 0, sc, 256), &mut st) as usize;
    let pids: Vec<u32> = vm_read(&proc, sc, got_list).chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
    assert!(pids.contains(&5202));

    assert_eq!(call_ok(&router, &proc, bsd(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 5202, PROC_PIDTBSDINFO as u64, 0, sc, 136), &mut st), 136);
    let bsd_info = vm_read(&proc, sc, 136);
    assert_eq!(u32::from_le_bytes(bsd_info[12..16].try_into().unwrap()), 5202);
    assert_eq!(&bsd_info[48..63], b"Activity Monito");

    assert_eq!(call_ok(&router, &proc, bsd(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 5202, PROC_PIDTASKINFO as u64, 0, sc, 96), &mut st), 96);
    let task_info = vm_read(&proc, sc, 96);
    assert!(u64::from_le_bytes(task_info[0..8].try_into().unwrap()) > 0);
    assert!(u64::from_le_bytes(task_info[8..16].try_into().unwrap()) > 0);
    assert!(i32::from_le_bytes(task_info[84..88].try_into().unwrap()) >= 1);

    let path_len = call_ok(&router, &proc, bsd(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 5202, PROC_PIDPATHINFO as u64, 0, sc + 0x1000, 4096), &mut st) as usize;
    assert_eq!(path_len, exec_p.len());
    assert_eq!(vm_read(&proc, sc + 0x1000, path_len).as_slice(), exec_p.as_bytes());

    assert_eq!(call_ok(&router, &proc, bsd(SYS_PROC_INFO, PROC_INFO_CALL_PIDRUSAGE as u64, 5202, 4, 0, sc + 0x2000, 296), &mut st), 0);
    let rusage_v4 = vm_read(&proc, sc + 0x2000, 296);
    assert!(u64::from_le_bytes(rusage_v4[56..64].try_into().unwrap()) > 0);
    assert!(u64::from_le_bytes(rusage_v4[72..80].try_into().unwrap()) > 0);

    let track_flags = (PROC_DIRTY_TRACK | PROC_DIRTY_ALLOW_IDLE_EXIT) as u64;
    assert_eq!(call_ok(&router, &proc, bsd(SYS_PROC_INFO, PROC_INFO_CALL_DIRTYCONTROL as u64, 5202, PROC_DIRTYCONTROL_TRACK as u64, track_flags, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_PROC_INFO, PROC_INFO_CALL_DIRTYCONTROL as u64, 5202, PROC_DIRTYCONTROL_SET as u64, 1, 0, 0), &mut st), 0);
    let dirty_bits = call_ok(&router, &proc, bsd(SYS_PROC_INFO, PROC_INFO_CALL_DIRTYCONTROL as u64, 5202, PROC_DIRTYCONTROL_GET as u64, 0, 0, 0), &mut st) as u32;
    assert_eq!(dirty_bits, PROC_DIRTY_TRACKED | PROC_DIRTY_ALLOWS_IDLE_EXIT | PROC_DIRTY_IS_DIRTY);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_PROC_INFO, PROC_INFO_CALL_DIRTYCONTROL as u64, 5202, PROC_DIRTYCONTROL_CLEAR as u64, PROC_DIRTY_IS_DIRTY as u64, 0, 0), &mut st), 0);

    // 2. `#453 memorystatus_get_level` & `#169 csops`
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MEMORYSTATUS_GET_LEVEL, sc, 0, 0, 0, 0, 0), &mut st), 0);
    let mem_level = u32::from_le_bytes(vm_read(&proc, sc, 4).try_into().unwrap());
    assert!((1..=100).contains(&mem_level), "expected 1..=100 memory level, got {mem_level}");

    assert_eq!(call_ok(&router, &proc, bsd(SYS_CSOPS, 5202, CS_OPS_STATUS as u64, sc + 0x10, 4, 0, 0), &mut st), 0);
    assert_ne!(u32::from_le_bytes(vm_read(&proc, sc + 0x10, 4).try_into().unwrap()) & CS_VALID, 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CSOPS, 5202, CS_OPS_IDENTITY as u64, sc + 0x40, 128, 0, 0), &mut st), 0);
    assert!(vm_read(&proc, sc + 0x40, 64).windows(b"com.apple.ActivityMonitor".len()).any(|w| w == b"com.apple.ActivityMonitor"));

    // 3. `#381 __mac_syscall("Sandbox", 2)` & `22`
    let (pol_va, op_va, item_va, prof_va, arg_va) = (sc + 0x300, sc + 0x340, sc + 0x380, sc + 0x400, sc + 0x480);
    write_cstr(&proc, pol_va, "Sandbox");
    write_cstr(&proc, op_va, "file-write-data");
    write_cstr(&proc, item_va, "/System/Library/blocked.plist");
    let mut chk = [0u8; 24];
    chk[0..4].copy_from_slice(&5202i32.to_le_bytes());
    chk[4..8].copy_from_slice(&SANDBOX_FILTER_PATH.to_le_bytes());
    chk[8..16].copy_from_slice(&op_va.to_le_bytes());
    chk[16..24].copy_from_slice(&item_va.to_le_bytes());
    vm_write(&proc, arg_va, &chk);

    assert_eq!(call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, SANDBOX_SYSCALL_CHECK as u64, arg_va, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, 22, arg_va, 0, 0, 0), &mut st), 0);

    write_cstr(&proc, prof_va, "no-write");
    let mut apply_arg = [0u8; 24];
    apply_arg[0..8].copy_from_slice(&prof_va.to_le_bytes());
    vm_write(&proc, sc + 0x500, &apply_arg);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, SANDBOX_SYSCALL_APPLY as u64, sc + 0x500, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, SANDBOX_SYSCALL_CHECK as u64, arg_va, 0, 0, 0), &mut st), 1);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, 22, arg_va, 0, 0, 0), &mut st), 0);
}

#[test]
fn test_p52_03_launchd_3102_guarded_dir_scan_terminal_ptmx_and_apfs_cache_whiteout_coherence() {
    let dev: Arc<dyn BlockDevice> = RwMemBlockDevice::new(4096);
    let mut vol = NativeApfsVolume::format_on_device(dev, 0, 512, "RXNU Phase LII APFS", APFS_VOL_ROLE_SYSTEM, false).unwrap();
    vol.mkdir_all_cow("/System/Library/LaunchDaemons", 0o755).unwrap();
    vol.mkdir_all_cow("/usr/lib", 0o755).unwrap();
    vol.write_file_cow(
        "/System/Library/LaunchDaemons/com.apple.WindowServer.plist",
        b"<plist><dict><key>Label</key><string>com.apple.WindowServer</string></dict></plist>",
        0o644,
    )
    .unwrap();
    vol.write_file_cow("/usr/lib/libPhase52.dylib", b"phase52-macho-image", 0o755).unwrap();

    let vfs = RamFs::new(false);
    vfs.mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol))).unwrap();
    let vol_key = vfs.mounted_apfs_root().unwrap().dylib_cache_vol_key();
    let (router, proc, sc) = new_router_and_proc(Arc::clone(&vfs), 5203);
    let mut st = SyscallStats::default();

    // 1. `launchd-3102` `0x337` directory scan (`SYS_GUARDED_OPEN_NP` `0x1f` -> `F_GETPATH` -> `SYS_GUARDED_CLOSE_NP`)
    let dir_path = "/System/Library/LaunchDaemons";
    let (guard_id, bad_guard) = (0x0337_2607_0000_0052u64, 0xDEAD_0000_0000_0052u64);
    write_cstr(&proc, sc, dir_path);
    vm_write(&proc, sc + 0x100, &guard_id.to_le_bytes());
    vm_write(&proc, sc + 0x108, &bad_guard.to_le_bytes());

    let oflags = (O_RDONLY | O_DIRECTORY | O_CLOEXEC) as u64;
    let gfd = call_ok(&router, &proc, bsd(SYS_GUARDED_OPEN_NP, sc, sc + 0x100, 0x1f, oflags, 0, 0), &mut st) as i32;
    assert!(gfd >= 0);

    assert_eq!(call_err(&router, &proc, bsd(SYS_CLOSE, gfd as u64, 0, 0, 0, 0, 0), &mut st), Errno::Eperm as u32);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_FCNTL, gfd as u64, F_GETPATH as u64, sc + 0x200, 0, 0, 0), &mut st), 0);
    let got_path = vm_read(&proc, sc + 0x200, dir_path.len() + 1);
    assert_eq!(&got_path[..dir_path.len()], dir_path.as_bytes());
    assert_eq!(got_path[dir_path.len()], 0);

    assert!(call_ok(&router, &proc, bsd(SYS_GETDIRENTRIES64, gfd as u64, sc + 0x800, 2048, sc + 0x7F0, 0, 0), &mut st) > 0);
    assert_eq!(call_err(&router, &proc, bsd(SYS_GUARDED_CLOSE_NP, gfd as u64, sc + 0x108, 0, 0, 0, 0), &mut st), Errno::Eperm as u32);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_GUARDED_CLOSE_NP, gfd as u64, sc + 0x100, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_err(&router, &proc, bsd(SYS_FCNTL, gfd as u64, F_GETFD as u64, 0, 0, 0, 0), &mut st), Errno::Ebadf as u32);

    // 2. `Terminal.app` `/dev/ptmx` (`TIOCPTYGRANT` / `TIOCPTYUNLK` / `TIOCPTYGNAME`) + master/slave I/O
    write_cstr(&proc, sc, "/dev/ptmx");
    let mfd = call_ok(&router, &proc, bsd(SYS_OPEN, sc, (O_RDWR | O_NOCTTY_DARWIN) as u64, 0, 0, 0, 0), &mut st) as i32;
    assert_eq!(call_ok(&router, &proc, bsd(SYS_IOCTL, mfd as u64, TIOCPTYGRANT, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_IOCTL, mfd as u64, TIOCPTYUNLK, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_IOCTL, mfd as u64, TIOCPTYGNAME, sc + 0x300, 0, 0, 0), &mut st), 0);
    let raw_pty = vm_read(&proc, sc + 0x300, 128);
    let nul_pos = raw_pty.iter().position(|&b| b == 0).unwrap();
    let slave_path = core::str::from_utf8(&raw_pty[..nul_pos]).unwrap();
    assert!(slave_path.starts_with("/dev/ttys"), "unexpected pty slave name: {slave_path}");

    write_cstr(&proc, sc + 0x380, slave_path);
    let sfd = call_ok(&router, &proc, bsd(SYS_OPEN, sc + 0x380, (O_RDWR | O_NOCTTY_DARWIN) as u64, 0, 0, 0, 0), &mut st) as i32;
    vm_write(&proc, sc + 0x400, b"uname -r\n");
    assert_eq!(call_ok(&router, &proc, bsd(SYS_WRITE, mfd as u64, sc + 0x400, 9, 0, 0, 0), &mut st), 9);
    let rd_n = call_ok(&router, &proc, bsd(SYS_READ, sfd as u64, sc + 0x440, 32, 0, 0, 0), &mut st) as usize;
    assert_eq!(&vm_read(&proc, sc + 0x440, rd_n), b"uname -r\n");
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, sfd as u64, 0, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, mfd as u64, 0, 0, 0, 0, 0), &mut st), 0);

    // 3. APFS root VFS positive/negative cache & whiteout coherence
    let (dylib_p, missing_p) = ("/usr/lib/libPhase52.dylib", "/usr/lib/libNonExistentP52.dylib");
    let st1 = vfs.stat_path_ex(dylib_p, true).unwrap();
    write_cstr(&proc, sc, dylib_p);
    let dfd = call_ok(&router, &proc, bsd(SYS_OPEN, sc, O_RDONLY as u64, 0, 0, 0, 0), &mut st) as i32;
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, dfd as u64, 0, 0, 0, 0, 0), &mut st), 0);
    assert!(lookup_cached_hfs_stat(vol_key, dylib_p).is_some() && lookup_cached_hfs_entry(vol_key, dylib_p).is_some());

    let before_cache = dylib_cache_stats();
    assert_eq!(vfs.stat_path_ex(dylib_p, true).unwrap().ino, st1.ino);
    assert_eq!(vfs.resolve_fsgetpath(st1.ino).unwrap(), dylib_p);
    assert!(dylib_cache_stats().hfs_stat_hits > before_cache.hfs_stat_hits);

    assert_eq!(vfs.stat_path_ex(missing_p, true), Err(Errno::Enoent));
    assert!(is_cached_hfs_negative_path(vol_key, missing_p));
    vfs.insert_file(missing_p, b"overlay-shadow".to_vec()).unwrap();
    assert!(!is_cached_hfs_negative_path(vol_key, missing_p));
    assert_eq!(vfs.read_file_bytes(missing_p).unwrap().as_slice(), b"overlay-shadow");

    assert_eq!(call_ok(&router, &proc, bsd(SYS_UNLINK, sc, 0, 0, 0, 0, 0), &mut st), 0);
    assert!(lookup_cached_hfs_stat(vol_key, dylib_p).is_none() && lookup_cached_hfs_entry(vol_key, dylib_p).is_none());
    assert_eq!(vfs.stat_path_ex(dylib_p, true), Err(Errno::Enoent));
    assert_eq!(call_err(&router, &proc, bsd(SYS_OPEN, sc, O_RDONLY as u64, 0, 0, 0, 0), &mut st), Errno::Enoent as u32);
    assert_eq!(vfs.resolve_fsgetpath(st1.ino), Err(Errno::Enoent));
}

fn lookup_exports_trie(trie: &[u8], sym: &str) -> Option<(u64, u64)> {
    fn read_uleb(buf: &[u8], mut pos: usize) -> Option<(u64, usize)> {
        let (mut val, mut shift) = (0u64, 0u32);
        loop {
            let b = *buf.get(pos)?;
            pos += 1;
            val |= ((b & 0x7F) as u64) << shift;
            if (b & 0x80) == 0 {
                return Some((val, pos));
            }
            shift += 7;
        }
    }
    let mut node_off = 0usize;
    let mut rem = sym.as_bytes();
    loop {
        let (term_sz, after_term_len) = read_uleb(trie, node_off)?;
        if rem.is_empty() {
            if term_sz == 0 {
                return None;
            }
            let (flags, p2) = read_uleb(trie, after_term_len)?;
            let (addr, _) = read_uleb(trie, p2)?;
            return Some((flags, addr));
        }
        let mut p = after_term_len.checked_add(term_sz as usize)?;
        let child_cnt = *trie.get(p)? as usize;
        p += 1;
        let mut matched_next: Option<usize> = None;
        for _ in 0..child_cnt {
            let nul_rel = trie.get(p..)?.iter().position(|&c| c == 0)?;
            let edge = &trie[p..p + nul_rel];
            let (child_off, next_p) = read_uleb(trie, p + nul_rel + 1)?;
            p = next_p;
            if rem.starts_with(edge) {
                rem = &rem[edge.len()..];
                matched_next = Some(child_off as usize);
                break;
            }
        }
        node_off = matched_next?;
    }
}

#[test]
fn test_p52_04_adhoc_signed_nil_safeejectgpu_dylib_cs_verify_exports_trie_and_gui_apfs_overlay() {
    let dylib = build_adhoc_signed_nil_safeejectgpu_dylib().expect("synthesize SafeEjectGPU MH_DYLIB");
    let rd32 = |o: usize| u32::from_le_bytes(dylib[o..o + 4].try_into().unwrap());
    let rd64 = |o: usize| u64::from_le_bytes(dylib[o..o + 8].try_into().unwrap());

    assert_eq!(rd32(0), 0xFEED_FACF);
    assert_eq!(rd32(4), 0x0100_0007);
    assert_eq!(rd32(8), 3);
    assert_eq!(rd32(12), 6, "expected MH_DYLIB (6)");
    assert_eq!(rd32(24), 0x0010_0085);
    assert_eq!(&dylib[0x400..0x404], &[0x31, 0xC0, 0xC3, 0x90]);

    let ncmds = rd32(16) as usize;
    let mut off = 32usize;
    let (mut has_pagezero, mut has_text, mut has_le) = (false, false, false);
    let (mut cf_range, mut trie_range, mut sym_range, mut str_range, mut cs_range) =
        ((0, 0), (0, 0), (0, 0), (0, 0), (0, 0));
    for _ in 0..ncmds {
        let (cmd, cmdsz) = (rd32(off), rd32(off + 4) as usize);
        match cmd {
            0x19 => {
                let seg = &dylib[off + 8..off + 24];
                if seg.starts_with(b"__PAGEZERO\0") {
                    has_pagezero = true;
                } else if seg.starts_with(b"__TEXT\0") {
                    has_text = true;
                    assert_eq!((rd64(off + 24), rd64(off + 32), rd64(off + 40), rd64(off + 48)), (0, 0x1000, 0, 0x1000));
                } else if seg.starts_with(b"__LINKEDIT\0") {
                    has_le = true;
                    assert_eq!((rd64(off + 24), rd64(off + 40)), (0x1000, 0x1000));
                    assert_eq!(0x1000 + (rd64(off + 48) as usize), dylib.len());
                }
            }
            0x8000_0034 => cf_range = (rd32(off + 8) as usize, rd32(off + 12) as usize),
            0x8000_0033 => trie_range = (rd32(off + 8) as usize, rd32(off + 12) as usize),
            0x02 => {
                sym_range = (rd32(off + 8) as usize, (rd32(off + 12) as usize) * 16);
                str_range = (rd32(off + 16) as usize, rd32(off + 20) as usize);
            }
            0x1D => cs_range = (rd32(off + 8) as usize, rd32(off + 12) as usize),
            _ => {}
        }
        off += cmdsz;
    }
    assert!(!has_pagezero && has_text && has_le);
    assert!(cf_range.0 == 0x1000 && cf_range.1 > 0);
    assert!(cf_range.0 + cf_range.1 <= trie_range.0 && trie_range.1 > 0);
    assert!(trie_range.0 + trie_range.1 <= sym_range.0 && sym_range.1 == 32);
    assert!(sym_range.0 + sym_range.1 <= str_range.0 && str_range.1 > 0);
    assert!(str_range.0 + str_range.1 <= cs_range.0 && cs_range.0 + cs_range.1 == dylib.len());

    // Verify `LC_DYLD_EXPORTS_TRIE` exports both ObjC symbols as `EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE` (`0x02`) = `0x0` (`nil`)!
    let trie = &dylib[trie_range.0..trie_range.0 + trie_range.1];
    assert_eq!(lookup_exports_trie(trie, "_OBJC_CLASS_$_SafeEjectGPU"), Some((0x02, 0x00)));
    assert_eq!(lookup_exports_trie(trie, "_OBJC_METACLASS_$_SafeEjectGPU"), Some((0x02, 0x00)));
    assert_eq!(lookup_exports_trie(trie, "_NonExistentSymbol"), None);

    // Verify SHA-256 `CS_CodeDirectory` all-page verification AND GUI-only APFS `mount_gpt_rootfs_overlay` shadowing
    // across `SafeEjectGPU.framework/SafeEjectGPU -> Versions/Current/SafeEjectGPU -> A/SafeEjectGPU` symlinks!
    let seg_leaf = "/System/Library/PrivateFrameworks/SafeEjectGPU.framework/Versions/A/SafeEjectGPU";
    let seg_top = "/System/Library/PrivateFrameworks/SafeEjectGPU.framework/SafeEjectGPU";
    let panel_xpc_bin = "/System/Library/Frameworks/AppKit.framework/Versions/C/XPCServices/com.apple.appkit.xpc.openAndSavePanelService.xpc/Contents/MacOS/com.apple.appkit.xpc.openAndSavePanelService";
    let panel_xpc_sym = "/System/Library/Frameworks/AppKit.framework/XPCServices/com.apple.appkit.xpc.openAndSavePanelService.xpc/Contents/MacOS/com.apple.appkit.xpc.openAndSavePanelService";
    let mut sb = vec![0u8; 4096];
    sb[0..8].copy_from_slice(RXNU_OVERLAY_MAGIC);
    sb[8..12].copy_from_slice(&RXNU_OVERLAY_VERSION_V1.to_le_bytes());
    sb[12..16].copy_from_slice(&0u32.to_le_bytes());
    sb[16..20].copy_from_slice(&1u32.to_le_bytes());
    sb[20..24].copy_from_slice(&0u32.to_le_bytes());
    sb[24..32].copy_from_slice(&fnv1a64(&[]).to_le_bytes());
    sb[32..40].copy_from_slice(&8u64.to_le_bytes());

    let gpt_bytes = build_multi_partition_gpt_disk(&[
        GptPartitionBuildSpec {
            name: "Apple_APFS",
            type_guid: APPLE_APFS_PART_TYPE_GUID,
            payload: &[],
            extra_blocks_4k: 512,
        },
        GptPartitionBuildSpec {
            name: "RXNU_OVERLAY",
            type_guid: RXNU_OVERLAY_PART_TYPE_GUID,
            payload: &sb,
            extra_blocks_4k: 8,
        },
    ]);
    let disk: Arc<dyn BlockDevice> = RamBlockDevice::from_bytes(gpt_bytes);
    let gpt = parse_gpt_from_device(disk.as_ref()).unwrap();
    let p0 = &gpt.partitions[0];
    let apfs_slice: Arc<dyn BlockDevice> =
        PartitionSlice::new(Arc::clone(&disk), p0.first_lba, p0.last_lba).unwrap();
    let mut vol = NativeApfsVolume::format_on_device(
        Arc::clone(&apfs_slice),
        0,
        512,
        "macOS Base System",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .unwrap();
    vol.mkdir_all_cow("/System/Library/PrivateFrameworks/SafeEjectGPU.framework/Versions/A", 0o755)
        .unwrap();
    vol.write_file_cow(seg_leaf, b"old-broken-apfs-safeejectgpu-stub", 0o755).unwrap();
    vol.symlink_cow(
        "/System/Library/PrivateFrameworks/SafeEjectGPU.framework/Versions/Current",
        "A",
    )
    .unwrap();
    vol.symlink_cow(seg_top, "Versions/Current/SafeEjectGPU").unwrap();
    vol.mkdir_all_cow(
        "/System/Library/Frameworks/AppKit.framework/Versions/C/XPCServices/com.apple.appkit.xpc.openAndSavePanelService.xpc/Contents/MacOS",
        0o755,
    )
    .unwrap();
    vol.write_file_cow(panel_xpc_bin, b"finderkit-remote-panel", 0o755).unwrap();
    vol.symlink_cow("/System/Library/Frameworks/AppKit.framework/Versions/Current", "C").unwrap();
    vol.symlink_cow("/System/Library/Frameworks/AppKit.framework/XPCServices", "Versions/Current/XPCServices").unwrap();

    // CLI mode (`gui_mode = false`) leaves APFS stub & XPC bundle untouched:
    let vfs_cli = RamFs::new(false);
    vfs_cli.mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol))).unwrap();
    mount_gpt_rootfs_overlay(&vfs_cli, &disk, false).unwrap();
    assert_eq!(vfs_cli.read_file_bytes(seg_top).unwrap().as_slice(), b"old-broken-apfs-safeejectgpu-stub");
    assert_eq!(vfs_cli.read_file_bytes(panel_xpc_sym).unwrap().as_slice(), b"finderkit-remote-panel");

    // GUI mode (`gui_mode = true`) on APFS root shadows `SafeEjectGPU` and whiteouts `openAndSavePanelService.xpc`:
    let vol_gui = NativeApfsVolume::open(apfs_slice, 0, 0).unwrap();
    let vfs_gui = RamFs::new(false);
    vfs_gui.mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol_gui))).unwrap();
    // Warm APFS symlink resolution cache before mounting overlay to ensure `RamFs` still shadows cleanly:
    assert_eq!(vfs_gui.stat_path_ex(seg_top, true).unwrap().size, 33);
    mount_gpt_rootfs_overlay(&vfs_gui, &disk, true).unwrap();

    let shadowed = vfs_gui.read_file_bytes(seg_top).unwrap();
    assert_eq!(shadowed.as_slice(), dylib.as_slice());
    assert_eq!(vfs_gui.stat_path_ex(panel_xpc_bin, true), Err(Errno::Enoent));
    assert_eq!(vfs_gui.stat_path_ex(panel_xpc_sym, true), Err(Errno::Enoent));
    let (sig, pages) = verify_and_cache_macho_path(&vfs_gui, seg_leaf).expect("verify SafeEjectGPU CS_CodeDirectory");
    assert_eq!(sig.identity, "com.apple.SafeEjectGPU");
    assert_ne!(sig.status_flags & CS_ADHOC, 0);
    assert!(pages >= 2);
}
