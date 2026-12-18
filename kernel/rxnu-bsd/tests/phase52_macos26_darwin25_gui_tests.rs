#![forbid(unsafe_code)]

//! Phase LII (`Wave 16` — macOS 26.7.3 / Darwin 25.6.0 / `25G342` Desktop GUI Parity)
//! Host Integration Test Suite (Part 1: `01..02`):
//! 1. Dynamic Darwin 25 (`26.7.3` / `25G342` / `25.6.0` / `iossupportversion 26.7`) vs Darwin 24
//!    (`15.2` / `24C101` / `24.2.0`) `sysctl` identity, `sysctl.proc_cputype` (`[1, 295]` & `[1, 295, pid]`),
//!    `kern.memorystatus_vm_pressure_level` (`[1, 296]`), & `[CTL_VM, VM_SWAPUSAGE]` (`[2, 5]`);
//! 2. `Activity Monitor.app` & `sysmond` BSD syscalls (`#336 proc_info`, `#453 memorystatus_get_level`,
//!    `#169 csops`, `#381 __mac_syscall("Sandbox", 2)` & `22`).

use std::sync::{Arc, Mutex};

use rio_kit::IoRegistry;
use rxnu_apfs::{NativeApfsVolume, APFS_VOL_ROLE_SYSTEM};
use rxnu_bsd::codesign_consts::{CS_OPS_IDENTITY, CS_OPS_STATUS, CS_VALID};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sandbox_consts::{
    SANDBOX_FILTER_PATH, SANDBOX_SYSCALL_APPLY, SANDBOX_SYSCALL_CHECK,
};
use rxnu_bsd::syscall::consts::{
    SYS_CSOPS, SYS_MAC_SYSCALL, SYS_MEMORYSTATUS_GET_LEVEL, SYS_PROC_INFO, SYS_SYSCTL,
    SYS_SYSCTLBYNAME,
};
use rxnu_bsd::syscall::proc_info_consts::{
    PROC_DIRTYCONTROL_CLEAR, PROC_DIRTYCONTROL_GET, PROC_DIRTYCONTROL_SET, PROC_DIRTYCONTROL_TRACK,
    PROC_DIRTY_ALLOWS_IDLE_EXIT, PROC_DIRTY_ALLOW_IDLE_EXIT, PROC_DIRTY_IS_DIRTY, PROC_DIRTY_TRACK,
    PROC_DIRTY_TRACKED, PROC_INFO_CALL_DIRTYCONTROL, PROC_INFO_CALL_LISTPIDS,
    PROC_INFO_CALL_PIDINFO, PROC_INFO_CALL_PIDRUSAGE, PROC_PIDPATHINFO, PROC_PIDTASKINFO,
    PROC_PIDTBSDINFO,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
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
    let sc = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x8000, 0, VmProt::RW)
        .unwrap();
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

fn sysctlbyname_raw(
    r: &XnuSyscallRouter,
    p: &Arc<BsdProcess>,
    st: &mut SyscallStats,
    sc: u64,
    name: &str,
) -> Vec<u8> {
    write_cstr(p, sc, name);
    vm_write(p, sc + 0x100, &512u64.to_le_bytes());
    let f = bsd(SYS_SYSCTLBYNAME, sc, name.len() as u64, sc + 0x200, sc + 0x100, 0, 0);
    assert_eq!(call_ok(r, p, f, st), 0);
    let n = u64::from_le_bytes(vm_read(p, sc + 0x100, 8).try_into().unwrap()) as usize;
    vm_read(p, sc + 0x200, n)
}

fn sysctlbyname_cstr(
    r: &XnuSyscallRouter,
    p: &Arc<BsdProcess>,
    st: &mut SyscallStats,
    sc: u64,
    name: &str,
) -> String {
    let raw = sysctlbyname_raw(r, p, st, sc, name);
    assert_eq!(raw.last().copied(), Some(0));
    String::from_utf8(raw[..raw.len() - 1].to_vec()).unwrap()
}

fn sysctl_mib_raw(
    r: &XnuSyscallRouter,
    p: &Arc<BsdProcess>,
    st: &mut SyscallStats,
    sc: u64,
    mib: &[i32],
) -> Vec<u8> {
    let mut mib_bytes = Vec::with_capacity(mib.len() * 4);
    for &v in mib {
        mib_bytes.extend_from_slice(&v.to_le_bytes());
    }
    vm_write(p, sc + 0x400, &mib_bytes);
    vm_write(p, sc + 0x480, &512u64.to_le_bytes());
    let f = bsd(SYS_SYSCTL, sc + 0x400, mib.len() as u64, sc + 0x500, sc + 0x480, 0, 0);
    assert_eq!(call_ok(r, p, f, st), 0);
    let n = u64::from_le_bytes(vm_read(p, sc + 0x480, 8).try_into().unwrap()) as usize;
    vm_read(p, sc + 0x500, n)
}

fn sysctl_name2oid(
    r: &XnuSyscallRouter,
    p: &Arc<BsdProcess>,
    st: &mut SyscallStats,
    sc: u64,
    name: &str,
) -> Vec<i32> {
    vm_write(p, sc + 0x700, &[0, 0, 0, 0, 3, 0, 0, 0]);
    vm_write(p, sc + 0x720, &64u64.to_le_bytes());
    write_cstr(p, sc + 0x740, name);
    let f = bsd(SYS_SYSCTL, sc + 0x700, 2, sc + 0x780, sc + 0x720, sc + 0x740, name.len() as u64);
    assert_eq!(call_ok(r, p, f, st), 0);
    let n = u64::from_le_bytes(vm_read(p, sc + 0x720, 8).try_into().unwrap()) as usize;
    assert!(n >= 8 && n % 4 == 0);
    vm_read(p, sc + 0x780, n)
        .chunks_exact(4)
        .map(|c| i32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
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
    let mut vol = NativeApfsVolume::format_on_device(
        dev,
        0,
        512,
        "macOS Base System",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .unwrap();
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
    vol.write_file_cow("/System/Library/CoreServices/SystemVersion.plist", sysver_xml, 0o644)
        .unwrap();

    let vfs25 = RamFs::new(false);
    vfs25.mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol))).unwrap();
    let (router, proc, sc) = new_router_and_proc(vfs25, 5201);

    assert_eq!(sysctlbyname_cstr(&router, &proc, &mut st, sc, "kern.osrelease"), "25.6.0");
    assert_eq!(sysctlbyname_cstr(&router, &proc, &mut st, sc, "kern.osversion"), "25G342");
    assert_eq!(sysctlbyname_cstr(&router, &proc, &mut st, sc, "kern.osproductversion"), "26.7.3");
    assert_eq!(
        sysctlbyname_cstr(&router, &proc, &mut st, sc, "kern.osproductversioncompat"),
        "26.7.3"
    );
    assert_eq!(sysctlbyname_cstr(&router, &proc, &mut st, sc, "kern.iossupportversion"), "26.7");
    assert_eq!(sysctl_mib_raw(&router, &proc, &mut st, sc, &[1, 2]), b"25.6.0\0");
    assert_eq!(sysctl_mib_raw(&router, &proc, &mut st, sc, &[1, 65]), b"25G342\0");
    assert_eq!(sysctl_mib_raw(&router, &proc, &mut st, sc, &[1, 101]), b"26.7.3\0");

    // 3. `sysctl.proc_cputype` (`[1, 295]` & `[1, 295, pid]` -> `0x0100_0007` `CPU_TYPE_X86_64`)
    assert_eq!(sysctl_name2oid(&router, &proc, &mut st, sc, "sysctl.proc_cputype"), vec![1, 295]);
    let cpu_by_name = sysctlbyname_raw(&router, &proc, &mut st, sc, "sysctl.proc_cputype");
    assert_eq!(u32::from_le_bytes(cpu_by_name.try_into().unwrap()), 0x0100_0007);
    let cpu_mib2 = sysctl_mib_raw(&router, &proc, &mut st, sc, &[1, 295]);
    assert_eq!(u32::from_le_bytes(cpu_mib2.try_into().unwrap()), 0x0100_0007);
    let cpu_mib3 = sysctl_mib_raw(&router, &proc, &mut st, sc, &[1, 295, 5201]);
    assert_eq!(u32::from_le_bytes(cpu_mib3.try_into().unwrap()), 0x0100_0007);
    for (off, &v) in [1i32, 295, -1].iter().enumerate() {
        vm_write(&proc, sc + 0x400 + (off as u64) * 4, &v.to_le_bytes());
    }
    vm_write(&proc, sc + 0x480, &16u64.to_le_bytes());
    assert_eq!(
        call_err(&router, &proc, bsd(SYS_SYSCTL, sc + 0x400, 3, sc + 0x500, sc + 0x480, 0, 0), &mut st),
        Errno::Esrch as u32
    );

    // 4. `kern.memorystatus_vm_pressure_level` (`[1, 296]` -> `1`) & `[CTL_VM, VM_SWAPUSAGE]` (`[2, 5]`)
    assert_eq!(
        sysctl_name2oid(&router, &proc, &mut st, sc, "kern.memorystatus_vm_pressure_level"),
        vec![1, 296]
    );
    let press_name = sysctlbyname_raw(&router, &proc, &mut st, sc, "kern.memorystatus_vm_pressure_level");
    assert_eq!(i32::from_le_bytes(press_name.try_into().unwrap()), 1);
    let press_mib = sysctl_mib_raw(&router, &proc, &mut st, sc, &[1, 296]);
    assert_eq!(i32::from_le_bytes(press_mib.try_into().unwrap()), 1);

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
    assert!(
        call_ok(&router, &proc, bsd(SYS_PROC_INFO, PROC_INFO_CALL_LISTPIDS as u64, 1, 0, 0, 0, 0), &mut st) >= 4
    );
    let got_list = call_ok(
        &router,
        &proc,
        bsd(SYS_PROC_INFO, PROC_INFO_CALL_LISTPIDS as u64, 1, 0, 0, sc, 256),
        &mut st,
    ) as usize;
    let pids: Vec<u32> = vm_read(&proc, sc, got_list)
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    assert!(pids.contains(&5202));

    let f_bsd = bsd(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 5202, PROC_PIDTBSDINFO as u64, 0, sc, 136);
    assert_eq!(call_ok(&router, &proc, f_bsd, &mut st), 136);
    let bsd_info = vm_read(&proc, sc, 136);
    assert_eq!(u32::from_le_bytes(bsd_info[12..16].try_into().unwrap()), 5202);
    assert_eq!(&bsd_info[48..63], b"Activity Monito");

    let f_task = bsd(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 5202, PROC_PIDTASKINFO as u64, 0, sc, 96);
    assert_eq!(call_ok(&router, &proc, f_task, &mut st), 96);
    let task_info = vm_read(&proc, sc, 96);
    assert!(u64::from_le_bytes(task_info[0..8].try_into().unwrap()) > 0);
    assert!(u64::from_le_bytes(task_info[8..16].try_into().unwrap()) > 0);
    assert!(i32::from_le_bytes(task_info[84..88].try_into().unwrap()) >= 1);

    let f_path = bsd(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDINFO as u64,
        5202,
        PROC_PIDPATHINFO as u64,
        0,
        sc + 0x1000,
        4096,
    );
    let path_len = call_ok(&router, &proc, f_path, &mut st) as usize;
    assert_eq!(path_len, exec_p.len());
    assert_eq!(vm_read(&proc, sc + 0x1000, path_len).as_slice(), exec_p.as_bytes());

    let f_ru = bsd(SYS_PROC_INFO, PROC_INFO_CALL_PIDRUSAGE as u64, 5202, 4, 0, sc + 0x2000, 296);
    assert_eq!(call_ok(&router, &proc, f_ru, &mut st), 0);
    let rusage_v4 = vm_read(&proc, sc + 0x2000, 296);
    assert!(u64::from_le_bytes(rusage_v4[56..64].try_into().unwrap()) > 0);
    assert!(u64::from_le_bytes(rusage_v4[72..80].try_into().unwrap()) > 0);

    let track_flags = (PROC_DIRTY_TRACK | PROC_DIRTY_ALLOW_IDLE_EXIT) as u64;
    let f_dt = bsd(
        SYS_PROC_INFO,
        PROC_INFO_CALL_DIRTYCONTROL as u64,
        5202,
        PROC_DIRTYCONTROL_TRACK as u64,
        track_flags,
        0,
        0,
    );
    assert_eq!(call_ok(&router, &proc, f_dt, &mut st), 0);
    let f_ds = bsd(
        SYS_PROC_INFO,
        PROC_INFO_CALL_DIRTYCONTROL as u64,
        5202,
        PROC_DIRTYCONTROL_SET as u64,
        1,
        0,
        0,
    );
    assert_eq!(call_ok(&router, &proc, f_ds, &mut st), 0);
    let f_dg = bsd(
        SYS_PROC_INFO,
        PROC_INFO_CALL_DIRTYCONTROL as u64,
        5202,
        PROC_DIRTYCONTROL_GET as u64,
        0,
        0,
        0,
    );
    let dirty_bits = call_ok(&router, &proc, f_dg, &mut st) as u32;
    assert_eq!(dirty_bits, PROC_DIRTY_TRACKED | PROC_DIRTY_ALLOWS_IDLE_EXIT | PROC_DIRTY_IS_DIRTY);
    let f_dc = bsd(
        SYS_PROC_INFO,
        PROC_INFO_CALL_DIRTYCONTROL as u64,
        5202,
        PROC_DIRTYCONTROL_CLEAR as u64,
        PROC_DIRTY_IS_DIRTY as u64,
        0,
        0,
    );
    assert_eq!(call_ok(&router, &proc, f_dc, &mut st), 0);

    // 2. `#453 memorystatus_get_level` & `#169 csops`
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MEMORYSTATUS_GET_LEVEL, sc, 0, 0, 0, 0, 0), &mut st), 0);
    let mem_level = u32::from_le_bytes(vm_read(&proc, sc, 4).try_into().unwrap());
    assert!((1..=100).contains(&mem_level), "expected 1..=100 memory level, got {mem_level}");

    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_CSOPS, 5202, CS_OPS_STATUS as u64, sc + 0x10, 4, 0, 0), &mut st),
        0
    );
    assert_ne!(u32::from_le_bytes(vm_read(&proc, sc + 0x10, 4).try_into().unwrap()) & CS_VALID, 0);
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_CSOPS, 5202, CS_OPS_IDENTITY as u64, sc + 0x40, 128, 0, 0), &mut st),
        0
    );
    assert!(vm_read(&proc, sc + 0x40, 64)
        .windows(b"com.apple.ActivityMonitor".len())
        .any(|w| w == b"com.apple.ActivityMonitor"));

    // 3. `#381 __mac_syscall("Sandbox", 2)` & `22`
    let (pol_va, op_va, item_va, prof_va, arg_va) =
        (sc + 0x300, sc + 0x340, sc + 0x380, sc + 0x400, sc + 0x480);
    write_cstr(&proc, pol_va, "Sandbox");
    write_cstr(&proc, op_va, "file-write-data");
    write_cstr(&proc, item_va, "/System/Library/blocked.plist");
    let mut chk = [0u8; 24];
    chk[0..4].copy_from_slice(&5202i32.to_le_bytes());
    chk[4..8].copy_from_slice(&SANDBOX_FILTER_PATH.to_le_bytes());
    chk[8..16].copy_from_slice(&op_va.to_le_bytes());
    chk[16..24].copy_from_slice(&item_va.to_le_bytes());
    vm_write(&proc, arg_va, &chk);

    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, SANDBOX_SYSCALL_CHECK as u64, arg_va, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, 22, arg_va, 0, 0, 0), &mut st), 0);

    write_cstr(&proc, prof_va, "no-write");
    let mut apply_arg = [0u8; 24];
    apply_arg[0..8].copy_from_slice(&prof_va.to_le_bytes());
    vm_write(&proc, sc + 0x500, &apply_arg);
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, SANDBOX_SYSCALL_APPLY as u64, sc + 0x500, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, SANDBOX_SYSCALL_CHECK as u64, arg_va, 0, 0, 0), &mut st),
        1
    );
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, 22, arg_va, 0, 0, 0), &mut st), 0);
}
