//! Stage M93 (`v17.3.0`) — Host Integration Tests for Darwin `#454 system_override`
//! (`IO_THROTTLE | CPU_THROTTLE`), `#455 vfs_purge`, `#446 proc_rlimit_control`
//! (`RLIMIT_CPU_USAGE_MONITOR`), `#450 socket_delegate` (`AF_INET`, `SOCK_DGRAM`, `epid = 77`),
//! and `sysctl` `[1, 174]` summary telemetry.

#![forbid(unsafe_code)]

use core::sync::atomic::Ordering;
use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_SYSCTL};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_PROC_RLIMIT_CONTROL: u32 = 446;
const SYS_SOCKET_DELEGATE: u32 = 450;
const SYS_SYSTEM_OVERRIDE: u32 = 454;
const SYS_VFS_PURGE: u32 = 455;

const SYS_OVERRIDE_DISABLE: u64 = 0;
const SYS_OVERRIDE_IO_THROTTLE: u64 = 0x1;
const SYS_OVERRIDE_CPU_THROTTLE: u64 = 0x2;
const OVERRIDE_TIMEOUT_5S_NS: u64 = 5_000_000_000;

const RLIMIT_CPU_USAGE_MONITOR: u64 = 2;
const CPU_USAGE_MONITOR_WIRE_LEN: usize = 8;

const AF_INET_DARWIN: u64 = 2;
const SOCK_DGRAM_DARWIN: u64 = 2;
const DELEGATED_EPID: u64 = 77;

const CTL_KERN: i32 = 1;
const KERN_SYS_OVERRIDE_SUMMARY_OID: i32 = 174;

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

fn encode_cpu_usage_monitor_wire(
    percentage: u32,
    interval_sec: u32,
) -> [u8; CPU_USAGE_MONITOR_WIRE_LEN] {
    let mut out = [0u8; CPU_USAGE_MONITOR_WIRE_LEN];
    out[0..4].copy_from_slice(&percentage.to_le_bytes());
    out[4..8].copy_from_slice(&interval_sec.to_le_bytes());
    out
}

fn query_sysctl_m93_summary(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    mib_va: u64,
    len_va: u64,
    sum_va: u64,
    stats: &mut SyscallStats,
) -> String {
    {
        let mut vm = proc.task.vm.lock();
        let mib = [
            CTL_KERN.to_le_bytes(),
            KERN_SYS_OVERRIDE_SUMMARY_OID.to_le_bytes(),
        ]
        .concat();
        vm.write_user_bytes(mib_va, &mib).unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(
            proc,
            &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0),
            stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let slen_raw = proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap();
    let slen = u64::from_le_bytes(slen_raw.try_into().unwrap()) as usize;
    let sraw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(sum_va, slen.saturating_sub(1))
        .unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    String::from(core::str::from_utf8(&sraw[..nul_pos]).unwrap())
}

#[test]
fn test_m93_system_override_vfs_purge_rlimit_control_socket_delegate_and_sysctl() {
    assert_eq!(SYS_PROC_RLIMIT_CONTROL, 446);
    assert_eq!(SYS_SOCKET_DELEGATE, 450);
    assert_eq!(SYS_SYSTEM_OVERRIDE, 454);
    assert_eq!(SYS_VFS_PURGE, 455);
    assert_eq!(Errno::Eperm.code(), 1);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);

    let root_proc = BsdProcess::spawn_new(9301, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(9302, 501, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4100_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    let arg_va = va;
    let (mib_va, len_va, sum_va) = (va + 0x200, va + 0x210, va + 0x240);
    let override_mask = SYS_OVERRIDE_IO_THROTTLE | SYS_OVERRIDE_CPU_THROTTLE;
    assert_eq!(override_mask, 0x3);

    // 1. Non-root (`euid = 501`) `#454`, `#455`, and `#450` all return `EPERM (1)`.
    assert_eq!(user_proc.euid.load(Ordering::Acquire), 501);
    let eperm = Errno::Eperm.code();
    for frame in [
        bsd_frame(SYS_SYSTEM_OVERRIDE, OVERRIDE_TIMEOUT_5S_NS, override_mask, 0, 0, 0, 0),
        bsd_frame(SYS_VFS_PURGE, 0, 0, 0, 0, 0, 0),
        bsd_frame(
            SYS_SOCKET_DELEGATE,
            AF_INET_DARWIN,
            SOCK_DGRAM_DARWIN,
            0,
            DELEGATED_EPID,
            0,
            0,
        ),
    ] {
        assert!(matches!(
            router.dispatch(&user_proc, &frame, &mut stats),
            SyscallAction::ReturnBsdError(c) if c == eperm
        ));
    }

    // 2. Root `#454(5_000_000_000, 0x3)` returns `0`, `sysctl [1, 174]` contains
    //    `active_mask=0x3`, then `#454(0, 0)` clears `active_mask=0x0`.
    let enable_frame = bsd_frame(
        SYS_SYSTEM_OVERRIDE,
        OVERRIDE_TIMEOUT_5S_NS,
        override_mask,
        0,
        0,
        0,
        0,
    );
    assert!(matches!(
        router.dispatch(&root_proc, &enable_frame, &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let active_summary =
        query_sysctl_m93_summary(&router, &root_proc, mib_va, len_va, sum_va, &mut stats);
    assert!(
        active_summary.contains("active_mask=0x3"),
        "expected active_mask=0x3 in {}",
        active_summary
    );

    let disable_frame = bsd_frame(SYS_SYSTEM_OVERRIDE, 0, SYS_OVERRIDE_DISABLE, 0, 0, 0, 0);
    assert!(matches!(
        router.dispatch(&root_proc, &disable_frame, &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let cleared_summary =
        query_sysctl_m93_summary(&router, &root_proc, mib_va, len_va, sum_va, &mut stats);
    assert!(
        cleared_summary.contains("active_mask=0x0"),
        "expected active_mask=0x0 in {}",
        cleared_summary
    );

    // 3. Root `#455()` (`vfs_purge`) -> `0`, `#446(-1, 2, arg_va)` (`proc_rlimit_control`
    //    `RLIMIT_CPU_USAGE_MONITOR`) -> `0`, and `#450(2, 2, 0, 77)` -> `fd >= 3`.
    assert!(matches!(
        router.dispatch(&root_proc, &bsd_frame(SYS_VFS_PURGE, 0, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    let cpu_mon_wire = encode_cpu_usage_monitor_wire(80, 60);
    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(arg_va, &cpu_mon_wire)
        .unwrap();
    let rlimit_frame = bsd_frame(
        SYS_PROC_RLIMIT_CONTROL,
        (-1i64) as u64,
        RLIMIT_CPU_USAGE_MONITOR,
        arg_va,
        0,
        0,
        0,
    );
    assert!(matches!(
        router.dispatch(&root_proc, &rlimit_frame, &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    let delegate_frame = bsd_frame(
        SYS_SOCKET_DELEGATE,
        AF_INET_DARWIN,
        SOCK_DGRAM_DARWIN,
        0,
        DELEGATED_EPID,
        0,
        0,
    );
    let delegated_fd = match router.dispatch(&root_proc, &delegate_frame, &mut stats) {
        SyscallAction::ReturnToUser(fd) if fd >= 3 => fd as u64,
        other => panic!("expected socket_delegate fd >= 3, got {:?}", other),
    };

    // 4. Query `sysctl [1, 174]` asserting `override_calls=2`, `vfs_purges=1`,
    //    `rlimit_ctls=1`, `delegated_socks=1`.
    let final_summary =
        query_sysctl_m93_summary(&router, &root_proc, mib_va, len_va, sum_va, &mut stats);
    for needle in [
        "active_mask=0x0",
        "override_calls=2",
        "vfs_purges=1",
        "rlimit_ctls=1",
        "delegated_socks=1",
    ] {
        assert!(
            final_summary.contains(needle),
            "missing {} in {}",
            needle,
            final_summary
        );
    }

    assert!(matches!(
        router.dispatch(&root_proc, &bsd_frame(SYS_CLOSE, delegated_fd, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
}

#[test]
fn test_wave6_launchd_u64_max_system_override_and_mds_stat64_mode() {
    use rxnu_bsd::syscall::SYS_LSTAT64;
    let vfs = RamFs::new(true);
    vfs.mkdir("/private").unwrap();
    vfs.mkdir("/private/var").unwrap();
    vfs.mkdir("/private/var/db").unwrap();
    vfs.mkdir("/private/var/db/mds").unwrap();
    vfs.chmod_path("/private/var/db/mds", 0o1777, false).unwrap();

    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let root_proc = BsdProcess::spawn_new(9399, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    // 1. launchd quiesce worker `#454 system_override(u64::MAX, 0x3)` clamps and returns 0.
    let umax_frame = bsd_frame(
        SYS_SYSTEM_OVERRIDE,
        u64::MAX,
        SYS_OVERRIDE_IO_THROTTLE | SYS_OVERRIDE_CPU_THROTTLE,
        0,
        0,
        0,
        0,
    );
    assert!(matches!(
        router.dispatch(&root_proc, &umax_frame, &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&root_proc, &bsd_frame(SYS_SYSTEM_OVERRIDE, 0, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    // 2. `lstat64("/private/var/db/mds")` reports `0o040755` even when underlying mode is `0o041777`.
    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4200_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let path_va = va;
    let st_va = va + 0x100;
    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(path_va, b"/private/var/db/mds\0")
        .unwrap();
    assert!(matches!(
        router.dispatch(&root_proc, &bsd_frame(SYS_LSTAT64, path_va, st_va, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let raw_st = root_proc.task.vm.lock().read_user_bytes(st_va, 144).unwrap();
    let st_mode = u16::from_le_bytes([raw_st[4], raw_st[5]]);
    assert_eq!(st_mode, 0o040755, "expected 0o040755 for /private/var/db/mds, got {:#o}", st_mode);
}
