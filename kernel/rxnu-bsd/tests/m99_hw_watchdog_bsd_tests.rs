//! Stage M99 (`v18.4.0`) — Host Integration Tests for BSD `/dev/watchdog0` Hardware Watchdog
//! (`WDIOC_GETINFO`, `WDIOC_SETTIMEOUT`, `WDIOC_GETTIMEOUT`, `WDIOC_KEEPALIVE`,
//! `WDIOC_SETOPTIONS` `WDIOS_ENABLECARD` / `WDIOS_MAGICCLOSE`) and `sysctl` `[1, 180]` telemetry.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_IOCTL, SYS_OPEN, SYS_SETEUID, SYS_SYSCTL,
};
use rxnu_bsd::vfs::{RamFs, O_RDWR};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const DEV_WATCHDOG0_PATH: &[u8] = b"/dev/watchdog0\0";

const WDIOC_GETINFO: u64 = 0x4020_5701;
const WDIOC_SETTIMEOUT: u64 = 0xC004_5702;
const WDIOC_GETTIMEOUT: u64 = 0x4004_5703;
const WDIOC_KEEPALIVE: u64 = 0x8004_5704;
const WDIOC_SETOPTIONS: u64 = 0x8004_5705;

const WDIOS_ENABLECARD: u32 = 2;
const WDIOS_MAGICCLOSE: u32 = 4;

const WATCHDOG_INFO_WIRE_LEN: usize = 32;
const WATCHDOG_VTD_DOMAIN: u32 = 20;
const WATCHDOG_DEFAULT_TIMEOUT_SECS: u32 = 30;
const WATCHDOG_UPDATED_TIMEOUT_SECS: u32 = 60;
const NON_ROOT_EUID: u64 = 501;

const CTL_KERN: i32 = 1;
const KERN_HW_WATCHDOG_SUMMARY_OID: i32 = 180;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WatchdogInfoDecoded {
    hw_online: u32,
    vtd_domain: u32,
    armed: u32,
    timeout_secs: u32,
    keepalive_pings: u64,
    last_vtd_fsts: u32,
    magic_disarms: u32,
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

fn query_watchdog_info(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    fd: u64,
    info_va: u64,
    stats: &mut SyscallStats,
) -> WatchdogInfoDecoded {
    assert!(matches!(
        router.dispatch(
            proc,
            &bsd_frame(SYS_IOCTL, fd, WDIOC_GETINFO, info_va, 0, 0, 0),
            stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(info_va, WATCHDOG_INFO_WIRE_LEN)
        .unwrap();
    WatchdogInfoDecoded {
        hw_online: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
        vtd_domain: u32::from_le_bytes(raw[4..8].try_into().unwrap()),
        armed: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
        timeout_secs: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
        keepalive_pings: u64::from_le_bytes(raw[16..24].try_into().unwrap()),
        last_vtd_fsts: u32::from_le_bytes(raw[24..28].try_into().unwrap()),
        magic_disarms: u32::from_le_bytes(raw[28..32].try_into().unwrap()),
    }
}

#[test]
fn test_m99_dev_watchdog0_info_timeout_enable_keepalive_magic_disarm_and_sysctl() {
    assert_eq!(O_RDWR, 2);
    assert_eq!(SYS_IOCTL, 54);
    assert_eq!(WDIOC_GETINFO, 0x4020_5701);
    assert_eq!(WDIOC_SETTIMEOUT, 0xC004_5702);
    assert_eq!(WDIOC_GETTIMEOUT, 0x4004_5703);
    assert_eq!(WDIOC_KEEPALIVE, 0x8004_5704);
    assert_eq!(WDIOC_SETOPTIONS, 0x8004_5705);
    assert_eq!(Errno::Eperm.code(), 1);
    assert_eq!(Errno::Einval.code(), 22);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(9901, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4700_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    let (path_va, info_va, set_timeout_va, get_timeout_va, opt_va, keepalive_va) =
        (va, va + 0x40, va + 0x80, va + 0x90, va + 0xA0, va + 0xB0);

    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(path_va, DEV_WATCHDOG0_PATH).unwrap();
        vm.write_user_bytes(keepalive_va, &0u32.to_le_bytes()).unwrap();
    }

    // 1. Open `"/dev/watchdog0"` (`O_RDWR = 2`) and query `WDIOC_GETINFO` (32 bytes),
    //    asserting `vtd_domain == 20` and `timeout_secs == 30`.
    let wd_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, path_va, O_RDWR as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 3 => fd as u64,
        other => panic!("open(/dev/watchdog0, O_RDWR) failed: {:?}", other),
    };

    let info0 = query_watchdog_info(&router, &proc, wd_fd, info_va, &mut stats);
    let _ = info0.last_vtd_fsts;
    assert!(info0.hw_online <= 1);
    assert_eq!(info0.vtd_domain, WATCHDOG_VTD_DOMAIN);
    assert_eq!(info0.armed, 0);
    assert_eq!(info0.timeout_secs, WATCHDOG_DEFAULT_TIMEOUT_SECS);
    assert_eq!(info0.keepalive_pings, 0);
    assert_eq!(info0.magic_disarms, 0);

    // 2. Verify `WDIOC_SETTIMEOUT` with `0` returns `EINVAL (22)`, non-root (`euid = 501`)
    //    returns `EPERM (1)`, root `60` returns `0`, and `WDIOC_GETTIMEOUT` reads back `60`.
    proc.task.vm.lock().write_user_bytes(set_timeout_va, &0u32.to_le_bytes()).unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, wd_fd, WDIOC_SETTIMEOUT, set_timeout_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Einval.code()
    ));

    proc.task
        .vm
        .lock()
        .write_user_bytes(set_timeout_va, &WATCHDOG_UPDATED_TIMEOUT_SECS.to_le_bytes())
        .unwrap();
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_SETEUID, NON_ROOT_EUID, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, wd_fd, WDIOC_SETTIMEOUT, set_timeout_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_SETEUID, 0, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, wd_fd, WDIOC_SETTIMEOUT, set_timeout_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    proc.task.vm.lock().write_user_bytes(get_timeout_va, &0u32.to_le_bytes()).unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, wd_fd, WDIOC_GETTIMEOUT, get_timeout_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let got_timeout = u32::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(get_timeout_va, 4).unwrap().try_into().unwrap(),
    );
    assert_eq!(got_timeout, WATCHDOG_UPDATED_TIMEOUT_SECS);

    // 3. `WDIOC_SETOPTIONS` (`WDIOS_ENABLECARD = 2`), 2 `WDIOC_KEEPALIVE` heartbeats,
    //    disarm via `WDIOC_SETOPTIONS` (`WDIOS_MAGICCLOSE = 4`), and check `sysctl [1, 180]`.
    proc.task.vm.lock().write_user_bytes(opt_va, &WDIOS_ENABLECARD.to_le_bytes()).unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, wd_fd, WDIOC_SETOPTIONS, opt_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    for _ in 0..2 {
        assert!(matches!(
            router.dispatch(
                &proc,
                &bsd_frame(SYS_IOCTL, wd_fd, WDIOC_KEEPALIVE, keepalive_va, 0, 0, 0),
                &mut stats,
            ),
            SyscallAction::ReturnToUser(0)
        ));
    }

    proc.task.vm.lock().write_user_bytes(opt_va, &WDIOS_MAGICCLOSE.to_le_bytes()).unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, wd_fd, WDIOC_SETOPTIONS, opt_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    let info_final = query_watchdog_info(&router, &proc, wd_fd, info_va, &mut stats);
    assert_eq!(info_final.vtd_domain, WATCHDOG_VTD_DOMAIN);
    assert_eq!(info_final.armed, 0);
    assert_eq!(info_final.timeout_secs, WATCHDOG_UPDATED_TIMEOUT_SECS);
    assert_eq!(info_final.keepalive_pings, 2);
    assert_eq!(info_final.magic_disarms, 1);

    let (mib_va, len_va, sum_va) = (va + 0x400, va + 0x410, va + 0x440);
    {
        let mut vm = proc.task.vm.lock();
        let mib = [CTL_KERN.to_le_bytes(), KERN_HW_WATCHDOG_SUMMARY_OID.to_le_bytes()].concat();
        vm.write_user_bytes(mib_va, &mib).unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let slen = u64::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap(),
    ) as usize;
    let sraw = proc.task.vm.lock().read_user_bytes(sum_va, slen).unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in [
        "vtd_domain=20",
        "armed=0",
        "timeout_s=60",
        "pings=2",
        "magic_disarms=1",
    ] {
        assert!(summary.contains(needle), "missing {} in {}", needle, summary);
    }

    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_CLOSE, wd_fd, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
}
