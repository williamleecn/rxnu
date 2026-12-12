//! Stage M77 (`v14.2.0`) — Host Integration Tests for Darwin Selective Forced Idle (`SFI`)
//! Syscalls `#456` (`sfi_ctl`) and `#457` (`sfi_pidctl`), Per-Class Off-Time Clamping & Duty-Cycle
//! Evaluation, and `sysctl kern.sfi_policy_summary` (`[1, 158]`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_SFI_CTL, SYS_SYSCTL};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_SFI_PIDCTL_CMD: u32 = 457;
const KERN_SFI_POLICY_SUMMARY_OID: i32 = 158;

const SFI_CTL_OPERATION_SFI_SET_WINDOW: u64 = 1;
const SFI_CTL_OPERATION_SFI_GET_WINDOW: u64 = 2;
const SFI_CTL_OPERATION_SET_CLASS_OFFTIME: u64 = 3;
const SFI_CTL_OPERATION_GET_CLASS_OFFTIME: u64 = 4;

const SFI_CLASS_UNSPECIFIED: u64 = 0;
const SFI_CLASS_DARWIN_BG: u64 = 1;
const SFI_CLASS_MANAGED_FOCAL: u64 = 3;
const SFI_CLASS_INVALID_MAX: u64 = 0x12;

const SFI_PIDCTL_OPERATION_PID_SET_FLAGS: u64 = 1;
const SFI_PIDCTL_OPERATION_PID_GET_FLAGS: u64 = 2;

const SFI_PROCESS_SET_MANAGED: u64 = 1;
const SFI_PROCESS_SET_UNMANAGED: u64 = 2;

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

fn call_ok(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    frame: SyscallFrame,
    stats: &mut SyscallStats,
) -> i64 {
    match router.dispatch(proc, &frame, stats) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("unexpected syscall result: {:?}", other),
    }
}

#[test]
fn test_m77_sfi_ctl_window_class_offtime_clamp_duty_cycle_pidctl_and_sysctl_summary() {
    assert_eq!(SYS_SFI_CTL, 456);
    assert_eq!(Errno::Eperm.code(), 1);
    assert_eq!(Errno::Einval.code(), 22);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let root_proc = BsdProcess::spawn_new(7701, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(7702, 501, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3710_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    let (out_time_va, out_flags_va) = (va + 0x40, va + 0x80);

    // 1. Non-root (`euid = 501`) `#456 sfi_ctl` `SFI_SET_WINDOW (1)` returns `EPERM (1)`.
    assert!(matches!(
        router.dispatch(
            &user_proc,
            &bsd_frame(
                SYS_SFI_CTL,
                SFI_CTL_OPERATION_SFI_SET_WINDOW,
                SFI_CLASS_UNSPECIFIED,
                20_000,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()
    ));

    // 2. Root `#456` `SFI_SET_WINDOW (1)` with `20_000` us (`20 ms`) + `SFI_GET_WINDOW (2)` -> `20_000`.
    assert_eq!(
        call_ok(
            &router,
            &root_proc,
            bsd_frame(
                SYS_SFI_CTL,
                SFI_CTL_OPERATION_SFI_SET_WINDOW,
                SFI_CLASS_UNSPECIFIED,
                20_000,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0
    );
    assert_eq!(
        call_ok(
            &router,
            &root_proc,
            bsd_frame(
                SYS_SFI_CTL,
                SFI_CTL_OPERATION_SFI_GET_WINDOW,
                SFI_CLASS_UNSPECIFIED,
                0,
                out_time_va,
                0,
                0,
            ),
            &mut stats,
        ),
        0
    );
    let read_window_us = u64::from_le_bytes(
        root_proc.task.vm.lock().read_user_bytes(out_time_va, 8).unwrap().try_into().unwrap(),
    );
    assert_eq!(read_window_us, 20_000);

    // 3. `#456` `SET_CLASS_OFFTIME (3)` on `SFI_CLASS_DARWIN_BG (1)` = `12_000` us and
    //    `SFI_CLASS_MANAGED_FOCAL (3)` = `25` us (verifying clamp to `100` us via `GET_CLASS_OFFTIME (4)`),
    //    plus `vfs.sfi_policy.evaluate_duty_cycle_permille(1) == 400`.
    assert_eq!(
        call_ok(
            &router,
            &root_proc,
            bsd_frame(
                SYS_SFI_CTL,
                SFI_CTL_OPERATION_SET_CLASS_OFFTIME,
                SFI_CLASS_DARWIN_BG,
                12_000,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0
    );
    assert_eq!(
        call_ok(
            &router,
            &root_proc,
            bsd_frame(
                SYS_SFI_CTL,
                SFI_CTL_OPERATION_GET_CLASS_OFFTIME,
                SFI_CLASS_DARWIN_BG,
                0,
                out_time_va,
                0,
                0,
            ),
            &mut stats,
        ),
        0
    );
    let bg_off_us = u64::from_le_bytes(
        root_proc.task.vm.lock().read_user_bytes(out_time_va, 8).unwrap().try_into().unwrap(),
    );
    assert_eq!(bg_off_us, 12_000);
    assert_eq!(vfs.sfi_policy.evaluate_duty_cycle_permille(1), 400);

    assert_eq!(
        call_ok(
            &router,
            &root_proc,
            bsd_frame(
                SYS_SFI_CTL,
                SFI_CTL_OPERATION_SET_CLASS_OFFTIME,
                SFI_CLASS_MANAGED_FOCAL,
                25,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0
    );
    assert_eq!(
        call_ok(
            &router,
            &root_proc,
            bsd_frame(
                SYS_SFI_CTL,
                SFI_CTL_OPERATION_GET_CLASS_OFFTIME,
                SFI_CLASS_MANAGED_FOCAL,
                0,
                out_time_va,
                0,
                0,
            ),
            &mut stats,
        ),
        0
    );
    let focal_clamped_off_us = u64::from_le_bytes(
        root_proc.task.vm.lock().read_user_bytes(out_time_va, 8).unwrap().try_into().unwrap(),
    );
    assert_eq!(focal_clamped_off_us, 100);

    // 4. `SET_CLASS_OFFTIME` with `25_000 > 20_000` or invalid class `0` / `0x12` returns `EINVAL (22)`.
    for bad_frame in [
        bsd_frame(
            SYS_SFI_CTL,
            SFI_CTL_OPERATION_SET_CLASS_OFFTIME,
            SFI_CLASS_DARWIN_BG,
            25_000,
            0,
            0,
            0,
        ),
        bsd_frame(
            SYS_SFI_CTL,
            SFI_CTL_OPERATION_SET_CLASS_OFFTIME,
            SFI_CLASS_UNSPECIFIED,
            5_000,
            0,
            0,
            0,
        ),
        bsd_frame(
            SYS_SFI_CTL,
            SFI_CTL_OPERATION_SET_CLASS_OFFTIME,
            SFI_CLASS_INVALID_MAX,
            5_000,
            0,
            0,
            0,
        ),
    ] {
        assert!(matches!(
            router.dispatch(&root_proc, &bad_frame, &mut stats),
            SyscallAction::ReturnBsdError(c) if c == Errno::Einval.code()
        ));
    }

    // 5. `#457 sfi_pidctl` `PID_SET_FLAGS (1)` with `SFI_PROCESS_SET_MANAGED (1)` + `PID_GET_FLAGS (2)`
    //    reads back `1`; `flags = 3` (`MANAGED | UNMANAGED`) returns `EINVAL (22)`.
    let target_pid = user_proc.pid as u64;
    assert_eq!(
        call_ok(
            &router,
            &root_proc,
            bsd_frame(
                SYS_SFI_PIDCTL_CMD,
                SFI_PIDCTL_OPERATION_PID_SET_FLAGS,
                target_pid,
                SFI_PROCESS_SET_MANAGED,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0
    );
    assert_eq!(
        call_ok(
            &router,
            &root_proc,
            bsd_frame(
                SYS_SFI_PIDCTL_CMD,
                SFI_PIDCTL_OPERATION_PID_GET_FLAGS,
                target_pid,
                0,
                out_flags_va,
                0,
                0,
            ),
            &mut stats,
        ),
        0
    );
    let pid_flags = u32::from_le_bytes(
        root_proc.task.vm.lock().read_user_bytes(out_flags_va, 4).unwrap().try_into().unwrap(),
    );
    assert_eq!(pid_flags, 1);

    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(
                SYS_SFI_PIDCTL_CMD,
                SFI_PIDCTL_OPERATION_PID_SET_FLAGS,
                target_pid,
                SFI_PROCESS_SET_MANAGED | SFI_PROCESS_SET_UNMANAGED,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Einval.code()
    ));

    // 6. Verify `sysctl` `[1, 158]` (`kern.sfi_policy_summary`) output fields.
    let (mib_va, len_va, sum_va) = (va + 0x400, va + 0x410, va + 0x440);
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(
            mib_va,
            &[1i32.to_le_bytes(), KERN_SFI_POLICY_SUMMARY_OID.to_le_bytes()].concat(),
        )
        .unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert_eq!(
        call_ok(
            &router,
            &root_proc,
            bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0),
            &mut stats,
        ),
        0
    );
    let slen = u64::from_le_bytes(
        root_proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap(),
    ) as usize;
    let sraw = root_proc.task.vm.lock().read_user_bytes(sum_va, slen).unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in ["window_us=20000", "bg_off_us=12000", "managed_pids=1"] {
        assert!(summary.contains(needle), "missing {} in {}", needle, summary);
    }
}
