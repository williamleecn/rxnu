//! Stage M82 (`v15.2.0`) — Host Integration Tests for Darwin Sequoia `#547 debug_syscall_reject`
//! & `#548 sys_debug_syscall_reject_config` Syscall Rejection Mask Sandbox, Exempt Syscall
//! Fast-Path (`SYS_SYSCTL = 202`, `SYS_WRITE = 4`), `ALLOW_BIT` (`0x8000`) Dynamic Unmasking,
//! `mach_msg2` Option Validation (`MACH64_SEND_KOBJECT_CALL | MACH64_MSG_VECTOR -> EPERM`),
//! and `sysctl kern.syscall_reject_summary` (`[1, 163]`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_DEBUG_SYSCALL_REJECT,
    SYS_DEBUG_SYSCALL_REJECT_CONFIG, SYS_GETPPID, SYS_OPEN, SYS_SYSCTL, SYS_WRITE,
};
use rxnu_bsd::vfs::{RamFs, O_WRONLY};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYSCALL_REJECT_CFG_NONFATAL_EPERM: u64 = 0x1;
const SYSCALL_REJECT_ALLOW_BIT: u64 = 0x8000;
const MACH64_SEND_KOBJECT_CALL: u64 = 0x0002_0000;
const MACH64_MSG_VECTOR: u64 = 0x0004_0000;
const KERN_SYSCALL_REJECT_SUMMARY_OID: i32 = 163;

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

fn read_reject_summary(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    mib_va: u64,
    len_va: u64,
    sum_va: u64,
    stats: &mut SyscallStats,
) -> String {
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(
            mib_va,
            &[
                1i32.to_le_bytes(),
                KERN_SYSCALL_REJECT_SUMMARY_OID.to_le_bytes(),
            ]
            .concat(),
        )
        .unwrap();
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
    let slen = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(len_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as usize;
    let sraw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(sum_va, slen.saturating_sub(1))
        .unwrap();
    String::from_utf8(sraw).unwrap()
}

#[test]
fn test_m82_syscall_reject_config_eperm_exempt_allow_bit_mach_msg2_and_sysctl() {
    assert_eq!(SYS_DEBUG_SYSCALL_REJECT, 547);
    assert_eq!(SYS_DEBUG_SYSCALL_REJECT_CONFIG, 548);
    assert_eq!(SYS_GETPPID, 39);
    assert_eq!(SYS_SYSCTL, 202);
    assert_eq!(SYS_WRITE, 4);
    assert_eq!(Errno::Eperm.code(), 1);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(8201, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3850_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    let null_path_va = va;
    let wbuf_va = va + 0x40;
    let mib_va = va + 0x100;
    let len_va = va + 0x110;
    let sum_va = va + 0x140;

    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(null_path_va, b"/dev/null\0").unwrap();
        vm.write_user_bytes(wbuf_va, b"M82_EXEMPT").unwrap();
    }

    let null_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, null_path_va, O_WRONLY as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
        other => panic!("open(/dev/null) failed: {:?}", other),
    };

    // Baseline: `SYS_GETPPID (39)` returns `1` (`ppid == 1`) before rejection is configured.
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_GETPPID, 0, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(1)
    ));

    // 1. Configure `#548` (`SYS_DEBUG_SYSCALL_REJECT_CONFIG`) on `proc` with
    //    `packed1 = 39` (`SYS_GETPPID = 39`) and `flags = 0x1` (`SYSCALL_REJECT_CFG_NONFATAL_EPERM`).
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_DEBUG_SYSCALL_REJECT_CONFIG,
                SYS_GETPPID as u64,
                0,
                SYSCALL_REJECT_CFG_NONFATAL_EPERM,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    // 2. Dispatch `SYS_GETPPID (39)` and assert `SyscallAction::ReturnBsdError(Errno::Eperm.code())` (`EPERM = 1`).
    let eperm_code = Errno::Eperm.code();
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_GETPPID, 0, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnBsdError(c) if c == eperm_code
    ));

    // 3. Verify exempt syscalls (`SYS_SYSCTL = 202`, `SYS_WRITE = 4`) continue succeeding.
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_WRITE, null_fd, wbuf_va, 10, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(10)
    ));
    let mid_summary = read_reject_summary(&router, &proc, mib_va, len_va, sum_va, &mut stats);
    assert!(
        mid_summary.contains("rejected_sc=1"),
        "expected rejected_sc=1 in {}",
        mid_summary
    );

    // 4. Call `#547` (`SYS_DEBUG_SYSCALL_REJECT`) with `0x8000 | 39` (`ALLOW_BIT | SYS_GETPPID`)
    //    and verify `SYS_GETPPID (39)` now returns `SyscallAction::ReturnToUser(1)`.
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_DEBUG_SYSCALL_REJECT,
                SYSCALL_REJECT_ALLOW_BIT | (SYS_GETPPID as u64),
                0,
                0,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_GETPPID, 0, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(1)
    ));

    // 5. Exercise `vfs.syscall_reject.validate_mach_msg2_options(0x0002_0000 | 0x0004_0000)`
    //    (`MACH64_SEND_KOBJECT_CALL | MACH64_MSG_VECTOR`) asserting `Err(Errno::Eperm)`.
    assert!(matches!(
        vfs.syscall_reject
            .validate_mach_msg2_options(MACH64_SEND_KOBJECT_CALL | MACH64_MSG_VECTOR),
        Err(Errno::Eperm)
    ));

    // 6. Query `sysctl [1, 163]` (`kern.syscall_reject_summary`) and assert
    //    `rejected_sc=1`, `msg2_blocks=1`, and `last_exc=0x`.
    let summary = read_reject_summary(&router, &proc, mib_va, len_va, sum_va, &mut stats);
    for needle in ["rejected_sc=1", "msg2_blocks=1", "last_exc=0x"] {
        assert!(
            summary.contains(needle),
            "missing {} in {}",
            needle,
            summary
        );
    }

    // Even if a caller attempts to reject exempt syscalls (`SYS_WRITE = 4`, `SYS_SYSCTL = 202`),
    // both exempt syscalls continue succeeding without error.
    let exempt_packed = (SYS_WRITE as u64) | ((SYS_SYSCTL as u64) << 16);
    let _ = router.dispatch(
        &proc,
        &bsd_frame(
            SYS_DEBUG_SYSCALL_REJECT_CONFIG,
            exempt_packed,
            0,
            SYSCALL_REJECT_CFG_NONFATAL_EPERM,
            0,
            0,
            0,
        ),
        &mut stats,
    );
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_WRITE, null_fd, wbuf_va, 10, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(10)
    ));
    let final_summary = read_reject_summary(&router, &proc, mib_va, len_va, sum_va, &mut stats);
    assert!(
        final_summary.contains("rejected_sc=1"),
        "exempt syscalls must not increment rejected_sc: {}",
        final_summary
    );

    let _ = router.dispatch(
        &proc,
        &bsd_frame(SYS_CLOSE, null_fd, 0, 0, 0, 0, 0),
        &mut stats,
    );
}
