//! Stage M80 (`v15.0.0` GA) — Host Integration Tests for Darwin `#439 kas_info` KASLR Slide Oracle,
//! Structured `os_reason` Crash/Fault/Termination Ring (`#520 terminate_with_payload`,
//! `#521 abort_with_payload`, `#529 os_fault_with_payload`), and `sysctl kern.os_reason_summary` (`[1, 161]`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::os_reason::OsReasonKind;
use rxnu_bsd::os_reason_consts::{
    KAS_INFO_KERNEL_SEGMENT_VMADDR_SELECTOR, KAS_INFO_KERNEL_TEXT_SLIDE_SELECTOR,
    KAS_INFO_MAX_SELECTOR, KERN_OS_REASON_SUMMARY_OID, OS_REASON_DYLD, OS_REASON_INVALID,
    OS_REASON_LIBSYSTEM, RXNU_KERNEL_STATIC_HIGH_HALF_BASE,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_ABORT_WITH_PAYLOAD, SYS_KAS_INFO,
    SYS_OS_FAULT_WITH_PAYLOAD, SYS_SYSCTL, SYS_TERMINATE_WITH_PAYLOAD,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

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

fn query_kas_u64(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    selector: i32,
    val_va: u64,
    sz_va: u64,
    stats: &mut SyscallStats,
) -> u64 {
    proc.task
        .vm
        .lock()
        .write_user_bytes(sz_va, &8u64.to_le_bytes())
        .unwrap();
    assert!(matches!(
        router.dispatch(
            proc,
            &bsd_frame(SYS_KAS_INFO, selector as u64, val_va, sz_va, 0, 0, 0),
            stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let out_sz = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(sz_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(out_sz, 8);
    u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(val_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    )
}

#[test]
fn test_m80_kas_info_slide_os_fault_terminate_abort_with_payload_and_sysctl_summary() {
    assert_eq!(SYS_KAS_INFO, 439);
    assert_eq!(SYS_TERMINATE_WITH_PAYLOAD, 520);
    assert_eq!(SYS_ABORT_WITH_PAYLOAD, 521);
    assert_eq!(SYS_OS_FAULT_WITH_PAYLOAD, 529);
    assert_eq!(Errno::Eperm.code(), 1);
    assert_eq!(Errno::Einval.code(), 22);
    assert_eq!(OS_REASON_DYLD, 6);
    assert_eq!(OS_REASON_LIBSYSTEM, 18);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let root_proc = BsdProcess::spawn_new(8001, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(8002, 501, Arc::clone(&vfs), false);
    let abort_proc = BsdProcess::spawn_new(8003, 501, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3800_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3810_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let abort_va = abort_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3820_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    // 1. `#439` (`SYS_KAS_INFO`): non-root (`euid = 501`) denied with `EPERM (1)`
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 8, &8u64.to_le_bytes())
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &user_proc,
            &bsd_frame(
                SYS_KAS_INFO,
                KAS_INFO_KERNEL_TEXT_SLIDE_SELECTOR as u64,
                user_va,
                user_va + 8,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()
    ));

    // Root queries selector `0` (`slide == 0`) & selector `1` (`0xFFFF_FF80_0020_0000`)
    let (kas_val_va, kas_sz_va) = (va, va + 0x10);
    assert_eq!(
        query_kas_u64(
            &router,
            &root_proc,
            KAS_INFO_KERNEL_TEXT_SLIDE_SELECTOR,
            kas_val_va,
            kas_sz_va,
            &mut stats,
        ),
        0
    );
    assert_eq!(
        query_kas_u64(
            &router,
            &root_proc,
            KAS_INFO_KERNEL_SEGMENT_VMADDR_SELECTOR,
            kas_val_va,
            kas_sz_va,
            &mut stats,
        ),
        RXNU_KERNEL_STATIC_HIGH_HALF_BASE
    );

    // Set `kernel_text_slide = 0x0040_0000` -> selector `0 == 0x0040_0000`, selector `1 == 0xFFFF_FF80_0060_0000`
    vfs.os_reason.set_kernel_text_slide(0x0040_0000);
    assert_eq!(
        query_kas_u64(
            &router,
            &root_proc,
            KAS_INFO_KERNEL_TEXT_SLIDE_SELECTOR,
            kas_val_va,
            kas_sz_va,
            &mut stats,
        ),
        0x0040_0000
    );
    assert_eq!(
        query_kas_u64(
            &router,
            &root_proc,
            KAS_INFO_KERNEL_SEGMENT_VMADDR_SELECTOR,
            kas_val_va,
            kas_sz_va,
            &mut stats,
        ),
        0xFFFF_FF80_0060_0000
    );

    // Selector `4` returns `EINVAL (22)`
    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(kas_sz_va, &8u64.to_le_bytes())
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(
                SYS_KAS_INFO,
                KAS_INFO_MAX_SELECTOR as u64,
                kas_val_va,
                kas_sz_va,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Einval.code()
    ));

    // 2. `#529` (`SYS_OS_FAULT_WITH_PAYLOAD`) with `OS_REASON_LIBSYSTEM (18)`, code `0x101`,
    //    payload, and reason string `"m80_fault_test"` -> non-fatal `ReturnToUser(0)`;
    //    `namespace == 0` -> `EINVAL (22)`.
    let (fault_payload_va, fault_str_va) = (va + 0x80, va + 0xC0);
    let fault_payload = b"KCDATA_M80_FAULT";
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(fault_payload_va, fault_payload).unwrap();
        vm.write_user_bytes(fault_str_va, b"m80_fault_test\0").unwrap();
    }
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(
                SYS_OS_FAULT_WITH_PAYLOAD,
                OS_REASON_LIBSYSTEM as u64,
                0x101,
                fault_payload_va,
                fault_payload.len() as u64,
                fault_str_va,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(
                SYS_OS_FAULT_WITH_PAYLOAD,
                OS_REASON_INVALID as u64,
                0x101,
                fault_payload_va,
                fault_payload.len() as u64,
                fault_str_va,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Einval.code()
    ));

    // 3. `#520` (`SYS_TERMINATE_WITH_PAYLOAD`) self-PID returns `EINVAL (22)`
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(
                SYS_TERMINATE_WITH_PAYLOAD,
                root_proc.pid as u64,
                OS_REASON_LIBSYSTEM as u64,
                0x202,
                fault_payload_va,
                fault_payload.len() as u64,
                fault_str_va,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Einval.code()
    ));

    // 4. `#521` (`SYS_ABORT_WITH_PAYLOAD`) on spawned process returns `ExitRing3Session(134)`
    //    and records `OS_REASON_DYLD (6)` in `vfs.os_reason`.
    let (abort_payload_va, abort_str_va) = (abort_va, abort_va + 0x40);
    let abort_payload = b"DYLD_LIBRARY_MISSING";
    {
        let mut vm = abort_proc.task.vm.lock();
        vm.write_user_bytes(abort_payload_va, abort_payload).unwrap();
        vm.write_user_bytes(abort_str_va, b"dyld_missing_symbol_m80\0")
            .unwrap();
    }
    assert!(matches!(
        router.dispatch(
            &abort_proc,
            &bsd_frame(
                SYS_ABORT_WITH_PAYLOAD,
                OS_REASON_DYLD as u64,
                0x4,
                abort_payload_va,
                abort_payload.len() as u64,
                abort_str_va,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ExitRing3Session(134)
    ));

    let last_rec = vfs
        .os_reason
        .last_record()
        .expect("expected OsReasonRecord for abort_with_payload");
    assert_eq!(last_rec.kind, OsReasonKind::Abort);
    assert_eq!(last_rec.namespace, OS_REASON_DYLD);
    assert_eq!(last_rec.target_pid, abort_proc.pid);
    assert_eq!(last_rec.reason_string, "dyld_missing_symbol_m80");

    // 5. Verify `sysctl` `[1, 161]` (`kern.os_reason_summary`)
    let (mib_va, len_va, sum_va) = (va + 0x300, va + 0x310, va + 0x340);
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(
            mib_va,
            &[1i32.to_le_bytes(), KERN_OS_REASON_SUMMARY_OID.to_le_bytes()].concat(),
        )
        .unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(&root_proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let slen = u64::from_le_bytes(
        root_proc
            .task
            .vm
            .lock()
            .read_user_bytes(len_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as usize;
    let sraw = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(sum_va, slen.saturating_sub(1))
        .unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in [
        "kas_queries=4",
        "kas_denials=1",
        "faults=1",
        "aborts=1",
    ] {
        assert!(
            summary.contains(needle),
            "missing {} in {}",
            needle,
            summary
        );
    }
}
