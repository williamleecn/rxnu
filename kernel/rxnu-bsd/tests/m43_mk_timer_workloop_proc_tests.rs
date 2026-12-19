#![forbid(unsafe_code)]

//! Stage M43 (`v7.3.0`) Integration Tests — `mk_timer` Port-Set Wakeup, Stale `msgh_size` Union
//! Recovery, and Audit-Token `proc_info` Signal/Terminate/DirtyControl (Part 1: `01..02`).

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{
    encode_xnu_syscall, SyscallAction, SyscallFrame, MACH_TRAP_KERNELRPC_PORT_ALLOCATE,
    MACH_TRAP_KERNELRPC_PORT_INSERT_MEMBER, MACH_TRAP_MACH_MSG, MACH_TRAP_MK_TIMER_ARM,
    MACH_TRAP_MK_TIMER_ARM_LEEWAY, MACH_TRAP_MK_TIMER_CANCEL, MACH_TRAP_MK_TIMER_CREATE,
    MACH_TRAP_MK_TIMER_DESTROY, SYSCALL_CLASS_MACH, SYSCALL_CLASS_UNIX,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND};
use rxnu_mach::{PortName, MACH_PORT_RIGHT_PORT_SET};
use rxnu_mig_iokit::IokitMigServer;

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64, r9: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: r8,
        arg5_r9: r9,
        user_rip: 0x1000_0000,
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

fn mach_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64, r9: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_MACH, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: r8,
        arg5_r9: r9,
        user_rip: 0x1000_0000,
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

fn unwrap_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

#[test]
fn test_m43_mk_timer_pset_wakeup_and_stale_msgh_size_send_union() {
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(4304, 0, vfs, false);

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 8192, 0, VmProt::RW)
        .unwrap();

    // 1. Allocate `CFRunLoop` port set + `mk_timer` port, insert `mk_timer` into port set, arm for immediate expiry!
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(
                MACH_TRAP_KERNELRPC_PORT_ALLOCATE,
                proc.task_self_port.raw() as u64,
                MACH_PORT_RIGHT_PORT_SET as u64,
                va,
                0,
                0,
                0,
            ),
            &mut stats,
        )),
        0
    );
    let pset_raw = u32::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(va, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );

    let timer_raw = unwrap_ok(router.dispatch(
        &proc,
        &mach_frame(MACH_TRAP_MK_TIMER_CREATE, 0, 0, 0, 0, 0, 0),
        &mut stats,
    )) as u32;
    assert_ne!(timer_raw, 0);

    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(
                MACH_TRAP_KERNELRPC_PORT_INSERT_MEMBER,
                proc.task_self_port.raw() as u64,
                timer_raw as u64,
                pset_raw as u64,
                0,
                0,
                0,
            ),
            &mut stats,
        )),
        0
    );

    // Arm leeway and cancel before expiry -> returns armed deadline!
    let future_dl = u64::MAX - 1024;
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(
                MACH_TRAP_MK_TIMER_ARM_LEEWAY,
                timer_raw as u64,
                1,
                future_dl,
                1000,
                0,
                0,
            ),
            &mut stats,
        )),
        0
    );
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(MACH_TRAP_MK_TIMER_CANCEL, timer_raw as u64, va + 16, 0, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let cancelled_dl = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(va + 16, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(cancelled_dl, future_dl);

    // Arm immediate (`expire_time = 1`) via `#93 mk_timer_arm` and dequeue 48B `mk_timer_expire_msg_t` from `pset`!
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(MACH_TRAP_MK_TIMER_ARM, timer_raw as u64, 0, 0, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let rcv_va = va + 256;
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(
                MACH_TRAP_MACH_MSG,
                rcv_va,
                0x2, // MACH_RCV_MSG
                0,
                128,
                pset_raw as u64,
                0,
            ),
            &mut stats,
        )),
        0
    );
    let wire_hdr = proc.task.vm.lock().read_user_bytes(rcv_va, 24).unwrap();
    let decoded = MachMsgHeaderWire::decode(&wire_hdr).unwrap();
    assert_eq!(decoded.msgh_size, 48);
    assert_eq!(decoded.msgh_local_port.raw(), timer_raw);
    assert_eq!(decoded.msgh_id, 0);

    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(MACH_TRAP_MK_TIMER_DESTROY, timer_raw as u64, 0, 0, 0, 0, 0),
            &mut stats,
        )),
        0
    );

    // 2. Regression test for reused MIG `union __RequestUnion` buffer carrying stale `msgh_size = 36` on a `76`-byte send!
    let dst_port = proc.task.ipc.lock().allocate_receive_port();
    let _ = proc.task.ipc.lock().make_send_from_receive(dst_port);
    let send_va = va + 1024;
    let mut msg76 = alloc::vec![0xABu8; 76];
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
        msgh_size: 36, // Stale smaller reply size left in MIG stack union!
        msgh_remote_port: dst_port,
        msgh_local_port: PortName::NULL,
        msgh_voucher_port: 0,
        msgh_id: 1027,
    }
    .encode(&mut msg76[..0].to_vec());
    // Write header explicitly with stale `msgh_size = 36` into `msg76[0..24]`
    let mut hdr_buf = Vec::with_capacity(24);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
        msgh_size: 36,
        msgh_remote_port: dst_port,
        msgh_local_port: PortName::NULL,
        msgh_voucher_port: 0,
        msgh_id: 1027,
    }
    .encode(&mut hdr_buf);
    msg76[0..24].copy_from_slice(&hdr_buf);
    msg76[44..75].copy_from_slice(b"com.apple.system.kernel.unmount");
    msg76[75] = 0;
    proc.task.vm.lock().write_user_bytes(send_va, &msg76).unwrap();

    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(MACH_TRAP_MACH_MSG, send_va, 0x1, 76, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let rcv2_va = va + 2048;
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(
                MACH_TRAP_MACH_MSG,
                rcv2_va,
                0x2,
                0,
                256,
                dst_port.raw() as u64,
                0,
            ),
            &mut stats,
        )),
        0
    );
    let rcv76 = proc.task.vm.lock().read_user_bytes(rcv2_va, 76).unwrap();
    assert_eq!(u32::from_le_bytes(rcv76[4..8].try_into().unwrap()), 76);
    assert_eq!(&rcv76[44..75], b"com.apple.system.kernel.unmount");
}

#[test]
fn test_m43_proc_info_audittoken_signal_terminate_and_dirtycontrol() {
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();

    let launchd = BsdProcess::spawn_new(1, 0, Arc::clone(&vfs), false);
    let agent_clean = BsdProcess::spawn_new(40, 0, Arc::clone(&vfs), false);
    let agent_dirty = BsdProcess::spawn_new(45, 0, Arc::clone(&vfs), false);

    let va = launchd
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 4096, 0, VmProt::RW)
        .unwrap();

    // 1. Track PID 40 as clean (`PROC_DIRTY_TRACK = 1`) -> `PROC_DIRTYCONTROL_GET` == `PROC_DIRTY_TRACKED (1)`.
    assert_eq!(
        unwrap_ok(router.dispatch(
            &launchd,
            &bsd_frame(336, 8, 40, 1, 1, 0, 0),
            &mut stats,
        )),
        0
    );
    assert_eq!(
        unwrap_ok(router.dispatch(
            &launchd,
            &bsd_frame(336, 8, 40, 3, 0, 0, 0),
            &mut stats,
        )),
        1
    );

    // 2. Write 32-byte `audit_token_t` for PID 40 and invoke `PROC_INFO_CALL_TERMINATE_AUDITTOKEN (0x12)`:
    //    - Must return `SIGKILL (9)` for clean tracked process,
    //    - Must NOT clobber the 32-byte `const audit_token_t` buffer on caller stack,
    //    - Follow-up `PROC_INFO_CALL_SIGNAL_AUDITTOKEN (0x11, SIGKILL = 9)` must succeed (`0`).
    let mut tok40 = [0u8; 32];
    for (i, w) in agent_clean.task.current_audit_token().vals.iter().enumerate() {
        tok40[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    launchd.task.vm.lock().write_user_bytes(va, &tok40).unwrap();

    let sig_clean = unwrap_ok(router.dispatch(
        &launchd,
        &bsd_frame(336, 0x12, 0, 0, 0, va, 32),
        &mut stats,
    ));
    assert_eq!(sig_clean, 9);
    let after_tok = launchd.task.vm.lock().read_user_bytes(va, 32).unwrap();
    assert_eq!(after_tok.as_slice(), &tok40, "const audit_token_t stack buffer must remain intact");
    assert_eq!(
        agent_clean.signals.lock().take_pending_default_terminate(),
        Some(9)
    );

    assert_eq!(
        unwrap_ok(router.dispatch(
            &launchd,
            &bsd_frame(336, 0x11, 0, 9, 0, va, 32),
            &mut stats,
        )),
        0
    );
    assert_eq!(
        agent_clean.signals.lock().take_pending_default_terminate(),
        Some(9)
    );

    // 3. Untracked process PID 45 receives `SIGTERM (15)` on `PROC_INFO_CALL_TERMINATE (7)`.
    let sig_untracked = unwrap_ok(router.dispatch(
        &launchd,
        &bsd_frame(336, 7, 45, 0, 0, 0, 0),
        &mut stats,
    ));
    assert_eq!(sig_untracked, 15);
    assert_eq!(
        agent_dirty.signals.lock().take_pending_default_terminate(),
        Some(15)
    );
}
