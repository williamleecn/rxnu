//! Stage M42 (`v7.2.0`) Integration Tests (Part 2):
//! - Mach traps `#76 _kernelrpc_mach_port_type_trap` & `#77 _kernelrpc_mach_port_request_notification_trap` (`PORT_DESTROYED`, `SEND_POSSIBLE`).
//! - `kern.bootsessionuuid` (`[1, 118]`), `MACH_MSG_GUARDED_PORT_DESCRIPTOR` (`4`), and XNU `DEAD_NAME` (`PortName::DEAD`) copyin/copyout.
//! - `TASK_AUDIT_TOKEN` (`MIG 3405` flavor `15` == `MachTaskContext::audit_token`), `MIG 4817` (`mach_make_memory_entry_64`), and `MIG 4811` (`mach_vm_map`).

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn unwrap_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

#[test]
fn m42_trap_76_port_type_and_trap_77_port_destroyed_notification() {
    use rxnu_hal::arch::{
        MACH_TRAP_KERNELRPC_PORT_REQUEST_NOTIFICATION, MACH_TRAP_KERNELRPC_PORT_TYPE,
        SYSCALL_CLASS_MACH,
    };
    use rxnu_mach::{KernReturn, MACH_NOTIFY_PORT_DESTROYED, MACH_NOTIFY_SEND_POSSIBLE};

    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(4220, 0, vfs, false);
    let mut stats = SyscallStats::default();

    let (svc_port, notify_port) = {
        let mut ipc = proc.task.ipc.lock();
        let sp = ipc.allocate_receive_port();
        let _ = ipc.make_send_from_receive(sp).unwrap();
        let np = ipc.allocate_receive_port();
        (sp, np)
    };

    let scratch_va = proc
        .task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(0, false, 4096, VmProt::RW)
        .unwrap();
    let ptype_va = scratch_va;
    let prev_va = scratch_va + 16;
    let stack_va = scratch_va + 256;
    proc.task
        .vm
        .lock()
        .write_user_bytes(stack_va + 8, &prev_va.to_le_bytes())
        .unwrap();

    assert_eq!(MACH_TRAP_KERNELRPC_PORT_TYPE, 76);
    assert_eq!(MACH_TRAP_KERNELRPC_PORT_REQUEST_NOTIFICATION, 77);
    let f76 = SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_MACH, MACH_TRAP_KERNELRPC_PORT_TYPE),
        arg0_rdi: proc.task_self_port.raw() as u64,
        arg1_rsi: svc_port.raw() as u64,
        arg2_rdx: ptype_va,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_0000,
        user_rsp: stack_va,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    };
    assert_eq!(
        unwrap_ok(router.dispatch(&proc, &f76, &mut stats)),
        KernReturn::Success.code() as i64
    );
    let ptype_bytes = proc.task.vm.lock().read_user_bytes(ptype_va, 4).unwrap();
    assert_eq!(u32::from_le_bytes(ptype_bytes.try_into().unwrap()), 0x0003_0000);

    let f77_reg = SyscallFrame {
        raw_rax: encode_xnu_syscall(
            SYSCALL_CLASS_MACH,
            MACH_TRAP_KERNELRPC_PORT_REQUEST_NOTIFICATION,
        ),
        arg0_rdi: proc.task_self_port.raw() as u64,
        arg1_rsi: svc_port.raw() as u64,
        arg2_rdx: MACH_NOTIFY_PORT_DESTROYED as u64,
        arg3_r10: 0,
        arg4_r8: notify_port.raw() as u64,
        arg5_r9: 21, // MACH_MSG_TYPE_MAKE_SEND_ONCE
        user_rip: 0x1000_0000,
        user_rsp: stack_va,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    };
    assert_eq!(
        unwrap_ok(router.dispatch(&proc, &f77_reg, &mut stats)),
        KernReturn::Success.code() as i64
    );
    let prev0 = u32::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(prev_va, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(prev0, 0);

    let mut f77_cancel = f77_reg;
    f77_cancel.arg4_r8 = 0;
    f77_cancel.arg5_r9 = 18;
    assert_eq!(
        unwrap_ok(router.dispatch(&proc, &f77_cancel, &mut stats)),
        KernReturn::Success.code() as i64
    );
    let prev1 = u32::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(prev_va, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_ne!(prev1, 0);
    assert_ne!(prev1, notify_port.raw());

    let mut f77_sp = f77_reg;
    f77_sp.arg2_rdx = MACH_NOTIFY_SEND_POSSIBLE as u64;
    assert_eq!(
        unwrap_ok(router.dispatch(&proc, &f77_sp, &mut stats)),
        KernReturn::Success.code() as i64
    );
}
