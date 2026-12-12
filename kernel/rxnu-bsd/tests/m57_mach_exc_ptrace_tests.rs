#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_exc_consts::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{
    encode_xnu_syscall, SyscallAction, SyscallFrame, MACH_TRAP_KERNELRPC_PORT_ALLOCATE,
    MACH_TRAP_KERNELRPC_PORT_INSERT_RIGHT, MACH_TRAP_MACH_MSG, MACH_TRAP_PID_FOR_TASK,
    MACH_TRAP_REPLY_PORT, MACH_TRAP_TASK_SELF, SYSCALL_CLASS_MACH, SYSCALL_CLASS_UNIX,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachPortDescriptorWire,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    NDR_RECORD_X86_64,
};
use rxnu_mach::{KernReturn, PortName, MACH_PORT_RIGHT_RECEIVE};
use rxnu_mig_iokit::IokitMigServer;

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: 0,
        arg5_r9: 0,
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

fn unwrap_ret(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn unwrap_bsd_err(act: SyscallAction) -> u32 {
    match act {
        SyscallAction::ReturnBsdError(e) => e,
        other => panic!("expected ReturnBsdError, got {:?}", other),
    }
}

#[test]
fn stage_m57_mig_3413_3415_validation_and_mach_2405_exception_upcall_delivery() {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let vfs = RamFs::new(false);
    let tracer = BsdProcess::spawn_new_with_ppid(200, 1, 0, Arc::clone(&vfs), false);
    let scratch_va = tracer
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3000_0000, false, false, 16384, 0xFFF, VmProt::RW)
        .unwrap();

    let mut st = SyscallStats::default();
    let task_self = unwrap_ret(router.dispatch(
        &tracer,
        &mach_frame(MACH_TRAP_TASK_SELF, 0, 0, 0, 0, 0, 0),
        &mut st,
    ));
    let reply_port = unwrap_ret(router.dispatch(
        &tracer,
        &mach_frame(MACH_TRAP_REPLY_PORT, 0, 0, 0, 0, 0, 0),
        &mut st,
    ));
    assert_eq!(
        unwrap_ret(router.dispatch(
            &tracer,
            &mach_frame(
                MACH_TRAP_KERNELRPC_PORT_ALLOCATE,
                task_self as u64,
                MACH_PORT_RIGHT_RECEIVE as u64,
                scratch_va,
                0,
                0,
                0,
            ),
            &mut st,
        )),
        0
    );
    let exc_raw = u32::from_le_bytes(
        tracer
            .task
            .vm
            .lock()
            .read_user_bytes(scratch_va, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(
        unwrap_ret(router.dispatch(
            &tracer,
            &mach_frame(
                MACH_TRAP_KERNELRPC_PORT_INSERT_RIGHT,
                task_self as u64,
                exc_raw as u64,
                exc_raw as u64,
                20,
                0,
                0,
            ),
            &mut st,
        )),
        0
    );

    // Invalid mask rejected with KERN_INVALID_ARGUMENT (4)
    let mut bad_req = alloc::vec::Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: PortName(task_self as u32),
        msgh_local_port: PortName(reply_port as u32),
        msgh_voucher_port: 0,
        msgh_id: 3413,
    }
    .encode(&mut bad_req);
    bad_req.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: PortName(exc_raw),
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut bad_req);
    bad_req.extend_from_slice(&NDR_RECORD_X86_64);
    bad_req.extend_from_slice(&0x8000_0000u32.to_le_bytes());
    bad_req.extend_from_slice(&(EXCEPTION_DEFAULT as u32).to_le_bytes());
    bad_req.extend_from_slice(&0u32.to_le_bytes());
    finalize_mach_msg_size(&mut bad_req);
    let bad_rep = mig.handle_request_packet(&tracer.task, &bad_req);
    assert_eq!(
        i32::from_le_bytes(bad_rep[32..36].try_into().unwrap()),
        KernReturn::InvalidArgument.code()
    );

    // Valid MIG 3413 (`EXC_MASK_SOFTWARE`, `EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES`)
    let mut good_req = bad_req;
    good_req[48..52].copy_from_slice(&EXC_MASK_SOFTWARE.to_le_bytes());
    let beh = (EXCEPTION_DEFAULT as u32) | MACH_EXCEPTION_CODES_U32;
    good_req[52..56].copy_from_slice(&beh.to_le_bytes());
    let good_rep = mig.handle_request_packet(&tracer.task, &good_req);
    assert_eq!(i32::from_le_bytes(good_rep[32..36].try_into().unwrap()), 0);

    // Spawn tracee inheriting exception port, attach via PT_ATTACHEXC, verify 2405 upcall + WUNTRACED + PT_DENY_ATTACH!
    let tracee = BsdProcess::spawn_new_with_ppid(201, 200, 0, Arc::clone(&vfs), false);
    tracee.task.inherit_ports_from(&tracer.task);
    mig.register_task(&tracee.task);
    let poke_va = tracee
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4000_0000, false, false, 4096, 0xFFF, VmProt::RW)
        .unwrap();
    tracee
        .task
        .vm
        .lock()
        .write_user_bytes(poke_va, &0x1122_3344u32.to_le_bytes())
        .unwrap();

    assert_eq!(
        unwrap_ret(router.dispatch(
            &tracer,
            &bsd_frame(SYS_PTRACE, PT_ATTACHEXC as u64, 201, 0, 0),
            &mut st,
        )),
        0
    );
    assert_eq!(vfs.mach_exc.proc_p_flags(201) & P_TRACED, P_TRACED);
    assert!(tracee.task.is_suspended());

    // wait4(201, &wstatus, WUNTRACED) reports 0x117F (SIGSTOP = 17)
    assert_eq!(
        unwrap_ret(router.dispatch(
            &tracer,
            &bsd_frame(7, 201, scratch_va + 64, WUNTRACED_DARWIN as u64, 0),
            &mut st,
        )),
        201
    );
    let wstatus = i32::from_le_bytes(
        tracer
            .task
            .vm
            .lock()
            .read_user_bytes(scratch_va + 64, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(wstatus, 0x117F);

    // Receive `2405` `mach_exception_raise` message on `exc_raw`
    assert_eq!(
        unwrap_ret(router.dispatch(
            &tracer,
            &mach_frame(
                MACH_TRAP_MACH_MSG,
                scratch_va + 256,
                0x2,
                0,
                128,
                exc_raw as u64,
                0,
            ),
            &mut st,
        )),
        0
    );
    let rmsg = tracer
        .task
        .vm
        .lock()
        .read_user_bytes(scratch_va + 256, 84)
        .unwrap();
    assert_eq!(
        i32::from_le_bytes(rmsg[20..24].try_into().unwrap()),
        MIG_MACH_EXCEPTION_RAISE_ID
    );
    assert_eq!(
        i32::from_le_bytes(rmsg[60..64].try_into().unwrap()),
        EXC_SOFTWARE
    );
    assert_eq!(
        i64::from_le_bytes(rmsg[68..76].try_into().unwrap()),
        EXC_SOFT_SIGNAL
    );
    assert_eq!(i64::from_le_bytes(rmsg[76..84].try_into().unwrap()), 17);
    let rx_task_port = u32::from_le_bytes(rmsg[40..44].try_into().unwrap());
    assert_eq!(
        unwrap_ret(router.dispatch(
            &tracer,
            &mach_frame(
                MACH_TRAP_PID_FOR_TASK,
                rx_task_port as u64,
                scratch_va + 512,
                0,
                0,
                0,
                0,
            ),
            &mut st,
        )),
        0
    );
    let resolved_pid = i32::from_le_bytes(
        tracer
            .task
            .vm
            .lock()
            .read_user_bytes(scratch_va + 512, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(resolved_pid, 201);

    // Cross-task PT_READ_D & PT_WRITE_D + PT_DETACH
    assert_eq!(
        unwrap_ret(router.dispatch(
            &tracer,
            &bsd_frame(SYS_PTRACE, PT_READ_D as u64, 201, poke_va, 0),
            &mut st,
        )),
        0x1122_3344
    );
    assert_eq!(
        unwrap_ret(router.dispatch(
            &tracer,
            &bsd_frame(SYS_PTRACE, PT_WRITE_D as u64, 201, poke_va, 0x5566_7788),
            &mut st,
        )),
        0
    );
    assert_eq!(
        unwrap_ret(router.dispatch(
            &tracer,
            &bsd_frame(SYS_PTRACE, PT_DETACH as u64, 201, 1, 0),
            &mut st,
        )),
        0
    );
    assert_eq!(vfs.mach_exc.proc_p_flags(201) & P_TRACED, 0);
    assert!(!tracee.task.is_suspended());

    // PT_DENY_ATTACH blocks subsequent PT_ATTACH with EBUSY (16)
    let hardened = BsdProcess::spawn_new_with_ppid(202, 200, 0, Arc::clone(&vfs), false);
    assert_eq!(
        unwrap_ret(router.dispatch(
            &hardened,
            &bsd_frame(SYS_PTRACE, PT_DENY_ATTACH as u64, 0, 0, 0),
            &mut st,
        )),
        0
    );
    assert_eq!(
        unwrap_bsd_err(router.dispatch(
            &tracer,
            &bsd_frame(SYS_PTRACE, PT_ATTACH as u64, 202, 0, 0),
            &mut st,
        )),
        Errno::Ebusy.code()
    );
}
