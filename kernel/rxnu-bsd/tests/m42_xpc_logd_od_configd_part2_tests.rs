//! Stage M42 (`v7.2.0`) Integration Tests (Part 2):
//! - Mach traps `#76 _kernelrpc_mach_port_type_trap` & `#77 _kernelrpc_mach_port_request_notification_trap` (`PORT_DESTROYED`, `SEND_POSSIBLE`).
//! - `kern.bootsessionuuid` (`[1, 118]`), `MACH_MSG_GUARDED_PORT_DESCRIPTOR` (`4`), and XNU `DEAD_NAME` (`PortName::DEAD`) copyin/copyout.
//! - `TASK_AUDIT_TOKEN` (`MIG 3405` flavor `15` == `MachTaskContext::audit_token`), `MIG 4817` (`mach_make_memory_entry_64`), and `MIG 4811` (`mach_vm_map`).

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::SYS_SYSCTLBYNAME;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn bsd_frame(
    num: u32,
    rdi: u64,
    rsi: u64,
    rdx: u64,
    r10: u64,
    r8: u64,
    r9: u64,
) -> SyscallFrame {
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

#[test]
fn m42_bootsessionuuid_sysctl_and_guarded_dead_port_kmsg_copyin() {
    use rxnu_mach::kmsg::{copyin_mach_message_from_task, copyout_mach_message_to_task};
    use rxnu_mach::wire::{
        finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSGH_BITS_COMPLEX,
        MACH_MSG_GUARDED_PORT_DESCRIPTOR, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND,
        MACH_MSG_TYPE_MOVE_SEND,
    };
    use rxnu_mach::PortName;

    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(4250, 0, Arc::clone(&vfs), false);

    // 1. Verify `sysctlbyname("kern.bootsessionuuid", ...)` (`SYS_SYSCTLBYNAME = 274`) returns 37-byte UUID string
    let scratch = proc
        .task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(0, false, 4096, VmProt::RW)
        .unwrap();
    let name_va = scratch;
    let out_va = scratch + 128;
    let len_va = scratch + 256;
    proc.task
        .vm
        .lock()
        .write_user_bytes(name_va, b"kern.bootsessionuuid\0")
        .unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(len_va, &64u64.to_le_bytes())
        .unwrap();
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &bsd_frame(
                SYS_SYSCTLBYNAME,
                name_va,
                b"kern.bootsessionuuid".len() as u64,
                out_va,
                len_va,
                0,
                0,
            ),
            &mut stats,
        )),
        0
    );
    let uuid_str = proc.task.vm.lock().read_user_cstring(out_va, 64).unwrap();
    assert_eq!(uuid_str, "52584E55-1502-6000-8000-001122334455");

    // 2. Verify `MACH_MSG_GUARDED_PORT_DESCRIPTOR` (4) + XNU `DEAD_NAME` (`PortName::DEAD`) copyin/copyout
    let sender = BsdProcess::spawn_new(4251, 0, Arc::clone(&vfs), false);
    let receiver = BsdProcess::spawn_new(4252, 0, Arc::clone(&vfs), false);
    let (dst_in_sender, dst_in_recv, dead_send_in_sender, live_guarded_in_sender) = {
        let mut r_ipc = receiver.task.ipc.lock();
        let dst_recv = r_ipc.allocate_receive_port();
        let dst_port = r_ipc.lookup_receive_only(dst_recv).unwrap();
        let ephemeral_recv = r_ipc.allocate_receive_port();
        let ephemeral_obj = r_ipc.lookup_receive_only(ephemeral_recv).unwrap();
        drop(r_ipc);

        let mut s_ipc = sender.task.ipc.lock();
        let dst_s = s_ipc.insert_send_right(dst_port).unwrap();
        let dead_in_s = s_ipc.insert_send_right(ephemeral_obj).unwrap();
        let guarded_recv = s_ipc.allocate_receive_port();
        drop(s_ipc);

        receiver.task.ipc.lock().mod_refs(ephemeral_recv, 1, -1).unwrap();
        (dst_s, dst_recv, dead_in_s, guarded_recv)
    };

    let mut wire = alloc::vec::Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
        msgh_size: 0,
        msgh_remote_port: dst_in_sender,
        msgh_local_port: PortName::NULL,
        msgh_voucher_port: 0,
        msgh_id: 0x4242,
    }
    .encode(&mut wire);
    wire.extend_from_slice(&2u32.to_le_bytes());
    wire.extend_from_slice(&dead_send_in_sender.raw().to_le_bytes());
    wire.extend_from_slice(&0u32.to_le_bytes());
    wire.push(0);
    wire.push(0);
    wire.push(MACH_MSG_TYPE_MOVE_SEND);
    wire.push(0);
    wire.extend_from_slice(&0xCAFE_BABE_1234_5678u64.to_le_bytes());
    wire.extend_from_slice(&2u16.to_le_bytes());
    wire.push(MACH_MSG_TYPE_MAKE_SEND);
    wire.push(MACH_MSG_GUARDED_PORT_DESCRIPTOR);
    wire.extend_from_slice(&live_guarded_in_sender.raw().to_le_bytes());
    finalize_mach_msg_size(&mut wire);

    let (_port, kmsg) = copyin_mach_message_from_task(&sender.task, &wire).unwrap();
    let out_bytes =
        copyout_mach_message_to_task(&receiver.task, kmsg, dst_in_recv, 0, 512, false).unwrap();
    let dead_out_name = u32::from_le_bytes(out_bytes[28..32].try_into().unwrap());
    assert_eq!(dead_out_name, PortName::DEAD.raw());
    let guarded_dtype = out_bytes[51];
    let guarded_out_name = u32::from_le_bytes(out_bytes[52..56].try_into().unwrap());
    assert_eq!(guarded_dtype, MACH_MSG_GUARDED_PORT_DESCRIPTOR);
    assert_ne!(guarded_out_name, 0);
    assert_ne!(guarded_out_name, PortName::DEAD.raw());
}

#[test]
fn m42_task_audit_token_unification_and_named_memory_entry_4817_4811() {
    use rxnu_mach::wire::{
        finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachPortDescriptorWire,
        MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
        MACH_MSG_TYPE_MOVE_SEND, NDR_RECORD_X86_64,
    };
    use rxnu_mach::PortName;

    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let proc = BsdProcess::spawn_new(4260, 0, Arc::clone(&vfs), false);
    let expected_words = proc.task.current_audit_token().vals;
    assert_eq!(expected_words[5], 4260);
    assert_ne!(expected_words[7], 0);

    // 1. Query `MIG 3405` (`task_info(TASK_AUDIT_TOKEN = 15)`): verify 8 returned words match `audit_token.vals` verbatim!
    let reply_port = proc.task.ipc.lock().allocate_receive_port();
    let mut req3405 = alloc::vec::Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: proc.task_self_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: 3405,
    }
    .encode(&mut req3405);
    req3405.extend_from_slice(&NDR_RECORD_X86_64);
    req3405.extend_from_slice(&15u32.to_le_bytes());
    req3405.extend_from_slice(&8u32.to_le_bytes());
    finalize_mach_msg_size(&mut req3405);

    let rep3405 = mig.handle_request_packet(&proc.task, &req3405);
    let cnt = u32::from_le_bytes(rep3405[36..40].try_into().unwrap());
    assert_eq!(cnt, 8);
    for (i, &exp) in expected_words.iter().enumerate() {
        let off = 40 + i * 4;
        let got = u32::from_le_bytes(rep3405[off..off + 4].try_into().unwrap());
        assert_eq!(got, exp, "word {} mismatch", i);
    }

    // 2. Allocate 4096B source buffer, call `MIG 4817` (`mach_make_memory_entry_64` with `MAP_MEM_VM_SHARE`),
    //    then map into a second process via `MIG 4811` (`mach_vm_map`) and verify zero-copy contents!
    let src_va = proc
        .task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(0, false, 4096, VmProt::RW)
        .unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(src_va, b"RXNU_M42_SHARED_MEM_ENTRY_OK")
        .unwrap();

    let mut req4817 = alloc::vec::Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: proc.task_self_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: 4817,
    }
    .encode(&mut req4817);
    req4817.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: PortName::NULL,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut req4817);
    req4817.extend_from_slice(&NDR_RECORD_X86_64);
    req4817.extend_from_slice(&4096u64.to_le_bytes());
    req4817.extend_from_slice(&src_va.to_le_bytes());
    req4817.extend_from_slice(&(0x0040_0000u32 | 3u32).to_le_bytes());
    finalize_mach_msg_size(&mut req4817);

    let rep4817 = mig.handle_request_packet(&proc.task, &req4817);
    assert_eq!(rep4817.len(), 56);
    let entry_port_in_p1 = PortName(u32::from_le_bytes(rep4817[28..32].try_into().unwrap()));
    let entry_obj = proc.task.ipc.lock().lookup_receive_or_send(entry_port_in_p1).unwrap();

    let peer = BsdProcess::spawn_new(4261, 0, Arc::clone(&vfs), false);
    let entry_in_peer = peer.task.ipc.lock().insert_send_right(entry_obj).unwrap();
    let peer_reply = peer.task.ipc.lock().allocate_receive_port();
    let mut req4811 = alloc::vec::Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: peer.task_self_port,
        msgh_local_port: peer_reply,
        msgh_voucher_port: 0,
        msgh_id: 4811,
    }
    .encode(&mut req4811);
    req4811.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: entry_in_peer,
        disposition: MACH_MSG_TYPE_MOVE_SEND,
    }
    .encode(&mut req4811);
    req4811.extend_from_slice(&NDR_RECORD_X86_64);
    req4811.extend_from_slice(&0u64.to_le_bytes());
    req4811.extend_from_slice(&4096u64.to_le_bytes());
    req4811.extend_from_slice(&0u64.to_le_bytes());
    req4811.extend_from_slice(&1u32.to_le_bytes());
    req4811.extend_from_slice(&0u64.to_le_bytes());
    req4811.extend_from_slice(&0u32.to_le_bytes());
    req4811.extend_from_slice(&3u32.to_le_bytes());
    req4811.extend_from_slice(&7u32.to_le_bytes());
    req4811.extend_from_slice(&1u32.to_le_bytes());
    finalize_mach_msg_size(&mut req4811);

    let rep4811 = mig.handle_request_packet(&peer.task, &req4811);
    let ret_kr = i32::from_le_bytes(rep4811[32..36].try_into().unwrap());
    assert_eq!(ret_kr, 0);
    let mapped_va = u64::from_le_bytes(rep4811[36..44].try_into().unwrap());
    let read_back = peer.task.vm.lock().read_user_bytes(mapped_va, 28).unwrap();
    assert_eq!(&read_back, b"RXNU_M42_SHARED_MEM_ENTRY_OK");
}
