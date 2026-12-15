//! Stage M42 (`v7.2.0`) Integration Tests (`tests/` only):
//! - `#533 SYS_LOG_DATA` (`log_data(tag, flags, buffer, size)`): validates XNU `sys_generic.c`
//!   argument rules (`tag == 0`, `OS_LOG_TYPE_*`, bounds) and verifies structured ring + `kern.msgbuf` capture.
//! - `/dev/oslog` & `/dev/oslog_stream` Firehose `ioctl`s (`LOGBUFFERMAP`, `LOGFLUSHED`, `LOGREGISTER`):
//!   verifies read-only 64 KiB user VM Firehose mapping (`OS_FIREHOSE_SPI_VERSION` + bank limits) and
//!   non-spinning `(0, false)` idle readiness for `/usr/libexec/logd`.
//! - `kern.bootsessionuuid` (`[1, 118]`), `TASK_AUDIT_TOKEN` (`MIG 3405` flavor `15` == `MachTaskContext::audit_token`),
//!   `MIG 4817` (`mach_make_memory_entry_64`) + `MIG 4811` (`mach_vm_map` zero-copy `NamedMemoryEntry`),
//!   `MACH_MSG_GUARDED_PORT_DESCRIPTOR` (`4`), XNU `DEAD_NAME` (`PortName::DEAD`) copyin, and `MACH_NOTIFY_SEND_POSSIBLE`.

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::oslog_consts::*;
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

fn unwrap_err(act: SyscallAction) -> u32 {
    match act {
        SyscallAction::ReturnBsdError(e) => e,
        other => panic!("expected ReturnBsdError, got {:?}", other),
    }
}

#[test]
fn test_m42_sys_log_data_533_validation_ring_and_msgbuf() {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();

    let proc = BsdProcess::spawn_new(42, 0, Arc::clone(&vfs), false);
    *proc.comm.lock() = alloc::string::String::from("logger");
    let scratch = proc
        .task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(0, false, 4096, VmProt::RW)
        .unwrap();

    let msg = b"RXNU_M42_UNIFIED_LOG_OK\0";
    proc.task.vm.lock().write_user_bytes(scratch, msg).unwrap();

    assert_eq!(
        unwrap_err(router.dispatch(
            &proc,
            &bsd_frame(
                SYS_LOG_DATA,
                1,
                OS_LOG_TYPE_DEFAULT as u64,
                scratch,
                msg.len() as u64,
                0,
                0,
            ),
            &mut stats,
        )),
        Errno::Einval.code()
    );

    assert_eq!(
        unwrap_err(router.dispatch(
            &proc,
            &bsd_frame(SYS_LOG_DATA, 0, 0x99, scratch, msg.len() as u64, 0, 0),
            &mut stats,
        )),
        Errno::Einval.code()
    );

    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &bsd_frame(
                SYS_LOG_DATA,
                0,
                OS_LOG_TYPE_DEFAULT as u64,
                scratch,
                (msg.len() - 1) as u64,
                0,
                0,
            ),
            &mut stats,
        )),
        0
    );

    let recs = vfs.oslog.snapshot_records();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].pid, 42);
    assert_eq!(recs[0].comm, "logger");
    assert_eq!(recs[0].log_type, OS_LOG_TYPE_DEFAULT as u8);
    assert_eq!(recs[0].message, "RXNU_M42_UNIFIED_LOG_OK");

    let msgbuf = alloc::string::String::from_utf8(vfs.oslog.snapshot_msgbuf_bytes()).unwrap();
    assert!(msgbuf.contains("RXNU_M42_UNIFIED_LOG_OK"));
}

#[test]
fn test_m42_oslog_firehose_logbuffermap_and_nonspinning_stream_poll() {
    let vfs = RamFs::new(false);
    vfs.enable_oslog_device();
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();

    let logd = BsdProcess::spawn_new(50, 0, Arc::clone(&vfs), false);
    let scratch = logd
        .task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(0, false, 4096, VmProt::RW)
        .unwrap();

    let oslog_fd = logd.fds.lock().open("/dev/oslog", 0x0004).unwrap();
    let stream_fd = logd.fds.lock().open("/dev/oslog_stream", 0x0004).unwrap();

    assert_eq!(logd.fds.lock().poll_fd_readiness(oslog_fd), (0, false));
    assert_eq!(logd.fds.lock().poll_fd_readiness(stream_fd), (0, false));

    assert_eq!(
        unwrap_ok(router.dispatch(
            &logd,
            &bsd_frame(SYS_IOCTL, oslog_fd as u64, LOGBUFFERMAP_DARWIN, scratch, 0, 0, 0),
            &mut stats,
        )),
        0
    );

    let info_raw = logd.task.vm.lock().read_user_bytes(scratch, 16).unwrap();
    let fbmi_addr = u64::from_le_bytes(info_raw[0..8].try_into().unwrap());
    let fbmi_size = u64::from_le_bytes(info_raw[8..16].try_into().unwrap());
    assert!(fbmi_addr >= 0x1000);
    assert_eq!(fbmi_size, FIREHOSE_KERNEL_BUFFER_BYTES as u64);

    let spi_raw = logd
        .task
        .vm
        .lock()
        .read_user_bytes(fbmi_addr + 264, 4)
        .unwrap();
    assert_eq!(u32::from_le_bytes(spi_raw.try_into().unwrap()), OS_FIREHOSE_SPI_VERSION);
    assert!(logd.task.vm.lock().write_user_bytes(fbmi_addr, &[0xFF; 4]).is_err());

    let mut reply = [0u8; 16];
    reply[0..8].copy_from_slice(&7u64.to_le_bytes());
    reply[8..16].copy_from_slice(&8u64.to_le_bytes());
    logd.task.vm.lock().write_user_bytes(scratch + 64, &reply).unwrap();
    assert_eq!(
        unwrap_ok(router.dispatch(
            &logd,
            &bsd_frame(SYS_IOCTL, oslog_fd as u64, LOGFLUSHED_DARWIN, scratch + 64, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    assert_eq!(vfs.oslog.flushed_positions(), (7, 8));
}

#[test]
fn test_m42_mach_semaphore_traps_and_peek_evfilt_machport_portname() {
    use rxnu_bsd::kqueue::{KeventQosWire, KqueueInstance, EVFILT_MACHPORT, EV_ADD, EV_ENABLE};
    use rxnu_hal::arch::{
        MACH_TRAP_SEMAPHORE_SIGNAL, MACH_TRAP_SEMAPHORE_TIMEDWAIT, MACH_TRAP_SEMAPHORE_WAIT,
        SYSCALL_CLASS_MACH,
    };
    use rxnu_mach::{IpcPort, KernReturn, KernelObject, MachMessage, MachSemaphore, PortName};

    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(66, 0, Arc::clone(&vfs), false);

    let sem = MachSemaphore::new(0);
    let sem_port = proc
        .task
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Semaphore(Arc::clone(&sem))))
        .unwrap();

    let mach_frame = |trap: u32, rdi: u64, rsi: u64, rdx: u64| SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_MACH, trap),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: 0,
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
    };

    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(MACH_TRAP_SEMAPHORE_TIMEDWAIT, sem_port.raw() as u64, 0, 0),
            &mut stats,
        )),
        KernReturn::OperationTimedOut.code() as i64
    );

    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(MACH_TRAP_SEMAPHORE_SIGNAL, sem_port.raw() as u64, 0, 0),
            &mut stats,
        )),
        0
    );
    assert_eq!(sem.current_count(), 1);
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(MACH_TRAP_SEMAPHORE_WAIT, sem_port.raw() as u64, 0, 0),
            &mut stats,
        )),
        0
    );
    assert_eq!(sem.current_count(), 0);

    sem.destroy();
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(MACH_TRAP_SEMAPHORE_WAIT, sem_port.raw() as u64, 0, 0),
            &mut stats,
        )),
        KernReturn::Terminated.code() as i64
    );

    let kq = KqueueInstance::new();
    let (pset, member) = {
        let mut ipc = proc.task.ipc.lock();
        let ps = ipc.allocate_port_set();
        let m = ipc.allocate_receive_port();
        ipc.insert_pset_member(m, ps).unwrap();
        let s = ipc.make_send_from_receive(m).unwrap();
        ipc.post_message(
            s,
            MachMessage {
                msgh_bits: 19,
                msgh_id: 20000,
                remote_port: s,
                local_port: PortName::NULL,
                payload: alloc::vec![1, 2, 3, 4],
            },
        )
        .unwrap();
        (ps, m)
    };
    let evs = kq.process_qos_with_fd_poll(
        &proc.task.ipc.lock(),
        None,
        &[KeventQosWire {
            ident: pset.raw() as u64,
            filter: EVFILT_MACHPORT,
            flags: EV_ADD | EV_ENABLE,
            qos: 0,
            udata: 0x77,
            fflags: 0x8000, // MACH_RCV_SYNC_PEEK
            xflags: 0,
            data: 0,
            ext: [0; 4],
        }],
        4,
    );
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].data, member.raw() as i64);
    assert_eq!(evs[0].fflags, 0);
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
