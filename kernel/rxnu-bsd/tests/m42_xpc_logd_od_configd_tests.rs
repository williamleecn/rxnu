//! Stage M42 (`v7.2.0`) Integration Tests (Part 1):
//! - `#533 SYS_LOG_DATA` (`log_data(tag, flags, buffer, size)`): validates XNU `sys_generic.c`
//!   argument rules (`tag == 0`, `OS_LOG_TYPE_*`, bounds) and verifies structured ring + `kern.msgbuf` capture.
//! - `/dev/oslog` & `/dev/oslog_stream` Firehose `ioctl`s (`LOGBUFFERMAP`, `LOGFLUSHED`):
//!   verifies read-only 64 KiB user VM Firehose mapping (`OS_FIREHOSE_SPI_VERSION`) and `(0, false)` idle readiness.
//! - Mach semaphore traps & `EVFILT_MACHPORT` `MACH_RCV_SYNC_PEEK` portset member resolution.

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
