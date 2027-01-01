//! Stage M35 (`v6.0.0` GA) Integration Tests:
//! - Exact XNU `spawn_internal.h` `_psfa_action` layout (`PSFA_OPEN` path at byte 14, `PSFA_CHDIR` at byte 8, `PSFA_FILEPORT_DUP2 = 4`)
//! - `EVFILT_WORKLOOP` (`-17`) `NOTE_WL_THREAD_REQUEST | NOTE_WL_END_OWNERSHIP` (`0x111`) wake semantics
//! - XNU `workqueue_syscalls.h` `WQOPS_THREAD_WORKLOOP_RETURN` (`0x100`) & `WQ_FLAG_THREAD_TSD_BASE_SET` (`0x0020_0000`)

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::kqueue::{
    KeventQosWire, KqueueInstance, EVFILT_WORKLOOP, EV_ADD, EV_CLEAR, EV_DISPATCH, EV_ENABLE,
    NOTE_WL_END_OWNERSHIP, NOTE_WL_THREAD_REQUEST,
};
use rxnu_bsd::posix_spawn_abi::{
    apply_posix_spawn_desc_to_child, decode_posix_spawn_args_desc, PosixSpawnFileAction,
    PSFA_ACTION_RECORD_BYTES, PSFA_CHDIR, PSFA_FILEPORT_DUP2, PSFA_OPEN,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::psynch_consts::{
    PTHREAD_PRIORITY_COOPERATIVE_FLAG, WQOPS_QUEUE_REQTHREADS, WQOPS_QUEUE_REQTHREADS2,
    WQOPS_SETUP_DISPATCH, WQOPS_THREAD_KEVENT_RETURN, WQOPS_THREAD_WORKLOOP_RETURN,
    WQ_FLAG_THREAD_COOPERATIVE, WQ_FLAG_THREAD_NEWSPI, WQ_FLAG_THREAD_OVERCOMMIT,
    WQ_FLAG_THREAD_TSD_BASE_SET, WQ_FLAG_THREAD_WORKLOOP, WQ_THREAD_QOS_USER_INITIATED,
};
use rxnu_bsd::sched::{smp_preempt, SchedProcState, ScheduledProcess, SchedulerInner};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::{RamFs, O_CREAT, O_RDONLY, O_RDWR};
use rxnu_hal::arch::{SyscallAction, SyscallFrame};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::IpcSpace;
use rxnu_mig_iokit::IokitMigServer;

#[test]
fn test_m35_xnu_workqueue_syscall_opcodes_and_tsd_flags() {
    assert_eq!(WQOPS_QUEUE_REQTHREADS, 0x0020);
    assert_eq!(WQOPS_THREAD_KEVENT_RETURN, 0x0040);
    assert_eq!(WQOPS_THREAD_WORKLOOP_RETURN, 0x0100);
    assert_eq!(WQOPS_SETUP_DISPATCH, 0x0400);
    assert_eq!(WQ_FLAG_THREAD_NEWSPI, 0x0004_0000);
    assert_eq!(WQ_FLAG_THREAD_TSD_BASE_SET, 0x0020_0000);
    assert_eq!(WQ_FLAG_THREAD_WORKLOOP, 0x0040_0000);
}

#[test]
fn test_m35_evfilt_workloop_thread_request_with_end_ownership_stays_triggered() {
    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);
    let reg = KeventQosWire {
        ident: 0x105d80680,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_ENABLE | EV_CLEAR | EV_DISPATCH,
        qos: 0x201500,
        udata: 0,
        fflags: NOTE_WL_THREAD_REQUEST | NOTE_WL_END_OWNERSHIP | 0x100,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let out = kq.process_qos_changes_and_poll(&ipc, &[reg], 4);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].ident, 0x105d80680);
    assert_eq!(out[0].filter, EVFILT_WORKLOOP);
}

#[test]
fn test_m35_psfa_open_offset_14_chdir_offset_8_and_fileport_dup2() {
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let vfs = RamFs::new(false);
    let _ = vfs.mkdir("/var");
    let parent = BsdProcess::spawn_new_with_ppid(1, 0, 0, Arc::clone(&vfs), false);
    parent.task.set_single_user_null_bootstrap(true);
    let child = BsdProcess::spawn_new_with_ppid(2, 1, 0, Arc::clone(&vfs), false);

    let src_fd = parent
        .fds
        .lock()
        .open("/tmp/m35_fp.txt", O_RDWR | O_CREAT)
        .unwrap();
    parent.fds.lock().write(src_fd, b"M35_FILEPORT_SPAWN").unwrap();
    parent.fds.lock().lseek(src_fd, 0, 0).unwrap();

    let scratch = parent
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 16384, 0xFFF, VmProt::RW)
        .unwrap();
    let mut stats = SyscallStats::default();
    let frame = SyscallFrame {
        raw_rax: (2 << 24) | 430,
        arg0_rdi: src_fd as u64,
        arg1_rsi: scratch,
        arg2_rdx: 0,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_0000,
        user_rsp: 0x7FFF_0000,
        user_rflags: 0x202,
        rbp: 0,
        rbx: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    };
    assert!(matches!(
        router.dispatch(&parent, &frame, &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let fp_port = u32::from_le_bytes(
        parent
            .task
            .vm
            .lock()
            .read_user_bytes(scratch, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_ne!(fp_port, 0);

    // Build `_posix_spawn_file_actions` header (8 bytes) + 3 records (1040 bytes each)
    let fa_va = scratch + 256;
    let fa_total = 8 + 3 * PSFA_ACTION_RECORD_BYTES;
    let mut fb = vec![0u8; fa_total];
    fb[0..4].copy_from_slice(&3i32.to_le_bytes());
    fb[4..8].copy_from_slice(&3i32.to_le_bytes());

    // Record 0: PSFA_OPEN "/dev/null" at exact byte offset 14 (`darwin-xnu/bsd/sys/spawn_internal.h`)
    let r0 = &mut fb[8..8 + PSFA_ACTION_RECORD_BYTES];
    r0[0..4].copy_from_slice(&PSFA_OPEN.to_le_bytes());
    r0[4..8].copy_from_slice(&0i32.to_le_bytes());
    r0[8..12].copy_from_slice(&O_RDONLY.to_le_bytes());
    r0[12..14].copy_from_slice(&0u16.to_le_bytes());
    r0[14..14 + 10].copy_from_slice(b"/dev/null\0");

    // Record 1: PSFA_CHDIR "/var" at exact byte offset 8 (`darwin-xnu/bsd/sys/spawn_internal.h`)
    let r1 = &mut fb[8 + PSFA_ACTION_RECORD_BYTES..8 + 2 * PSFA_ACTION_RECORD_BYTES];
    r1[0..4].copy_from_slice(&PSFA_CHDIR.to_le_bytes());
    r1[8..8 + 5].copy_from_slice(b"/var\0");

    // Record 2: PSFA_FILEPORT_DUP2 -> fd 4
    let r2 = &mut fb[8 + 2 * PSFA_ACTION_RECORD_BYTES..8 + 3 * PSFA_ACTION_RECORD_BYTES];
    r2[0..4].copy_from_slice(&PSFA_FILEPORT_DUP2.to_le_bytes());
    r2[4..8].copy_from_slice(&fp_port.to_le_bytes());
    r2[8..12].copy_from_slice(&4i32.to_le_bytes());

    let desc_va = scratch + 64;
    let mut hdr = [0u8; 48];
    hdr[16..24].copy_from_slice(&(fa_total as u64).to_le_bytes());
    hdr[24..32].copy_from_slice(&fa_va.to_le_bytes());
    {
        let mut vm = parent.task.vm.lock();
        vm.write_user_bytes(fa_va, &fb).unwrap();
        vm.write_user_bytes(desc_va, &hdr).unwrap();
    }

    let decoded = decode_posix_spawn_args_desc(&mut parent.task.vm.lock(), desc_va).unwrap();
    assert_eq!(decoded.file_actions.len(), 3);
    match &decoded.file_actions[0] {
        PosixSpawnFileAction::Open {
            path, target_fd, ..
        } => {
            assert_eq!(path, "/dev/null");
            assert_eq!(*target_fd, 0);
        }
        other => panic!("unexpected action 0: {:?}", other),
    }

    apply_posix_spawn_desc_to_child(&parent, &child, &decoded).unwrap();
    assert_eq!(child.cwd.lock().as_str(), "/var");
    let mut buf = [0u8; 18];
    assert_eq!(child.fds.lock().read(4, &mut buf).unwrap(), 18);
    assert_eq!(&buf, b"M35_FILEPORT_SPAWN");
}

#[test]
fn test_m35_darwin_seek_hole_seek_data_and_hfs_symlink_mkdir_eexist() {
    use rxnu_bsd::errno::Errno;
    use rxnu_bsd::vfs::{SEEK_DATA, SEEK_HOLE};

    let vfs = RamFs::new(false);
    vfs.mkdir("/private").unwrap();
    vfs.mkdir("/private/tmp").unwrap();
    vfs.insert_symlink("/tmp", "private/tmp").unwrap();

    // `mkdir("/tmp")` on an existing symlink MUST return `EEXIST` without overwriting `/tmp`!
    assert_eq!(vfs.mkdir("/tmp"), Err(Errno::Eexist));
    // Subsequent `mkdir("/tmp/sub_a")` & `mkdir("/tmp/sub_b")` traverse `/tmp -> private/tmp` cleanly!
    vfs.mkdir("/tmp/sub_a").unwrap();
    vfs.mkdir("/tmp/sub_b").unwrap();
    let st = vfs.stat_path_ex("/tmp", true).unwrap();
    assert_eq!(st.mode & 0o170000, 0o040000);

    // Verify `SEEK_HOLE (3)` and `SEEK_DATA (4)` per Darwin `unistd.h` (`bsdtar` sparse-file probe)
    let proc = BsdProcess::spawn_new_with_ppid(10, 1, 0, Arc::clone(&vfs), false);
    let fd = proc
        .fds
        .lock()
        .open("/tmp/sub_a/note.txt", O_RDWR | O_CREAT)
        .unwrap();
    // Empty file: both `SEEK_DATA` and `SEEK_HOLE` at offset 0 return `ENXIO`
    assert_eq!(proc.fds.lock().lseek(fd, 0, SEEK_HOLE), Err(Errno::Enxio));
    assert_eq!(proc.fds.lock().lseek(fd, 0, SEEK_DATA), Err(Errno::Enxio));

    proc.fds.lock().write(fd, b"TAR_AND_VI_VERIFIED\n").unwrap();
    assert_eq!(proc.fds.lock().lseek(fd, 0, SEEK_DATA), Ok(0));
    assert_eq!(proc.fds.lock().lseek(fd, 4, SEEK_DATA), Ok(4));
    assert_eq!(proc.fds.lock().lseek(fd, 0, SEEK_HOLE), Ok(20));
    assert_eq!(proc.fds.lock().lseek(fd, 20, SEEK_HOLE), Err(Errno::Enxio));
    assert_eq!(proc.fds.lock().lseek(fd, 20, SEEK_DATA), Err(Errno::Enxio));
}

#[test]
fn test_m35_special_reply_port_and_destruct_trap_semantics() {
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new_with_ppid(11, 1, 0, vfs, false);
    proc.task.set_single_user_null_bootstrap(true);
    let mut stats = SyscallStats::default();

    // `#50 thread_get_special_reply_port` allocates a pure receive right without self send-once urefs!
    let srp_frame = SyscallFrame {
        raw_rax: (1 << 24) | 50,
        arg0_rdi: 0,
        arg1_rsi: 0,
        arg2_rdx: 0,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_0000,
        user_rsp: 0x7FFF_0000,
        user_rflags: 0x202,
        rbp: 0,
        rbx: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    };
    let srp_raw = match router.dispatch(&proc, &srp_frame, &mut stats) {
        SyscallAction::ReturnToUser(v) => v as u32,
        other => panic!("unexpected action: {:?}", other),
    };
    assert_ne!(srp_raw, 0);
    let srp = rxnu_mach::PortName(srp_raw);
    assert!(proc.task.ipc.lock().is_active_receive_or_pset(srp));
    assert!(!proc.task.ipc.lock().port_or_pset_has_potential_senders(srp));

    // `#25 _kernelrpc_mach_port_destruct_trap(task_self, srp, srdelta = 0, guard = 0)` destroys receive right cleanly!
    let destruct_frame = SyscallFrame {
        raw_rax: (1 << 24) | 25,
        arg0_rdi: 0x103,
        arg1_rsi: srp_raw as u64,
        arg2_rdx: 0,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_0000,
        user_rsp: 0x7FFF_0000,
        user_rflags: 0x202,
        rbp: 0,
        rbx: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    };
    assert!(matches!(
        router.dispatch(&proc, &destruct_frame, &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(!proc.task.ipc.lock().is_active_receive_or_pset(srp));
}

#[test]
fn test_m35_cooperative_workq_reqthreads2_sets_cooperative_flag_not_overcommit() {
    assert_eq!(WQ_FLAG_THREAD_COOPERATIVE, 0x0100_0000);
    assert_eq!(PTHREAD_PRIORITY_COOPERATIVE_FLAG, 0x0800_0000);
    let vfs = RamFs::new(true);
    let proc = BsdProcess::spawn_new(42, 501, vfs, false);
    proc.task.set_single_user_null_bootstrap(true);
    proc.psynch.workq_open();
    proc.pthread_reg.lock().wqthread = 0x7FF8_1000_0000;
    proc.pthread_reg.lock().pthsize = 0x2000;
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let mut sched = SchedulerInner {
        router: XnuSyscallRouter::new(mig),
        tasks: vec![ScheduledProcess {
            proc: Arc::clone(&proc),
            tid: 1,
            is_main_thread: true,
            ctx: rxnu_hal::arch::SavedRing3Context::new_entry(0x1000_0000, 0x7FFF_0000, 0, proc.cr3_phys()),
            state: SchedProcState::Running,
            preemptions_taken: 0,
            syscalls_made: 0,
            io_wait_deadline_ns: None,
            sleep_is_post_syscall: false,
        }],
        current_idx: 0,
            tid_to_idx: std::collections::BTreeMap::new(),
        context_switches: 0,
        workq_pool: std::collections::BTreeMap::new(),
        workq_pending_plain: std::collections::BTreeMap::new(),
        timer_ticks: 0,
        stats: SyscallStats::default(),
        prune_exited: false,
        smp_balancer: smp_preempt::SmpPreemptBalancer::with_online_cpus(2),
    };

    let frame = SyscallFrame {
        raw_rax: 0x0200_0170,
        arg0_rdi: WQOPS_QUEUE_REQTHREADS2 as u64,
        arg1_rsi: 0,
        arg2_rdx: 1,
        arg3_r10: 0x0800_10ff, // COOPERATIVE | QOS_CLASS_USER_INITIATED | 0xff
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_0000,
        user_rsp: 0x7FFF_0000,
        user_rflags: 0x202,
        rbp: 0,
        rbx: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    };
    assert!(matches!(
        sched.handle_native_workq_kernreturn(&proc, &frame),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(sched.tasks.len(), 2);
    let r8 = sched.tasks[1].ctx.r8;
    assert_ne!(r8 & WQ_FLAG_THREAD_COOPERATIVE, 0);
    assert_eq!(r8 & WQ_FLAG_THREAD_OVERCOMMIT, 0);
    assert_eq!(r8 & 0xF, WQ_THREAD_QOS_USER_INITIATED);

    let plain_frame = SyscallFrame {
        arg0_rdi: WQOPS_QUEUE_REQTHREADS as u64,
        arg3_r10: 0x8000_08ff, // OVERCOMMIT | QOS_CLASS_DEFAULT
        ..frame
    };
    assert!(matches!(
        sched.handle_native_workq_kernreturn(&proc, &plain_frame),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(sched.tasks.len(), 3);
    let r8_plain = sched.tasks[2].ctx.r8;
    assert_eq!(r8_plain & WQ_FLAG_THREAD_COOPERATIVE, 0);
    assert_ne!(r8_plain & WQ_FLAG_THREAD_OVERCOMMIT, 0);
}
