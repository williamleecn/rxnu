//! Wave 12 (`Phase XLVIII`, Part 2) Host Integration Tests: Staged container subtree `rename` /
//! `RENAME_SWAP_DARWIN` + `PROC_PIDPLATFORMINFO` + protected containers, & `HIToolbox` MIG
//! `3605`/`3606` thread suspend/resume scheduler filtering.

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{sync::Arc, vec::Vec};
use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_MAC_SYSCALL, SYS_OPEN};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
};
use rxnu_mach::{IpcPort, KernelObject};
use rxnu_mig_iokit::IokitMigServer;

fn bsd(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
        user_rip: 0x1000_0100, user_rsp: 0x7FFF_5FBF_F000, user_rflags: 0x202,
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}

fn call_ok(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> i64 {
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn call_err(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> u32 {
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnBsdError(c) => c,
        other => panic!("expected ReturnBsdError, got {:?}", other),
    }
}

fn new_router_and_vfs() -> (Arc<RamFs>, Arc<XnuSyscallRouter>) {
    let vfs = RamFs::new(true);
    (vfs, XnuSyscallRouter::new(IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()))))
}

#[test]
fn test_wave12_staged_container_directory_subtree_rename_platforminfo_and_protected_container() {
    use rxnu_bsd::macos_cli_clang_git::decode_darwin24_posix_spawn_args_desc;
    use rxnu_bsd::macos_cli_clang_git_consts::PSA_MAX_BYTES;
    use rxnu_bsd::sandbox_consts::{
        SANDBOX_DARWIN24_CHECK_PROTECTED_APP_CONTAINER,
        SANDBOX_DARWIN24_REGISTER_APP_CONTAINER,
        SANDBOX_DARWIN24_UNREGISTER_APP_CONTAINER,
    };
    use rxnu_bsd::syscall::consts::{SYS_PROC_INFO, SYS_RENAME, SYS_RENAMEATX_NP};
    use rxnu_bsd::syscall::proc_info_consts::{
        DARWIN_PLATFORM_MACOS, PROC_INFO_CALL_PIDINFO, PROC_PIDPLATFORMINFO,
    };
    use rxnu_bsd::vfs::RENAME_SWAP_DARWIN;

    let (vfs, router) = new_router_and_vfs();
    let mut st = SyscallStats::default();
    let proc = BsdProcess::spawn_new(1280, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 65536, 0, VmProt::RW)
        .unwrap();

    // 1. Staged container tree with nested `.com.apple.containermanagerd.metadata.plist`, `Data/Library/Preferences`, & symlink
    let staged = "/private/var/root/Library/ContainerManager/Staging/tmp_safari";
    let final_dir = "/private/var/root/Library/Containers/com.apple.Safari";
    let meta_bytes = b"bplist00_MCMMetadataIdentifier_com.apple.Safari".to_vec();
    vfs.insert_file(&alloc::format!("{}/.com.apple.containermanagerd.metadata.plist", staged), meta_bytes.clone()).unwrap();
    vfs.insert_file(&alloc::format!("{}/Data/Library/Preferences/com.apple.Safari.plist", staged), b"<dict/>".to_vec()).unwrap();
    vfs.insert_symlink(&alloc::format!("{}/Data/Desktop", staged), "../../../Desktop").unwrap();
    vfs.set_path_bsd_flags(&alloc::format!("{}/Data", staged), 0x0000_8000, false).unwrap();

    proc.task.vm.lock().write_user_bytes(va, alloc::format!("{}\0", staged).as_bytes()).unwrap();
    proc.task.vm.lock().write_user_bytes(va + 0x200, alloc::format!("{}\0", final_dir).as_bytes()).unwrap();
    assert_eq!(call_ok(&router, &proc, bsd(SYS_RENAME, va, va + 0x200, 0, 0, 0, 0), &mut st), 0);

    assert!(vfs.stat_path_ex(staged, false).is_err());
    assert!(vfs.stat_path_ex(&alloc::format!("{}/.com.apple.containermanagerd.metadata.plist", staged), false).is_err());
    assert_eq!(
        vfs.read_file_bytes(&alloc::format!("{}/.com.apple.containermanagerd.metadata.plist", final_dir)).unwrap().as_slice(),
        meta_bytes.as_slice()
    );
    assert_eq!(
        vfs.read_file_bytes(&alloc::format!("{}/Data/Library/Preferences/com.apple.Safari.plist", final_dir)).unwrap().as_slice(),
        &b"<dict/>"[..]
    );
    assert_eq!(
        vfs.readlink(&alloc::format!("{}/Data/Desktop", final_dir)).unwrap(),
        "../../../Desktop"
    );
    assert_eq!(vfs.get_path_bsd_flags(&alloc::format!("{}/Data", final_dir), false), 0x0000_8000);

    // Non-empty destination directory returns `ENOTEMPTY`, and self-descendant returns `EINVAL`
    let staged2 = "/private/var/root/Library/ContainerManager/Staging/tmp_safari_v2";
    vfs.insert_file(&alloc::format!("{}/.com.apple.containermanagerd.metadata.plist", staged2), b"V2_META".to_vec()).unwrap();
    proc.task.vm.lock().write_user_bytes(va + 0x400, alloc::format!("{}\0", staged2).as_bytes()).unwrap();
    assert_eq!(
        call_err(&router, &proc, bsd(SYS_RENAME, va + 0x400, va + 0x200, 0, 0, 0, 0), &mut st),
        Errno::Enotempty.code()
    );
    proc.task.vm.lock().write_user_bytes(va + 0x600, alloc::format!("{}/Data/Sub\0", final_dir).as_bytes()).unwrap();
    assert_eq!(
        call_err(&router, &proc, bsd(SYS_RENAME, va + 0x200, va + 0x600, 0, 0, 0, 0), &mut st),
        Errno::Einval.code()
    );

    // `RENAME_SWAP_DARWIN` (`renamex_np` / `renameatx_np`) atomically swaps two populated container directory subtrees!
    let at_fdcwd = (-2i32) as u64;
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_RENAMEATX_NP, at_fdcwd, va + 0x400, at_fdcwd, va + 0x200, RENAME_SWAP_DARWIN as u64, 0), &mut st),
        0
    );
    assert_eq!(
        vfs.read_file_bytes(&alloc::format!("{}/.com.apple.containermanagerd.metadata.plist", final_dir)).unwrap().as_slice(),
        &b"V2_META"[..]
    );
    assert_eq!(
        vfs.read_file_bytes(&alloc::format!("{}/.com.apple.containermanagerd.metadata.plist", staged2)).unwrap().as_slice(),
        meta_bytes.as_slice()
    );

    // 2. `PROC_PIDPLATFORMINFO` (`flavor = 30`) returns `4` bytes with `DARWIN_PLATFORM_MACOS = 1u32`!
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, proc.pid as u64, PROC_PIDPLATFORMINFO as u64, 0, va + 0x1000, 4), &mut st),
        4
    );
    let plat = u32::from_le_bytes(proc.task.vm.lock().read_user_bytes(va + 0x1000, 4).unwrap().try_into().unwrap());
    assert_eq!(plat, DARWIN_PLATFORM_MACOS);

    // 3. `O_SEARCH` (`0x40100000`) directory FD + Darwin 24 Sandbox selectors `75, 77, 76`
    let o_search: u64 = 0x4010_0000;
    let dir_fd = call_ok(&router, &proc, bsd(SYS_OPEN, va + 0x200, o_search, 0, 0, 0, 0), &mut st) as i64;
    proc.task.vm.lock().write_user_bytes(va + 0x1200, b"Sandbox\0").unwrap();
    proc.task.vm.lock().write_user_bytes(va + 0x1220, &dir_fd.to_le_bytes()).unwrap();
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, va + 0x1200, SANDBOX_DARWIN24_REGISTER_APP_CONTAINER as u64, va + 0x1220, 0, 0, 0), &mut st),
        0
    );
    let mut chk = [0u8; 16];
    chk[0..8].copy_from_slice(&dir_fd.to_le_bytes());
    chk[8..16].copy_from_slice(&(va + 0x1260).to_le_bytes());
    proc.task.vm.lock().write_user_bytes(va + 0x1240, &chk).unwrap();
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, va + 0x1200, SANDBOX_DARWIN24_CHECK_PROTECTED_APP_CONTAINER as u64, va + 0x1240, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(u64::from_le_bytes(proc.task.vm.lock().read_user_bytes(va + 0x1260, 8).unwrap().try_into().unwrap()), 1);
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, va + 0x1200, SANDBOX_DARWIN24_UNREGISTER_APP_CONTAINER as u64, va + 0x1220, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, va + 0x1200, SANDBOX_DARWIN24_CHECK_PROTECTED_APP_CONTAINER as u64, va + 0x1240, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(u64::from_le_bytes(proc.task.vm.lock().read_user_bytes(va + 0x1260, 8).unwrap().try_into().unwrap()), 0);

    // 4. `PSA_MAX_BYTES == 1_048_576` accepts `attr_size > 4096` (`8192` bytes) cleanly
    assert_eq!(PSA_MAX_BYTES, 1_048_576);
    let mut psad = [0u8; 48];
    psad[0..8].copy_from_slice(&8192u64.to_le_bytes());
    psad[8..16].copy_from_slice(&(va + 0x2000).to_le_bytes());
    proc.task.vm.lock().write_user_bytes(va + 0x1800, &psad).unwrap();
    proc.task.vm.lock().write_user_bytes(va + 0x2000, &[0u8; 4096]).unwrap();
    let parsed = decode_darwin24_posix_spawn_args_desc(&mut proc.task.vm.lock(), va + 0x1800).unwrap();
    assert_eq!(parsed.attr.flags, 0);
}

#[test]
fn test_wave12_hitoolbox_thread_suspend_resume_mig_3605_3606_and_scheduler_filter() {
    use rxnu_bsd::sched::smp_preempt::SmpPreemptBalancer;
    use rxnu_bsd::sched::{SchedProcState, ScheduledProcess};
    use rxnu_hal::arch::SavedRing3Context;
    use rxnu_mach::wire::MACH_MSG_TYPE_MAKE_SEND_ONCE;
    use rxnu_mig_iokit::consts::{
        MIG_THREAD_ABORT, MIG_THREAD_ABORT_SAFELY, MIG_THREAD_INFO, MIG_THREAD_RESUME,
        MIG_THREAD_SUSPEND, MIG_THREAD_TERMINATE,
    };

    let (vfs, router) = new_router_and_vfs();
    let proc = BsdProcess::spawn_new(1299, 0, Arc::clone(&vfs), false);
    let mig = router.mig_server_ref();
    mig.register_task(&proc.task);

    let main_tid = proc.main_tid();
    let bg_tid = ((proc.pid as u64) << 16) | 0x000e;
    let bg_port = proc
        .task
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Thread {
            pid: proc.pid,
            tid: bg_tid,
        }))
        .unwrap();
    let reply_port = proc.task.ipc.lock().allocate_receive_port();

    let send_thread_mig = |msgh_id: i32, extra_words: &[u32]| -> Vec<u8> {
        let mut pkt = Vec::with_capacity(64);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: bg_port,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id,
        }
        .encode(&mut pkt);
        if !extra_words.is_empty() {
            pkt.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0]);
            for &w in extra_words {
                pkt.extend_from_slice(&w.to_le_bytes());
            }
        }
        finalize_mach_msg_size(&mut pkt);
        mig.handle_request_packet(&proc.task, &pkt)
    };

    let read_kr = |rep: &[u8]| -> i32 {
        assert!(rep.len() >= 36, "unexpected MIG reply len={}", rep.len());
        i32::from_le_bytes([rep[32], rep[33], rep[34], rep[35]])
    };

    assert!(!proc.task.is_task_or_thread_suspended(main_tid));
    assert!(!proc.task.is_task_or_thread_suspended(bg_tid));

    // `MIG 3605` (`thread_suspend`), `MIG 3607` (`thread_abort`), `MIG 3608` (`thread_abort_safely`)
    assert_eq!(read_kr(&send_thread_mig(MIG_THREAD_SUSPEND, &[])), 0);
    assert_eq!(proc.task.thread_suspend_count(bg_tid), 1);
    assert!(proc.task.is_task_or_thread_suspended(bg_tid));
    assert!(!proc.task.is_task_or_thread_suspended(main_tid));
    assert_eq!(read_kr(&send_thread_mig(MIG_THREAD_ABORT, &[])), 0);
    assert_eq!(read_kr(&send_thread_mig(MIG_THREAD_ABORT_SAFELY, &[])), 0);

    // `THREAD_BASIC_INFO` (`flavor = 3`) reports `TH_STATE_HALTED = 5` and `suspend_count = 1`
    let info_rep = send_thread_mig(MIG_THREAD_INFO, &[3, 10]);
    assert_eq!(read_kr(&info_rep), 0);
    assert_eq!(u32::from_le_bytes(info_rep[64..68].try_into().unwrap()), 5);
    assert_eq!(u32::from_le_bytes(info_rep[72..76].try_into().unwrap()), 1);

    // Scheduler run-queue skips suspended `bg_tid` while still dispatching `main_tid`!
    let dummy_ctx = SavedRing3Context::new_entry(0x1000, 0x2000, 0, proc.cr3_phys());
    let tasks = alloc::vec![
        ScheduledProcess {
            proc: Arc::clone(&proc),
            tid: main_tid,
            is_main_thread: true,
            ctx: dummy_ctx,
            state: SchedProcState::Ready,
            preemptions_taken: 0,
            syscalls_made: 0,
            io_wait_deadline_ns: None,
            sleep_is_post_syscall: false,
        },
        ScheduledProcess {
            proc: Arc::clone(&proc),
            tid: bg_tid,
            is_main_thread: false,
            ctx: dummy_ctx,
            state: SchedProcState::Ready,
            preemptions_taken: 0,
            syscalls_made: 0,
            io_wait_deadline_ns: None,
            sleep_is_post_syscall: false,
        },
    ];
    let mut bal = SmpPreemptBalancer::with_online_cpus(2);
    assert_eq!(bal.select_next_ready_task_for_cpu(0, &tasks, 0).map(|x| x.0), Some(0));
    assert_eq!(bal.select_next_ready_task_for_cpu(1, &tasks[1..], usize::MAX), None);

    // `MIG 3606` (`thread_resume`) restores `bg_tid` to runnable; `MIG 3600` (`thread_terminate`) parks it again!
    assert_eq!(read_kr(&send_thread_mig(MIG_THREAD_RESUME, &[])), 0);
    assert_eq!(proc.task.thread_suspend_count(bg_tid), 0);
    assert!(!proc.task.is_task_or_thread_suspended(bg_tid));
    assert_eq!(bal.select_next_ready_task_for_cpu(1, &tasks[1..], usize::MAX).map(|x| x.0), Some(0));

    assert_eq!(read_kr(&send_thread_mig(MIG_THREAD_TERMINATE, &[])), 0);
    assert!(proc.task.is_task_or_thread_suspended(bg_tid));
    proc.task.clear_suspended_threads();
    assert!(!proc.task.is_task_or_thread_suspended(bg_tid));
}
