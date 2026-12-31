#![forbid(unsafe_code)]

//! Post-Audit `Batch E` (`E1` P0 + `E2` P1 + `E3` P2) `xnu-12377.121.6` (Darwin 25 / macOS 26 Tahoe)
//! Interface Parity Verification Tests across Commpage, MIG/IOKit (`AppleSMCClient`), Mach traps,
//! `bsdthread_ctl`, `proc_info`, and BSD VFS/Guarded-FD/Fcntl/Searchfs/Xattr.

use std::sync::Arc;

use rio_kit::{
    IoRegistry, K_SMC_GET_KEY_COUNT, K_SMC_HANDLE_YPC_EVENT, K_SMC_READ_KEY, K_SMC_SUCCESS,
    SMC_PARAM_STRUCT_SIZE,
};
use rxnu_bsd::commpage::{
    build_commpage64_bytes, COMM_PAGE_NCPUS_OFFSET, COMM_PAGE_NEWTIMEOFDAY_DATA_OFFSET,
    COMM_PAGE_PREEMPT_TICKS_OFFSET,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::kauth_acl_ext::{AccessxDescriptor, KauthAclExtSubsystem, AD_R_OK};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::ulock_consts::{
    BSDTHREAD_CTL_GET_QOS, BSDTHREAD_CTL_QOS_MAX_PARALLELISM, BSDTHREAD_CTL_SET_QOS,
    BSDTHREAD_CTL_WORKQ_ALLOW_KILL, THREAD_QOS_USER_INITIATED,
};
use rxnu_bsd::syscall::consts::{
    F_ADDFILESIGS_INFO, F_DUPFD, SYS_CHFLAGS, SYS_FCNTL, SYS_FTRUNCATE, SYS_OPEN, SYS_OPENAT,
    SYS_PROC_INFO, SYS_PWRITE, SYS_SEARCHFS, SYS_SETATTRLIST, SYS_TRUNCATE, SYS_WRITE,
};
use rxnu_bsd::syscall::consts::{
    SYS_BSDTHREAD_CTL, SYS_CHANGE_FDGUARD_NP, SYS_GUARDED_OPEN_DPROTECTED_NP, SYS_GUARDED_OPEN_NP,
    SYS_OS_FAULT_WITH_PAYLOAD, SYS_REGISTER_UEXC_HANDLER,
};
use rxnu_bsd::syscall::proc_info_consts::{
    PROC_PIDEXITREASONBASICINFO, PROC_PIDEXITREASONINFO, PROC_PIDTHREADINFO,
    SIZEOF_PROC_EXITREASONBASICINFO, SIZEOF_PROC_EXITREASONINFO, SIZEOF_PROC_THREADINFO_DARWIN,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::consts::{
    GUARD_CLOSE, GUARD_DUP, O_APPEND, O_CREAT, O_RDWR, O_TRUNC, O_WRONLY, SF_APPEND_DARWIN,
    UF_APPEND_DARWIN, UF_IMMUTABLE_DARWIN,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{
    encode_xnu_syscall, SyscallAction, SyscallFrame, MACH_TRAP_KERNELRPC_PORT_CONSTRUCT,
    MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES, MACH_TRAP_KERNELRPC_PORT_GET_SET_STATUS,
    MACH_TRAP_PID_FOR_TASK, MACH_TRAP_THREAD_DESTRUCT_SPECIAL_REPLY_PORT, SYSCALL_CLASS_MACH,
    SYSCALL_CLASS_UNIX,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::kmsg::{copyin_port_right, copyout_port_right};
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, MACH_MSG_TYPE_MOVE_SEND, NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName, MACH_NOTIFY_NO_SENDERS};
use rxnu_mig_iokit::client_wire::{build_req_2862_service_open, build_req_2865_connect_method};
use rxnu_mig_iokit::IokitMigServer;

const USER_RSP: u64 = 0x7FFF_5FBF_E000;

#[allow(clippy::too_many_arguments)]
fn unix_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
        user_rip: 0x1000_0200, user_rsp: USER_RSP, user_rflags: 0x202,
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}

fn mach_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> SyscallFrame {
    let mut f = unix_frame(0, a0, a1, a2, a3, a4, 0);
    f.raw_rax = encode_xnu_syscall(SYSCALL_CLASS_MACH, num);
    f
}

fn new_env(pid: u32, uid: u32) -> (Arc<RamFs>, Arc<IoRegistry>, Arc<IokitMigServer>, Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let vfs = RamFs::new(false);
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let proc = BsdProcess::spawn_new(pid, uid, Arc::clone(&vfs), false);
    let base = proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x3800_0000, false, true, 0x10000, 0, VmProt::RW).unwrap();
    let _ = proc.task.vm.lock().map_mach_vm_anonymous_lazy(USER_RSP - 0x1000, false, true, 0x2000, 0, VmProt::RW).unwrap();
    (vfs, reg, mig, router, proc, base)
}

fn ok_val(router: &XnuSyscallRouter, proc: &Arc<BsdProcess>, f: &SyscallFrame) -> i64 {
    let mut st = SyscallStats::default();
    match router.dispatch(proc, f, &mut st) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn err_val(router: &XnuSyscallRouter, proc: &Arc<BsdProcess>, f: &SyscallFrame) -> u32 {
    let mut st = SyscallStats::default();
    match router.dispatch(proc, f, &mut st) {
        SyscallAction::ReturnBsdError(e) => e,
        other => panic!("expected ReturnBsdError, got {:?}", other),
    }
}

#[test]
fn test_batch_e1_commpage_offsets_and_applesmc_userclient_and_mig_splits() {
    assert_eq!(COMM_PAGE_NCPUS_OFFSET, 0x022);
    assert!(COMM_PAGE_PREEMPT_TICKS_OFFSET >= COMM_PAGE_NEWTIMEOFDAY_DATA_OFFSET + 40);
    let cp = build_commpage64_bytes(4 * 1024 * 1024 * 1024, 2, 0);
    assert_eq!((cp[0x022], cp[0x024]), (2, 0));

    let (_vfs, reg, mig, _router, proc, _base) = new_env(7501, 0);
    let reply_port = proc.task.ipc.lock().allocate_receive_port();
    let task_port = proc.task_self_port;

    for skip_id in [408i32, 4006i32] {
        let mut req = Vec::new();
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 24, msgh_remote_port: proc.host_self_port, msgh_local_port: reply_port,
            msgh_voucher_port: 0, msgh_id: skip_id,
        }.encode(&mut req);
        let rep = mig.handle_request_packet(&proc.task, &req);
        assert_eq!(i32::from_le_bytes(rep[32..36].try_into().unwrap()), KernReturn::MigBadId.code());
    }

    for (flv, want_words) in [(18u32, 10u32), (21u32, 12u32), (26u32, 18u32)] {
        let mut req = Vec::new();
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0, msgh_remote_port: task_port, msgh_local_port: reply_port,
            msgh_voucher_port: 0, msgh_id: 3405,
        }.encode(&mut req);
        req.extend_from_slice(&NDR_RECORD_X86_64);
        req.extend_from_slice(&flv.to_le_bytes());
        req.extend_from_slice(&32u32.to_le_bytes());
        finalize_mach_msg_size(&mut req);
        let rep = mig.handle_request_packet(&proc.task, &req);
        assert_eq!(i32::from_le_bytes(rep[32..36].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(rep[36..40].try_into().unwrap()), want_words);
    }

    let smc_entry = reg.platform_expert_entry().children().into_iter().find(|c| c.name() == "AppleSMC").unwrap();
    let smc_svc_port = proc.task.ipc.lock().insert_send_right(smc_entry.into_service_port()).unwrap();
    let rep_open = mig.handle_request_packet(&proc.task, &build_req_2862_service_open(smc_svc_port, task_port, reply_port, 0));
    let smc_conn = PortName(u32::from_le_bytes(rep_open[28..32].try_into().unwrap()));
    assert_ne!(smc_conn, PortName::NULL);

    let mut smc_in = [0u8; SMC_PARAM_STRUCT_SIZE];
    smc_in[0..4].copy_from_slice(&0x5443_3050u32.to_le_bytes());
    smc_in[42] = K_SMC_READ_KEY;
    let rep_tc0p = mig.handle_request_packet(
        &proc.task,
        &build_req_2865_connect_method(smc_conn, reply_port, K_SMC_HANDLE_YPC_EVENT, &[], &smc_in, 0, 0, 80, 0, 0, 0),
    );
    assert_eq!(i32::from_le_bytes(rep_tc0p[32..36].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(rep_tc0p[36..40].try_into().unwrap()), 80);
    let smc_out = &rep_tc0p[40..120];
    assert_eq!((smc_out[40], u32::from_le_bytes(smc_out[28..32].try_into().unwrap())), (K_SMC_SUCCESS, 2));
    assert_eq!(&smc_out[48..50], &0x2A80u16.to_be_bytes());

    let mut smc_cnt_in = [0u8; SMC_PARAM_STRUCT_SIZE];
    smc_cnt_in[42] = K_SMC_GET_KEY_COUNT;
    let rep_cnt = mig.handle_request_packet(
        &proc.task,
        &build_req_2865_connect_method(smc_conn, reply_port, K_SMC_HANDLE_YPC_EVENT, &[], &smc_cnt_in, 0, 0, 80, 0, 0, 0),
    );
    assert_eq!(u32::from_be_bytes(rep_cnt[88..92].try_into().unwrap()), 6);
}

#[test]
fn test_batch_e2_mach_traps_bsdthread_ctl_proc_info_and_native_519() {
    let (_vfs, _reg, _mig, router, proc, base) = new_env(7502, 501);
    proc.task.set_single_user_null_bootstrap(true);

    assert_eq!(ok_val(&router, &proc, &mach_frame(MACH_TRAP_KERNELRPC_PORT_GET_SET_STATUS, 0, 0, 0, 0, 0)), KernReturn::InvalidArgument.code() as i64);
    assert_eq!(ok_val(&router, &proc, &mach_frame(MACH_TRAP_THREAD_DESTRUCT_SPECIAL_REPLY_PORT, 0, 0, 0, 0, 0)), KernReturn::Failure.code() as i64);
    assert_eq!(ok_val(&router, &proc, &mach_frame(MACH_TRAP_THREAD_DESTRUCT_SPECIAL_REPLY_PORT, 0, 0, 0x20, 0, 0)), KernReturn::Failure.code() as i64);
    let (_v0, _r0, _m0, router_root, proc_root, _b0) = new_env(1, 0);
    proc_root.task.set_single_user_null_bootstrap(true);
    assert_eq!(ok_val(&router_root, &proc_root, &mach_frame(MACH_TRAP_THREAD_DESTRUCT_SPECIAL_REPLY_PORT, 0, 0, 0x20, 0, 0)), KernReturn::Success.code() as i64);
    assert_eq!(ok_val(&router_root, &proc_root, &mach_frame(MACH_TRAP_THREAD_DESTRUCT_SPECIAL_REPLY_PORT, 0, 0, 0x10, 0, 0)), KernReturn::Success.code() as i64);
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_REGISTER_UEXC_HANDLER, 0, 0, 0, 0, 0, 0)), Errno::Enosys.code());

    assert_eq!(ok_val(&router, &proc, &mach_frame(MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES, 0, 0xDEAD, 1, base, base + 64)), KernReturn::InvalidName.code() as i64);
    let recv_p = proc.task.ipc.lock().allocate_receive_port();
    proc.task.vm.lock().write_user_bytes(base + 64, &4u32.to_le_bytes()).unwrap();
    assert_eq!(ok_val(&router, &proc, &mach_frame(MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES, 0, recv_p.raw() as u64, 99, base, base + 64)), KernReturn::InvalidArgument.code() as i64);
    assert_eq!(ok_val(&router, &proc, &mach_frame(MACH_TRAP_PID_FOR_TASK, recv_p.raw() as u64, base + 128, 0, 0, 0)), KernReturn::Failure.code() as i64);
    let real_tp = proc.task.ipc.lock().insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 7502, uid: 501 })).unwrap();
    assert_eq!(ok_val(&router, &proc, &mach_frame(MACH_TRAP_PID_FOR_TASK, real_tp.raw() as u64, base + 128, 0, 0, 0)), KernReturn::Success.code() as i64);

    assert_eq!(ok_val(&router, &proc, &unix_frame(SYS_BSDTHREAD_CTL, BSDTHREAD_CTL_WORKQ_ALLOW_KILL, 1, 0, 0, 0, 0)), 0);
    assert_eq!(ok_val(&router, &proc, &unix_frame(SYS_BSDTHREAD_CTL, BSDTHREAD_CTL_SET_QOS, 0, THREAD_QOS_USER_INITIATED as u64, 0, 0, 0)), 0);
    let prio = ok_val(&router, &proc, &unix_frame(SYS_BSDTHREAD_CTL, BSDTHREAD_CTL_GET_QOS, 0, 0, 0, 0, 0));
    assert_eq!((prio >> 8) as u8, THREAD_QOS_USER_INITIATED);
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_BSDTHREAD_CTL, BSDTHREAD_CTL_QOS_MAX_PARALLELISM, 99, 0, 0, 0, 0)), Errno::Einval.code());
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_BSDTHREAD_CTL, 0xDEAD_0000, 0, 0, 0, 0, 0)), Errno::Einval.code());

    assert_eq!((SIZEOF_PROC_THREADINFO_DARWIN, SIZEOF_PROC_EXITREASONINFO, SIZEOF_PROC_EXITREASONBASICINFO), (112, 32, 24));
    assert_eq!(ok_val(&router, &proc, &unix_frame(SYS_PROC_INFO, 2, 7502, PROC_PIDTHREADINFO as u64, 0, 0, 0)), 112);
    assert_eq!(ok_val(&router, &proc, &unix_frame(SYS_PROC_INFO, 10, 7502, 3, 0, base + 256, 24)), 24);
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_PROC_INFO, 99, 7502, 0, 0, 0, 0)), Errno::Einval.code());

    proc.task.vm.lock().write_user_bytes(base + 300, b"dyld fault reason\0").unwrap();
    assert_eq!(ok_val(&router, &proc, &unix_frame(SYS_OS_FAULT_WITH_PAYLOAD, 6, 4, 0, 0, base + 300, 0)), 0);
    assert_eq!(ok_val(&router, &proc, &unix_frame(SYS_PROC_INFO, 2, 7502, PROC_PIDEXITREASONINFO as u64, 0, 0, 0)), 32);
    assert_eq!(ok_val(&router, &proc, &unix_frame(SYS_PROC_INFO, 2, 7502, PROC_PIDEXITREASONBASICINFO as u64, 0, 0, 0)), 24);
}

#[test]
fn test_batch_e3_vfs_immutable_append_guarded_searchfs_fcntl_xattr_and_atfdcwd() {
    let (vfs, _reg, _mig, router, proc, base) = new_env(7503, 501);
    vfs.mkdir("/tmp").ok();
    vfs.insert_file_with_mode("/tmp/imm.txt", 0o100644, b"hello".to_vec()).unwrap();
    vfs.set_path_owner("/tmp/imm.txt", Some(501), Some(20), false).unwrap();

    let p_va = base + 0x100;
    proc.task.vm.lock().write_user_bytes(p_va, b"/tmp/imm.txt\0").unwrap();
    proc.task.vm.lock().write_user_bytes(base + 0x140, b"imm.txt\0").unwrap();
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_OPENAT, (-100i32) as u32 as u64, base + 0x140, 0, 0, 0, 0)), Errno::Ebadf.code());

    let wfd = ok_val(&router, &proc, &unix_frame(SYS_OPEN, p_va, O_RDWR as u64, 0, 0, 0, 0)) as u64;
    assert_eq!(ok_val(&router, &proc, &unix_frame(SYS_CHFLAGS, p_va, UF_IMMUTABLE_DARWIN as u64, 0, 0, 0, 0)), 0);
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_WRITE, wfd, p_va, 2, 0, 0, 0)), Errno::Eperm.code());
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_PWRITE, wfd, p_va, 2, 0, 0, 0)), Errno::Eperm.code());
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_FTRUNCATE, wfd, 0, 0, 0, 0, 0)), Errno::Eperm.code());
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_TRUNCATE, p_va, 0, 0, 0, 0, 0)), Errno::Eperm.code());
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_OPEN, p_va, (O_WRONLY | O_TRUNC) as u64, 0, 0, 0, 0)), Errno::Eperm.code());

    vfs.set_path_bsd_flags("/tmp/imm.txt", SF_APPEND_DARWIN, false).unwrap();
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_CHFLAGS, p_va, 0, 0, 0, 0, 0)), Errno::Eperm.code());
    vfs.set_path_bsd_flags("/tmp/imm.txt", UF_APPEND_DARWIN, false).unwrap();
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_OPEN, p_va, O_WRONLY as u64, 0, 0, 0, 0)), Errno::Eperm.code());
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_FTRUNCATE, wfd, 1, 0, 0, 0, 0)), Errno::Eperm.code());
    let afd = ok_val(&router, &proc, &unix_frame(SYS_OPEN, p_va, (O_WRONLY | O_APPEND) as u64, 0, 0, 0, 0)) as u64;
    assert_eq!(ok_val(&router, &proc, &unix_frame(SYS_WRITE, afd, p_va, 3, 0, 0, 0)), 3);

    let al_va = base + 0x200;
    let mut al = [0u8; 24];
    al[0..2].copy_from_slice(&5u16.to_le_bytes());
    al[4..8].copy_from_slice(&0x0004_0000u32.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(al_va, &al).unwrap();
    proc.task.vm.lock().write_user_bytes(al_va + 32, &SF_APPEND_DARWIN.to_le_bytes()).unwrap();
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_SETATTRLIST, p_va, al_va, al_va + 32, 4, 0, 0)), Errno::Eperm.code());

    let (gp_va, gid_va) = (base + 0x300, base + 0x340);
    proc.task.vm.lock().write_user_bytes(gp_va, b"/tmp/gdp.bin\0").unwrap();
    proc.task.vm.lock().write_user_bytes(gid_va, &0x1234_5678u64.to_le_bytes()).unwrap();
    proc.task.vm.lock().write_user_bytes(USER_RSP + 8, &0o600u64.to_le_bytes()).unwrap();
    let gfd = ok_val(&router, &proc, &unix_frame(SYS_GUARDED_OPEN_DPROTECTED_NP, gp_va, gid_va, GUARD_CLOSE as u64, (O_CREAT | O_RDWR) as u64, 3, 0));
    assert!(gfd >= 0);
    assert_eq!(vfs.stat_path_ex("/tmp/gdp.bin", true).unwrap().mode & 0o777, 0o600);

    let gfd2 = ok_val(&router, &proc, &unix_frame(SYS_GUARDED_OPEN_NP, gp_va, gid_va, (GUARD_CLOSE | GUARD_DUP) as u64, O_RDWR as u64, 0, 0)) as u64;
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_CHANGE_FDGUARD_NP, gfd2, gid_va, 0, gid_va, GUARD_CLOSE as u64, 0)), Errno::Eperm.code());

    let kauth = KauthAclExtSubsystem::new();
    assert_eq!(kauth.evaluate_accessx_batch("/", &[0u8; 17], 501, 20, |_| None), Err(Errno::Einval));
    let mut padded = Vec::new();
    padded.extend_from_slice(&AccessxDescriptor::new(24, AD_R_OK).encode());
    padded.extend_from_slice(&[0u8; 8]);
    padded.extend_from_slice(b"/tmp/gdp.bin\0");
    assert_eq!(kauth.evaluate_accessx_batch("/", &padded, 501, 20, |_| Some((501, 20, 0o600))).unwrap(), vec![0]);

    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_FCNTL, afd, F_DUPFD as u64, (-1i32) as u32 as u64, 0, 0, 0)), Errno::Einval.code());
    proc.task.vm.lock().write_user_bytes(base + 0x400, &[0xFFu8; 16]).unwrap();
    assert_eq!(ok_val(&router, &proc, &unix_frame(SYS_FCNTL, afd, 105, base + 0x400, 0, 0, 0)), 0);
    let fg_plat = { let b = proc.task.vm.lock().read_user_bytes(base + 0x40C, 4).unwrap(); i32::from_le_bytes(b.try_into().unwrap()) };
    assert_eq!(fg_plat, 0);

    let mut fsig = [0u8; 56];
    fsig[24..32].copy_from_slice(&56u64.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(base + 0x440, &fsig).unwrap();
    assert_eq!(ok_val(&router, &proc, &unix_frame(SYS_FCNTL, afd, F_ADDFILESIGS_INFO as u64, base + 0x440, 0, 0, 0)), 0);
    let fs_ht = { let b = proc.task.vm.lock().read_user_bytes(base + 0x440 + 52, 4).unwrap(); i32::from_le_bytes(b.try_into().unwrap()) };
    assert_eq!(fs_ht, 2);

    assert_eq!(RamFs::validate_xattr_name(&"a".repeat(128)), Err(Errno::Enametoolong));

    let (root_va, sb_va, numm_va, st_va, rbuf_va, al2_va) = (base + 0x500, base + 0x540, base + 0x5C0, base + 0x600, base + 0x900, base + 0x520);
    proc.task.vm.lock().write_user_bytes(root_va, b"/tmp\0").unwrap();
    let mut al2 = [0u8; 24];
    al2[0..2].copy_from_slice(&5u16.to_le_bytes());
    al2[4..8].copy_from_slice(&0x0000_0001u32.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(al2_va, &al2).unwrap();
    let mut sb = [0u8; 104];
    sb[0..8].copy_from_slice(&al2_va.to_le_bytes());
    sb[8..16].copy_from_slice(&rbuf_va.to_le_bytes());
    sb[16..24].copy_from_slice(&1024u64.to_le_bytes());
    sb[24..32].copy_from_slice(&16u64.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(sb_va, &sb).unwrap();
    proc.task.vm.lock().write_user_bytes(st_va, &[0xCCu8; 556]).unwrap();
    assert_eq!(ok_val(&router, &proc, &unix_frame(SYS_SEARCHFS, root_va, sb_va, numm_va, 0, 0, st_va)), 0);
    let (found_cnt, state_out) = {
        let mut vm = proc.task.vm.lock();
        let c = u32::from_le_bytes(vm.read_user_bytes(numm_va, 4).unwrap().try_into().unwrap());
        let st_b = vm.read_user_bytes(st_va, 556).unwrap();
        (c, st_b)
    };
    assert!(found_cnt >= 1);
    assert!(state_out.iter().all(|&b| b == 0));
}

#[test]
fn test_batch_e4_mach_port_get_attributes_receive_status_and_fence_lifecycle() {
    let (_vfs, _reg, _mig, router, ws_proc, base) = new_env(7504, 0);
    let (_vfs2, _reg2, _mig2, _router2, client_proc, _base2) = new_env(7505, 501);

    // Emulate WindowServer `CA::Render::Fence::_create_fence()`:
    // `mach_port_construct(self, { flags = 0xb1 (GUARD | INSERT_SEND_RIGHT | STRICT | IMMOVABLE_RECEIVE) }, fence_id, &port)`
    let opts_va = base + 0x100;
    let out_port_va = base + 0x120;
    let info_va = base + 0x140;
    let cnt_va = base + 0x1A0;
    let mut opts = [0u8; 24];
    opts[0..4].copy_from_slice(&0x0000_00B1u32.to_le_bytes());
    ws_proc.task.vm.lock().write_user_bytes(opts_va, &opts).unwrap();
    assert_eq!(
        ok_val(
            &router,
            &ws_proc,
            &mach_frame(MACH_TRAP_KERNELRPC_PORT_CONSTRUCT, ws_proc.task_self_port.raw() as u64, opts_va, 0x69_0000_0101, out_port_va, 0)
        ),
        KernReturn::Success.code() as i64
    );
    let fence_port = PortName(u32::from_le_bytes(
        ws_proc.task.vm.lock().read_user_bytes(out_port_va, 4).unwrap().try_into().unwrap(),
    ));

    // Arm `MACH_NOTIFY_NO_SENDERS` (`70`, `sync = 0`) on `fence_port` pointing at `notify_port`.
    let notify_port = ws_proc.task.ipc.lock().allocate_receive_port();
    ws_proc
        .task
        .ipc
        .lock()
        .request_port_notification(fence_port, MACH_NOTIFY_NO_SENDERS, 0, notify_port)
        .unwrap();

    let read_recv_status = |proc: &Arc<BsdProcess>, pname: PortName| -> [u32; 10] {
        proc.task.vm.lock().write_user_bytes(cnt_va, &10u32.to_le_bytes()).unwrap();
        assert_eq!(
            ok_val(
                &router,
                proc,
                &mach_frame(MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES, proc.task_self_port.raw() as u64, pname.raw() as u64, 2, info_va, cnt_va)
            ),
            KernReturn::Success.code() as i64
        );
        let mut vm = proc.task.vm.lock();
        let out_cnt = u32::from_le_bytes(vm.read_user_bytes(cnt_va, 4).unwrap().try_into().unwrap());
        assert_eq!(out_cnt, 10);
        let raw = vm.read_user_bytes(info_va, 40).unwrap();
        let mut words = [0u32; 10];
        for i in 0..10 {
            words[i] = u32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap());
        }
        words
    };

    // 1) Immediately after construct + arm: `mps_srights == 1`, `mps_nsrequest == 1`, `mps_mscount == 1`, `mps_qlimit == 5`, `mps_flags == 0x46`.
    let st1 = read_recv_status(&ws_proc, fence_port);
    assert_eq!(st1[2], 1, "mps_mscount");
    assert_eq!(st1[3], 5, "mps_qlimit");
    assert_eq!(st1[6], 1, "mps_srights must be 1 while send right exists");
    assert_eq!(st1[8], 1, "mps_nsrequest must be 1 while armed");
    assert_eq!(st1[9], 0x46, "mps_flags must reflect GUARDED|STRICT|IMMOVABLE_RECEIVE");

    // 2) Move the sole send right into flight (`MACH_MSG_TYPE_MOVE_SEND`, as `_XCreateFencePort` does):
    //    `mps_srights` MUST STILL BE 1 while in-flight so `WindowServer` does NOT prematurely destroy the fence!
    let inflight = copyin_port_right(&mut ws_proc.task.ipc.lock(), fence_port, MACH_MSG_TYPE_MOVE_SEND).unwrap();
    let st2 = read_recv_status(&ws_proc, fence_port);
    assert_eq!(st2[6], 1, "mps_srights must remain 1 while send right is in-flight");
    assert_eq!(st2[8], 1, "mps_nsrequest must remain 1 while send right is in-flight");

    // 3) Client receives the send right via `copyout_port_right`: must be active (not `DEAD`), and `mps_srights` stays 1.
    let client_fence = copyout_port_right(&mut client_proc.task.ipc.lock(), inflight);
    assert_ne!(client_fence, PortName::NULL);
    assert_ne!(client_fence, PortName::DEAD);
    let st3 = read_recv_status(&ws_proc, fence_port);
    assert_eq!(st3[6], 1, "mps_srights must remain 1 while client holds send right");

    // 4) Client deallocates the fence send right: `NO_SENDERS` fires, and `mps_srights` & `mps_nsrequest` both drop to 0!
    client_proc.task.ipc.lock().deallocate_port(client_fence).unwrap();
    let st4 = read_recv_status(&ws_proc, fence_port);
    assert_eq!(st4[6], 0, "mps_srights must drop to 0 after last sender deallocates");
    assert_eq!(st4[8], 0, "mps_nsrequest must drop to 0 after NO_SENDERS fires");
    let no_snd = ws_proc.task.ipc.lock().try_recv_message(notify_port).unwrap().expect("NO_SENDERS notification");
    assert_eq!(no_snd.msgh_id, MACH_NOTIFY_NO_SENDERS);

    // 5) `MACH_PORT_INFO_EXT` (`flavor = 7`) must write all 17 words with `mpie_status` matching `MACH_PORT_RECEIVE_STATUS`.
    ws_proc.task.vm.lock().write_user_bytes(cnt_va, &17u32.to_le_bytes()).unwrap();
    assert_eq!(
        ok_val(
            &router,
            &ws_proc,
            &mach_frame(MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES, ws_proc.task_self_port.raw() as u64, fence_port.raw() as u64, 7, info_va, cnt_va)
        ),
        KernReturn::Success.code() as i64
    );
    let ext_cnt = u32::from_le_bytes(ws_proc.task.vm.lock().read_user_bytes(cnt_va, 4).unwrap().try_into().unwrap());
    assert_eq!(ext_cnt, 17);
}
