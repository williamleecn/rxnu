//! Wave 14 Track 1 — Darwin 25 (`xnu-12377.121.6`) `PROC_INFO_CALL_PIDFILEPORTINFO`
//! Full Flavor Parity Integration Tests (`PROC_PIDFILEPORTVNODEPATHINFO = 2`,
//! `PROC_PIDFILEPORTSOCKETINFO = 3`, `PROC_PIDFILEPORTPSHMINFO = 5`,
//! `PROC_PIDFILEPORTPIPEINFO = 6`, `PROC_PIDFDATALKINFO = 8`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::fdinfo_ext_consts;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::proc_info_consts::{
    PROC_INFO_CALL_PIDFDINFO, PROC_INFO_CALL_PIDFILEPORTINFO, PROC_PIDFDATALKINFO,
    PROC_PIDFDPIPEINFO, PROC_PIDFDPSHMINFO, PROC_PIDFDSOCKETINFO, PROC_PIDFDVNODEPATHINFO,
    PROC_PIDFILEPORTPIPEINFO, PROC_PIDFILEPORTPSHMINFO, PROC_PIDFILEPORTSOCKETINFO,
    PROC_PIDFILEPORTVNODEPATHINFO, PROX_FDTYPE_PIPE, PROX_FDTYPE_PSHM, PROX_FDTYPE_SOCKET,
    PROX_FDTYPE_VNODE, SIZEOF_PIPE_FDINFO, SIZEOF_PSHM_FDINFO, SIZEOF_SOCKET_FDINFO,
    SIZEOF_VNODE_FDINFOWITHPATH, SOCKINFO_TCP,
};
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_FILEPORT_MAKEPORT, SYS_OPEN, SYS_PIPE,
    SYS_PROC_INFO, SYS_PROC_INFO_EXTENDED_ID, SYS_SHM_OPEN, SYS_SOCKET,
};
use rxnu_bsd::vfs::{RamFs, O_CREAT, O_RDWR};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const USER_STACK_BASE_VA: u64 = 0x7FFF_5FBF_E000;
const USER_RSP_VA: u64 = 0x7FFF_5FBF_F000;
const PIF_COMPARE_UNIQUEID: u64 = 0x02;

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
        user_rsp: USER_RSP_VA,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn write_ext_stack_args(proc: &Arc<BsdProcess>, buf_va: u64, bufsz: u64) {
    let mut vm = proc.task.vm.lock();
    vm.write_user_bytes(USER_RSP_VA + 8, &buf_va.to_le_bytes())
        .unwrap();
    vm.write_user_bytes(USER_RSP_VA + 16, &bufsz.to_le_bytes())
        .unwrap();
}

fn make_fileport(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    stats: &mut SyscallStats,
    fd: i64,
    port_out_va: u64,
) -> u32 {
    let res = router.dispatch(
        proc,
        &bsd_frame(SYS_FILEPORT_MAKEPORT, fd as u64, port_out_va, 0, 0, 0, 0),
        stats,
    );
    assert!(
        matches!(res, SyscallAction::ReturnToUser(0)),
        "fileport_makeport(fd={fd}) failed: {res:?}"
    );
    let b = proc
        .task
        .vm
        .lock()
        .read_user_bytes(port_out_va, 4)
        .unwrap();
    let port = u32::from_le_bytes(b.try_into().unwrap());
    assert_ne!(port, 0);
    port
}

fn call_pidfileportinfo_ext(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    stats: &mut SyscallStats,
    pid: u32,
    flavor: u32,
    port: u32,
    flags: u64,
    ext_id: u64,
    buf_va: u64,
    bufsz: u64,
) -> SyscallAction {
    write_ext_stack_args(proc, buf_va, bufsz);
    router.dispatch(
        proc,
        &bsd_frame(
            SYS_PROC_INFO_EXTENDED_ID,
            PROC_INFO_CALL_PIDFILEPORTINFO as u64,
            pid as u64,
            flavor as u64,
            flags,
            ext_id,
            port as u64,
        ),
        stats,
    )
}

fn call_pidfdinfo_336(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    stats: &mut SyscallStats,
    flavor: i32,
    fd: i64,
    buf_va: u64,
    bufsz: u64,
) -> Vec<u8> {
    let res = router.dispatch(
        proc,
        &bsd_frame(
            SYS_PROC_INFO,
            PROC_INFO_CALL_PIDFDINFO as u64,
            proc.pid as u64,
            flavor as u64,
            fd as u64,
            buf_va,
            bufsz,
        ),
        stats,
    );
    assert!(
        matches!(res, SyscallAction::ReturnToUser(n) if n as u64 == bufsz),
        "proc_info(#336) pidfdinfo flavor={flavor} failed: {res:?}"
    );
    proc.task
        .vm
        .lock()
        .read_user_bytes(buf_va, bufsz as usize)
        .unwrap()
}

fn write_cstr(proc: &Arc<BsdProcess>, va: u64, s: &str) {
    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    proc.task.vm.lock().write_user_bytes(va, &bytes).unwrap();
}

#[test]
fn test_wave14_pidfileportinfo_constants_match_darwin25() {
    assert_eq!(PROC_PIDFILEPORTVNODEPATHINFO, 2);
    assert_eq!(PROC_PIDFILEPORTSOCKETINFO, 3);
    assert_eq!(PROC_PIDFILEPORTPSHMINFO, 5);
    assert_eq!(PROC_PIDFILEPORTPIPEINFO, 6);
    assert_eq!(PROC_PIDFDATALKINFO, 8);

    assert_eq!(
        fdinfo_ext_consts::PROC_PIDFILEPORTVNODEPATHINFO,
        PROC_PIDFILEPORTVNODEPATHINFO
    );
    assert_eq!(
        fdinfo_ext_consts::PROC_PIDFILEPORTSOCKETINFO,
        PROC_PIDFILEPORTSOCKETINFO
    );
    assert_eq!(
        fdinfo_ext_consts::PROC_PIDFILEPORTPSHMINFO,
        PROC_PIDFILEPORTPSHMINFO
    );
    assert_eq!(
        fdinfo_ext_consts::PROC_PIDFILEPORTPIPEINFO,
        PROC_PIDFILEPORTPIPEINFO
    );
    assert_eq!(fdinfo_ext_consts::PROC_PIDFDATALKINFO, PROC_PIDFDATALKINFO);

    assert_eq!(
        fdinfo_ext_consts::SIZEOF_PROC_FILEPORT_VNODEPATHINFO,
        SIZEOF_VNODE_FDINFOWITHPATH
    );
    assert_eq!(
        fdinfo_ext_consts::SIZEOF_PROC_FILEPORT_SOCKETINFO,
        SIZEOF_SOCKET_FDINFO
    );
    assert_eq!(
        fdinfo_ext_consts::SIZEOF_PROC_FILEPORT_PSHMINFO,
        SIZEOF_PSHM_FDINFO
    );
    assert_eq!(
        fdinfo_ext_consts::SIZEOF_PROC_FILEPORT_PIPEINFO,
        SIZEOF_PIPE_FDINFO
    );
}

#[test]
fn test_wave14_pidfileportinfo_all_four_flavors_and_errors() {
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(1410, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let buf_base = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3900_0000, false, true, 16_384, 0, VmProt::RW)
        .unwrap();
    let stack_va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(USER_STACK_BASE_VA, false, true, 8_192, 0, VmProt::RW)
        .unwrap();
    assert_eq!(stack_va, USER_STACK_BASE_VA);

    let path_va = buf_base;
    let shm_name_va = buf_base + 0x100;
    let port_va = buf_base + 0x200;
    let out_va = buf_base + 0x400;
    let fdinfo_va = buf_base + 0x1400;
    let unique_id = 0x5258_4E55_0000_0000u64 | (proc.pid as u64);

    // 1. Vnode FD + fileport
    let vnode_path = "/tmp/w14_fp_test.txt";
    write_cstr(&proc, path_va, vnode_path);
    let vnode_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, path_va, (O_CREAT | O_RDWR) as u64, 0o644, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd,
        other => panic!("open failed: {other:?}"),
    };
    let vnode_fp = make_fileport(&router, &proc, &mut stats, vnode_fd, port_va);

    // 2. Pipe FD + fileport
    let (pipe_rfd, _pipe_wfd) = match router.dispatch(
        &proc,
        &bsd_frame(SYS_PIPE, 0, 0, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnDualToUser(r, w) if r >= 0 => (r, w),
        other => panic!("pipe failed: {other:?}"),
    };
    let pipe_fp = make_fileport(&router, &proc, &mut stats, pipe_rfd, port_va);

    // 3. Socket FD (AF_INET=2, SOCK_STREAM=1) + fileport
    let sock_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_SOCKET, 2, 1, 6, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd,
        other => panic!("socket failed: {other:?}"),
    };
    let sock_fp = make_fileport(&router, &proc, &mut stats, sock_fd, port_va);

    // 4. POSIX shm FD + fileport
    write_cstr(&proc, shm_name_va, "/w14_pshm_test");
    let pshm_fd = match router.dispatch(
        &proc,
        &bsd_frame(
            SYS_SHM_OPEN,
            shm_name_va,
            (O_CREAT | O_RDWR) as u64,
            0o600,
            0,
            0,
            0,
        ),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd,
        other => panic!("shm_open failed: {other:?}"),
    };
    let pshm_fp = make_fileport(&router, &proc, &mut stats, pshm_fd, port_va);

    // --- Size probes (`buffer_va == 0`) ---
    for (flavor, fp, want) in [
        (
            PROC_PIDFILEPORTVNODEPATHINFO,
            vnode_fp,
            SIZEOF_VNODE_FDINFOWITHPATH as i64,
        ),
        (
            PROC_PIDFILEPORTSOCKETINFO,
            sock_fp,
            SIZEOF_SOCKET_FDINFO as i64,
        ),
        (
            PROC_PIDFILEPORTPSHMINFO,
            pshm_fp,
            SIZEOF_PSHM_FDINFO as i64,
        ),
        (
            PROC_PIDFILEPORTPIPEINFO,
            pipe_fp,
            SIZEOF_PIPE_FDINFO as i64,
        ),
    ] {
        let probe = call_pidfileportinfo_ext(
            &router,
            &proc,
            &mut stats,
            proc.pid,
            flavor,
            fp,
            PIF_COMPARE_UNIQUEID,
            unique_id,
            0,
            0,
        );
        assert!(
            matches!(probe, SyscallAction::ReturnToUser(n) if n == want),
            "size probe failed for flavor={flavor}: got {probe:?}, want {want}"
        );
    }

    // --- Undersized buffer returns `ENOMEM` ---
    for (flavor, fp, sz) in [
        (PROC_PIDFILEPORTVNODEPATHINFO, vnode_fp, SIZEOF_VNODE_FDINFOWITHPATH),
        (PROC_PIDFILEPORTSOCKETINFO, sock_fp, SIZEOF_SOCKET_FDINFO),
        (PROC_PIDFILEPORTPSHMINFO, pshm_fp, SIZEOF_PSHM_FDINFO),
        (PROC_PIDFILEPORTPIPEINFO, pipe_fp, SIZEOF_PIPE_FDINFO),
    ] {
        let res = call_pidfileportinfo_ext(
            &router,
            &proc,
            &mut stats,
            proc.pid,
            flavor,
            fp,
            0,
            0,
            out_va,
            (sz - 1) as u64,
        );
        assert!(
            matches!(res, SyscallAction::ReturnBsdError(e) if e == Errno::Enomem.code()),
            "expected ENOMEM for undersized flavor={flavor}, got {res:?}"
        );
    }

    // --- Wrong backing kind returns `EBADF` ---
    for (flavor, wrong_fp) in [
        (PROC_PIDFILEPORTVNODEPATHINFO, pipe_fp),
        (PROC_PIDFILEPORTVNODEPATHINFO, sock_fp),
        (PROC_PIDFILEPORTVNODEPATHINFO, pshm_fp),
        (PROC_PIDFILEPORTPIPEINFO, vnode_fp),
        (PROC_PIDFILEPORTSOCKETINFO, pipe_fp),
        (PROC_PIDFILEPORTPSHMINFO, sock_fp),
    ] {
        let res = call_pidfileportinfo_ext(
            &router,
            &proc,
            &mut stats,
            proc.pid,
            flavor,
            wrong_fp,
            0,
            0,
            out_va,
            SIZEOF_VNODE_FDINFOWITHPATH as u64,
        );
        assert!(
            matches!(res, SyscallAction::ReturnBsdError(e) if e == Errno::Ebadf.code()),
            "expected EBADF for flavor={flavor} on wrong fileport, got {res:?}"
        );
    }

    // --- Full payload parity with `#336 proc_info(PROC_INFO_CALL_PIDFDINFO)` ---
    // Vnode
    let fp_vnode_res = call_pidfileportinfo_ext(
        &router,
        &proc,
        &mut stats,
        proc.pid,
        PROC_PIDFILEPORTVNODEPATHINFO,
        vnode_fp,
        PIF_COMPARE_UNIQUEID,
        unique_id,
        out_va,
        SIZEOF_VNODE_FDINFOWITHPATH as u64,
    );
    assert!(matches!(fp_vnode_res, SyscallAction::ReturnToUser(1200)));
    let fp_vnode = proc
        .task
        .vm
        .lock()
        .read_user_bytes(out_va, SIZEOF_VNODE_FDINFOWITHPATH)
        .unwrap();
    let fd_vnode = call_pidfdinfo_336(
        &router,
        &proc,
        &mut stats,
        PROC_PIDFDVNODEPATHINFO,
        vnode_fd,
        fdinfo_va,
        SIZEOF_VNODE_FDINFOWITHPATH as u64,
    );
    assert_eq!(
        u32::from_le_bytes(fp_vnode[16..20].try_into().unwrap()),
        PROX_FDTYPE_VNODE
    );
    assert_eq!(&fp_vnode[176..176 + vnode_path.len()], vnode_path.as_bytes());
    assert_eq!(&fp_vnode[24..], &fd_vnode[24..]);

    // Pipe
    let fp_pipe_res = call_pidfileportinfo_ext(
        &router,
        &proc,
        &mut stats,
        proc.pid,
        PROC_PIDFILEPORTPIPEINFO,
        pipe_fp,
        0,
        0,
        out_va,
        SIZEOF_PIPE_FDINFO as u64,
    );
    assert!(matches!(fp_pipe_res, SyscallAction::ReturnToUser(184)));
    let fp_pipe = proc
        .task
        .vm
        .lock()
        .read_user_bytes(out_va, SIZEOF_PIPE_FDINFO)
        .unwrap();
    let fd_pipe = call_pidfdinfo_336(
        &router,
        &proc,
        &mut stats,
        PROC_PIDFDPIPEINFO,
        pipe_rfd,
        fdinfo_va,
        SIZEOF_PIPE_FDINFO as u64,
    );
    assert_eq!(
        u32::from_le_bytes(fp_pipe[16..20].try_into().unwrap()),
        PROX_FDTYPE_PIPE
    );
    assert_eq!(&fp_pipe[160..176], &fd_pipe[160..176]);

    // Socket
    let fp_sock_res = call_pidfileportinfo_ext(
        &router,
        &proc,
        &mut stats,
        proc.pid,
        PROC_PIDFILEPORTSOCKETINFO,
        sock_fp,
        0,
        0,
        out_va,
        SIZEOF_SOCKET_FDINFO as u64,
    );
    assert!(matches!(fp_sock_res, SyscallAction::ReturnToUser(792)));
    let fp_sock = proc
        .task
        .vm
        .lock()
        .read_user_bytes(out_va, SIZEOF_SOCKET_FDINFO)
        .unwrap();
    let fd_sock = call_pidfdinfo_336(
        &router,
        &proc,
        &mut stats,
        PROC_PIDFDSOCKETINFO,
        sock_fd,
        fdinfo_va,
        SIZEOF_SOCKET_FDINFO as u64,
    );
    assert_eq!(
        u32::from_le_bytes(fp_sock[16..20].try_into().unwrap()),
        PROX_FDTYPE_SOCKET
    );
    assert_eq!(
        i32::from_le_bytes(fp_sock[24 + 232..24 + 236].try_into().unwrap()),
        SOCKINFO_TCP
    );
    assert_eq!(&fp_sock[24..], &fd_sock[24..]);

    // POSIX shm
    let fp_pshm_res = call_pidfileportinfo_ext(
        &router,
        &proc,
        &mut stats,
        proc.pid,
        PROC_PIDFILEPORTPSHMINFO,
        pshm_fp,
        0,
        0,
        out_va,
        SIZEOF_PSHM_FDINFO as u64,
    );
    assert!(matches!(fp_pshm_res, SyscallAction::ReturnToUser(1192)));
    let fp_pshm = proc
        .task
        .vm
        .lock()
        .read_user_bytes(out_va, SIZEOF_PSHM_FDINFO)
        .unwrap();
    let fd_pshm = call_pidfdinfo_336(
        &router,
        &proc,
        &mut stats,
        PROC_PIDFDPSHMINFO,
        pshm_fd,
        fdinfo_va,
        SIZEOF_PSHM_FDINFO as u64,
    );
    assert_eq!(
        u32::from_le_bytes(fp_pshm[16..20].try_into().unwrap()),
        PROX_FDTYPE_PSHM
    );
    assert_eq!(&fp_pshm[24..], &fd_pshm[24..]);

    // --- Fileport remains queryable after original FD is closed ---
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_CLOSE, vnode_fd as u64, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let after_close = call_pidfileportinfo_ext(
        &router,
        &proc,
        &mut stats,
        proc.pid,
        PROC_PIDFILEPORTVNODEPATHINFO,
        vnode_fp,
        0,
        0,
        out_va,
        SIZEOF_VNODE_FDINFOWITHPATH as u64,
    );
    assert!(matches!(after_close, SyscallAction::ReturnToUser(1200)));

    // --- Invalid port returns `EBADF`; unknown PID returns `ESRCH` ---
    let bad_port = call_pidfileportinfo_ext(
        &router,
        &proc,
        &mut stats,
        proc.pid,
        PROC_PIDFILEPORTPIPEINFO,
        0xDEAD_BEEF,
        0,
        0,
        out_va,
        SIZEOF_PIPE_FDINFO as u64,
    );
    assert!(matches!(bad_port, SyscallAction::ReturnBsdError(e) if e == Errno::Ebadf.code()));

    let bad_pid = call_pidfileportinfo_ext(
        &router,
        &proc,
        &mut stats,
        999_999,
        PROC_PIDFILEPORTPIPEINFO,
        pipe_fp,
        0,
        0,
        out_va,
        SIZEOF_PIPE_FDINFO as u64,
    );
    assert!(matches!(bad_pid, SyscallAction::ReturnBsdError(e) if e == Errno::Esrch.code()));
}
