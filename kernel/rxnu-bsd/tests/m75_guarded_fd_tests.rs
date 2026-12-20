//! Stage M75 (`v14.0.0` GA) — Host Integration Tests for Darwin `guarded_fd`
//! (`#441..#444`, `#485..#487`) Fine-Grained Descriptor Guards, Immutable Close-on-Fork,
//! Guard Rotation, and `sysctl kern.guarded_fd_summary` (`[1, 156]`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CHANGE_FDGUARD_NP, SYS_CLOSE, SYS_DUP, SYS_DUP2,
    SYS_GUARDED_CLOSE_NP, SYS_GUARDED_OPEN_NP, SYS_GUARDED_PWRITE_NP, SYS_GUARDED_WRITEV_NP,
    SYS_GUARDED_WRITE_NP, SYS_OPEN, SYS_PREAD, SYS_READ, SYS_SYSCTL, SYS_WRITE,
};
use rxnu_bsd::vfs::{
    RamFs, GUARD_CLOSE, GUARD_DUP, GUARD_FILEPORT, GUARD_WRITE, O_CREAT, O_RDWR, O_TRUNC,
};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_FILEPORT_MAKEPORT_CMD: u32 = 430;
const KERN_GUARDED_FD_SUMMARY_OID: i32 = 156;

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

#[test]
fn test_m75_guarded_fd_eperm_traps_guarded_writes_fork_drop_rotation_and_sysctl() {
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(7501, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3600_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    let (path_va, plain_path_va) = (va, va + 0x40);
    let (guard1_va, guard2_va, bad_guard_va, fp_out_va) =
        (va + 0x80, va + 0x88, va + 0x90, va + 0x98);
    let (wbuf_va, pbuf_va, iov0_va, iov1_va, iov_arr_va, rbuf_va) =
        (va + 0x100, va + 0x120, va + 0x140, va + 0x160, va + 0x180, va + 0x200);

    let guard1: u64 = 0x5258_4E55_4752_4431;
    let guard2: u64 = 0x5258_4E55_4752_4432;
    let bad_guard: u64 = 0xBAD0_4755_4152_4400;
    let gflags_all: u32 = GUARD_CLOSE | GUARD_DUP | GUARD_FILEPORT | GUARD_WRITE;
    let open_flags = (O_CREAT | O_RDWR | O_TRUNC | rxnu_bsd::vfs::O_CLOEXEC) as u64;

    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(path_va, b"/tmp/m75_guarded.bin\0").unwrap();
        vm.write_user_bytes(plain_path_va, b"/tmp/m75_plain.bin\0").unwrap();
        vm.write_user_bytes(guard1_va, &guard1.to_le_bytes()).unwrap();
        vm.write_user_bytes(guard2_va, &guard2.to_le_bytes()).unwrap();
        vm.write_user_bytes(bad_guard_va, &bad_guard.to_le_bytes()).unwrap();
        vm.write_user_bytes(wbuf_va, b"HELLO_").unwrap();
        vm.write_user_bytes(pbuf_va, b"GA14").unwrap();
        vm.write_user_bytes(iov0_va, b"RXNU").unwrap();
        vm.write_user_bytes(iov1_va, b"_M75").unwrap();

        let mut iov_raw = [0u8; 32];
        iov_raw[0..8].copy_from_slice(&iov0_va.to_le_bytes());
        iov_raw[8..16].copy_from_slice(&4u64.to_le_bytes());
        iov_raw[16..24].copy_from_slice(&iov1_va.to_le_bytes());
        iov_raw[24..32].copy_from_slice(&4u64.to_le_bytes());
        vm.write_user_bytes(iov_arr_va, &iov_raw).unwrap();
    }

    // 1. `#441 guarded_open_np` (`GUARD_CLOSE | GUARD_DUP | GUARD_FILEPORT | GUARD_WRITE`) + plain `#5 open`
    let gfd = match router.dispatch(
        &proc,
        &bsd_frame(
            SYS_GUARDED_OPEN_NP,
            path_va,
            guard1_va,
            gflags_all as u64,
            open_flags,
            0o600,
            0,
        ),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
        other => panic!("guarded_open_np failed: {:?}", other),
    };
    let plain_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, plain_path_va, open_flags, 0o600, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
        other => panic!("open plain failed: {:?}", other),
    };

    // 2. Verify `EPERM` on unguarded `#6 close`, `#41 dup`, `#90 dup2` onto guarded target,
    //    `#430 fileport_makeport`, unguarded `#4 write`, and `#485 guarded_write_np` mismatch.
    let eperm_code = Errno::Eperm.code();
    for frame in [
        bsd_frame(SYS_CLOSE, gfd, 0, 0, 0, 0, 0),
        bsd_frame(SYS_DUP, gfd, 0, 0, 0, 0, 0),
        bsd_frame(SYS_DUP2, plain_fd, gfd, 0, 0, 0, 0),
        bsd_frame(SYS_FILEPORT_MAKEPORT_CMD, gfd, fp_out_va, 0, 0, 0, 0),
        bsd_frame(SYS_WRITE, gfd, wbuf_va, 6, 0, 0, 0),
        bsd_frame(SYS_GUARDED_WRITE_NP, gfd, bad_guard_va, wbuf_va, 6, 0, 0),
    ] {
        assert!(matches!(
            router.dispatch(&proc, &frame, &mut stats),
            SyscallAction::ReturnBsdError(c) if c == eperm_code
        ));
    }

    // 3. Valid `#485 guarded_write_np`, `#487 guarded_writev_np`, and `#486 guarded_pwrite_np`
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_GUARDED_WRITE_NP, gfd, guard1_va, wbuf_va, 6, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(6)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_GUARDED_WRITEV_NP, gfd, guard1_va, iov_arr_va, 2, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(8)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_GUARDED_PWRITE_NP, gfd, guard1_va, pbuf_va, 4, 6, 0), &mut stats),
        SyscallAction::ReturnToUser(4)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_PREAD, gfd, rbuf_va, 14, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(14)
    ));
    assert_eq!(
        &proc.task.vm.lock().read_user_bytes(rbuf_va, 14).unwrap(),
        b"HELLO_GA14_M75"
    );

    // 4. Immutable close-on-fork: `clone_for_fork` drops `GUARD_CLOSE` FDs while keeping unguarded FDs
    let forked_fds = proc.fds.lock().clone_for_fork();
    assert_eq!(forked_fds.stat_fd(gfd as i32), Err(Errno::Ebadf));
    assert!(forked_fds.stat_fd(plain_fd as i32).is_ok());

    // 5. `#444 change_fdguard_np` guard rotation (`guard1 -> guard2`) + `#442 guarded_close_np`
    let gflags_rot: u32 = GUARD_CLOSE | GUARD_WRITE;
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_CHANGE_FDGUARD_NP, gfd, guard1_va, gflags_all as u64, guard2_va, gflags_rot as u64, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_GUARDED_CLOSE_NP, gfd, guard1_va, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnBsdError(c) if c == eperm_code
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_GUARDED_CLOSE_NP, gfd, guard2_va, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let ebadf_code = Errno::Ebadf.code();
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_READ, gfd, rbuf_va, 4, 0, 0, 0), &mut stats),
        SyscallAction::ReturnBsdError(c) if c == ebadf_code
    ));

    // 6. `sysctl kern.guarded_fd_summary` (`[1, 156]`)
    let (mib_va, len_va, sum_va) = (va + 0x400, va + 0x410, va + 0x440);
    proc.task
        .vm
        .lock()
        .write_user_bytes(
            mib_va,
            &[1i32.to_le_bytes(), KERN_GUARDED_FD_SUMMARY_OID.to_le_bytes()].concat(),
        )
        .unwrap();
    proc.task.vm.lock().write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let slen = u64::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap(),
    ) as usize;
    let sraw = proc.task.vm.lock().read_user_bytes(sum_va, slen.saturating_sub(1)).unwrap();
    let summary = core::str::from_utf8(&sraw).unwrap();
    for needle in ["opens=1", "closes=1", "writes=3", "changes=1", "violations=7"] {
        assert!(summary.contains(needle), "missing {} in {}", needle, summary);
    }
}
