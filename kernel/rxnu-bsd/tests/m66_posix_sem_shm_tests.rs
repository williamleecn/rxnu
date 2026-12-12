//! Stage M66 (`v12.1.0`) — Host Unit & Integration Tests for Darwin / POSIX Named Semaphores
//! (`#268..#273`, `#420`) & Persistent `shm_open` (`#266/#267` `FD_CLOEXEC` & Deferred Unlink Reclamation).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::posix_sem_consts::{PSEMNAMLEN, SEM_VALUE_MAX};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_SEM_CLOSE, SYS_SEM_OPEN, SYS_SEM_POST, SYS_SEM_TRYWAIT,
    SYS_SEM_UNLINK, SYS_SEM_WAIT, SYS_SHM_OPEN, SYS_SHM_UNLINK, SYS_SYSCTL,
};
use rxnu_bsd::vfs::consts::{O_CREAT, O_EXCL, O_RDWR};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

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
fn test_m66_posix_sem_open_excl_namelen_trywait_overflow_deferred_unlink_and_shm_cloexec() {
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc_a = BsdProcess::spawn_new(6601, 0, Arc::clone(&vfs), false);
    let proc_b = BsdProcess::spawn_new(6602, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let scratch_va = 0x3000_0000u64;
    proc_a
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(scratch_va, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    proc_b
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(scratch_va, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    // 1. Over-length name (> 31 bytes `PSEMNAMLEN`) -> `ENAMETOOLONG (63)`; value > `SEM_VALUE_MAX` -> `EINVAL (22)`!
    let too_long = format!("/{}", "s".repeat(PSEMNAMLEN + 1));
    proc_a
        .task
        .vm
        .lock()
        .write_user_bytes(scratch_va, &[too_long.as_bytes(), &[0]].concat())
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &proc_a,
            &bsd_frame(SYS_SEM_OPEN, scratch_va, (O_CREAT | O_EXCL) as u64, 0o600, 1, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(code) if code == Errno::Enametoolong.code()
    ));

    let sem_name = b"/rxnu_m66_sem\0";
    proc_a
        .task
        .vm
        .lock()
        .write_user_bytes(scratch_va, sem_name)
        .unwrap();
    proc_b
        .task
        .vm
        .lock()
        .write_user_bytes(scratch_va, sem_name)
        .unwrap();

    assert!(matches!(
        router.dispatch(
            &proc_a,
            &bsd_frame(
                SYS_SEM_OPEN,
                scratch_va,
                O_CREAT as u64,
                0o600,
                (SEM_VALUE_MAX + 1) as u64,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(code) if code == Errno::Einval.code()
    ));

    // 2. Create with initial value 1 in `proc_a`, verify `O_CREAT | O_EXCL` fails with `EEXIST (17)`, open in `proc_b`!
    let h_a = match router.dispatch(
        &proc_a,
        &bsd_frame(SYS_SEM_OPEN, scratch_va, (O_CREAT | O_EXCL) as u64, 0o644, 1, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(h) => h as u64,
        other => panic!("sem_open A failed: {:?}", other),
    };
    assert!(matches!(
        router.dispatch(
            &proc_a,
            &bsd_frame(SYS_SEM_OPEN, scratch_va, (O_CREAT | O_EXCL) as u64, 0o644, 1, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(code) if code == Errno::Eexist.code()
    ));
    let h_b = match router.dispatch(
        &proc_b,
        &bsd_frame(SYS_SEM_OPEN, scratch_va, 0, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(h) => h as u64,
        other => panic!("sem_open B failed: {:?}", other),
    };

    // Regular FD (`0`) passed to `sem_close` or `sem_trywait` MUST return `EBADF (9)`!
    assert!(matches!(
        router.dispatch(&proc_a, &bsd_frame(SYS_SEM_TRYWAIT, 0, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnBsdError(code) if code == Errno::Ebadf.code()
    ));

    // 3. `proc_a` `sem_wait` consumes 1 -> 0; `proc_b` `sem_trywait` returns `EAGAIN (35)`; `proc_a` `sem_post` -> `proc_b` `sem_trywait` succeeds!
    assert!(matches!(
        router.dispatch(&proc_a, &bsd_frame(SYS_SEM_WAIT, h_a, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&proc_b, &bsd_frame(SYS_SEM_TRYWAIT, h_b, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnBsdError(code) if code == Errno::Eagain.code()
    ));
    assert!(matches!(
        router.dispatch(&proc_a, &bsd_frame(SYS_SEM_POST, h_a, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&proc_b, &bsd_frame(SYS_SEM_TRYWAIT, h_b, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    // 4. `sem_unlink` removes from namespace (`ENOENT` on new open), while `h_a` & `h_b` keep working until both `sem_close`!
    assert!(matches!(
        router.dispatch(&proc_a, &bsd_frame(SYS_SEM_UNLINK, scratch_va, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&proc_a, &bsd_frame(SYS_SEM_OPEN, scratch_va, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnBsdError(code) if code == Errno::Enoent.code()
    ));
    assert!(matches!(
        router.dispatch(&proc_a, &bsd_frame(SYS_SEM_POST, h_a, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&proc_b, &bsd_frame(SYS_SEM_TRYWAIT, h_b, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    // Fork inheritance & `exec`/`close_all` cleanup check:
    vfs.posix_sem.clone_handles_for_fork(proc_a.pid, 6699);
    assert!(vfs.posix_sem.lookup_handle(6699, h_a as i32).is_ok());
    vfs.posix_sem.close_all_for_pid(6699);

    assert!(matches!(
        router.dispatch(&proc_a, &bsd_frame(SYS_SEM_CLOSE, h_a, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&proc_b, &bsd_frame(SYS_SEM_CLOSE, h_b, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    // 5. `shm_open` (`#266`) unconditionally sets `FD_CLOEXEC` (`posix_shm.c:483`) while object persists in namespace across `close_cloexec_on_exec`!
    let shm_name = b"/rxnu_m66_shm\0";
    proc_a
        .task
        .vm
        .lock()
        .write_user_bytes(scratch_va + 128, shm_name)
        .unwrap();
    let shm_fd = match router.dispatch(
        &proc_a,
        &bsd_frame(
            SYS_SHM_OPEN,
            scratch_va + 128,
            (O_CREAT | O_RDWR) as u64,
            0o600,
            0,
            0,
            0,
        ),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) => fd as i32,
        other => panic!("shm_open failed: {:?}", other),
    };
    proc_a.fds.lock().close_cloexec_on_exec();
    assert!(
        proc_a.fds.lock().get_posix_shm(shm_fd).is_none(),
        "shm_open FD must carry FD_CLOEXEC by default per Darwin posix_shm.c"
    );
    // Named POSIX SHM object persists after FD close until `shm_unlink`!
    let shm_fd2 = match router.dispatch(
        &proc_a,
        &bsd_frame(SYS_SHM_OPEN, scratch_va + 128, O_RDWR as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) => fd as i32,
        other => panic!("re-open persistent shm failed: {:?}", other),
    };
    assert!(proc_a.fds.lock().get_posix_shm(shm_fd2).is_some());
    assert!(matches!(
        router.dispatch(&proc_a, &bsd_frame(SYS_SHM_UNLINK, scratch_va + 128, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    // 6. Query `sysctl kern.posix_sem_shm_summary` (`[1, 147]`)!
    let mib_va = scratch_va + 512;
    let out_va = scratch_va + 544;
    let len_va = scratch_va + 960;
    {
        let mut vm = proc_a.task.vm.lock();
        vm.write_user_bytes(mib_va, &[1i32.to_le_bytes(), 147i32.to_le_bytes()].concat())
            .unwrap();
        vm.write_user_bytes(len_va, &256u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(&proc_a, &bsd_frame(SYS_SYSCTL, mib_va, 2, out_va, len_va, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let summary = proc_a.task.vm.lock().read_user_cstring(out_va, 256).unwrap();
    assert!(summary.contains("sem_reclaimed=1"), "summary={}", summary);
    assert!(summary.contains("shm_opens=2 shm_unlinks=1"), "summary={}", summary);
}
