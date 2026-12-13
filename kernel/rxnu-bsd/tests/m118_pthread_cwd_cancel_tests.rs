//! Stage M118 (`v22.3.0`) — External Host Integration Tests for Darwin Thread Signal
//! Suppression & POSIX Deferred Cancellation (`#331 __disable_threadsignal`,
//! `#332 __pthread_markcancel`, `#333 __pthread_canceled`), Per-Thread Working Directory
//! Isolation (`#348 __pthread_chdir`, `#349 __pthread_fchdir` including `fd = -1` reset),
//! `#61 chroot` Root Jail Clamping, Process-Exit Cleanup, and `sysctl [1, 199]` Telemetry.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::pthread_cwd_cancel::{
    PthreadCwdCancelSubsystem, CHROOT_SUPERUSER_EUID, KERN_PTHREAD_CWD_CANCEL_SUMMARY_OID,
    PTHREAD_CANCELED_DISABLE, PTHREAD_CANCELED_ENABLE, PTHREAD_CANCELED_QUERY,
    PTHREAD_FCHDIR_RESET_FD, PTHREAD_PATH_MAX, PTHREAD_ROOT_DIR, PTHREAD_SELF_PORT_SENTINEL,
    SYS_CHROOT, SYS_DISABLE_THREADSIGNAL, SYS_PTHREAD_CANCELED, SYS_PTHREAD_CHDIR,
    SYS_PTHREAD_FCHDIR, SYS_PTHREAD_MARKCANCEL,
};
use rxnu_bsd::vfs::{FdTable, RamFs, O_CREAT, O_DIRECTORY, O_RDONLY, O_RDWR};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;

fn bsd_frame(num: u32, a0: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: 0,
        arg2_rdx: 0,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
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
fn test_m118_01_pthread_cwd_cancel_constants() {
    assert_eq!(SYS_CHROOT, 61);
    assert_eq!(SYS_DISABLE_THREADSIGNAL, 331);
    assert_eq!(SYS_PTHREAD_MARKCANCEL, 332);
    assert_eq!(SYS_PTHREAD_CANCELED, 333);
    assert_eq!(SYS_PTHREAD_CHDIR, 348);
    assert_eq!(SYS_PTHREAD_FCHDIR, 349);
    assert_eq!(KERN_PTHREAD_CWD_CANCEL_SUMMARY_OID, 199);
    assert_eq!(PTHREAD_CANCELED_QUERY, 0);
    assert_eq!(PTHREAD_CANCELED_ENABLE, 1);
    assert_eq!(PTHREAD_CANCELED_DISABLE, 2);
    assert_eq!(PTHREAD_FCHDIR_RESET_FD, -1);
    assert_eq!(
        (PTHREAD_PATH_MAX, CHROOT_SUPERUSER_EUID, PTHREAD_SELF_PORT_SENTINEL, PTHREAD_ROOT_DIR),
        (1024, 0, 1, "/")
    );
}

#[test]
fn test_m118_02_disable_threadsignal_raw_per_thread_isolation() {
    let sub = PthreadCwdCancelSubsystem::new();
    let (pid, tid_a, tid_b) = (11801u32, 0x10_0001u64, 0x10_0002u64);

    assert!(!sub.is_threadsignal_disabled(pid, tid_a));
    assert!(!sub.is_threadsignal_disabled(pid, tid_b));

    sub.disable_threadsignal_raw(pid, tid_a, true);
    assert!(sub.is_threadsignal_disabled(pid, tid_a));
    assert!(!sub.is_threadsignal_disabled(pid, tid_b));

    sub.disable_threadsignal_raw(pid, tid_a, false);
    assert!(!sub.is_threadsignal_disabled(pid, tid_a));
    assert_eq!(sub.disable_sig_calls_count(), 2);
}

#[test]
fn test_m118_03_markcancel_and_pthread_canceled_state_machine() {
    let sub = PthreadCwdCancelSubsystem::new();
    let (pid, tid, other_tid, port_key) = (11802u32, 0x20_0001u64, 0x20_0002u64, 0x77u64);

    assert_eq!(sub.markcancel_raw(pid, 0), Err(Errno::Einval));
    assert_eq!(sub.markcancel_calls_count(), 0);

    // Before `markcancel_raw`, query returns `Err(Errno::Einval)`.
    assert_eq!(
        sub.pthread_canceled_raw(pid, tid, None, PTHREAD_CANCELED_QUERY),
        Err(Errno::Einval)
    );

    // After `markcancel_raw(pid, tid)`, query succeeds while enabled, fails when disabled, and
    // succeeds again once re-enabled.
    assert_eq!(sub.markcancel_raw(pid, tid), Ok(()));
    assert_eq!(sub.pthread_canceled_raw(pid, tid, None, PTHREAD_CANCELED_QUERY), Ok(()));

    assert_eq!(sub.pthread_canceled_raw(pid, tid, None, PTHREAD_CANCELED_DISABLE), Ok(()));
    assert_eq!(
        sub.pthread_canceled_raw(pid, tid, None, PTHREAD_CANCELED_QUERY),
        Err(Errno::Einval)
    );

    assert_eq!(sub.pthread_canceled_raw(pid, tid, None, PTHREAD_CANCELED_ENABLE), Ok(()));
    assert_eq!(sub.pthread_canceled_raw(pid, tid, None, PTHREAD_CANCELED_QUERY), Ok(()));

    // Port-key cancellation lookup also resolves cleanly for a matching `port_key_opt`.
    assert_eq!(sub.markcancel_raw(pid, port_key), Ok(()));
    assert_eq!(
        sub.pthread_canceled_raw(pid, other_tid, Some(port_key), PTHREAD_CANCELED_QUERY),
        Ok(())
    );
    assert_eq!(sub.pthread_canceled_raw(pid, tid, None, 99), Err(Errno::Einval));
    assert_eq!(sub.pthread_canceled_raw(pid, tid, None, -1), Err(Errno::Einval));
}

#[test]
fn test_m118_04_per_thread_cwd_override_isolation_and_validation() {
    let sub = PthreadCwdCancelSubsystem::new();
    let (pid, tid_a, tid_b) = (11803u32, 0x30_0001u64, 0x30_0002u64);
    let proc_cwd = "/var/root";

    assert_eq!(sub.thread_cwd_override(pid, tid_a), None);
    assert_eq!(sub.effective_cwd(pid, tid_a, proc_cwd), "/var/root");

    assert_eq!(sub.set_thread_cwd_raw(pid, tid_a, "/tmp//m118_worker/"), Ok(()));
    assert_eq!(sub.active_thread_cwds_count(), 1);
    assert_eq!(sub.thread_cwd_override(pid, tid_a), Some(String::from("/tmp/m118_worker")));
    assert_eq!(sub.effective_cwd(pid, tid_a, proc_cwd), "/tmp/m118_worker");
    assert_eq!(sub.effective_cwd(pid, tid_b, proc_cwd), "/var/root");

    let oversized = format!("/{}", "d".repeat(PTHREAD_PATH_MAX));
    for bad_dir in ["", "relative/dir", oversized.as_str()] {
        assert_eq!(sub.set_thread_cwd_raw(pid, tid_a, bad_dir), Err(Errno::Einval));
    }

    sub.clear_thread_cwd_raw(pid, tid_a);
    assert_eq!(sub.active_thread_cwds_count(), 0);
    assert_eq!(sub.thread_cwd_override(pid, tid_a), None);
    assert_eq!(sub.effective_cwd(pid, tid_a, proc_cwd), "/var/root");
}

#[test]
fn test_m118_05_chroot_raw_privilege_gate_and_validation() {
    let sub = PthreadCwdCancelSubsystem::new();
    let pid = 11805u32;

    assert_eq!(sub.chroot_jail_for_pid(pid), None);
    assert_eq!(sub.chroot_raw(NON_ROOT_EUID, pid, "/var/empty"), Err(Errno::Eperm));

    let oversized = format!("/{}", "j".repeat(PTHREAD_PATH_MAX));
    for bad_dir in ["", "relative/jail", oversized.as_str()] {
        assert_eq!(sub.chroot_raw(CHROOT_SUPERUSER_EUID, pid, bad_dir), Err(Errno::Einval));
    }
    assert_eq!(sub.active_chroots_count(), 0);

    assert_eq!(sub.chroot_raw(CHROOT_SUPERUSER_EUID, pid, "/var//jail_m118/"), Ok(()));
    assert_eq!(sub.active_chroots_count(), 1);
    assert_eq!(sub.chroot_jail_for_pid(pid), Some(String::from("/var/jail_m118")));
}

#[test]
fn test_m118_06_clamp_to_chroot_escape_prevention() {
    let sub = PthreadCwdCancelSubsystem::new();
    let (jailed_pid, unjailed_pid) = (11806u32, 11807u32);

    sub.chroot_raw(0, jailed_pid, "/var/jail").unwrap();

    assert_eq!(sub.clamp_to_chroot(unjailed_pid, "/etc/passwd"), "/etc/passwd");
    assert_eq!(sub.clamp_to_chroot(jailed_pid, "/var/jail"), "/var/jail");
    assert_eq!(sub.clamp_to_chroot(jailed_pid, "/var/jail/usr/bin"), "/var/jail/usr/bin");

    // Ancestor paths (`"/"`, `"/var"`, `..` traversal) clamp back to the jail root `"/var/jail"`.
    assert_eq!(sub.clamp_to_chroot(jailed_pid, "/"), "/var/jail");
    assert_eq!(sub.clamp_to_chroot(jailed_pid, "/var"), "/var/jail");
    assert_eq!(sub.clamp_to_chroot(jailed_pid, "/var/jail/../../.."), "/var/jail");

    // Paths outside the jail hierarchy (including prefix-Lookalike `"/var/jail_escape"`) rebase inside jail.
    assert_eq!(sub.clamp_to_chroot(jailed_pid, "/etc/hosts"), "/var/jail/etc/hosts");
    assert_eq!(
        sub.clamp_to_chroot(jailed_pid, "/var/jail_escape/secret"),
        "/var/jail/var/jail_escape/secret"
    );
}

#[test]
fn test_m118_07_on_process_exit_cleanup_and_format_summary() {
    let sub = PthreadCwdCancelSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "thread_cwds=0 chroots=0 disable_sig_calls=0 markcancel_calls=0 canceled_calls=0 thread_chdir_calls=0 chroot_calls=0"
    );

    let (pid_exit, pid_keep) = (11870u32, 11871u32);
    let (tid_e, tid_k) = (0x70_0001u64, 0x71_0001u64);

    sub.disable_threadsignal_raw(pid_exit, tid_e, true);
    sub.markcancel_raw(pid_exit, tid_e).unwrap();
    assert_eq!(sub.pthread_canceled_raw(pid_exit, tid_e, None, PTHREAD_CANCELED_QUERY), Ok(()));
    sub.set_thread_cwd_raw(pid_exit, tid_e, "/tmp/exit_cwd").unwrap();
    sub.chroot_raw(0, pid_exit, "/var/exit_jail").unwrap();

    sub.set_thread_cwd_raw(pid_keep, tid_k, "/tmp/keep_cwd").unwrap();
    sub.chroot_raw(0, pid_keep, "/var/keep_jail").unwrap();
    assert_eq!((sub.active_thread_cwds_count(), sub.active_chroots_count()), (2, 2));

    sub.on_process_exit(pid_exit);

    assert!(!sub.is_threadsignal_disabled(pid_exit, tid_e));
    assert_eq!(
        sub.pthread_canceled_raw(pid_exit, tid_e, None, PTHREAD_CANCELED_QUERY),
        Err(Errno::Einval)
    );
    assert_eq!(sub.thread_cwd_override(pid_exit, tid_e), None);
    assert_eq!(sub.chroot_jail_for_pid(pid_exit), None);
    assert_eq!(sub.thread_cwd_override(pid_keep, tid_k), Some(String::from("/tmp/keep_cwd")));
    assert_eq!(sub.chroot_jail_for_pid(pid_keep), Some(String::from("/var/keep_jail")));

    let expected = "thread_cwds=1 chroots=1 disable_sig_calls=1 markcancel_calls=1 canceled_calls=2 thread_chdir_calls=2 chroot_calls=2";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}

#[test]
fn test_m118_08_trapframe_pthread_chdir_fchdir_reset_and_chroot() {
    let sub = PthreadCwdCancelSubsystem::new();
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/m118_proc_cwd").unwrap();
    vfs.mkdir("/tmp/m118_thr_a").unwrap();
    vfs.mkdir("/tmp/m118_thr_b").unwrap();
    vfs.mkdir("/tmp/m118_jail").unwrap();
    {
        let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
        let reg_fd = fds.open("/tmp/m118_not_dir.txt", O_CREAT | O_RDWR).unwrap();
        fds.close(reg_fd).unwrap();
    }

    let root_proc = BsdProcess::spawn_new(11880, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(11881, NON_ROOT_EUID, Arc::clone(&vfs), false);
    *root_proc.cwd.lock() = String::from("/tmp/m118_proc_cwd");
    let main_tid = root_proc.main_tid();

    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4D00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let (dir_a_va, file_va, jail_va) = (va, va + 0x40, va + 0x80);
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(dir_a_va, b"/tmp/m118_thr_a\0").unwrap();
        vm.write_user_bytes(file_va, b"/tmp/m118_not_dir.txt\0").unwrap();
        vm.write_user_bytes(jail_va, b"/tmp/m118_jail\0").unwrap();
    }

    assert_eq!(sub.handle_sys_pthread_chdir(&root_proc, &bsd_frame(SYS_PTHREAD_CHDIR, 0)), Err(Errno::Efault));
    assert_eq!(sub.handle_sys_pthread_chdir(&root_proc, &bsd_frame(SYS_PTHREAD_CHDIR, file_va)), Err(Errno::Enotdir));

    // `#348 __pthread_chdir` sets per-thread override without mutating process-wide `proc.cwd`.
    assert_eq!(sub.handle_sys_pthread_chdir(&root_proc, &bsd_frame(SYS_PTHREAD_CHDIR, dir_a_va)), Ok(0));
    assert_eq!(sub.thread_cwd_override(root_proc.pid, main_tid), Some(String::from("/tmp/m118_thr_a")));
    assert_eq!(root_proc.cwd.lock().as_str(), "/tmp/m118_proc_cwd");

    // `#349 __pthread_fchdir(dir_fd)` switches thread override; `fd = -1` clears it cleanly!
    let dir_fd = root_proc.fds.lock().open("/tmp/m118_thr_b", O_RDONLY | O_DIRECTORY).unwrap();
    assert_eq!(sub.handle_sys_pthread_fchdir(&root_proc, &bsd_frame(SYS_PTHREAD_FCHDIR, dir_fd as u64)), Ok(0));
    root_proc.fds.lock().close(dir_fd).unwrap();
    assert_eq!(sub.thread_cwd_override(root_proc.pid, main_tid), Some(String::from("/tmp/m118_thr_b")));
    assert_eq!(root_proc.cwd.lock().as_str(), "/tmp/m118_proc_cwd");

    let reset_arg = (PTHREAD_FCHDIR_RESET_FD as i64) as u64;
    assert_eq!(sub.handle_sys_pthread_fchdir(&root_proc, &bsd_frame(SYS_PTHREAD_FCHDIR, reset_arg)), Ok(0));
    assert_eq!(sub.thread_cwd_override(root_proc.pid, main_tid), None);
    assert_eq!(
        sub.effective_cwd(root_proc.pid, main_tid, &root_proc.cwd.lock()),
        "/tmp/m118_proc_cwd"
    );

    assert_eq!(sub.handle_sys_chroot(&user_proc, &bsd_frame(SYS_CHROOT, jail_va)), Err(Errno::Eperm));
    assert_eq!(sub.handle_sys_chroot(&root_proc, &bsd_frame(SYS_CHROOT, jail_va)), Ok(0));
    assert_eq!(sub.chroot_jail_for_pid(root_proc.pid), Some(String::from("/tmp/m118_jail")));
}

#[test]
fn test_m118_09_trapframe_disable_threadsignal_markcancel_and_canceled() {
    let sub = PthreadCwdCancelSubsystem::new();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(11890, 0, Arc::clone(&vfs), false);
    let tid = proc.main_tid();

    assert_eq!(
        sub.handle_sys_pthread_canceled(&proc, &bsd_frame(SYS_PTHREAD_CANCELED, PTHREAD_CANCELED_QUERY as u64)),
        Err(Errno::Einval)
    );

    let self_port = proc.thread_self_port.raw() as u64;
    assert_eq!(
        sub.handle_sys_pthread_markcancel(&proc, &bsd_frame(SYS_PTHREAD_MARKCANCEL, self_port)),
        Ok(0)
    );
    assert_eq!(
        sub.handle_sys_pthread_canceled(&proc, &bsd_frame(SYS_PTHREAD_CANCELED, PTHREAD_CANCELED_QUERY as u64)),
        Ok(0)
    );

    assert_eq!(
        sub.handle_sys_pthread_canceled(&proc, &bsd_frame(SYS_PTHREAD_CANCELED, PTHREAD_CANCELED_DISABLE as u64)),
        Ok(0)
    );
    assert_eq!(
        sub.handle_sys_pthread_canceled(&proc, &bsd_frame(SYS_PTHREAD_CANCELED, PTHREAD_CANCELED_QUERY as u64)),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.handle_sys_pthread_canceled(&proc, &bsd_frame(SYS_PTHREAD_CANCELED, PTHREAD_CANCELED_ENABLE as u64)),
        Ok(0)
    );
    assert_eq!(
        sub.handle_sys_pthread_canceled(&proc, &bsd_frame(SYS_PTHREAD_CANCELED, PTHREAD_CANCELED_QUERY as u64)),
        Ok(0)
    );

    assert_eq!(
        sub.handle_sys_disable_threadsignal(&proc, &bsd_frame(SYS_DISABLE_THREADSIGNAL, 1)),
        Ok(0)
    );
    assert!(sub.is_threadsignal_disabled(proc.pid, tid));
}
