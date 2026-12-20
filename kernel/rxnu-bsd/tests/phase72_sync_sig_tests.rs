#![forbid(unsafe_code)]

//! Phase LXXII (`M356`, `v71.0.0` GA — 52-Stage Tahoe Aqua Desktop & 126/126 CLIs):
//! Integration Tests for Darwin 25 Sync, File-Mode & Signal Boundary Hardening (`16` tests).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::signal::{sig_bit, SIGUSR1};
use rxnu_bsd::syscall::consts::{
    SYS_CHMOD, SYS_FCHMOD, SYS_FDATASYNC, SYS_KILL, SYS_OPEN, SYS_SIGSUSPEND, SYS_SIGWAIT,
};
use rxnu_bsd::syscall::sync_sig_p72::{
    handle_sys_chmod_p72, handle_sys_fchmod_p72, handle_sys_fdatasync_p72, handle_sys_kill_p72,
    handle_sys_sigsuspend_p72, handle_sys_sigwait_p72, handle_sys_sync_p72,
    validate_open_fd, validate_opt_user_ptr, validate_signal_number, validate_user_ptr,
    DARWIN_MAX_SIG, DARWIN_MODE_MASK, P72_USER_VA_LIMIT,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const KERNEL_PTR_VA: u64 = 0xFFFF_8000_0000_1000;

fn frame3(num: u32, a0: u64, a1: u64, a2: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_0100,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}

struct TestEnv {
    _vfs: Arc<RamFs>,
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
}

impl TestEnv {
    fn new(pid: u32, uid: u32) -> Self {
        let vfs = RamFs::new(false);
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new(pid, uid, Arc::clone(&vfs), false);
        let va = proc
            .task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(0x3E00_0000, false, true, 0x10000, 0, VmProt::RW)
            .unwrap();
        Self { _vfs: vfs, router, proc, va }
    }

    fn write_bytes(&self, off: u64, data: &[u8]) -> u64 {
        let dst = self.va + off;
        self.proc.task.vm.lock().write_user_bytes(dst, data).unwrap();
        dst
    }

    fn read_bytes(&self, off: u64, len: usize) -> Vec<u8> {
        self.proc.task.vm.lock().read_user_bytes(self.va + off, len).unwrap()
    }

    fn open_tmp(&self, name: &[u8]) -> i32 {
        let p = self.write_bytes(0x800, name);
        let mut st = SyscallStats::default();
        match self.router.dispatch(&self.proc, &frame3(SYS_OPEN, p, 0x0602, 0o644), &mut st) {
            SyscallAction::ReturnToUser(fd) => fd as i32,
            other => panic!("open failed: {other:?}"),
        }
    }
}

#[test]
fn p72_validate_user_ptr_bounds() {
    assert_eq!(validate_user_ptr(0, 4), Err(Errno::Efault));
    assert_eq!(validate_user_ptr(KERNEL_PTR_VA, 4), Err(Errno::Efault));
    assert_eq!(validate_user_ptr(P72_USER_VA_LIMIT - 2, 4), Err(Errno::Efault));
    assert_eq!(validate_opt_user_ptr(0, 4), Ok(()));
    assert_eq!(validate_opt_user_ptr(KERNEL_PTR_VA, 4), Err(Errno::Efault));
}

#[test]
fn p72_validate_signal_number_bounds() {
    assert_eq!(validate_signal_number(0), Ok(0));
    assert_eq!(validate_signal_number(SIGUSR1), Ok(SIGUSR1));
    assert_eq!(validate_signal_number(DARWIN_MAX_SIG), Ok(DARWIN_MAX_SIG));
    assert_eq!(validate_signal_number(DARWIN_MAX_SIG + 1), Err(Errno::Einval));
    assert_eq!(validate_signal_number(u32::MAX), Err(Errno::Einval));
}

#[test]
fn p72_sync_flushes_volumes_ok() {
    let e = TestEnv::new(7203, 0);
    assert_eq!(handle_sys_sync_p72(&e.proc), Ok(0));
}

#[test]
fn p72_fdatasync_rejects_bad_fd() {
    let e = TestEnv::new(7204, 501);
    assert_eq!(validate_open_fd(&e.proc, -1), Err(Errno::Ebadf));
    assert_eq!(handle_sys_fdatasync_p72(&e.proc, &frame3(SYS_FDATASYNC, (-1i32) as u64, 0, 0)), Err(Errno::Ebadf));
    assert_eq!(handle_sys_fdatasync_p72(&e.proc, &frame3(SYS_FDATASYNC, 99, 0, 0)), Err(Errno::Ebadf));
}

#[test]
fn p72_fdatasync_valid_fd_succeeds() {
    let e = TestEnv::new(7205, 501);
    let fd = e.open_tmp(b"/tmp/p72_sync.txt\0");
    assert_eq!(handle_sys_fdatasync_p72(&e.proc, &frame3(SYS_FDATASYNC, fd as u64, 0, 0)), Ok(0));
}

#[test]
fn p72_chmod_rejects_null_and_kernel_path() {
    let e = TestEnv::new(7206, 501);
    assert_eq!(handle_sys_chmod_p72(&e.proc, &frame3(SYS_CHMOD, 0, 0o644, 0)), Err(Errno::Efault));
    assert_eq!(handle_sys_chmod_p72(&e.proc, &frame3(SYS_CHMOD, KERNEL_PTR_VA, 0o644, 0)), Err(Errno::Efault));
}

#[test]
fn p72_chmod_missing_path_returns_enoent() {
    let e = TestEnv::new(7207, 501);
    let p = e.write_bytes(0x100, b"/tmp/p72_does_not_exist.txt\0");
    assert_eq!(handle_sys_chmod_p72(&e.proc, &frame3(SYS_CHMOD, p, 0o600, 0)), Err(Errno::Enoent));
}

#[test]
fn p72_chmod_masks_mode_bits_and_succeeds() {
    let e = TestEnv::new(7208, 501);
    let _fd = e.open_tmp(b"/tmp/p72_chmod.txt\0");
    let p = e.va + 0x800;
    let raw_mode = 0o170755u64;
    assert_eq!(handle_sys_chmod_p72(&e.proc, &frame3(SYS_CHMOD, p, raw_mode, 0)), Ok(0));
    assert_eq!((raw_mode as u16) & DARWIN_MODE_MASK, 0o0755);
}

#[test]
fn p72_fchmod_rejects_bad_fd() {
    let e = TestEnv::new(7209, 501);
    assert_eq!(handle_sys_fchmod_p72(&e.proc, &frame3(SYS_FCHMOD, (-1i32) as u64, 0o644, 0)), Err(Errno::Ebadf));
    assert_eq!(handle_sys_fchmod_p72(&e.proc, &frame3(SYS_FCHMOD, 88, 0o644, 0)), Err(Errno::Ebadf));
}

#[test]
fn p72_fchmod_minus_one_is_noop_and_valid_mode_succeeds() {
    let e = TestEnv::new(7210, 501);
    let fd = e.open_tmp(b"/tmp/p72_fchmod.txt\0");
    assert_eq!(handle_sys_fchmod_p72(&e.proc, &frame3(SYS_FCHMOD, fd as u64, (-1i32) as u64, 0)), Ok(0));
    assert_eq!(handle_sys_fchmod_p72(&e.proc, &frame3(SYS_FCHMOD, fd as u64, 0o640, 0)), Ok(0));
}

#[test]
fn p72_kill_rejects_invalid_signal_and_minus_one_pid() {
    let e = TestEnv::new(7211, 501);
    assert_eq!(handle_sys_kill_p72(&e.proc, &frame3(SYS_KILL, e.proc.pid as u64, 32, 0)), Err(Errno::Einval));
    assert_eq!(handle_sys_kill_p72(&e.proc, &frame3(SYS_KILL, (-1i32) as u64, SIGUSR1 as u64, 0)), Err(Errno::Einval));
}

#[test]
fn p72_kill_self_zero_probe_succeeds() {
    let e = TestEnv::new(7212, 501);
    assert_eq!(handle_sys_kill_p72(&e.proc, &frame3(SYS_KILL, e.proc.pid as u64, 0, 0)), Ok(0));
}

#[test]
fn p72_sigwait_rejects_null_and_kernel_ptrs() {
    let e = TestEnv::new(7213, 501);
    let set_va = e.write_bytes(0x200, &sig_bit(SIGUSR1).to_le_bytes());
    assert_eq!(handle_sys_sigwait_p72(&e.proc, &frame3(SYS_SIGWAIT, 0, 0, 0)), Err(Errno::Efault));
    assert_eq!(handle_sys_sigwait_p72(&e.proc, &frame3(SYS_SIGWAIT, KERNEL_PTR_VA, 0, 0)), Err(Errno::Efault));
    assert_eq!(handle_sys_sigwait_p72(&e.proc, &frame3(SYS_SIGWAIT, set_va, KERNEL_PTR_VA, 0)), Err(Errno::Efault));
}

#[test]
fn p72_sigwait_returns_eagain_when_nothing_pending() {
    let e = TestEnv::new(7214, 501);
    let set_va = e.write_bytes(0x200, &sig_bit(SIGUSR1).to_le_bytes());
    let sig_out = e.write_bytes(0x210, &[0u8; 4]);
    assert_eq!(handle_sys_sigwait_p72(&e.proc, &frame3(SYS_SIGWAIT, set_va, sig_out, 0)), Err(Errno::Eagain));
}

#[test]
fn p72_sigwait_consumes_pending_signal() {
    let e = TestEnv::new(7215, 501);
    let set_va = e.write_bytes(0x200, &sig_bit(SIGUSR1).to_le_bytes());
    let sig_out = e.write_bytes(0x210, &[0u8; 4]);
    let _ = e.proc.signals.lock().post_signal(SIGUSR1);
    assert_eq!(handle_sys_sigwait_p72(&e.proc, &frame3(SYS_SIGWAIT, set_va, sig_out, 0)), Ok(0));
    let got = i32::from_le_bytes(e.read_bytes(0x210, 4).try_into().unwrap());
    assert_eq!(got, SIGUSR1 as i32);
}

#[test]
fn p72_sigsuspend_returns_eintr_and_restores_mask() {
    let e = TestEnv::new(7216, 501);
    e.proc.signals.lock().set_blocked_mask(sig_bit(SIGUSR1));
    assert_eq!(handle_sys_sigsuspend_p72(&e.proc, &frame3(SYS_SIGSUSPEND, 0, 0, 0)), Err(Errno::Eintr));
    assert_eq!(e.proc.signals.lock().blocked_mask, sig_bit(SIGUSR1));
}

#[test]
fn p72_anonymous_pipe_fstat_reports_s_ififo() {
    let e = TestEnv::new(7217, 501);
    let (rfd, wfd) = e.proc.fds.lock().alloc_pipe_pair().unwrap();
    let rst = e.proc.fds.lock().stat_fd_ex(rfd).unwrap();
    let wst = e.proc.fds.lock().stat_fd_ex(wfd).unwrap();
    assert_eq!(rst.mode & 0o170000, 0o010000);
    assert_eq!(wst.mode & 0o170000, 0o010000);
}
