#![forbid(unsafe_code)]

//! Phase LXX (`M346`, `v69.0.0` GA — 70th Phase & 350th Milestone Platinum Era):
//! Integration Tests for Darwin 25 Scatter-Gather `readv`/`writev`, Positional
//! `pread`/`pwrite`, Signal Mask/Pending/Altstack & Working-Directory Hardening.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::macos_cli_go_py_consts::{DarwinStackT, DARWIN_MINSIGSTKSZ, SS_DISABLE};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    SYS_CHDIR, SYS_FCHDIR, SYS_OPEN, SYS_PREAD, SYS_PWRITE, SYS_READV, SYS_SIGALTSTACK,
    SYS_SIGPENDING, SYS_SIGPROCMASK, SYS_WRITEV,
};
use rxnu_bsd::syscall::sig_poll_iov_p70::{
    check_iov_total_len_overflow, precheck_chdir, precheck_fchdir, precheck_pread_pwrite,
    precheck_readv_writev, precheck_sigaltstack, precheck_sigpending, precheck_sigprocmask,
    validate_iovcnt, validate_sigaltstack_entry, DARWIN_IOV_MAX, DARWIN_SS_ONSTACK,
    P70_USER_VA_LIMIT, SIG_BLOCK, SIG_SETMASK, SIG_UNBLOCK,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const USER_STACK_VA: u64 = 0x7FFF_5FBF_E000;
const USER_RSP_VA: u64 = 0x7FFF_5FBF_F000;
const KERNEL_PTR_VA: u64 = 0xFFFF_8000_0000_1000;

struct P70Env {
    _vfs: Arc<RamFs>,
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
    stats: SyscallStats,
}

impl P70Env {
    fn new(pid: u32) -> Self {
        let vfs = RamFs::new(false);
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new_with_ppid(pid, 1, 0, Arc::clone(&vfs), false);
        let va = proc
            .task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(0, true, false, 0x2_0000, 0, VmProt::RW)
            .unwrap();
        let _ = proc
            .task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(USER_STACK_VA, false, true, 8192, 0, VmProt::RW)
            .unwrap();
        Self { _vfs: vfs, router, proc, va, stats: SyscallStats::default() }
    }

    fn dispatch(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64) -> SyscallAction {
        let frame = SyscallFrame {
            raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
            arg0_rdi: a0,
            arg1_rsi: a1,
            arg2_rdx: a2,
            arg3_r10: a3,
            arg4_r8: 0,
            arg5_r9: 0,
            user_rip: 0x1000_0100,
            user_rsp: USER_RSP_VA,
            user_rflags: 0x202,
            rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
        };
        let p = Arc::clone(&self.proc);
        self.router.dispatch(&p, &frame, &mut self.stats)
    }

    fn ok(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64) -> i64 {
        match self.dispatch(num, a0, a1, a2, a3) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("syscall #{num} failed: {other:?}"),
        }
    }

    fn err(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64) -> u32 {
        match self.dispatch(num, a0, a1, a2, a3) {
            SyscallAction::ReturnBsdError(e) => e,
            other => panic!("syscall #{num} expected error, got {other:?}"),
        }
    }

    fn write_vm(&self, addr: u64, bytes: &[u8]) {
        self.proc.task.vm.lock().write_user_bytes(addr, bytes).unwrap();
    }

    fn read_vm(&self, addr: u64, len: usize) -> Vec<u8> {
        self.proc.task.vm.lock().read_user_bytes(addr, len).unwrap()
    }

    fn encode_iovec(base: u64, len: u64) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&base.to_le_bytes());
        out[8..16].copy_from_slice(&len.to_le_bytes());
        out
    }

    fn open_tmp_file(&mut self, path: &[u8], flags: u64) -> i32 {
        self.write_vm(self.va, path);
        self.ok(SYS_OPEN, self.va, flags, 0o644, 0) as i32
    }
}

#[test]
fn test_p70_01_readv_writev_rejects_zero_and_negative_iovcnt() {
    assert_eq!(validate_iovcnt(0), Err(Errno::Einval));
    assert_eq!(validate_iovcnt(-1), Err(Errno::Einval));
    assert_eq!(validate_iovcnt(DARWIN_IOV_MAX + 1), Err(Errno::Einval));
    assert_eq!(validate_iovcnt(1), Ok(1));
    assert_eq!(validate_iovcnt(DARWIN_IOV_MAX), Ok(1024));
}

#[test]
fn test_p70_02_readv_writev_rejects_null_and_kernel_iovp() {
    let mut e = P70Env::new(7002);
    let fd = e.open_tmp_file(b"/tmp/p70_null.txt\0", 0x0602);
    assert_eq!(precheck_readv_writev(&e.proc, fd, 0, 1), Err(Errno::Efault));
    assert_eq!(precheck_readv_writev(&e.proc, fd, KERNEL_PTR_VA, 1), Err(Errno::Efault));
    assert_eq!(e.err(SYS_READV, fd as u64, 0, 1, 0), Errno::Efault.code());
    assert_eq!(e.err(SYS_WRITEV, fd as u64, KERNEL_PTR_VA, 1, 0), Errno::Efault.code());
}

#[test]
fn test_p70_03_iov_total_len_overflow_returns_einval() {
    let mut raw = Vec::new();
    raw.extend_from_slice(&P70Env::encode_iovec(0x1000, u64::MAX - 8));
    raw.extend_from_slice(&P70Env::encode_iovec(0x2000, 16));
    assert_eq!(check_iov_total_len_overflow(&raw), Err(Errno::Einval));

    let mut raw_isize = Vec::new();
    raw_isize.extend_from_slice(&P70Env::encode_iovec(0x1000, isize::MAX as u64));
    raw_isize.extend_from_slice(&P70Env::encode_iovec(0x2000, 1));
    assert_eq!(check_iov_total_len_overflow(&raw_isize), Err(Errno::Einval));
}

#[test]
fn test_p70_04_writev_readv_scatter_gather_roundtrip() {
    let mut e = P70Env::new(7004);
    let fd = e.open_tmp_file(b"/tmp/p70_iov.bin\0", 0x0602);
    let b1 = e.va + 0x100;
    let b2 = e.va + 0x200;
    let iov_va = e.va + 0x400;
    e.write_vm(b1, b"PLATINUM_");
    e.write_vm(b2, b"P70!");
    let mut iov = Vec::new();
    iov.extend_from_slice(&P70Env::encode_iovec(b1, 9));
    iov.extend_from_slice(&P70Env::encode_iovec(b2, 4));
    e.write_vm(iov_va, &iov);

    assert_eq!(e.ok(SYS_WRITEV, fd as u64, iov_va, 2, 0), 13);
    let r1 = e.va + 0x500;
    let r2 = e.va + 0x600;
    let riov_va = e.va + 0x700;
    let mut riov = Vec::new();
    riov.extend_from_slice(&P70Env::encode_iovec(r1, 5));
    riov.extend_from_slice(&P70Env::encode_iovec(r2, 8));
    e.write_vm(riov_va, &riov);
    let _ = e.ok(SYS_PREAD, fd as u64, r1, 13, 0);
    assert_eq!(e.read_vm(r1, 13), b"PLATINUM_P70!");
    assert_eq!(precheck_readv_writev(&e.proc, fd, riov_va, 2), Ok(2));
}

#[test]
fn test_p70_05_readv_bad_fd_returns_ebadf() {
    let mut e = P70Env::new(7005);
    assert_eq!(precheck_readv_writev(&e.proc, -1, e.va, 1), Err(Errno::Ebadf));
    assert_eq!(precheck_readv_writev(&e.proc, 99, e.va, 1), Err(Errno::Ebadf));
    assert_eq!(e.err(SYS_READV, 99, e.va, 1, 0), Errno::Ebadf.code());
}

#[test]
fn test_p70_06_pread_pwrite_rejects_negative_offset() {
    let mut e = P70Env::new(7006);
    let fd = e.open_tmp_file(b"/tmp/p70_pos.bin\0", 0x0602);
    assert_eq!(precheck_pread_pwrite(&e.proc, fd, e.va, 8, -1), Err(Errno::Einval));
    assert_eq!(precheck_pread_pwrite(&e.proc, fd, e.va, 8, i64::MIN), Err(Errno::Einval));
    assert_eq!(e.err(SYS_PREAD, fd as u64, e.va, 8, (-4i64) as u64), Errno::Einval.code());
    assert_eq!(e.err(SYS_PWRITE, fd as u64, e.va, 8, (-1i64) as u64), Errno::Einval.code());
}

#[test]
fn test_p70_07_pread_pwrite_rejects_bad_fd_ebadf() {
    let mut e = P70Env::new(7007);
    assert_eq!(precheck_pread_pwrite(&e.proc, -1, e.va, 4, 0), Err(Errno::Ebadf));
    assert_eq!(precheck_pread_pwrite(&e.proc, 77, e.va, 4, 0), Err(Errno::Ebadf));
    assert_eq!(e.err(SYS_PREAD, 77, e.va, 4, 0), Errno::Ebadf.code());
    assert_eq!(e.err(SYS_PWRITE, 77, e.va, 4, 0), Errno::Ebadf.code());
}

#[test]
fn test_p70_08_pread_pwrite_positional_roundtrip() {
    let mut e = P70Env::new(7008);
    let fd = e.open_tmp_file(b"/tmp/p70_pread_pwrite.bin\0", 0x0602);
    let src = e.va + 0x100;
    let dst = e.va + 0x200;
    e.write_vm(src, b"DARWIN25_M346");
    assert_eq!(e.ok(SYS_PWRITE, fd as u64, src, 13, 64), 13);
    assert_eq!(e.ok(SYS_PREAD, fd as u64, dst, 13, 64), 13);
    assert_eq!(e.read_vm(dst, 13), b"DARWIN25_M346");
}

#[test]
fn test_p70_09_sigprocmask_invalid_how_returns_einval_when_set_nonzero() {
    let e = P70Env::new(7009);
    let set_va = e.va + 0x100;
    assert_eq!(precheck_sigprocmask(0, set_va, 0), Err(Errno::Einval));
    assert_eq!(precheck_sigprocmask(4, set_va, 0), Err(Errno::Einval));
    assert_eq!(precheck_sigprocmask(SIG_BLOCK, set_va, 0), Ok(()));
    assert_eq!(precheck_sigprocmask(SIG_UNBLOCK, set_va, 0), Ok(()));
    assert_eq!(precheck_sigprocmask(SIG_SETMASK, set_va, 0), Ok(()));
}

#[test]
fn test_p70_10_sigprocmask_ignores_how_when_set_is_null() {
    let mut e = P70Env::new(7010);
    let oset_va = e.va + 0x120;
    assert_eq!(precheck_sigprocmask(99, 0, oset_va), Ok(()));
    assert_eq!(e.ok(SYS_SIGPROCMASK, 99, 0, oset_va, 0), 0);
    let set_va = e.va + 0x140;
    e.write_vm(set_va, &0x0000_0200u32.to_le_bytes());
    assert_eq!(e.ok(SYS_SIGPROCMASK, SIG_BLOCK as u64, set_va, oset_va, 0), 0);
    assert_eq!(e.ok(SYS_SIGPROCMASK, SIG_UNBLOCK as u64, set_va, oset_va, 0), 0);
    assert_eq!(e.err(SYS_SIGPROCMASK, 99, set_va, oset_va, 0), Errno::Einval.code());
}

#[test]
fn test_p70_11_sigprocmask_and_sigpending_reject_kernel_ptr() {
    let mut e = P70Env::new(7011);
    assert_eq!(precheck_sigprocmask(SIG_BLOCK, KERNEL_PTR_VA, 0), Err(Errno::Efault));
    assert_eq!(precheck_sigprocmask(SIG_BLOCK, 0, KERNEL_PTR_VA), Err(Errno::Efault));
    assert_eq!(precheck_sigpending(KERNEL_PTR_VA), Err(Errno::Efault));
    assert_eq!(precheck_sigpending(0), Ok(()));
    assert_eq!(e.err(SYS_SIGPENDING, KERNEL_PTR_VA, 0, 0, 0), Errno::Efault.code());
    assert_eq!(e.ok(SYS_SIGPENDING, e.va + 0x180, 0, 0, 0), 0);
}

#[test]
fn test_p70_12_sigaltstack_too_small_returns_enomem() {
    let mut e = P70Env::new(7012);
    let ss_small = DarwinStackT::new(e.va + 0x1000, DARWIN_MINSIGSTKSZ - 1, 0);
    assert_eq!(validate_sigaltstack_entry(&ss_small), Err(Errno::Enomem));
    let ss_va = e.va + 0x200;
    e.write_vm(ss_va, &ss_small.encode());
    assert_eq!(precheck_sigaltstack(&e.proc, ss_va, 0), Err(Errno::Enomem));
    assert_eq!(e.err(SYS_SIGALTSTACK, ss_va, 0, 0, 0), Errno::Enomem.code());
}

#[test]
fn test_p70_13_sigaltstack_invalid_flags_and_disable_bypass() {
    let mut e = P70Env::new(7013);
    let ss_bad_flag = DarwinStackT::new(e.va + 0x1000, DARWIN_MINSIGSTKSZ, DARWIN_SS_ONSTACK);
    assert_eq!(validate_sigaltstack_entry(&ss_bad_flag), Err(Errno::Einval));
    let ss_disable = DarwinStackT::new(0, 0, SS_DISABLE);
    assert_eq!(validate_sigaltstack_entry(&ss_disable), Ok(()));
    let ss_va = e.va + 0x300;
    e.write_vm(ss_va, &ss_disable.encode());
    assert_eq!(e.ok(SYS_SIGALTSTACK, ss_va, 0, 0, 0), 0);
}

#[test]
fn test_p70_14_sigaltstack_accepts_valid_32k_and_rejects_kernel_sp() {
    let mut e = P70Env::new(7014);
    let ss_kern = DarwinStackT::new(P70_USER_VA_LIMIT, DARWIN_MINSIGSTKSZ, 0);
    assert_eq!(validate_sigaltstack_entry(&ss_kern), Err(Errno::Efault));
    let ss_ok = DarwinStackT::new(e.va + 0x1000, DARWIN_MINSIGSTKSZ, 0);
    let ss_va = e.va + 0x400;
    let oss_va = e.va + 0x440;
    e.write_vm(ss_va, &ss_ok.encode());
    assert_eq!(e.ok(SYS_SIGALTSTACK, ss_va, oss_va, 0, 0), 0);
}

#[test]
fn test_p70_15_chdir_rejects_null_and_kernel_path() {
    let mut e = P70Env::new(7015);
    assert_eq!(precheck_chdir(0), Err(Errno::Efault));
    assert_eq!(precheck_chdir(KERNEL_PTR_VA), Err(Errno::Efault));
    assert_eq!(e.err(SYS_CHDIR, 0, 0, 0, 0), Errno::Efault.code());
    assert_eq!(e.err(SYS_CHDIR, KERNEL_PTR_VA, 0, 0, 0), Errno::Efault.code());
    let path_va = e.va + 0x500;
    e.write_vm(path_va, b"/tmp\0");
    assert_eq!(e.ok(SYS_CHDIR, path_va, 0, 0, 0), 0);
}

#[test]
fn test_p70_16_fchdir_rejects_bad_fd_and_accepts_dir_fd() {
    let mut e = P70Env::new(7016);
    assert_eq!(precheck_fchdir(&e.proc, -1), Err(Errno::Ebadf));
    assert_eq!(precheck_fchdir(&e.proc, 88), Err(Errno::Ebadf));
    assert_eq!(e.err(SYS_FCHDIR, 88, 0, 0, 0), Errno::Ebadf.code());
    let dir_fd = e.open_tmp_file(b"/tmp\0", 0x0000);
    assert_eq!(precheck_fchdir(&e.proc, dir_fd), Ok(()));
    assert_eq!(e.ok(SYS_FCHDIR, dir_fd as u64, 0, 0, 0), 0);
}
