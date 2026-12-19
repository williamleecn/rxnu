#![forbid(unsafe_code)]

//! Phase LXIX (`M341`, `v68.0.0` GA) — Darwin 25 BSD Advisory Locking,
//! FIFO/Pipe, Symlink/Hardlink, Dup & Fsync Hardening Integration Tests (16 tests).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    SYS_CLOSE, SYS_DUP, SYS_DUP2, SYS_FLOCK, SYS_FSYNC, SYS_LINK, SYS_MKFIFO, SYS_OPEN, SYS_PIPE,
    SYS_READLINK, SYS_STAT64, SYS_SYMLINK, SYS_UNLINK,
};
use rxnu_bsd::syscall::fs_link_flock_pipe_p69::{
    clamp_readlink_bufsize, validate_fd_bounds, validate_flock_operation, validate_user_ptr,
    USER_VA_LIMIT,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::fsevents_consts::{
    LOCK_EX_DARWIN, LOCK_NB_DARWIN, LOCK_SH_DARWIN, LOCK_UN_DARWIN,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const O_CREAT: u64 = 0x0200;
const O_RDWR: u64 = 0x0002;
const KERN_VA: u64 = USER_VA_LIMIT + 0x1000;

#[allow(clippy::too_many_arguments)]
fn frame6(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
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

struct TestEnv {
    vfs: Arc<RamFs>,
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
            .map_mach_vm_anonymous_lazy(0x3F00_0000, false, true, 0x10000, 0, VmProt::RW)
            .unwrap();
        Self {
            vfs,
            router,
            proc,
            va,
        }
    }

    fn write_cstr(&self, off: u64, s: &str) -> u64 {
        let dst = self.va + off;
        let mut b = s.as_bytes().to_vec();
        b.push(0);
        self.proc.task.vm.lock().write_user_bytes(dst, &b).unwrap();
        dst
    }

    fn read_bytes(&self, off: u64, len: usize) -> Vec<u8> {
        self.proc
            .task
            .vm
            .lock()
            .read_user_bytes(self.va + off, len)
            .unwrap()
    }

    fn ok(&self, num: u32, a0: u64, a1: u64, a2: u64) -> i64 {
        let mut st = SyscallStats::default();
        match self
            .router
            .dispatch(&self.proc, &frame6(num, a0, a1, a2, 0, 0, 0), &mut st)
        {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("expected ReturnToUser, got {:?}", other),
        }
    }

    fn err(&self, num: u32, a0: u64, a1: u64, a2: u64) -> u32 {
        let mut st = SyscallStats::default();
        match self
            .router
            .dispatch(&self.proc, &frame6(num, a0, a1, a2, 0, 0, 0), &mut st)
        {
            SyscallAction::ReturnBsdError(e) => e,
            other => panic!("expected ReturnBsdError, got {:?}", other),
        }
    }

    fn open_tmp(&self, off: u64, path: &str) -> u64 {
        let p = self.write_cstr(off, path);
        self.ok(SYS_OPEN, p, O_CREAT | O_RDWR, 0o644) as u64
    }
}

#[test]
fn p69_dup_valid_and_bad_fd() {
    let env = TestEnv::new(6901, 501);
    let fd = env.open_tmp(0x000, "/tmp/p69_dup.txt");
    let d = env.ok(SYS_DUP, fd, 0, 0) as u64;
    assert_ne!(d, fd);
    assert_eq!(env.err(SYS_DUP, (-1i32) as u64, 0, 0), Errno::Ebadf.code());
    assert_eq!(env.err(SYS_DUP, 999, 0, 0), Errno::Ebadf.code());
    assert_eq!(env.ok(SYS_CLOSE, d, 0, 0), 0);
    assert_eq!(env.ok(SYS_CLOSE, fd, 0, 0), 0);
}

#[test]
fn p69_dup_over_rlimit_nofile_ebadf() {
    let env = TestEnv::new(6902, 501);
    let limit = env.vfs.rlimit_ledger.effective_nofile_limit(env.proc.pid);
    assert_eq!(validate_fd_bounds(limit as i32, limit), Err(Errno::Ebadf));
    assert_eq!(env.err(SYS_DUP, limit as u64, 0, 0), Errno::Ebadf.code());
    assert_eq!(env.err(SYS_DUP, (limit + 64) as u64, 0, 0), Errno::Ebadf.code());
}

#[test]
fn p69_dup2_identity_and_bad_fd() {
    let env = TestEnv::new(6903, 501);
    let fd = env.open_tmp(0x000, "/tmp/p69_dup2.txt");
    assert_eq!(env.ok(SYS_DUP2, fd, fd, 0), fd as i64);
    assert_eq!(env.err(SYS_DUP2, (-1i32) as u64, fd, 0), Errno::Ebadf.code());
    assert_eq!(env.err(SYS_DUP2, fd, (-2i32) as u64, 0), Errno::Ebadf.code());
    assert_eq!(env.ok(SYS_CLOSE, fd, 0, 0), 0);
}

#[test]
fn p69_dup2_over_rlimit_nofile_ebadf() {
    let env = TestEnv::new(6904, 501);
    let fd = env.open_tmp(0x000, "/tmp/p69_dup2_lim.txt");
    let limit = env.vfs.rlimit_ledger.effective_nofile_limit(env.proc.pid);
    assert_eq!(env.err(SYS_DUP2, fd, limit as u64, 0), Errno::Ebadf.code());
    assert_eq!(env.err(SYS_DUP2, limit as u64, fd, 0), Errno::Ebadf.code());
    assert_eq!(env.ok(SYS_CLOSE, fd, 0, 0), 0);
}

#[test]
fn p69_flock_valid_sh_ex_un_with_nb() {
    let env = TestEnv::new(6905, 501);
    let fd = env.open_tmp(0x000, "/tmp/p69_flock.txt");
    for op in [
        LOCK_SH_DARWIN,
        LOCK_EX_DARWIN,
        LOCK_SH_DARWIN | LOCK_NB_DARWIN,
        LOCK_EX_DARWIN | LOCK_NB_DARWIN,
        LOCK_UN_DARWIN,
        LOCK_UN_DARWIN | LOCK_NB_DARWIN,
    ] {
        assert_eq!(env.ok(SYS_FLOCK, fd, op as u64, 0), 0);
    }
    assert_eq!(env.ok(SYS_CLOSE, fd, 0, 0), 0);
}

#[test]
fn p69_flock_rejects_conflicting_sh_and_ex_einval() {
    let env = TestEnv::new(6906, 501);
    let fd = env.open_tmp(0x000, "/tmp/p69_flock_c.txt");
    let conflict = LOCK_SH_DARWIN | LOCK_EX_DARWIN;
    assert_eq!(validate_flock_operation(conflict), Err(Errno::Einval));
    assert_eq!(env.err(SYS_FLOCK, fd, conflict as u64, 0), Errno::Einval.code());
    assert_eq!(
        env.err(SYS_FLOCK, fd, (conflict | LOCK_NB_DARWIN) as u64, 0),
        Errno::Einval.code()
    );
    assert_eq!(
        env.err(SYS_FLOCK, fd, (LOCK_UN_DARWIN | LOCK_SH_DARWIN) as u64, 0),
        Errno::Einval.code()
    );
    assert_eq!(env.ok(SYS_CLOSE, fd, 0, 0), 0);
}

#[test]
fn p69_flock_rejects_unknown_bits_and_bad_fd() {
    let env = TestEnv::new(6907, 501);
    let fd = env.open_tmp(0x000, "/tmp/p69_flock_b.txt");
    assert_eq!(env.err(SYS_FLOCK, fd, 0, 0), Errno::Einval.code());
    assert_eq!(env.err(SYS_FLOCK, fd, LOCK_NB_DARWIN as u64, 0), Errno::Einval.code());
    assert_eq!(env.err(SYS_FLOCK, fd, 0x100, 0), Errno::Einval.code());
    assert_eq!(
        env.err(SYS_FLOCK, (-1i32) as u64, LOCK_EX_DARWIN as u64, 0),
        Errno::Ebadf.code()
    );
    assert_eq!(env.ok(SYS_CLOSE, fd, 0, 0), 0);
}

#[test]
fn p69_fsync_valid_and_bad_fd() {
    let env = TestEnv::new(6908, 501);
    let fd = env.open_tmp(0x000, "/tmp/p69_fsync.txt");
    assert_eq!(env.ok(SYS_FSYNC, fd, 0, 0), 0);
    assert_eq!(env.err(SYS_FSYNC, (-1i32) as u64, 0, 0), Errno::Ebadf.code());
    assert_eq!(env.err(SYS_FSYNC, 2048, 0, 0), Errno::Ebadf.code());
    assert_eq!(env.ok(SYS_CLOSE, fd, 0, 0), 0);
}

#[test]
fn p69_pipe_alloc_roundtrip_and_distinct_fds() {
    let env = TestEnv::new(6909, 501);
    let mut st = SyscallStats::default();
    let (rfd, wfd) = match env.router.dispatch(&env.proc, &frame6(SYS_PIPE, 0, 0, 0, 0, 0, 0), &mut st) {
        SyscallAction::ReturnDualToUser(r, w) => (r as u64, w),
        other => panic!("expected ReturnDualToUser, got {:?}", other),
    };
    assert_ne!(rfd, wfd);
    assert_eq!(env.ok(SYS_CLOSE, rfd, 0, 0), 0);
    assert_eq!(env.ok(SYS_CLOSE, wfd, 0, 0), 0);
}

#[test]
fn p69_symlink_null_and_kernel_ptr_efault() {
    let env = TestEnv::new(6910, 501);
    let valid = env.write_cstr(0x000, "/tmp/p69_sym_dst");
    assert_eq!(validate_user_ptr(0), Err(Errno::Efault));
    assert_eq!(validate_user_ptr(KERN_VA), Err(Errno::Efault));
    assert_eq!(env.err(SYS_SYMLINK, 0, valid, 0), Errno::Efault.code());
    assert_eq!(env.err(SYS_SYMLINK, valid, 0, 0), Errno::Efault.code());
    assert_eq!(env.err(SYS_SYMLINK, KERN_VA, valid, 0), Errno::Efault.code());
    assert_eq!(env.err(SYS_SYMLINK, valid, KERN_VA, 0), Errno::Efault.code());
}

#[test]
fn p69_readlink_roundtrip_and_truncation() {
    let env = TestEnv::new(6911, 501);
    let tgt = env.write_cstr(0x000, "/tmp/p69_real_target_name");
    let lnk = env.write_cstr(0x100, "/tmp/p69_sym_link");
    assert_eq!(env.ok(SYS_SYMLINK, tgt, lnk, 0), 0);
    let n = env.ok(SYS_READLINK, lnk, env.va + 0x200, 128) as usize;
    assert_eq!(env.read_bytes(0x200, n), b"/tmp/p69_real_target_name");
    let trunc = env.ok(SYS_READLINK, lnk, env.va + 0x300, 8) as usize;
    assert_eq!(trunc, 8);
    assert_eq!(env.read_bytes(0x300, 8), b"/tmp/p69");
}

#[test]
fn p69_readlink_negative_bufsize_einval_and_zero_len() {
    let env = TestEnv::new(6912, 501);
    let tgt = env.write_cstr(0x000, "/tmp/p69_rl_t");
    let lnk = env.write_cstr(0x100, "/tmp/p69_rl_l");
    assert_eq!(env.ok(SYS_SYMLINK, tgt, lnk, 0), 0);
    assert_eq!(clamp_readlink_bufsize(-1), Err(Errno::Einval));
    assert_eq!(clamp_readlink_bufsize(0), Ok(0));
    assert_eq!(
        env.err(SYS_READLINK, lnk, env.va + 0x200, (-5i64) as u64),
        Errno::Einval.code()
    );
    assert_eq!(env.ok(SYS_READLINK, lnk, 0, 0), 0);
}

#[test]
fn p69_readlink_null_and_kernel_ptr_efault() {
    let env = TestEnv::new(6913, 501);
    let tgt = env.write_cstr(0x000, "/tmp/p69_rl_e_t");
    let lnk = env.write_cstr(0x100, "/tmp/p69_rl_e_l");
    assert_eq!(env.ok(SYS_SYMLINK, tgt, lnk, 0), 0);
    assert_eq!(env.err(SYS_READLINK, 0, env.va + 0x200, 64), Errno::Efault.code());
    assert_eq!(env.err(SYS_READLINK, KERN_VA, env.va + 0x200, 64), Errno::Efault.code());
    assert_eq!(env.err(SYS_READLINK, lnk, 0, 64), Errno::Efault.code());
    assert_eq!(env.err(SYS_READLINK, lnk, KERN_VA, 64), Errno::Efault.code());
}

#[test]
fn p69_link_valid_and_bad_ptr_efault() {
    let env = TestEnv::new(6914, 501);
    let src = env.write_cstr(0x000, "/tmp/p69_hl_src.txt");
    let dst = env.write_cstr(0x100, "/tmp/p69_hl_dst.txt");
    let fd = env.ok(SYS_OPEN, src, O_CREAT | O_RDWR, 0o644) as u64;
    assert_eq!(env.ok(SYS_CLOSE, fd, 0, 0), 0);
    assert_eq!(env.err(SYS_LINK, 0, dst, 0), Errno::Efault.code());
    assert_eq!(env.err(SYS_LINK, src, KERN_VA, 0), Errno::Efault.code());
    assert_eq!(env.ok(SYS_LINK, src, dst, 0), 0);
}

#[test]
fn p69_unlink_valid_and_bad_ptr_efault() {
    let env = TestEnv::new(6915, 501);
    let path = env.write_cstr(0x000, "/tmp/p69_ul.txt");
    let fd = env.ok(SYS_OPEN, path, O_CREAT | O_RDWR, 0o644) as u64;
    assert_eq!(env.ok(SYS_CLOSE, fd, 0, 0), 0);
    assert_eq!(env.err(SYS_UNLINK, 0, 0, 0), Errno::Efault.code());
    assert_eq!(env.err(SYS_UNLINK, KERN_VA, 0, 0), Errno::Efault.code());
    assert_eq!(env.ok(SYS_UNLINK, path, 0, 0), 0);
}

#[test]
fn p69_mkfifo_valid_and_bad_ptr_efault() {
    let env = TestEnv::new(6916, 501);
    let path = env.write_cstr(0x000, "/tmp/p69_fifo");
    assert_eq!(env.err(SYS_MKFIFO, 0, 0o644, 0), Errno::Efault.code());
    assert_eq!(env.err(SYS_MKFIFO, KERN_VA, 0o644, 0), Errno::Efault.code());
    assert_eq!(env.ok(SYS_MKFIFO, path, 0o644, 0), 0);
    assert_eq!(env.err(SYS_MKFIFO, path, 0o644, 0), Errno::Eexist.code());
    let st_va = env.va + 0x400;
    assert_eq!(env.ok(SYS_STAT64, path, st_va, 0), 0);
    let mut st_buf = [0u8; 144];
    env.proc.task.vm.lock().read_user_into(st_va, &mut st_buf).unwrap();
    let st_mode = u16::from_le_bytes([st_buf[4], st_buf[5]]);
    assert_eq!(st_mode & 0o170000, 0o010000);
    assert_eq!(env.ok(SYS_UNLINK, path, 0, 0), 0);
    assert!(!env.proc.is_exiting());
    assert!(env.proc.try_claim_exit_drain());
    assert!(env.proc.is_exiting());
    assert!(!env.proc.try_claim_exit_drain());
    assert!(!env.proc.try_commit_exit_bookkeeping(false));
    let fresh = rxnu_bsd::proc::BsdProcess::spawn_new(6999, 501, std::sync::Arc::clone(&env.proc.vfs), false);
    assert!(!fresh.is_exiting());
    assert!(env.proc.try_commit_exit_bookkeeping(true));
    assert!(!env.proc.try_commit_exit_bookkeeping(true));
}
