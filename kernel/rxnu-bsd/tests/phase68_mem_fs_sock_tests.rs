#![forbid(unsafe_code)]

//! Phase LXVIII (`M336`, `v67.0.0` GA) — Darwin 25 BSD Memory Protection,
//! File Truncation, Umask, Wall-Clock & Socket-Pair Hardening Integration Tests (16 tests).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    SYS_BIND, SYS_CLOSE, SYS_FTRUNCATE, SYS_GETPEERNAME, SYS_GETTIMEOFDAY, SYS_LISTEN,
    SYS_MADVISE, SYS_MINCORE, SYS_MPROTECT, SYS_OPEN, SYS_SOCKET, SYS_SOCKETPAIR, SYS_TRUNCATE,
    SYS_UMASK,
};
use rxnu_bsd::syscall::mem_fs_sock_p68::{
    clamp_listen_backlog, normalize_timeval, AF_UNIX_DARWIN, DARWIN_TIMEVAL_SIZE,
    DARWIN_TIMEZONE_SIZE, SOCK_DGRAM_DARWIN, SOCK_STREAM_DARWIN, SOMAXCONN_DARWIN,
    TIMEVAL_USEC_LIMIT, UMASK_CANON_MASK,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const O_CREAT: u64 = 0x0200;
const O_RDWR: u64 = 0x0002;
const MADV_NORMAL: u64 = 0;
const MADV_ZERO: u64 = 11;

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
            .map_mach_vm_anonymous_lazy(0x3E00_0000, false, true, 0x10000, 0, VmProt::RW)
            .unwrap();
        Self {
            vfs,
            router,
            proc,
            va,
        }
    }

    fn write_bytes(&self, off: u64, data: &[u8]) -> u64 {
        let dst = self.va + off;
        self.proc.task.vm.lock().write_user_bytes(dst, data).unwrap();
        dst
    }

    fn write_cstr(&self, off: u64, s: &str) -> u64 {
        let mut b = s.as_bytes().to_vec();
        b.push(0);
        self.write_bytes(off, &b)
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
        self.ok4(num, a0, a1, a2, 0)
    }

    fn ok4(&self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64) -> i64 {
        let mut st = SyscallStats::default();
        match self
            .router
            .dispatch(&self.proc, &frame6(num, a0, a1, a2, a3, 0, 0), &mut st)
        {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("expected ReturnToUser, got {:?}", other),
        }
    }

    fn err(&self, num: u32, a0: u64, a1: u64, a2: u64) -> u32 {
        self.err4(num, a0, a1, a2, 0)
    }

    fn err4(&self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64) -> u32 {
        let mut st = SyscallStats::default();
        match self
            .router
            .dispatch(&self.proc, &frame6(num, a0, a1, a2, a3, 0, 0), &mut st)
        {
            SyscallAction::ReturnBsdError(c) => c,
            other => panic!("expected ReturnBsdError, got {:?}", other),
        }
    }
}

#[test]
fn p68_umask_canonicalizes_to_0777_and_returns_previous() {
    let e = TestEnv::new(6801, 501);
    let prev = e.ok(SYS_UMASK, 0o17_027, 0, 0);
    assert_eq!(prev, 0o022);
    let prev2 = e.ok(SYS_UMASK, 0o077, 0, 0);
    assert_eq!(prev2, 0o027 & (UMASK_CANON_MASK as i64));
}

#[test]
fn p68_gettimeofday_writes_16b_timeval_8b_timezone_and_mach_time() {
    let e = TestEnv::new(6802, 501);
    let tv_va = e.write_bytes(0x100, &[0xFFu8; DARWIN_TIMEVAL_SIZE]);
    let tz_va = e.write_bytes(0x120, &[0xAAu8; DARWIN_TIMEZONE_SIZE]);
    let mach_va = e.write_bytes(0x140, &[0u8; 8]);
    assert_eq!(e.ok(SYS_GETTIMEOFDAY, tv_va, tz_va, mach_va), 0);

    let tv = e.read_bytes(0x100, DARWIN_TIMEVAL_SIZE);
    let sec = i64::from_le_bytes(tv[0..8].try_into().unwrap());
    let usec = i32::from_le_bytes(tv[8..12].try_into().unwrap());
    assert!(sec >= 0);
    assert!((0..TIMEVAL_USEC_LIMIT as i32).contains(&usec));
    assert_eq!(&tv[12..16], &[0u8; 4]);
    assert_eq!(e.read_bytes(0x120, DARWIN_TIMEZONE_SIZE), vec![0u8; 8]);
    let mach_abs = u64::from_le_bytes(e.read_bytes(0x140, 8).try_into().unwrap());
    assert!(mach_abs > 0);
}

#[test]
fn p68_gettimeofday_unmapped_ptrs_return_efault() {
    let e = TestEnv::new(6803, 501);
    let unmapped = 0xDEAD_BEE0u64;
    let tv_va = e.va + 0x100;
    assert_eq!(e.err(SYS_GETTIMEOFDAY, unmapped, 0, 0), Errno::Efault.code());
    assert_eq!(e.err(SYS_GETTIMEOFDAY, tv_va, unmapped, 0), Errno::Efault.code());
    assert_eq!(e.err(SYS_GETTIMEOFDAY, tv_va, 0, unmapped), Errno::Efault.code());
}

#[test]
fn p68_normalize_timeval_carries_overflow_and_negative_usec() {
    assert_eq!(normalize_timeval(10, 1_250_000), (11, 250_000));
    assert_eq!(normalize_timeval(10, -1), (9, 999_999));
    assert_eq!(normalize_timeval(10, 999_999), (10, 999_999));
}

#[test]
fn p68_mprotect_rejects_unaligned_invalid_prot_and_kernel_va() {
    let e = TestEnv::new(6804, 501);
    assert_eq!(e.err(SYS_MPROTECT, e.va + 0x10, 4096, 0x3), Errno::Einval.code());
    assert_eq!(e.err(SYS_MPROTECT, e.va, 4096, 0x08), Errno::Einval.code());
    assert_eq!(e.err(SYS_MPROTECT, e.va, 4096, 0xFF), Errno::Einval.code());
    assert_eq!(e.err(SYS_MPROTECT, 0xFFFF_8000_0000_0000, 4096, 0x3), Errno::Enomem.code());
    assert_eq!(e.err(SYS_MPROTECT, e.va, u64::MAX, 0x3), Errno::Enomem.code());
}

#[test]
fn p68_mprotect_zero_len_valid_succeeds_and_rw_to_ro_works() {
    let e = TestEnv::new(6805, 501);
    assert_eq!(e.ok(SYS_MPROTECT, e.va, 0, 0x3), 0);
    assert_eq!(e.ok(SYS_MPROTECT, e.va, 4096, 0x1), 0);
    assert_eq!(e.ok(SYS_MPROTECT, e.va, 4096, 0x3), 0);
}

#[test]
fn p68_madvise_rejects_unaligned_and_bad_advice_accepts_zero() {
    let e = TestEnv::new(6806, 501);
    assert_eq!(e.err(SYS_MADVISE, e.va + 16, 4096, MADV_NORMAL), Errno::Einval.code());
    assert_eq!(e.err(SYS_MADVISE, e.va, 4096, 99), Errno::Einval.code());
    e.write_bytes(0, &[0xA5u8; 64]);
    assert_eq!(e.ok(SYS_MADVISE, e.va, 4096, MADV_ZERO), 0);
    assert_eq!(e.read_bytes(0, 64), vec![0u8; 64]);
}

#[test]
fn p68_mincore_rejects_null_vec_and_unaligned_reports_incore() {
    let e = TestEnv::new(6807, 501);
    assert_eq!(e.err(SYS_MINCORE, e.va, 4096, 0), Errno::Efault.code());
    assert_eq!(e.err(SYS_MINCORE, e.va + 8, 4096, e.va + 0x200), Errno::Einval.code());
    let vec_va = e.write_bytes(0x200, &[0u8; 4]);
    assert_eq!(e.ok(SYS_MINCORE, e.va, 4096, vec_va), 0);
    assert_ne!(e.read_bytes(0x200, 1)[0] & 0x01, 0);
}

#[test]
fn p68_ftruncate_rejects_negative_len_and_bad_fd() {
    let e = TestEnv::new(6808, 501);
    assert_eq!(e.err(SYS_FTRUNCATE, 3, (-1i64) as u64, 0), Errno::Einval.code());
    assert_eq!(e.err(SYS_FTRUNCATE, 999, 16, 0), Errno::Ebadf.code());
}

#[test]
fn p68_truncate_and_ftruncate_resize_file_and_validate_args() {
    let e = TestEnv::new(6809, 501);
    let path_va = e.write_cstr(0x300, "/tmp/p68_trunc.bin");
    let fd = e.ok(SYS_OPEN, path_va, O_CREAT | O_RDWR, 0o644);
    assert!(fd >= 3);
    assert_eq!(e.ok(SYS_FTRUNCATE, fd as u64, 128, 0), 0);
    assert_eq!(e.vfs.stat_path_ex("/tmp/p68_trunc.bin", true).unwrap().size, 128);
    assert_eq!(e.ok(SYS_CLOSE, fd as u64, 0, 0), 0);

    assert_eq!(e.err(SYS_TRUNCATE, path_va, (-5i64) as u64, 0), Errno::Einval.code());
    assert_eq!(e.err(SYS_TRUNCATE, 0, 32, 0), Errno::Efault.code());
    assert_eq!(e.ok(SYS_TRUNCATE, path_va, 32, 0), 0);
    assert_eq!(e.vfs.stat_path_ex("/tmp/p68_trunc.bin", true).unwrap().size, 32);
}

#[test]
fn p68_socketpair_rejects_bad_domain_type_and_null_sv() {
    let e = TestEnv::new(6810, 501);
    let sv_va = e.va + 0x400;
    assert_eq!(e.err4(SYS_SOCKETPAIR, 2, SOCK_STREAM_DARWIN as u64, 0, sv_va), Errno::Eafnosupport.code());
    assert_eq!(e.err4(SYS_SOCKETPAIR, AF_UNIX_DARWIN as u64, 99, 0, sv_va), Errno::Einval.code());
    assert_eq!(e.err4(SYS_SOCKETPAIR, AF_UNIX_DARWIN as u64, SOCK_STREAM_DARWIN as u64, 0, 0), Errno::Efault.code());
}

#[test]
fn p68_socketpair_af_unix_stream_and_dgram_succeed() {
    let e = TestEnv::new(6811, 501);
    let sv_s = e.write_bytes(0x400, &[0u8; 8]);
    assert_eq!(e.ok4(SYS_SOCKETPAIR, AF_UNIX_DARWIN as u64, SOCK_STREAM_DARWIN as u64, 0, sv_s), 0);
    let s_raw = e.read_bytes(0x400, 8);
    let s0 = i32::from_le_bytes(s_raw[0..4].try_into().unwrap());
    let s1 = i32::from_le_bytes(s_raw[4..8].try_into().unwrap());
    assert!(s0 >= 3 && s1 >= 3 && s0 != s1);

    let sv_d = e.write_bytes(0x420, &[0u8; 8]);
    assert_eq!(e.ok4(SYS_SOCKETPAIR, AF_UNIX_DARWIN as u64, SOCK_DGRAM_DARWIN as u64, 0, sv_d), 0);
    let d_raw = e.read_bytes(0x420, 8);
    let d0 = i32::from_le_bytes(d_raw[0..4].try_into().unwrap());
    let d1 = i32::from_le_bytes(d_raw[4..8].try_into().unwrap());
    assert!(d0 >= 3 && d1 >= 3 && d0 != d1);
}

#[test]
fn p68_bind_rejects_short_addr_and_null_ptr() {
    let e = TestEnv::new(6812, 501);
    let fd = e.ok(SYS_SOCKET, 2, SOCK_STREAM_DARWIN as u64, 0) as u64;
    assert_eq!(e.err(SYS_BIND, fd, e.va, 2), Errno::Einval.code());
    assert_eq!(e.err(SYS_BIND, fd, 0, 16), Errno::Efault.code());
}

#[test]
fn p68_listen_backlog_clamping_helper_bounds() {
    assert_eq!(clamp_listen_backlog(-10), 0);
    assert_eq!(clamp_listen_backlog(0), 0);
    assert_eq!(clamp_listen_backlog(16), 16);
    assert_eq!(clamp_listen_backlog(9999), SOMAXCONN_DARWIN);
}

#[test]
fn p68_listen_on_invalid_fd_returns_ebadf() {
    let e = TestEnv::new(6813, 501);
    assert_eq!(e.err(SYS_LISTEN, 999, 8, 0), Errno::Ebadf.code());
}

#[test]
fn p68_getpeername_rejects_null_ptrs_with_efault() {
    let e = TestEnv::new(6814, 501);
    let fd = e.ok(SYS_SOCKET, 2, SOCK_STREAM_DARWIN as u64, 0) as u64;
    assert_eq!(e.err(SYS_GETPEERNAME, fd, 0, e.va + 0x500), Errno::Efault.code());
    assert_eq!(e.err(SYS_GETPEERNAME, fd, e.va + 0x500, 0), Errno::Efault.code());
}
