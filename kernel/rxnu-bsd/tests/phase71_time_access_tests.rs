#![forbid(unsafe_code)]

//! Phase LXXI (`M351`, `v70.0.0` GA — Historic 70th Major Septuagesimal Release):
//! Integration Tests for Darwin 25 File-Time, Clock, Host-UUID & Access Boundary
//! Hardening (`16` tests).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    SYS_ADJTIME, SYS_FUTIMES, SYS_GETHOSTUUID, SYS_GETTIMEOFDAY, SYS_OPEN, SYS_SETTIMEOFDAY,
    SYS_UTIMES,
};
use rxnu_bsd::syscall::time_access_p71::{
    decode_valid_timespec, decode_valid_timeval, handle_sys_adjtime_p71, handle_sys_futimes_p71,
    handle_sys_gethostuuid_p71, handle_sys_gettimeofday_p71, handle_sys_settimeofday_p71,
    handle_sys_utimes_p71, DARWIN_HOST_UUID_SIZE, DARWIN_HOST_UUID_V4, DARWIN_TIMESPEC_SIZE,
    DARWIN_TIMEVAL_SIZE, DARWIN_TIMEZONE_SIZE, DARWIN_UTIMES_PAIR_SIZE,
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
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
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
            .map_mach_vm_anonymous_lazy(0x3F00_0000, false, true, 0x10000, 0, VmProt::RW)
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

    fn write_timeval(&self, off: u64, sec: i64, usec: i32) -> u64 {
        let mut buf = [0u8; DARWIN_TIMEVAL_SIZE];
        buf[0..8].copy_from_slice(&sec.to_le_bytes());
        buf[8..12].copy_from_slice(&usec.to_le_bytes());
        self.write_bytes(off, &buf)
    }

    fn write_times_pair(&self, off: u64, asec: i64, ausec: i32, msec: i64, musec: i32) -> u64 {
        let mut buf = [0u8; DARWIN_UTIMES_PAIR_SIZE];
        buf[0..8].copy_from_slice(&asec.to_le_bytes());
        buf[8..12].copy_from_slice(&ausec.to_le_bytes());
        buf[16..24].copy_from_slice(&msec.to_le_bytes());
        buf[24..28].copy_from_slice(&musec.to_le_bytes());
        self.write_bytes(off, &buf)
    }

    fn write_timespec(&self, off: u64, sec: i64, nsec: i64) -> u64 {
        let mut buf = [0u8; DARWIN_TIMESPEC_SIZE];
        buf[0..8].copy_from_slice(&sec.to_le_bytes());
        buf[8..16].copy_from_slice(&nsec.to_le_bytes());
        self.write_bytes(off, &buf)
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
fn p71_gettimeofday_populates_tv_tz_and_mach_abs() {
    let e = TestEnv::new(7101, 501);
    let tv = e.write_bytes(0x100, &[0xAAu8; DARWIN_TIMEVAL_SIZE]);
    let tz = e.write_bytes(0x120, &[0xBBu8; DARWIN_TIMEZONE_SIZE]);
    let ma = e.write_bytes(0x140, &[0u8; 8]);
    assert_eq!(handle_sys_gettimeofday_p71(&e.proc, &frame3(SYS_GETTIMEOFDAY, tv, tz, ma)), Ok(0));
    let out_tz = e.read_bytes(0x120, DARWIN_TIMEZONE_SIZE);
    let out_ma = u64::from_le_bytes(e.read_bytes(0x140, 8).try_into().unwrap());
    let out_tv = e.read_bytes(0x100, DARWIN_TIMEVAL_SIZE);
    let usec = i32::from_le_bytes(out_tv[8..12].try_into().unwrap());
    assert!(out_tz.iter().all(|&b| b == 0));
    assert!(out_ma >= 1);
    assert!((0..1_000_000).contains(&usec));
}

#[test]
fn p71_gettimeofday_null_ptrs_succeed_and_kernel_ptr_efault() {
    let e = TestEnv::new(7102, 501);
    assert_eq!(handle_sys_gettimeofday_p71(&e.proc, &frame3(SYS_GETTIMEOFDAY, 0, 0, 0)), Ok(0));
    assert_eq!(handle_sys_gettimeofday_p71(&e.proc, &frame3(SYS_GETTIMEOFDAY, KERNEL_PTR_VA, 0, 0)), Err(Errno::Efault));
    assert_eq!(handle_sys_gettimeofday_p71(&e.proc, &frame3(SYS_GETTIMEOFDAY, 0, KERNEL_PTR_VA, 0)), Err(Errno::Efault));
    assert_eq!(handle_sys_gettimeofday_p71(&e.proc, &frame3(SYS_GETTIMEOFDAY, 0, 0, KERNEL_PTR_VA)), Err(Errno::Efault));
}

#[test]
fn p71_gettimeofday_unmapped_ptr_returns_efault() {
    let e = TestEnv::new(7103, 501);
    assert_eq!(handle_sys_gettimeofday_p71(&e.proc, &frame3(SYS_GETTIMEOFDAY, 0x2000_0000, 0, 0)), Err(Errno::Efault));
}

#[test]
fn p71_settimeofday_unprivileged_returns_eperm() {
    let e = TestEnv::new(7104, 501);
    let tv = e.write_timeval(0x100, 1_700_000_000, 123);
    assert_eq!(handle_sys_settimeofday_p71(&e.proc, &frame3(SYS_SETTIMEOFDAY, tv, 0, 0)), Err(Errno::Eperm));
}

#[test]
fn p71_settimeofday_root_rejects_bad_tv_and_kernel_ptr() {
    let e = TestEnv::new(7105, 0);
    let bad_neg_sec = e.write_timeval(0x100, -1, 0);
    let bad_neg_usec = e.write_timeval(0x120, 10, -5);
    let bad_big_usec = e.write_timeval(0x140, 10, 1_000_000);
    assert_eq!(handle_sys_settimeofday_p71(&e.proc, &frame3(SYS_SETTIMEOFDAY, bad_neg_sec, 0, 0)), Err(Errno::Einval));
    assert_eq!(handle_sys_settimeofday_p71(&e.proc, &frame3(SYS_SETTIMEOFDAY, bad_neg_usec, 0, 0)), Err(Errno::Einval));
    assert_eq!(handle_sys_settimeofday_p71(&e.proc, &frame3(SYS_SETTIMEOFDAY, bad_big_usec, 0, 0)), Err(Errno::Einval));
    assert_eq!(handle_sys_settimeofday_p71(&e.proc, &frame3(SYS_SETTIMEOFDAY, KERNEL_PTR_VA, 0, 0)), Err(Errno::Efault));
}

#[test]
fn p71_settimeofday_root_valid_succeeds() {
    let e = TestEnv::new(7106, 0);
    let tv = e.write_timeval(0x100, 1_735_000_000, 250_000);
    assert_eq!(handle_sys_settimeofday_p71(&e.proc, &frame3(SYS_SETTIMEOFDAY, tv, 0, 0)), Ok(0));
}

#[test]
fn p71_adjtime_unprivileged_delta_returns_eperm() {
    let e = TestEnv::new(7107, 501);
    let delta = e.write_timeval(0x100, 1, 500);
    assert_eq!(handle_sys_adjtime_p71(&e.proc, &frame3(SYS_ADJTIME, delta, 0, 0)), Err(Errno::Eperm));
}

#[test]
fn p71_adjtime_unprivileged_query_only_succeeds() {
    let e = TestEnv::new(7108, 501);
    let old = e.write_bytes(0x120, &[0xFFu8; DARWIN_TIMEVAL_SIZE]);
    assert_eq!(handle_sys_adjtime_p71(&e.proc, &frame3(SYS_ADJTIME, 0, old, 0)), Ok(0));
    assert_eq!(handle_sys_adjtime_p71(&e.proc, &frame3(SYS_ADJTIME, 0, KERNEL_PTR_VA, 0)), Err(Errno::Efault));
}

#[test]
fn p71_adjtime_root_rejects_invalid_delta_and_accepts_valid() {
    let e = TestEnv::new(7109, 0);
    let bad = e.write_timeval(0x100, 0, 1_000_000);
    let good = e.write_timeval(0x120, 2, 500);
    let old = e.write_bytes(0x140, &[0u8; DARWIN_TIMEVAL_SIZE]);
    assert_eq!(handle_sys_adjtime_p71(&e.proc, &frame3(SYS_ADJTIME, bad, old, 0)), Err(Errno::Einval));
    assert_eq!(handle_sys_adjtime_p71(&e.proc, &frame3(SYS_ADJTIME, good, old, 0)), Ok(0));
}

#[test]
fn p71_utimes_rejects_null_and_kernel_path() {
    let e = TestEnv::new(7110, 501);
    assert_eq!(handle_sys_utimes_p71(&e.proc, &frame3(SYS_UTIMES, 0, 0, 0)), Err(Errno::Efault));
    assert_eq!(handle_sys_utimes_p71(&e.proc, &frame3(SYS_UTIMES, KERNEL_PTR_VA, 0, 0)), Err(Errno::Efault));
}

#[test]
fn p71_utimes_rejects_invalid_timeval_ranges() {
    let e = TestEnv::new(7111, 501);
    let _fd = e.open_tmp(b"/tmp/p71_utimes_bad.txt\0");
    let path = e.va + 0x800;
    let bad_a = e.write_times_pair(0x200, -1, 0, 10, 0);
    let bad_m = e.write_times_pair(0x240, 10, 0, 10, 1_000_000);
    assert_eq!(handle_sys_utimes_p71(&e.proc, &frame3(SYS_UTIMES, path, bad_a, 0)), Err(Errno::Einval));
    assert_eq!(handle_sys_utimes_p71(&e.proc, &frame3(SYS_UTIMES, path, bad_m, 0)), Err(Errno::Einval));
    assert_eq!(handle_sys_utimes_p71(&e.proc, &frame3(SYS_UTIMES, path, KERNEL_PTR_VA, 0)), Err(Errno::Efault));
}

#[test]
fn p71_utimes_valid_pair_and_null_times_succeed() {
    let e = TestEnv::new(7112, 501);
    let _fd = e.open_tmp(b"/tmp/p71_utimes_ok.txt\0");
    let path = e.va + 0x800;
    let pair = e.write_times_pair(0x200, 1_700_000_000, 1_000, 1_700_000_123, 999_999);
    assert_eq!(handle_sys_utimes_p71(&e.proc, &frame3(SYS_UTIMES, path, pair, 0)), Ok(0));
    assert_eq!(handle_sys_utimes_p71(&e.proc, &frame3(SYS_UTIMES, path, 0, 0)), Ok(0));
}

#[test]
fn p71_futimes_invalid_fd_returns_ebadf() {
    let e = TestEnv::new(7113, 501);
    assert_eq!(handle_sys_futimes_p71(&e.proc, &frame3(SYS_FUTIMES, (-1i32) as u64, 0, 0)), Err(Errno::Ebadf));
    assert_eq!(handle_sys_futimes_p71(&e.proc, &frame3(SYS_FUTIMES, 99, 0, 0)), Err(Errno::Ebadf));
}

#[test]
fn p71_futimes_valid_and_invalid_times() {
    let e = TestEnv::new(7114, 501);
    let fd = e.open_tmp(b"/tmp/p71_futimes.txt\0");
    let bad = e.write_times_pair(0x200, 10, -1, 10, 0);
    let good = e.write_times_pair(0x240, 1_700_000_000, 500, 1_700_000_010, 42_000);
    assert_eq!(handle_sys_futimes_p71(&e.proc, &frame3(SYS_FUTIMES, fd as u64, bad, 0)), Err(Errno::Einval));
    assert_eq!(handle_sys_futimes_p71(&e.proc, &frame3(SYS_FUTIMES, fd as u64, good, 0)), Ok(0));
    assert_eq!(handle_sys_futimes_p71(&e.proc, &frame3(SYS_FUTIMES, fd as u64, 0, 0)), Ok(0));
}

#[test]
fn p71_gethostuuid_returns_deterministic_rfc4122_v4() {
    let e = TestEnv::new(7115, 501);
    let out = e.write_bytes(0x300, &[0u8; DARWIN_HOST_UUID_SIZE]);
    let ts = e.write_timespec(0x320, 0, 100_000);
    assert_eq!(handle_sys_gethostuuid_p71(&e.proc, &frame3(SYS_GETHOSTUUID, out, ts, 0)), Ok(0));
    let uuid = e.read_bytes(0x300, DARWIN_HOST_UUID_SIZE);
    assert_eq!(uuid.as_slice(), &DARWIN_HOST_UUID_V4);
    assert!(uuid.iter().any(|&b| b != 0));
    assert_eq!(uuid[6] >> 4, 4);
    assert_eq!(uuid[8] >> 6, 0b10);
}

#[test]
fn p71_gethostuuid_and_decoders_reject_bad_inputs() {
    let e = TestEnv::new(7116, 501);
    let out = e.write_bytes(0x300, &[0u8; DARWIN_HOST_UUID_SIZE]);
    let bad_ts = e.write_timespec(0x320, 0, 1_000_000_000);
    assert_eq!(handle_sys_gethostuuid_p71(&e.proc, &frame3(SYS_GETHOSTUUID, 0, 0, 0)), Err(Errno::Efault));
    assert_eq!(handle_sys_gethostuuid_p71(&e.proc, &frame3(SYS_GETHOSTUUID, KERNEL_PTR_VA, 0, 0)), Err(Errno::Efault));
    assert_eq!(handle_sys_gethostuuid_p71(&e.proc, &frame3(SYS_GETHOSTUUID, out, bad_ts, 0)), Err(Errno::Einval));
    assert_eq!(decode_valid_timeval(&[0u8; 4]), Err(Errno::Einval));
    assert_eq!(decode_valid_timespec(&[0u8; 4]), Err(Errno::Einval));
}
