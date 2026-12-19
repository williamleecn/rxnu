#![forbid(unsafe_code)]

//! Phase LXVI (`M326`, `v65.0.0` GA) — Darwin 25 `getrlimit`/`setrlimit`,
//! 144-byte `getrusage`, `getpriority`/`setpriority`, & live `getdtablesize()`
//! Integration Tests (16 tests).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::rlimit_ledger_consts::{
    DEFAULT_RLIMIT_NOFILE_CUR, DEFAULT_RLIMIT_NOFILE_MAX, DEFAULT_RLIMIT_STACK_CUR,
    DEFAULT_RLIMIT_STACK_MAX, OPEN_MAX_DARWIN, RLIMIT_AS, RLIMIT_CORE, RLIMIT_NOFILE,
    RLIMIT_NPROC, RLIMIT_STACK, RLIM_INFINITY, RLIM_NLIMITS, RLIM_POSIX_FLAG,
    RUSAGE_INFO_V4, SIZEOF_RUSAGE_INFO_V4,
};
use rxnu_bsd::sched::ulock_consts::{
    PRIO_DARWIN_BG, PRIO_DARWIN_PROCESS, PRIO_DARWIN_THREAD, PRIO_PGRP, PRIO_PROCESS, PRIO_USER,
};
use rxnu_bsd::syscall::consts::{
    SYS_GETDTABLESIZE, SYS_GETPRIORITY, SYS_GETRLIMIT, SYS_GETRUSAGE, SYS_PROC_INFO,
    SYS_SETPRIORITY, SYS_SETRLIMIT,
};
use rxnu_bsd::syscall::proc_info_consts::PROC_INFO_CALL_PIDRUSAGE;
use rxnu_bsd::syscall::rlimit_rusage_p66::{
    DARWIN_RUSAGE64_SIZE, RUSAGE_CHILDREN, RUSAGE_SELF, RU_OFF_MAJFLT, RU_OFF_MAXRSS,
    RU_OFF_MINFLT, RU_OFF_MSGRCV, RU_OFF_MSGSND, RU_OFF_NVCSW, RU_OFF_STIME_SEC,
    RU_OFF_STIME_USEC, RU_OFF_UTIME_SEC, RU_OFF_UTIME_USEC,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

#[allow(clippy::too_many_arguments)]
fn frame6(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
        user_rip: 0x1000_0100, user_rsp: 0x7FFF_5FBF_F000, user_rflags: 0x202,
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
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
        let va = proc.task.vm.lock().map_mach_vm_anonymous_lazy(
            0x3E00_0000, false, true, 0x10000, 0, VmProt::RW,
        ).unwrap();
        Self { vfs, router, proc, va }
    }

    fn write_bytes(&self, off: u64, data: &[u8]) -> u64 {
        let dst = self.va + off;
        self.proc.task.vm.lock().write_user_bytes(dst, data).unwrap();
        dst
    }

    fn read_bytes(&self, off: u64, len: usize) -> Vec<u8> {
        self.proc.task.vm.lock().read_user_bytes(self.va + off, len).unwrap()
    }

    fn ok(&self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        let mut st = SyscallStats::default();
        match self.router.dispatch(&self.proc, &frame6(num, a0, a1, a2, a3, a4, a5), &mut st) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("expected ReturnToUser, got {:?}", other),
        }
    }

    fn err(&self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u32 {
        let mut st = SyscallStats::default();
        match self.router.dispatch(&self.proc, &frame6(num, a0, a1, a2, a3, a4, a5), &mut st) {
            SyscallAction::ReturnBsdError(c) => c,
            other => panic!("expected ReturnBsdError, got {:?}", other),
        }
    }

    fn write_rlimit(&self, off: u64, cur: u64, max: u64) -> u64 {
        let mut raw = [0u8; 16];
        raw[0..8].copy_from_slice(&cur.to_le_bytes());
        raw[8..16].copy_from_slice(&max.to_le_bytes());
        self.write_bytes(off, &raw)
    }

    fn read_rlimit(&self, off: u64) -> (u64, u64) {
        let raw = self.read_bytes(off, 16);
        let cur = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let max = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        (cur, max)
    }
}

fn read_i64(buf: &[u8], off: usize) -> i64 {
    i64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

#[test]
fn p66_getdtablesize_default_matches_nofile_cur() {
    let e = TestEnv::new(6601, 501);
    assert_eq!(
        e.ok(SYS_GETDTABLESIZE, 0, 0, 0, 0, 0, 0),
        DEFAULT_RLIMIT_NOFILE_CUR as i64
    );
}

#[test]
fn p66_getdtablesize_tracks_live_setrlimit_nofile() {
    let e = TestEnv::new(6602, 501);
    let p = e.write_rlimit(0x100, 128, DEFAULT_RLIMIT_NOFILE_MAX);
    assert_eq!(e.ok(SYS_SETRLIMIT, RLIMIT_NOFILE as u64, p, 0, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_GETDTABLESIZE, 0, 0, 0, 0, 0, 0), 128);
}

#[test]
fn p66_getrlimit_defaults_with_and_without_posix_flag() {
    let e = TestEnv::new(6603, 501);
    let p = e.write_bytes(0x100, &[0u8; 16]);
    assert_eq!(e.ok(SYS_GETRLIMIT, RLIMIT_STACK as u64, p, 0, 0, 0, 0), 0);
    assert_eq!(e.read_rlimit(0x100), (DEFAULT_RLIMIT_STACK_CUR, DEFAULT_RLIMIT_STACK_MAX));
    assert_eq!(
        e.ok(SYS_GETRLIMIT, (RLIMIT_STACK as u32 | RLIM_POSIX_FLAG) as u64, p, 0, 0, 0, 0),
        0
    );
    assert_eq!(e.read_rlimit(0x100), (DEFAULT_RLIMIT_STACK_CUR, DEFAULT_RLIMIT_STACK_MAX));
    assert_eq!(e.ok(SYS_GETRLIMIT, RLIMIT_CORE as u64, p, 0, 0, 0, 0), 0);
    assert_eq!(e.read_rlimit(0x100), (0, RLIM_INFINITY));
}

#[test]
fn p66_getrlimit_invalid_resource_and_null_ptr() {
    let e = TestEnv::new(6604, 501);
    let p = e.write_bytes(0x100, &[0u8; 16]);
    assert_eq!(e.err(SYS_GETRLIMIT, RLIM_NLIMITS as u64, p, 0, 0, 0, 0), Errno::Einval as u32);
    assert_eq!(
        e.err(SYS_GETRLIMIT, (RLIM_NLIMITS as u32 | RLIM_POSIX_FLAG) as u64, p, 0, 0, 0, 0),
        Errno::Einval as u32
    );
    assert_eq!(e.err(SYS_GETRLIMIT, RLIMIT_NOFILE as u64, 0, 0, 0, 0, 0), Errno::Efault as u32);
}

#[test]
fn p66_setrlimit_rejects_soft_above_hard_and_null_ptr() {
    let e = TestEnv::new(6605, 0);
    let bad = e.write_rlimit(0x100, 2048, 1024);
    assert_eq!(e.err(SYS_SETRLIMIT, RLIMIT_NOFILE as u64, bad, 0, 0, 0, 0), Errno::Einval as u32);
    assert_eq!(e.err(SYS_SETRLIMIT, RLIMIT_AS as u64, 0, 0, 0, 0, 0), Errno::Efault as u32);
    assert_eq!(e.err(SYS_SETRLIMIT, 99, bad, 0, 0, 0, 0), Errno::Einval as u32);
}

#[test]
fn p66_setrlimit_unprivileged_hard_raise_eperm() {
    let e = TestEnv::new(6606, 501);
    let raise = e.write_rlimit(0x100, DEFAULT_RLIMIT_STACK_CUR, DEFAULT_RLIMIT_STACK_MAX * 2);
    assert_eq!(
        e.err(SYS_SETRLIMIT, (RLIMIT_STACK as u32 | RLIM_POSIX_FLAG) as u64, raise, 0, 0, 0, 0),
        Errno::Eperm as u32
    );
}

#[test]
fn p66_setrlimit_root_raise_and_nofile_clamped_to_open_max() {
    let e = TestEnv::new(6607, 0);
    let big = e.write_rlimit(0x100, OPEN_MAX_DARWIN * 2, OPEN_MAX_DARWIN * 4);
    assert_eq!(e.ok(SYS_SETRLIMIT, RLIMIT_NOFILE as u64, big, 0, 0, 0, 0), 0);
    let out = e.write_bytes(0x200, &[0u8; 16]);
    assert_eq!(e.ok(SYS_GETRLIMIT, RLIMIT_NOFILE as u64, out, 0, 0, 0, 0), 0);
    assert_eq!(e.read_rlimit(0x200), (OPEN_MAX_DARWIN, OPEN_MAX_DARWIN));
}

#[test]
fn p66_setrlimit_core_as_nproc_roundtrip() {
    let e = TestEnv::new(6608, 0);
    let core_p = e.write_rlimit(0x100, 4096, 16384);
    assert_eq!(e.ok(SYS_SETRLIMIT, RLIMIT_CORE as u64, core_p, 0, 0, 0, 0), 0);
    let as_p = e.write_rlimit(0x120, 64 * 1024 * 1024, RLIM_INFINITY);
    assert_eq!(e.ok(SYS_SETRLIMIT, RLIMIT_AS as u64, as_p, 0, 0, 0, 0), 0);
    let np_p = e.write_rlimit(0x140, 128, 256);
    assert_eq!(e.ok(SYS_SETRLIMIT, RLIMIT_NPROC as u64, np_p, 0, 0, 0, 0), 0);

    let out = e.write_bytes(0x200, &[0u8; 16]);
    assert_eq!(e.ok(SYS_GETRLIMIT, RLIMIT_CORE as u64, out, 0, 0, 0, 0), 0);
    assert_eq!(e.read_rlimit(0x200), (4096, 16384));
    assert_eq!(e.ok(SYS_GETRLIMIT, RLIMIT_AS as u64, out, 0, 0, 0, 0), 0);
    assert_eq!(e.read_rlimit(0x200), (64 * 1024 * 1024, RLIM_INFINITY));
    assert_eq!(e.ok(SYS_GETRLIMIT, RLIMIT_NPROC as u64, out, 0, 0, 0, 0), 0);
    assert_eq!(e.read_rlimit(0x200), (128, 256));
}

#[test]
fn p66_getrusage_self_populates_144_byte_struct() {
    let e = TestEnv::new(6609, 501);
    let out = e.write_bytes(0x300, &[0xFFu8; DARWIN_RUSAGE64_SIZE]);
    assert_eq!(e.ok(SYS_GETRUSAGE, RUSAGE_SELF as u64, out, 0, 0, 0, 0), 0);
    let ru = e.read_bytes(0x300, DARWIN_RUSAGE64_SIZE);
    assert_eq!(ru.len(), 144);
    let utime_us = read_i64(&ru, RU_OFF_UTIME_SEC) * 1_000_000 + read_i64(&ru, RU_OFF_UTIME_USEC);
    let stime_us = read_i64(&ru, RU_OFF_STIME_SEC) * 1_000_000 + read_i64(&ru, RU_OFF_STIME_USEC);
    assert!(utime_us > 0);
    assert!(stime_us > 0);
    assert!(read_i64(&ru, RU_OFF_MAXRSS) >= 4 * 4096);
    assert!(read_i64(&ru, RU_OFF_MINFLT) >= 1);
    assert!(read_i64(&ru, RU_OFF_MAJFLT) >= 0);
    assert_eq!(read_i64(&ru, RU_OFF_MSGSND), 1);
    assert_eq!(read_i64(&ru, RU_OFF_MSGRCV), 1);
    assert!(read_i64(&ru, RU_OFF_NVCSW) >= 1);
}

#[test]
fn p66_getrusage_children_empty_and_with_exited_child() {
    let e = TestEnv::new(6610, 501);
    let out = e.write_bytes(0x300, &[0xAAu8; DARWIN_RUSAGE64_SIZE]);
    assert_eq!(e.ok(SYS_GETRUSAGE, RUSAGE_CHILDREN as i64 as u64, out, 0, 0, 0, 0), 0);
    let ru0 = e.read_bytes(0x300, DARWIN_RUSAGE64_SIZE);
    assert_eq!(read_i64(&ru0, RU_OFF_NVCSW), 0);

    e.vfs.record_child_exit_for_proc(6699, e.proc.pid, e.proc.pid, 501, 0);
    assert_eq!(e.ok(SYS_GETRUSAGE, RUSAGE_CHILDREN as i64 as u64, out, 0, 0, 0, 0), 0);
    let ru1 = e.read_bytes(0x300, DARWIN_RUSAGE64_SIZE);
    assert_eq!(read_i64(&ru1, RU_OFF_NVCSW), 1);
    assert!(read_i64(&ru1, RU_OFF_UTIME_USEC) > 0);
    assert!(read_i64(&ru1, RU_OFF_STIME_USEC) > 0);
}

#[test]
fn p66_getrusage_invalid_who_and_null_ptr() {
    let e = TestEnv::new(6611, 501);
    let out = e.write_bytes(0x300, &[0u8; DARWIN_RUSAGE64_SIZE]);
    assert_eq!(e.err(SYS_GETRUSAGE, 1, out, 0, 0, 0, 0), Errno::Einval as u32);
    assert_eq!(e.err(SYS_GETRUSAGE, (-2i32) as i64 as u64, out, 0, 0, 0, 0), Errno::Einval as u32);
    assert_eq!(e.err(SYS_GETRUSAGE, RUSAGE_SELF as u64, 0, 0, 0, 0, 0), Errno::Efault as u32);
}

#[test]
fn p66_proc_pid_rusage_v4_aligns_with_getrusage_self() {
    let e = TestEnv::new(6612, 0);
    let ru_va = e.write_bytes(0x300, &[0u8; DARWIN_RUSAGE64_SIZE]);
    assert_eq!(e.ok(SYS_GETRUSAGE, RUSAGE_SELF as u64, ru_va, 0, 0, 0, 0), 0);
    let ru = e.read_bytes(0x300, DARWIN_RUSAGE64_SIZE);
    let maxrss = read_i64(&ru, RU_OFF_MAXRSS) as u64;

    let ri_va = e.write_bytes(0x500, &[0u8; SIZEOF_RUSAGE_INFO_V4]);
    assert_eq!(
        e.ok(
            SYS_PROC_INFO,
            PROC_INFO_CALL_PIDRUSAGE as u64,
            e.proc.pid as u64,
            RUSAGE_INFO_V4 as u64,
            0,
            ri_va,
            SIZEOF_RUSAGE_INFO_V4 as u64,
        ),
        0
    );
    let ri = e.read_bytes(0x500, SIZEOF_RUSAGE_INFO_V4);
    assert_eq!(&ri[0..4], b"RXNU");
    let ri_res = u64::from_le_bytes(ri[64..72].try_into().unwrap());
    assert_eq!(ri_res, maxrss);
}

#[test]
fn p66_setpriority_getpriority_nice_and_clamping() {
    let e = TestEnv::new(6613, 0);
    assert_eq!(e.ok(SYS_SETPRIORITY, PRIO_PROCESS as u64, 0, 10, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_GETPRIORITY, PRIO_PROCESS as u64, 0, 0, 0, 0, 0), 10);
    assert_eq!(e.ok(SYS_SETPRIORITY, PRIO_PGRP as u64, 0, 50, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_GETPRIORITY, PRIO_PGRP as u64, 0, 0, 0, 0, 0), 20);
    assert_eq!(e.ok(SYS_SETPRIORITY, PRIO_USER as u64, 0, (-50i32) as i64 as u64, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_GETPRIORITY, PRIO_USER as u64, 0, 0, 0, 0, 0), -20);
}

#[test]
fn p66_setpriority_unprivileged_cannot_lower_nice() {
    let e = TestEnv::new(6614, 501);
    assert_eq!(e.ok(SYS_SETPRIORITY, PRIO_PROCESS as u64, 0, 5, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_GETPRIORITY, PRIO_PROCESS as u64, 0, 0, 0, 0, 0), 5);
    assert_eq!(
        e.err(SYS_SETPRIORITY, PRIO_PROCESS as u64, 0, 2, 0, 0, 0),
        Errno::Eacces as u32
    );
    assert_eq!(e.ok(SYS_GETPRIORITY, PRIO_PROCESS as u64, 0, 0, 0, 0, 0), 5);
}

#[test]
fn p66_setpriority_darwin_bg_modes_toggle_cleanly() {
    let e = TestEnv::new(6615, 501);
    for which in [PRIO_DARWIN_THREAD, PRIO_DARWIN_PROCESS, PRIO_DARWIN_BG] {
        assert_eq!(e.ok(SYS_SETPRIORITY, which as u64, 0, 1, 0, 0, 0), 0);
        assert_eq!(e.ok(SYS_GETPRIORITY, which as u64, 0, 0, 0, 0, 0), 1);
        assert_eq!(e.ok(SYS_SETPRIORITY, which as u64, 0, 0, 0, 0, 0), 0);
        assert_eq!(e.ok(SYS_GETPRIORITY, which as u64, 0, 0, 0, 0, 0), 0);
    }
}

#[test]
fn p66_priority_invalid_which_negative_who_and_unknown_pid() {
    let e = TestEnv::new(6616, 501);
    assert_eq!(e.err(SYS_GETPRIORITY, 99, 0, 0, 0, 0, 0), Errno::Einval as u32);
    assert_eq!(e.err(SYS_SETPRIORITY, 99, 0, 0, 0, 0, 0), Errno::Einval as u32);
    assert_eq!(
        e.err(SYS_GETPRIORITY, PRIO_PROCESS as u64, (-1i32) as i64 as u64, 0, 0, 0, 0),
        Errno::Einval as u32
    );
    assert_eq!(
        e.err(SYS_GETPRIORITY, PRIO_PROCESS as u64, 99999, 0, 0, 0, 0),
        Errno::Esrch as u32
    );
    assert_eq!(
        e.err(SYS_SETPRIORITY, PRIO_PROCESS as u64, 99999, 5, 0, 0, 0),
        Errno::Esrch as u32
    );
}
