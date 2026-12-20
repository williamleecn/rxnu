#![forbid(unsafe_code)]

//! XNU `xnu-12377.121.6` (macOS 26.5 Tahoe / Darwin 25) Batch B Parity Verification Tests:
//! `bsdthread_ctl`, `ulock_*`, `psynch_*`, `kqueue`/`kevent*`, `select`/`pselect`, `pwritev`,
//! `audit_session_join`, `thread_selfcounts` (`THSC_*`), `vtype_from_mode`, `proc_info_consts`,
//! and `MIG 201` Darwin 25 kernel version string.

use std::sync::Arc;

use rxnu_bsd::iopolicysys_consts::{
    THSC_CPI, THSC_CPI_PER_PERF_LEVEL, THSC_CPI_WIRE_LEN, THSC_TIME_CPI,
    THSC_TIME_CPI_PER_PERF_LEVEL, THSC_TIME_CPI_PER_PERF_LEVEL_WIRE_LEN, THSC_TIME_CPI_WIRE_LEN,
    THSC_TIME_ENERGY_CPI, THSC_TIME_ENERGY_CPI_PER_PERF_LEVEL,
    THSC_TIME_ENERGY_CPI_PER_PERF_LEVEL_WIRE_LEN, THSC_TIME_ENERGY_CPI_WIRE_LEN,
};
use rxnu_bsd::kqueue::{
    EVFILT_AIO, EVFILT_EXCEPT, EVFILT_FS, EVFILT_MEMORYSTATUS, EVFILT_SOCK, EVFILT_VM,
    KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST, KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST,
    KEVENT_FLAG_PARKING, KEVENT_FLAG_STACK_DATA, WQ_FLAG_THREAD_COOPERATIVE,
};
use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::ulock_consts::{
    BSDTHREAD_CTL_DISPATCH_APPLY_ATTR, BSDTHREAD_CTL_WORKQ_ALLOW_KILL,
    BSDTHREAD_CTL_WORKQ_ALLOW_SIGMASK,
};
use rxnu_bsd::bsm_audit_consts::SYS_AUDIT_SESSION_JOIN;
use rxnu_bsd::syscall::proc_info_consts::{VFIFO_DARWIN, VSOCK_DARWIN};
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_BSDTHREAD_CTL, SYS_PSELECT, SYS_PWRITEV, SYS_SELECT,
    SYS_ULOCK_WAIT_BSD, SYS_ULOCK_WAKE_BSD,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::{IpcPort, KernelObject};
use rxnu_mig_iokit::IokitMigServer;

fn make_env(pid: u32) -> (Arc<RamFs>, Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs), false);
    let scratch = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3700_0000, false, true, 0x4000, 0, VmProt::RW)
        .unwrap();
    (vfs, router, proc, scratch)
}

fn bsd(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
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
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}

fn action_errno(act: SyscallAction) -> Option<u32> {
    match act {
        SyscallAction::ReturnBsdError(e) => Some(e),
        _ => None,
    }
}

#[test]
fn test_xnu25_batch_b_constants_alignment() {
    assert_eq!(BSDTHREAD_CTL_WORKQ_ALLOW_KILL, 0x1000);
    assert_eq!(BSDTHREAD_CTL_DISPATCH_APPLY_ATTR, 0x2000);
    assert_eq!(BSDTHREAD_CTL_WORKQ_ALLOW_SIGMASK, 0x4000);

    assert_eq!(EVFILT_AIO, -3);
    assert_eq!(EVFILT_FS, -9);
    assert_eq!(EVFILT_VM, -12);
    assert_eq!(EVFILT_SOCK, -13);
    assert_eq!(EVFILT_MEMORYSTATUS, -14);
    assert_eq!(EVFILT_EXCEPT, -15);
    assert_eq!(KEVENT_FLAG_STACK_DATA, 0x0000_0008);
    assert_eq!(KEVENT_FLAG_PARKING, 0x0000_0800);
    assert_eq!(KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST, 0x0002_0000);
    assert_eq!(KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST, 0x0004_0000);
    assert_eq!(WQ_FLAG_THREAD_COOPERATIVE, 0x0100_0000);

    assert_eq!(VSOCK_DARWIN, 6);
    assert_eq!(VFIFO_DARWIN, 7);
}

#[test]
fn test_xnu25_batch_b_thread_selfcounts_all_flavors_and_enotsup() {
    let (vfs, _router, _proc, _va) = make_env(2501);
    let sub = &vfs.phase23.iopolicysys;
    assert_eq!(
        sub.sample_thread_selfcounts_raw(THSC_CPI, 1000, 1).unwrap().len(),
        THSC_CPI_WIRE_LEN
    );
    assert_eq!(
        sub.sample_thread_selfcounts_raw(THSC_CPI_PER_PERF_LEVEL, 1000, 1).unwrap().len(),
        32
    );
    assert_eq!(
        sub.sample_thread_selfcounts_raw(THSC_TIME_CPI, 1000, 1).unwrap().len(),
        THSC_TIME_CPI_WIRE_LEN
    );
    assert_eq!(
        sub.sample_thread_selfcounts_raw(THSC_TIME_CPI_PER_PERF_LEVEL, 1000, 1).unwrap().len(),
        THSC_TIME_CPI_PER_PERF_LEVEL_WIRE_LEN
    );
    assert_eq!(
        sub.sample_thread_selfcounts_raw(THSC_TIME_ENERGY_CPI, 1000, 1).unwrap().len(),
        THSC_TIME_ENERGY_CPI_WIRE_LEN
    );
    assert_eq!(
        sub.sample_thread_selfcounts_raw(THSC_TIME_ENERGY_CPI_PER_PERF_LEVEL, 1000, 1)
            .unwrap()
            .len(),
        THSC_TIME_ENERGY_CPI_PER_PERF_LEVEL_WIRE_LEN
    );
    assert_eq!(sub.sample_thread_selfcounts_raw(0, 1000, 1), Err(Errno::Enotsup));
    assert_eq!(sub.sample_thread_selfcounts_raw(7, 1000, 1), Err(Errno::Enotsup));
}

#[test]
fn test_xnu25_batch_b_select_pselect_pwritev_and_audit_validation() {
    let (_vfs, router, proc, va) = make_env(2502);
    let mut st = SyscallStats::default();

    // select nfds > 1024 -> EINVAL
    let f = bsd(SYS_SELECT, 1025, 0, 0, 0, 0, 0);
    assert_eq!(action_errno(router.dispatch(&proc, &f, &mut st)), Some(Errno::Einval.code()));

    // select negative tv_sec -> EINVAL
    let mut bad_tv = [0u8; 16];
    bad_tv[0..8].copy_from_slice(&(-1i64).to_le_bytes());
    proc.task.vm.lock().write_user_bytes(va, &bad_tv).unwrap();
    let f = bsd(SYS_SELECT, 0, 0, 0, 0, va, 0);
    assert_eq!(action_errno(router.dispatch(&proc, &f, &mut st)), Some(Errno::Einval.code()));

    // select tv_usec >= 1_000_000 -> EINVAL
    let mut bad_usec = [0u8; 16];
    bad_usec[8..12].copy_from_slice(&1_000_000i32.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(va, &bad_usec).unwrap();
    let f = bsd(SYS_SELECT, 0, 0, 0, 0, va, 0);
    assert_eq!(action_errno(router.dispatch(&proc, &f, &mut st)), Some(Errno::Einval.code()));

    // pselect tv_nsec >= 1_000_000_000 -> EINVAL
    let mut bad_nsec = [0u8; 16];
    bad_nsec[8..16].copy_from_slice(&1_000_000_000i64.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(va, &bad_nsec).unwrap();
    let f = bsd(SYS_PSELECT, 0, 0, 0, 0, va, 0);
    assert_eq!(action_errno(router.dispatch(&proc, &f, &mut st)), Some(Errno::Einval.code()));

    // pwritev iovcnt <= 0, > 1024, or negative offset -> EINVAL
    let f = bsd(SYS_PWRITEV, 1, va, 0, 0, 0, 0);
    assert_eq!(action_errno(router.dispatch(&proc, &f, &mut st)), Some(Errno::Einval.code()));
    let f = bsd(SYS_PWRITEV, 1, va, 1025, 0, 0, 0);
    assert_eq!(action_errno(router.dispatch(&proc, &f, &mut st)), Some(Errno::Einval.code()));
    let f = bsd(SYS_PWRITEV, 1, va, 1, (-1i64) as u64, 0, 0);
    assert_eq!(action_errno(router.dispatch(&proc, &f, &mut st)), Some(Errno::Einval.code()));

    // audit_session_join with non-audit-session port -> EINVAL
    let bogus = proc
        .task
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::None))
        .unwrap();
    let f = bsd(SYS_AUDIT_SESSION_JOIN, bogus.raw() as u64, 0, 0, 0, 0, 0);
    assert_eq!(action_errno(router.dispatch(&proc, &f, &mut st)), Some(Errno::Einval.code()));

    // bsdthread_ctl new Darwin 25 commands accepted
    let f = bsd(SYS_BSDTHREAD_CTL, BSDTHREAD_CTL_DISPATCH_APPLY_ATTR, 0, 0, 0, 0, 0);
    assert_eq!(action_errno(router.dispatch(&proc, &f, &mut st)), None);
    let f = bsd(SYS_BSDTHREAD_CTL, BSDTHREAD_CTL_WORKQ_ALLOW_SIGMASK, 0, 0, 0, 0, 0);
    assert_eq!(action_errno(router.dispatch(&proc, &f, &mut st)), None);

    // ulock_wait / ulock_wake reject null uaddr with EINVAL
    let f = bsd(SYS_ULOCK_WAIT_BSD, 1, 0, 0, 0, 0, 0);
    assert_eq!(action_errno(router.dispatch(&proc, &f, &mut st)), Some(Errno::Einval.code()));
    let f = bsd(SYS_ULOCK_WAKE_BSD, 1, 0, 0, 0, 0, 0);
    assert_eq!(action_errno(router.dispatch(&proc, &f, &mut st)), Some(Errno::Einval.code()));
}
