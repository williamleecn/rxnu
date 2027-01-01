#![forbid(unsafe_code)]

//! Wave 15 Track 6: `SigSuspendMaskShard`, `ProcItimerShard`, `rxnu_trace`,
//! `LAST_EXITED_RING`, and `BOOT_AUDIT` 64B `IrqRwLock` + Zero-Active Fast-Path Tests.

use std::sync::Arc;
use std::thread;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::ap_preempt::{
    format_rxnu_sched_exit_summary, last_exited_count, last_stderr_count, record_last_exited_proc,
    record_pid_fd2_tail,
};
use rxnu_bsd::sched::boot_audit::{self, ACC_OPEN, VOL_BIT_SYS};
use rxnu_bsd::sched::{rxnu_trace, sigsuspend_temp_mask_for_thread};
use rxnu_bsd::syscall::consts::{SYS_GETITIMER, SYS_SETITIMER};
use rxnu_bsd::syscall::timer_cred_pgrp_p67::{
    active_proc_itimer_count, clear_proc_itimers, decode_itimerval, encode_itimerval,
    DARWIN_ITIMERVAL_SIZE, ITIMER_PROF, ITIMER_REAL, ITIMER_VIRTUAL,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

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
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
}

impl TestEnv {
    fn new(pid: u32, vfs: Arc<RamFs>) -> Self {
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new(pid, 501, vfs, false);
        let va = proc
            .task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(0x3F00_0000, false, true, 0x10000, 0, VmProt::RW)
            .unwrap();
        Self { router, proc, va }
    }

    fn write_bytes(&self, off: u64, data: &[u8]) -> u64 {
        let dst = self.va + off;
        self.proc.task.vm.lock().write_user_bytes(dst, data).unwrap();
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

    fn call_ok(&self, num: u32, a0: u64, a1: u64, a2: u64) -> i64 {
        let mut stats = SyscallStats::default();
        match self
            .router
            .dispatch(&self.proc, &frame3(num, a0, a1, a2), &mut stats)
        {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("unexpected syscall action: {other:?}"),
        }
    }
}

#[test]
fn sigsuspend_temp_mask_zero_active_fast_path_and_concurrent_reads() {
    let handles: Vec<_> = (0..4)
        .map(|t| {
            thread::spawn(move || {
                for i in 0..200u32 {
                    let pid = 15_000 + t * 256 + i;
                    let tid = ((pid as u64) << 16) | 1;
                    assert_eq!(sigsuspend_temp_mask_for_thread(pid, tid), None);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
}

#[test]
fn itimer_arm_disarm_exit_cleanup_and_zero_active_fast_path() {
    let vfs = RamFs::new(false);
    let env = TestEnv::new(15_100, vfs);
    let base = active_proc_itimer_count();

    // Zero-active / unset read returns all zeros without mutating count.
    assert_eq!(env.call_ok(SYS_GETITIMER, ITIMER_REAL as u64, env.va, 0), 0);
    assert_eq!(
        decode_itimerval(&env.read_bytes(0, DARWIN_ITIMERVAL_SIZE)).unwrap(),
        [0; 4]
    );
    assert_eq!(active_proc_itimer_count(), base);

    // Arm all three timer types.
    let v_real = [1, 250_000, 2, 500_000];
    let v_virt = [0, 100_000, 3, 0];
    let v_prof = [4, 0, 5, 125_000];
    for (i, (which, vals)) in [
        (ITIMER_REAL, v_real),
        (ITIMER_VIRTUAL, v_virt),
        (ITIMER_PROF, v_prof),
    ]
    .into_iter()
    .enumerate()
    {
        let off = (i as u64) * 64;
        let ptr = env.write_bytes(off, &encode_itimerval(vals));
        assert_eq!(env.call_ok(SYS_SETITIMER, which as u64, ptr, 0), 0);
    }
    assert_eq!(active_proc_itimer_count(), base + 3);

    // Read-only setitimer(NULL, ovalue) uses shared read guard and returns armed value.
    assert_eq!(
        env.call_ok(SYS_SETITIMER, ITIMER_VIRTUAL as u64, 0, env.va + 512),
        0
    );
    assert_eq!(
        decode_itimerval(&env.read_bytes(512, DARWIN_ITIMERVAL_SIZE)).unwrap(),
        v_virt
    );
    assert_eq!(active_proc_itimer_count(), base + 3);

    // Disarm ITIMER_REAL explicitly via zero itimerval.
    let zptr = env.write_bytes(1024, &encode_itimerval([0; 4]));
    assert_eq!(
        env.call_ok(SYS_SETITIMER, ITIMER_REAL as u64, zptr, env.va + 1088),
        0
    );
    assert_eq!(
        decode_itimerval(&env.read_bytes(1088, DARWIN_ITIMERVAL_SIZE)).unwrap(),
        v_real
    );
    assert_eq!(active_proc_itimer_count(), base + 2);

    // Process exit cleanup removes remaining two timers cleanly.
    clear_proc_itimers(15_100);
    assert_eq!(active_proc_itimer_count(), base);
    // Double-clear is idempotent.
    clear_proc_itimers(15_100);
    assert_eq!(active_proc_itimer_count(), base);
}

#[test]
fn itimer_concurrent_shared_reads_under_irq_rwlock() {
    let vfs = RamFs::new(false);
    let env = Arc::new(TestEnv::new(15_200, vfs));
    let expected = [2, 300_000, 10, 400_000];
    let ptr = env.write_bytes(0, &encode_itimerval(expected));
    assert_eq!(env.call_ok(SYS_SETITIMER, ITIMER_REAL as u64, ptr, 0), 0);

    let handles: Vec<_> = (0..4)
        .map(|t| {
            let env_c = Arc::clone(&env);
            let out_off = 256 + (t as u64) * 64;
            thread::spawn(move || {
                for _ in 0..100 {
                    assert_eq!(
                        env_c.call_ok(SYS_GETITIMER, ITIMER_REAL as u64, env_c.va + out_off, 0),
                        0
                    );
                    let got =
                        decode_itimerval(&env_c.read_bytes(out_off, DARWIN_ITIMERVAL_SIZE)).unwrap();
                    assert_eq!(got, expected);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    clear_proc_itimers(15_200);
}

#[test]
fn rxnu_trace_fast_path_and_concurrent_comm_filter_reads() {
    rxnu_trace::set_trace_flags(0);
    rxnu_trace::set_trace_comm("");
    assert!(!rxnu_trace::is_tracing_any());
    assert!(!rxnu_trace::is_comm_mode());
    assert_eq!(rxnu_trace::trace_target_count(), 0);
    assert!(!rxnu_trace::comm_matches("launchd"));

    rxnu_trace::set_trace_comm("Wave15Target");
    assert!(rxnu_trace::is_tracing_any());
    assert!(rxnu_trace::is_comm_mode());
    assert_eq!(rxnu_trace::trace_target_count(), 1);

    let handles: Vec<_> = (0..4)
        .map(|_| {
            thread::spawn(|| {
                for _ in 0..200 {
                    assert!(rxnu_trace::comm_matches("/usr/libexec/Wave15Target"));
                    assert!(!rxnu_trace::comm_matches("/usr/libexec/other"));
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }

    rxnu_trace::set_trace_comm("");
    assert!(!rxnu_trace::is_tracing_any());
    assert_eq!(rxnu_trace::trace_target_count(), 0);
}

#[test]
fn diag_rings_atomic_mirror_and_concurrent_shared_reads() {
    let before_exit = last_exited_count();
    let before_err = last_stderr_count();

    record_last_exited_proc(15_301, 0xBEEF, 0, 0x1000_2000, "w15-test-proc");
    record_pid_fd2_tail(15_301, b"wave15 stderr line\n");

    assert!(last_exited_count() >= before_exit + 1);
    assert!(last_stderr_count() >= before_err + 1);

    let handles: Vec<_> = (0..4)
        .map(|_| {
            thread::spawn(|| {
                for _ in 0..50 {
                    let dump = format_rxnu_sched_exit_summary();
                    assert!(dump.contains("15301"));
                    assert!(dump.contains("w15-test-proc"));
                    assert!(dump.contains("wave15 stderr line"));
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
}

#[test]
fn boot_audit_zero_entry_fast_path_and_concurrent_shared_reads() {
    boot_audit::reset_for_test();
    assert_eq!(boot_audit::entry_count(), 0);
    assert!(boot_audit::format_summary().contains("unique_execs=0"));
    assert!(boot_audit::format_execs().contains("#EXEC_LOG\tcount=0"));
    assert!(boot_audit::format_files().contains("#FILES\tcount=0"));
    assert!(boot_audit::format_dsc_map().contains("#DSC_SEGMENTS"));
    assert!(boot_audit::format_dsc_ranges().contains("#DSC_RANGES"));

    boot_audit::control_from_sysctl(2);
    boot_audit::record_exec(1, 0, "/sbin/launchd", "/sbin/launchd");
    boot_audit::record_file_access("/System/Library/CoreServices/Finder.app", VOL_BIT_SYS, ACC_OPEN, 4096);
    assert!(boot_audit::entry_count() >= 3);

    let handles: Vec<_> = (0..4)
        .map(|_| {
            thread::spawn(|| {
                for _ in 0..50 {
                    let s = boot_audit::format_summary();
                    let f = boot_audit::format_files();
                    let e = boot_audit::format_execs();
                    assert!(s.contains("unique_execs=1"));
                    assert!(f.contains("Finder.app"));
                    assert!(e.contains("/sbin/launchd"));
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }

    boot_audit::reset_for_test();
    assert_eq!(boot_audit::entry_count(), 0);
}
