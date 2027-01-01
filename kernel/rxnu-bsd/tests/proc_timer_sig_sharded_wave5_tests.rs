#![forbid(unsafe_code)]

//! Wave 5 Track 10: Sharded `sigsuspend`, `PROC_ITIMERS`, and VFS Process Metadata Tests.

use std::sync::Arc;
use std::thread;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::sigsuspend_temp_mask_for_thread;
use rxnu_bsd::syscall::consts::{SYS_GETITIMER, SYS_SETITIMER};
use rxnu_bsd::syscall::timer_cred_pgrp_p67::{
    decode_itimerval, encode_itimerval, validate_itimer_which, DARWIN_ITIMERVAL_SIZE,
    ITIMER_PROF, ITIMER_REAL, ITIMER_VIRTUAL, IT_OFF_INTERVAL_SEC, IT_OFF_INTERVAL_USEC,
    IT_OFF_VALUE_SEC, IT_OFF_VALUE_USEC, TIMEVAL_USEC_LIMIT,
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

    fn call_err(&self, num: u32, a0: u64, a1: u64, a2: u64) -> i64 {
        let mut stats = SyscallStats::default();
        match self
            .router
            .dispatch(&self.proc, &frame3(num, a0, a1, a2), &mut stats)
        {
            SyscallAction::ReturnBsdError(e) => e as i64,
            other => panic!("expected negative errno, got {other:?}"),
        }
    }
}

#[test]
fn itimer_which_and_timeval_validation_matches_darwin25() {
    assert_eq!(validate_itimer_which(ITIMER_REAL), Ok(()));
    assert_eq!(validate_itimer_which(ITIMER_VIRTUAL), Ok(()));
    assert_eq!(validate_itimer_which(ITIMER_PROF), Ok(()));
    assert_eq!(validate_itimer_which(-1), Err(Errno::Einval));
    assert_eq!(validate_itimer_which(3), Err(Errno::Einval));
    assert_eq!(validate_itimer_which(i32::MAX), Err(Errno::Einval));

    let valid = encode_itimerval([0, 0, 12, (TIMEVAL_USEC_LIMIT - 1)]);
    assert_eq!(
        decode_itimerval(&valid),
        Ok([0, 0, 12, TIMEVAL_USEC_LIMIT - 1])
    );

    let mut padded = valid;
    padded[12..16].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    padded[28..32].copy_from_slice(&0xCAFE_BABEu32.to_le_bytes());
    assert_eq!(
        decode_itimerval(&padded),
        Ok([0, 0, 12, TIMEVAL_USEC_LIMIT - 1])
    );

    let mut bad = [0u8; DARWIN_ITIMERVAL_SIZE];
    bad[IT_OFF_INTERVAL_SEC..IT_OFF_INTERVAL_SEC + 8].copy_from_slice(&(-1i64).to_le_bytes());
    assert_eq!(decode_itimerval(&bad), Err(Errno::Einval));

    let mut bad = [0u8; DARWIN_ITIMERVAL_SIZE];
    bad[IT_OFF_VALUE_SEC..IT_OFF_VALUE_SEC + 8].copy_from_slice(&(-5i64).to_le_bytes());
    assert_eq!(decode_itimerval(&bad), Err(Errno::Einval));

    let mut bad = [0u8; DARWIN_ITIMERVAL_SIZE];
    bad[IT_OFF_INTERVAL_USEC..IT_OFF_INTERVAL_USEC + 4].copy_from_slice(&(-1i32).to_le_bytes());
    assert_eq!(decode_itimerval(&bad), Err(Errno::Einval));

    let mut bad = [0u8; DARWIN_ITIMERVAL_SIZE];
    bad[IT_OFF_VALUE_USEC..IT_OFF_VALUE_USEC + 4]
        .copy_from_slice(&(TIMEVAL_USEC_LIMIT as i32).to_le_bytes());
    assert_eq!(decode_itimerval(&bad), Err(Errno::Einval));

    assert_eq!(decode_itimerval(&[0u8; 16]), Err(Errno::Einval));
}

#[test]
fn itimer_sharded_roundtrip_across_20_processes_and_all_selectors() {
    let vfs = RamFs::new(false);
    let selectors = [ITIMER_REAL, ITIMER_VIRTUAL, ITIMER_PROF];
    let envs: Vec<TestEnv> = (0..20u32)
        .map(|i| TestEnv::new(5100 + i, Arc::clone(&vfs)))
        .collect();

    for (idx, env) in envs.iter().enumerate() {
        for &which in &selectors {
            let want = [
                (idx as i64) + 1,
                (which as i64) * 1000 + (idx as i64),
                (idx as i64) + 10,
                (which as i64) * 2000 + 500,
            ];
            let in_va = env.write_bytes(0x000, &encode_itimerval(want));
            let old_va = env.va + 0x100;
            assert_eq!(env.call_ok(SYS_SETITIMER, which as u64, in_va, old_va), 0);
            assert_eq!(decode_itimerval(&env.read_bytes(0x100, 32)).unwrap(), [0; 4]);
        }
        assert_eq!(
            env.call_err(SYS_GETITIMER, 9, env.va + 0x100, 0),
            Errno::Einval.code() as i64
        );
    }

    for (idx, env) in envs.iter().enumerate() {
        for &which in &selectors {
            let want = [
                (idx as i64) + 1,
                (which as i64) * 1000 + (idx as i64),
                (idx as i64) + 10,
                (which as i64) * 2000 + 500,
            ];
            assert_eq!(env.call_ok(SYS_GETITIMER, which as u64, env.va + 0x200, 0), 0);
            assert_eq!(decode_itimerval(&env.read_bytes(0x200, 32)).unwrap(), want);

            let zero_va = env.write_bytes(0x300, &encode_itimerval([0; 4]));
            assert_eq!(
                env.call_ok(SYS_SETITIMER, which as u64, zero_va, env.va + 0x400),
                0
            );
            assert_eq!(decode_itimerval(&env.read_bytes(0x400, 32)).unwrap(), want);
        }
    }
}

#[test]
fn itimer_and_exit_reason_concurrent_16_threads() {
    let vfs = RamFs::new(false);
    let mut handles = Vec::new();
    for i in 0..16u32 {
        let vfs_t = Arc::clone(&vfs);
        handles.push(thread::spawn(move || {
            let pid = 5200 + i;
            let env = TestEnv::new(pid, Arc::clone(&vfs_t));
            let mut prev = [0i64; 4];
            for iter in 1..=8i64 {
                let next = [iter, (i as i64) * 100 + iter, iter + 5, 123_456];
                let in_va = env.write_bytes(0x000, &encode_itimerval(next));
                assert_eq!(
                    env.call_ok(SYS_SETITIMER, ITIMER_REAL as u64, in_va, env.va + 0x100),
                    0
                );
                assert_eq!(decode_itimerval(&env.read_bytes(0x100, 32)).unwrap(), prev);
                prev = next;

                vfs_t.set_proc_exit_reason(
                    pid,
                    2,
                    iter as u64,
                    0,
                    &format!("wave5-pid-{pid}-iter-{iter}"),
                );
            }
            assert_eq!(
                env.call_ok(SYS_GETITIMER, ITIMER_REAL as u64, env.va + 0x200, 0),
                0
            );
            assert_eq!(decode_itimerval(&env.read_bytes(0x200, 32)).unwrap(), prev);

            let zero_va = env.write_bytes(0x300, &encode_itimerval([0; 4]));
            assert_eq!(
                env.call_ok(SYS_SETITIMER, ITIMER_REAL as u64, zero_va, 0),
                0
            );
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }
}

#[test]
fn sigsuspend_temp_mask_sharded_lookup_untracked_returns_none() {
    for i in 0..24u32 {
        let pid = 9000 + i;
        let tid = ((pid as u64) << 16) | ((i as u64) + 1);
        assert_eq!(sigsuspend_temp_mask_for_thread(pid, tid), None);
    }
}
