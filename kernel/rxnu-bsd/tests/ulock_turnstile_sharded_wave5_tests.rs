//! Wave 5 Track 2 — Host Integration & Concurrency Tests for the 64-Shard Cache-Aligned
//! Darwin `ulock` Turnstile Engine (`ULOCK_SHARDS = 64`), SplitMix64 hashing, cross-shard
//! transitive priority inheritance, Darwin 25 `UL_COMPARE_AND_WAIT64` / flag validation,
//! and process-exit waiter cleanup.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::{Arc, Barrier};
use std::thread;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::ulock_consts::*;
use rxnu_bsd::sched::ulock_turnstile::{
    cleanup_turnstiles_for_pid, detach_turnstile_thread, has_turnstile_for_key,
    pop_turnstile_waiters_priority_ordered, register_turnstile_waiter, resolve_ulock_key,
    set_thread_qos_and_base_priority, thread_effective_priority, thread_priority_snapshot,
    turnstile_waiter_count, ulock_shard_index, ulock_shard_index_for_pid_uaddr,
    ulock_turnstile_telemetry_summary, ULOCK_SHARDS,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_ULOCK_WAIT: u32 = 515;
const SYS_ULOCK_WAKE: u32 = 516;
const SYS_ULOCK_WAIT2: u32 = 544;

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64, r9: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: r8,
        arg5_r9: r9,
        user_rip: 0x1000_0000,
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
fn test_wave5_ulock_64_shard_splitmix64_distribution() {
    assert_eq!(ULOCK_SHARDS, 64);
    let mut seen_shards = BTreeSet::new();
    for i in 0u64..128 {
        let pid = 5000 + (i as u32 % 8);
        let uaddr = 0x1000_0000u64 + (i * 8);
        let key = ((pid as u64) << 48) | (uaddr & 0x0000_FFFF_FFFF_FFFF);
        let idx = ulock_shard_index_for_pid_uaddr(pid, uaddr);
        assert_eq!(idx, ulock_shard_index(key));
        assert!(idx < ULOCK_SHARDS);
        seen_shards.insert(idx);
    }
    assert!(
        seen_shards.len() >= 48,
        "SplitMix64 should spread 128 keys widely across 64 shards, got {}",
        seen_shards.len()
    );
}

#[test]
fn test_wave5_ulock_multithreaded_16_distinct_keys_concurrent() {
    const KEYS: usize = 16;
    const ITERS: usize = 32;
    let barrier = Arc::new(Barrier::new(KEYS));
    let mut handles = Vec::with_capacity(KEYS);

    for k in 0..KEYS {
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let pid = 7000u32 + (k as u32);
            let uaddr = 0x7000_0000u64 + (k as u64 * 0x1000);
            let key = ((pid as u64) << 48) | (uaddr & 0x0000_FFFF_FFFF_FFFF);
            let owner_tid = 95_000u64 + (k as u64 * 16);
            let w1 = owner_tid + 1;
            let w2 = owner_tid + 2;

            set_thread_qos_and_base_priority(owner_tid, THREAD_QOS_BACKGROUND, BASEPRI_BACKGROUND, 20);
            set_thread_qos_and_base_priority(w1, THREAD_QOS_UTILITY, BASEPRI_UTILITY, 0);
            set_thread_qos_and_base_priority(w2, THREAD_QOS_USER_INTERACTIVE, BASEPRI_USER_INTERACTIVE, 0);

            bar.wait();

            for _ in 0..ITERS {
                register_turnstile_waiter(key, w1, Some(owner_tid));
                register_turnstile_waiter(key, w2, Some(owner_tid));
                assert!(has_turnstile_for_key(key));
                assert_eq!(turnstile_waiter_count(key), 2);
                assert_eq!(thread_effective_priority(owner_tid), BASEPRI_USER_INTERACTIVE);

                let first = pop_turnstile_waiters_priority_ordered(key, false, None);
                assert_eq!(first, vec![w2]);
                let rest = pop_turnstile_waiters_priority_ordered(key, true, None);
                assert_eq!(rest, vec![w1]);
                assert_eq!(turnstile_waiter_count(key), 0);
                assert_eq!(thread_effective_priority(owner_tid), BASEPRI_BACKGROUND);
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    let summary = ulock_turnstile_telemetry_summary();
    assert!(summary.contains("shards=64"), "summary missing shards=64: {summary}");
}

#[test]
fn test_wave5_ulock_cross_shard_priority_inheritance_and_process_exit_cleanup() {
    let tid_l = 88_001u64;
    let tid_m = 88_002u64;
    let tid_h = 88_003u64;
    let pid = 8812u32;
    let k1 = ((pid as u64) << 48) | 0x8800_1000;
    let k2 = ((pid as u64) << 48) | 0x8800_2008;

    set_thread_qos_and_base_priority(tid_l, THREAD_QOS_BACKGROUND, BASEPRI_BACKGROUND, 20);
    set_thread_qos_and_base_priority(tid_m, THREAD_QOS_LEGACY, BASEPRI_DEFAULT, 0);
    set_thread_qos_and_base_priority(tid_h, THREAD_QOS_USER_INTERACTIVE, MAXPRI_USER, -20);

    register_turnstile_waiter(k2, tid_m, Some(tid_l));
    register_turnstile_waiter(k1, tid_h, Some(tid_m));
    assert_eq!(thread_effective_priority(tid_m), MAXPRI_USER);
    assert_eq!(thread_effective_priority(tid_l), MAXPRI_USER);
    assert_eq!(thread_priority_snapshot(tid_l).turnstile_boost_prio, MAXPRI_USER);

    let removed = cleanup_turnstiles_for_pid(pid);
    assert_eq!(removed, 2);
    assert!(!has_turnstile_for_key(k1));
    assert!(!has_turnstile_for_key(k2));
    assert_eq!(thread_effective_priority(tid_l), BASEPRI_BACKGROUND);
    assert_eq!(thread_effective_priority(tid_m), BASEPRI_DEFAULT);
    assert_eq!(thread_priority_snapshot(tid_m).blocked_on_key, None);
    assert_eq!(thread_priority_snapshot(tid_h).blocked_on_key, None);

    detach_turnstile_thread(tid_l, false);
    detach_turnstile_thread(tid_m, false);
    detach_turnstile_thread(tid_h, false);
}

#[test]
fn test_wave5_ulock_compare_and_wait64_and_xnu_flag_validation() {
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(8820, 0, vfs, false);

    let ubuf = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 4096, 0, VmProt::RW)
        .unwrap();
    let initial_val: u64 = 0x1122_3344_5566_7788;
    proc.task
        .vm
        .lock()
        .write_user_bytes(ubuf, &initial_val.to_le_bytes())
        .unwrap();

    // Uncontended UL_COMPARE_AND_WAIT64 mismatch returns 0 immediately.
    let key64 = resolve_ulock_key(&proc, UL_COMPARE_AND_WAIT64 as u64, ubuf);
    assert_eq!(key64 & (1u64 << 63), 0);
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_ULOCK_WAIT2,
                UL_COMPARE_AND_WAIT64 as u64 | ULF_NO_ERRNO,
                ubuf,
                0xDEAD_BEEF_DEAD_BEEF,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    // Misaligned 64-bit address rejected with EINVAL (22).
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_ULOCK_WAIT,
                UL_COMPARE_AND_WAIT64 as u64 | ULF_NO_ERRNO,
                ubuf + 4,
                initial_val,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(-22)
    ));

    // Unknown wait flag rejected with EINVAL.
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_ULOCK_WAIT2,
                UL_COMPARE_AND_WAIT64 as u64 | 0x0080_0000 | ULF_NO_ERRNO,
                ubuf,
                initial_val,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(-22)
    ));

    // ulock_wake rejects null addr, ULF_WAKE_ALLOW_NON_OWNER on non-unfair opcode,
    // and ULF_WAKE_THREAD combined with ULF_WAKE_ALL or UL_UNFAIR_LOCK.
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_ULOCK_WAKE, UL_COMPARE_AND_WAIT64 as u64 | ULF_NO_ERRNO, 0, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(-22)
    ));
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_ULOCK_WAKE,
                UL_COMPARE_AND_WAIT64 as u64 | ULF_WAKE_ALLOW_NON_OWNER | ULF_NO_ERRNO,
                ubuf,
                0,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(-22)
    ));
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_ULOCK_WAKE,
                UL_COMPARE_AND_WAIT as u64 | ULF_WAKE_ALL | ULF_WAKE_THREAD | ULF_NO_ERRNO,
                ubuf,
                0,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(-22)
    ));
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_ULOCK_WAKE,
                UL_UNFAIR_LOCK as u64 | ULF_WAKE_THREAD | ULF_NO_ERRNO,
                ubuf,
                0,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(-22)
    ));
}
