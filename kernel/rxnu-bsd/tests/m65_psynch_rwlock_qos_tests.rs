//! Stage M65 (`v12.0.0` GA) — Host Unit & Integration Tests for Darwin `psynch` Contended Multi-Core
//! RWLock Writer-Preference Anti-Starvation, Atomic Downgrade/Upgrade, Turnstile Mutex Priority-Inheritance,
//! Priority-Ordered Condvar/Mutex/RWLock Wakeup, `PTHREAD_PROCESS_SHARED` SysV SHM Keying, and
//! `sysctl kern.psynch_summary` (`[1, 146]`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::psynch::*;
use rxnu_bsd::psynch_consts::*;
use rxnu_bsd::sched::psynch_sched::resolve_psynch_key;
use rxnu_bsd::sched::ulock_consts::*;
use rxnu_bsd::sched::ulock_turnstile::{
    pop_turnstile_waiters_priority_ordered, register_turnstile_waiter,
    set_thread_qos_and_base_priority, set_thread_qos_override_priority, thread_effective_priority,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_SHMAT, SYS_SHMGET, SYS_SYSCTL};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;

fn make_bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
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

#[test]
fn test_m65_psynch_rwlock_writer_preference_anti_starvation_downgrade_and_upgrade() {
    reset_global_psynch_for_tests();

    let key = PSYNCH_KEY_SHARED_TAG | 0x0042_1000;
    let r1 = 65_101u64;
    let r2 = 65_102u64;
    let r3 = 65_103u64;
    let w_low = 65_201u64;
    let w_high = 65_202u64;

    set_thread_qos_and_base_priority(r1, THREAD_QOS_LEGACY, BASEPRI_DEFAULT, 0);
    set_thread_qos_and_base_priority(r2, THREAD_QOS_LEGACY, BASEPRI_DEFAULT, 0);
    set_thread_qos_and_base_priority(r3, THREAD_QOS_LEGACY, BASEPRI_DEFAULT, 0);
    set_thread_qos_and_base_priority(w_low, THREAD_QOS_UTILITY, BASEPRI_UTILITY, 0);
    set_thread_qos_and_base_priority(w_high, THREAD_QOS_USER_INTERACTIVE, BASEPRI_USER_INTERACTIVE, 0);

    // 1. Reader 1 & Reader 2 acquire shared read concurrently (`GrantedImmediate`).
    assert_eq!(
        global_psynch_rw_rdlock(key, 0x0100, r1, true, |_| true),
        RwLockDecision::GrantedImmediate(0x0100 | PTH_RWL_KBIT)
    );
    assert_eq!(
        global_psynch_rw_rdlock(key, 0x0200, r2, true, |_| true),
        RwLockDecision::GrantedImmediate(0x0200 | PTH_RWL_KBIT)
    );

    // 2. Low-QoS Writer (`20`) and High-QoS Writer (`63`) both contend and block in `waiting_writers`.
    assert!(matches!(
        global_psynch_rw_wrlock(key, 0x0300, w_low, true, |_| true),
        RwLockDecision::Block { .. }
    ));
    assert!(matches!(
        global_psynch_rw_wrlock(key, 0x0400, w_high, true, |_| true),
        RwLockDecision::Block { .. }
    ));

    // 3. Late-arriving Reader 3 MUST block (`rw_writer_pref_blocks == 1`, `PTH_RWL_WBIT`) so continuous readers never starve queued writers!
    let r3_dec = global_psynch_rw_rdlock(key, 0x0500, r3, true, |_| true);
    assert!(
        matches!(r3_dec, RwLockDecision::Block { fallback_bits, .. } if (fallback_bits & PTH_RWL_WBIT) != 0),
        "Reader 3 must block behind waiting writers with PTH_RWL_WBIT set"
    );
    assert_eq!(global_psynch_stats_snapshot().rw_writer_pref_blocks, 1);

    // 4. Reader 1 unlocks while Reader 2 still holds shared read -> nobody wakes yet (`PTH_RWL_WBIT` stays set).
    let u1 = global_psynch_rw_unlock(key, 0x0100, r1, true, |_| true, thread_effective_priority);
    assert!(u1.woken_threads.is_empty());
    assert_ne!(u1.ret_bits & PTH_RWL_WBIT, 0);

    // 5. Reader 2 unlocks -> lock drains; High-QoS Writer (`63`) MUST wake FIRST ahead of Low-QoS Writer (`20`) AND Reader 3!
    let u2 = global_psynch_rw_unlock(key, 0x0200, r2, true, |_| true, thread_effective_priority);
    assert_eq!(u2.new_exclusive_owner, Some(w_high));
    assert_eq!(u2.woken_threads.len(), 1);
    assert_eq!(u2.woken_threads[0].0, w_high);
    assert_ne!(
        u2.woken_threads[0].1 & (PTH_RWL_KBIT | PTH_RWL_EBIT | PTH_RWL_WBIT),
        0
    );

    // 6. High-QoS Writer unlocks -> Low-QoS Writer (`20`) wakes NEXT (still ahead of Reader 3!).
    let u3 = global_psynch_rw_unlock(key, 0x0400, w_high, true, |_| true, thread_effective_priority);
    assert_eq!(u3.new_exclusive_owner, Some(w_low));
    assert_eq!(u3.woken_threads.len(), 1);
    assert_eq!(u3.woken_threads[0].0, w_low);

    // 7. Low-QoS Writer atomically calls `psynch_rw_downgrade` (`#299`): zero writers remain, so Reader 3 immediately wakes to share read!
    let dg = global_psynch_rw_downgrade(key, 0x0300, w_low, true, |_| true);
    assert_eq!(dg.ret_bits, 0);
    assert_eq!(dg.woken_threads.len(), 1);
    assert_eq!(dg.woken_threads[0].0, r3);
    assert_ne!(dg.woken_threads[0].1 & PTH_RWL_MBIT, 0);

    // 8. Reader 3 unlocks leaving `w_low` as the sole shared reader -> `w_low` calls `psynch_rw_upgrade` (`#300`) and succeeds immediately!
    let _ = global_psynch_rw_unlock(key, 0x0500, r3, true, |_| true, thread_effective_priority);
    assert_eq!(
        global_psynch_rw_upgrade(key, 0x0600, w_low, true, |_| true),
        RwLockDecision::GrantedImmediate(0x0600 | PTH_RWL_KBIT | PTH_RWL_EBIT)
    );
    let _ = global_psynch_rw_unlock(key, 0x0600, w_low, true, |_| true, thread_effective_priority);

    let st = global_psynch_stats_snapshot();
    assert_eq!(st.rw_downgrades, 1);
    assert_eq!(st.rw_upgrades, 1);
    assert!(st.prio_wakes >= 2);
}

#[test]
fn test_m65_psynch_mutex_turnstile_priority_inheritance_cv_priority_wake_and_pshared_shm_sysctl() {
    reset_global_psynch_for_tests();

    let mtx_key = PSYNCH_KEY_SHARED_TAG | 0x0042_2000;
    let cv_key = PSYNCH_KEY_SHARED_TAG | 0x0042_3000;
    let t_owner = 65_301u64;
    let t_util = 65_302u64;
    let t_ui = 65_303u64;

    set_thread_qos_and_base_priority(t_owner, THREAD_QOS_BACKGROUND, BASEPRI_BACKGROUND, 0);
    set_thread_qos_and_base_priority(t_util, THREAD_QOS_UTILITY, BASEPRI_UTILITY, 0);
    set_thread_qos_and_base_priority(t_ui, THREAD_QOS_LEGACY, BASEPRI_DEFAULT, 0);
    set_thread_qos_override_priority(t_ui, MAXPRI_USER);
    assert_eq!(thread_effective_priority(t_owner), 15);
    assert_eq!(thread_effective_priority(t_util), 20);
    assert_eq!(thread_effective_priority(t_ui), 63);

    // 1. Waiter `t_util` (20) and `t_ui` (63) block on `psynch_mutexwait` owned by `t_owner` (15).
    match global_psynch_mutex_wait(mtx_key, 0x0200, 0x0100, t_util, t_owner, true) {
        MutexWaitDecision::Block { turnstile_owner, .. } => {
            assert_eq!(turnstile_owner, Some(t_owner));
            register_turnstile_waiter(mtx_key, t_util, turnstile_owner);
        }
        other => panic!("expected Block, got {:?}", other),
    }
    assert_eq!(thread_effective_priority(t_owner), 20);

    match global_psynch_mutex_wait(mtx_key, 0x0300, 0x0100, t_ui, t_owner, true) {
        MutexWaitDecision::Block { turnstile_owner, .. } => {
            assert_eq!(turnstile_owner, Some(t_owner));
            register_turnstile_waiter(mtx_key, t_ui, turnstile_owner);
        }
        other => panic!("expected Block, got {:?}", other),
    }
    assert_eq!(
        thread_effective_priority(t_owner),
        63,
        "psynch mutex owner must inherit USER_INTERACTIVE priority 63"
    );

    // 2. Owner drops mutex -> `t_ui` (63) MUST wake BEFORE `t_util` (20), and `t_owner` MUST immediately demote back to 15!
    let drop1 = global_psynch_mutex_drop(
        mtx_key,
        0x0300,
        0x0200,
        t_owner,
        true,
        |_| true,
        thread_effective_priority,
    );
    let (woken1, bits1) = drop1.woken.expect("first mutex_drop must wake highest-prio waiter");
    assert_eq!(woken1, t_ui);
    assert_ne!(bits1 & PTH_RWL_EBIT, 0);
    let _ = pop_turnstile_waiters_priority_ordered(mtx_key, false, Some(woken1));
    assert_eq!(
        thread_effective_priority(t_owner),
        15,
        "previous mutex owner must demote immediately upon Turnstile ownership transfer"
    );

    let drop2 = global_psynch_mutex_drop(
        mtx_key,
        0x0300,
        0x0300,
        t_ui,
        true,
        |wtid| wtid == t_util,
        thread_effective_priority,
    );
    assert_eq!(drop2.woken.map(|w| w.0), Some(t_util));
    let _ = pop_turnstile_waiters_priority_ordered(mtx_key, false, Some(t_util));

    // 3. `psynch_cvsignal` priority-ordered wakeup: `t_util` (20) waits first, `t_ui` (63) waits second -> `cvsignal` wakes `t_ui` first!
    assert!(!global_psynch_cv_wait(cv_key, t_util, true));
    assert!(!global_psynch_cv_wait(cv_key, t_ui, true));
    let (cv_ret1, cv_w1) = global_psynch_cv_wake(
        cv_key,
        false,
        None,
        true,
        |_| true,
        thread_effective_priority,
    );
    assert_eq!(cv_ret1, KWQ_CV_WOKE_THREAD);
    assert_eq!(cv_w1, vec![t_ui]);

    let (cv_ret2, cv_w2) = global_psynch_cv_wake(
        cv_key,
        true,
        None,
        true,
        |_| true,
        thread_effective_priority,
    );
    assert_eq!(cv_ret2, KWQ_CV_WOKE_THREAD);
    assert_eq!(cv_w2, vec![t_util]);

    // 4. Cross-process `PTHREAD_PROCESS_SHARED` (`0x10`) SysV SHM physical-key identity & `sysctl kern.psynch_summary` (`[1, 146]`)!
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc_a = BsdProcess::spawn_new(6501, 0, Arc::clone(&vfs), false);
    let proc_b = BsdProcess::spawn_new(6502, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    // Create & attach the SAME SysV SHM segment at DIFFERENT virtual addresses in `proc_a` vs `proc_b`!
    let shmid = match router.dispatch(
        &proc_a,
        &make_bsd_frame(SYS_SHMGET, 0x6565_1200, 4096, 0o1666, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(id) => id as u64,
        other => panic!("shmget failed: {:?}", other),
    };
    let va_a = match router.dispatch(
        &proc_a,
        &make_bsd_frame(SYS_SHMAT, shmid, 0x5000_0000, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(va) => va as u64,
        other => panic!("shmat A failed: {:?}", other),
    };
    let va_b = match router.dispatch(
        &proc_b,
        &make_bsd_frame(SYS_SHMAT, shmid, 0x5100_0000, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(va) => va as u64,
        other => panic!("shmat B failed: {:?}", other),
    };
    assert_ne!(va_a, va_b);

    let (shared_key_a, psh_a) = resolve_psynch_key(&proc_a, va_a + 64, PTHRW_KERN_PROCESS_SHARED);
    let (shared_key_b, psh_b) = resolve_psynch_key(&proc_b, va_b + 64, PTHRW_KERN_PROCESS_SHARED);
    assert!(psh_a && psh_b);
    assert_eq!(
        shared_key_a, shared_key_b,
        "PTHREAD_PROCESS_SHARED keys across distinct VAs on same SHM frame must match identically"
    );

    let (priv_key_a, _) = resolve_psynch_key(&proc_a, va_a + 64, PTHRW_KERN_PROCESS_PRIVATE);
    let (priv_key_b, _) = resolve_psynch_key(&proc_b, va_b + 64, PTHRW_KERN_PROCESS_PRIVATE);
    assert_ne!(priv_key_a, priv_key_b);

    // Query `sysctl kern.psynch_summary` (`[1, 146]`) via Ring-3 VM buffer!
    let mib_va = va_a + 512;
    let out_va = va_a + 544;
    let len_va = va_a + 960;
    {
        let mut vm = proc_a.task.vm.lock();
        vm.write_user_bytes(mib_va, &[1i32.to_le_bytes(), 146i32.to_le_bytes()].concat())
            .unwrap();
        vm.write_user_bytes(len_va, &256u64.to_le_bytes()).unwrap();
    }
    let rc = router.dispatch(
        &proc_a,
        &make_bsd_frame(SYS_SYSCTL, mib_va, 2, out_va, len_va, 0, 0),
        &mut stats,
    );
    assert!(matches!(rc, SyscallAction::ReturnToUser(0)));
    let summary = proc_a.task.vm.lock().read_user_cstring(out_va, 256).unwrap();
    assert!(summary.contains("mtx_pi_boosts=2"), "summary={}", summary);
    assert!(summary.contains("prio_wakes="), "summary={}", summary);
    assert!(summary.contains("pshared_ops="), "summary={}", summary);
}
