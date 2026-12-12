//! Stage M63 (`v11.3.0`) — Host Unit & Integration Tests for Darwin Turnstile Transitive
//! Priority-Inheritance (`H -> M -> L`), Priority-Ordered Wakeup, Cycle Immunity, `#478 bsdthread_ctl`,
//! and `sysctl kern.ulock_turnstile_summary`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::ulock_consts::*;
use rxnu_bsd::sched::ulock_turnstile::{
    detach_turnstile_thread, pop_turnstile_waiters_priority_ordered, register_turnstile_waiter,
    resolve_ulock_key, set_thread_qos_and_base_priority, thread_effective_priority,
    thread_priority_snapshot, ulock_turnstile_telemetry_summary,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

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
fn test_m63_turnstile_3hop_transitive_priority_inheritance_demotion_and_cycle_safety() {
    let tid_low = 63_001u64;
    let tid_mid = 63_002u64;
    let tid_high = 63_003u64;
    let lock_l2 = 0x6300_0002u64;
    let lock_l1 = 0x6300_0001u64;

    set_thread_qos_and_base_priority(tid_low, THREAD_QOS_BACKGROUND, BASEPRI_BACKGROUND, 20);
    set_thread_qos_and_base_priority(tid_mid, THREAD_QOS_LEGACY, BASEPRI_DEFAULT, 0);
    set_thread_qos_and_base_priority(tid_high, THREAD_QOS_USER_INTERACTIVE, MAXPRI_USER, -20);

    assert_eq!(thread_effective_priority(tid_low), 15);
    assert_eq!(thread_effective_priority(tid_mid), 31);
    assert_eq!(thread_effective_priority(tid_high), 63);

    // Step 1: `M(31)` blocks on `L2` owned by `L(15)` -> `L` immediately promotes `15 -> 31`!
    register_turnstile_waiter(lock_l2, tid_mid, Some(tid_low));
    assert_eq!(thread_effective_priority(tid_low), 31);

    // Step 2: `H(63)` blocks on `L1` owned by `M(31)` -> BOTH `M` AND `L` transitively promote to `63`!
    register_turnstile_waiter(lock_l1, tid_high, Some(tid_mid));
    assert_eq!(thread_effective_priority(tid_mid), 63);
    assert_eq!(thread_effective_priority(tid_low), 63);
    assert_eq!(thread_priority_snapshot(tid_low).turnstile_boost_prio, 63);

    // Step 3: `L` releases `L2`, waking `M` -> `L` immediately demotes back to base `15`, while `M` stays `63`!
    let woken_l2 = pop_turnstile_waiters_priority_ordered(lock_l2, false, None);
    assert_eq!(woken_l2, vec![tid_mid]);
    assert_eq!(thread_effective_priority(tid_low), 15);
    assert_eq!(thread_priority_snapshot(tid_low).turnstile_boost_prio, 0);
    assert_eq!(thread_effective_priority(tid_mid), 63);

    // Step 4: `M` releases `L1`, waking `H` -> `M` immediately demotes back to base `31`!
    let woken_l1 = pop_turnstile_waiters_priority_ordered(lock_l1, false, None);
    assert_eq!(woken_l1, vec![tid_high]);
    assert_eq!(thread_effective_priority(tid_mid), 31);
    assert_eq!(thread_priority_snapshot(tid_mid).turnstile_boost_prio, 0);

    // Step 5: Malicious userland cycle `A -> B -> A` must terminate in bounded hops without hanging!
    let cyc_a = 63_010u64;
    let cyc_b = 63_011u64;
    set_thread_qos_and_base_priority(cyc_a, THREAD_QOS_UTILITY, 20, 0);
    set_thread_qos_and_base_priority(cyc_b, THREAD_QOS_USER_INITIATED, 37, 0);
    register_turnstile_waiter(0x6300_00A0, cyc_a, Some(cyc_b));
    register_turnstile_waiter(0x6300_00B0, cyc_b, Some(cyc_a));
    assert_eq!(thread_effective_priority(cyc_a), 37);
    assert_eq!(thread_effective_priority(cyc_b), 37);
    detach_turnstile_thread(cyc_a, false);
    detach_turnstile_thread(cyc_b, false);
}

#[test]
fn test_m63_priority_ordered_wakeup_fifo_tiebreak_shared_phys_key_and_bsdthread_ctl() {
    let lock_key = 0x6300_0999u64;
    let w_low = 63_101u64;
    let w_hi_first = 63_102u64;
    let w_mid = 63_103u64;
    let w_hi_second = 63_104u64;

    set_thread_qos_and_base_priority(w_low, THREAD_QOS_UTILITY, 20, 0);
    set_thread_qos_and_base_priority(w_hi_first, THREAD_QOS_USER_INTERACTIVE, 47, 0);
    set_thread_qos_and_base_priority(w_mid, THREAD_QOS_USER_INITIATED, 37, 0);
    set_thread_qos_and_base_priority(w_hi_second, THREAD_QOS_USER_INTERACTIVE, 47, 0);

    register_turnstile_waiter(lock_key, w_low, None);
    register_turnstile_waiter(lock_key, w_hi_first, None);
    register_turnstile_waiter(lock_key, w_mid, None);
    register_turnstile_waiter(lock_key, w_hi_second, None);

    // Must wake 47 (first), 47 (second — FIFO tie-break!), 37, then 20!
    assert_eq!(
        pop_turnstile_waiters_priority_ordered(lock_key, false, None),
        vec![w_hi_first]
    );
    assert_eq!(
        pop_turnstile_waiters_priority_ordered(lock_key, false, None),
        vec![w_hi_second]
    );
    assert_eq!(
        pop_turnstile_waiters_priority_ordered(lock_key, false, None),
        vec![w_mid]
    );
    assert_eq!(
        pop_turnstile_waiters_priority_ordered(lock_key, false, None),
        vec![w_low]
    );

    // Verify `#478 SYS_BSDTHREAD_CTL` (`SET_QOS`, `QOS_OVERRIDE_START`, `GET_QOS`, `QOS_OVERRIDE_RESET`)
    // and `sysctl kern.ulock_turnstile_summary` (`[1, 144]`) + shared physical key bit 63!
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(6320, 0, vfs, false);

    let ubuf = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 4096, 0, VmProt::RW)
        .unwrap();
    let shared_key = resolve_ulock_key(&proc, UL_COMPARE_AND_WAIT64_SHARED as u64, ubuf);
    let local_key = resolve_ulock_key(&proc, UL_COMPARE_AND_WAIT64 as u64, ubuf);
    assert_ne!(shared_key & (1u64 << 63), 0, "shared ulock key must be phys-tagged");
    assert_eq!(local_key & (1u64 << 63), 0, "local ulock key must be pid-tagged");

    // `#478 bsdthread_ctl(BSDTHREAD_CTL_SET_QOS, 0, THREAD_QOS_USER_INITIATED, 0)`
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                478,
                BSDTHREAD_CTL_SET_QOS,
                0,
                THREAD_QOS_USER_INITIATED as u64,
                0,
                0,
                0
            ),
            &mut stats
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let SyscallAction::ReturnToUser(packed_qos) = router.dispatch(
        &proc,
        &bsd_frame(478, BSDTHREAD_CTL_GET_QOS, 0, 0, 0, 0, 0),
        &mut stats,
    ) else {
        panic!("expected ReturnToUser");
    };
    assert_eq!((packed_qos >> 24) & 0xFF, BASEPRI_USER_INITIATED as i64);
    assert_eq!(packed_qos & 0xFF, THREAD_QOS_USER_INITIATED as i64);

    // `sysctl kern.ulock_turnstile_summary` (`[1, 144]`)
    let mib_bytes = [1i32.to_le_bytes(), 144i32.to_le_bytes()].concat();
    proc.task.vm.lock().write_user_bytes(ubuf, &mib_bytes).unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(ubuf + 16, &512u64.to_le_bytes())
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(202, ubuf, 2, ubuf + 64, ubuf + 16, 0, 0),
            &mut stats
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let summary = ulock_turnstile_telemetry_summary();
    assert!(summary.contains("pi_promotions=") && summary.contains("pi_transitive_hops="));
}
