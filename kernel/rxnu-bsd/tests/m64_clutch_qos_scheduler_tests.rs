//! Stage M64 (`v11.4.0`) — Host Unit & Integration Tests for Darwin Clutch / QoS 6-Band Multi-Core
//! Preemptive Scheduler: Band Ordering, Cache-Affinity Placement, Per-Tier Quantum Continuation & Decay,
//! Interactive Wakeup Boost, Anti-Starvation Aging, and Mach `MIG 3617`/`3618` `thread_policy_set`/`get`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::qos_clutch::*;
use rxnu_bsd::sched::qos_clutch_consts::*;
use rxnu_bsd::sched::ulock_consts::*;
use rxnu_bsd::sched::ulock_turnstile::set_thread_qos_and_base_priority;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mig_iokit::IokitMigServer;

#[test]
fn test_m64_clutch_6band_ranking_quantum_decay_wakeup_boost_and_anti_starvation_aging() {
    ensure_mig_thread_policy_hooks_installed();

    let t_maint = 64_001u64;
    let t_bg = 64_002u64;
    let t_util = 64_003u64;
    let t_leg = 64_004u64;
    let t_uinit = 64_005u64;
    let t_ui = 64_006u64;

    set_thread_qos_and_base_priority(t_maint, THREAD_QOS_MAINTENANCE, MAXPRI_THROTTLE, 20);
    set_thread_qos_and_base_priority(t_bg, THREAD_QOS_BACKGROUND, BASEPRI_BACKGROUND, 10);
    set_thread_qos_and_base_priority(t_util, THREAD_QOS_UTILITY, BASEPRI_UTILITY, 5);
    set_thread_qos_and_base_priority(t_leg, THREAD_QOS_LEGACY, BASEPRI_DEFAULT, 0);
    set_thread_qos_and_base_priority(t_uinit, THREAD_QOS_USER_INITIATED, BASEPRI_USER_INITIATED, 0);
    set_thread_qos_and_base_priority(t_ui, THREAD_QOS_USER_INTERACTIVE, BASEPRI_USER_INTERACTIVE, 0);

    let (p0, b0, _) = evaluate_thread_clutch_score(t_maint, 0, 4);
    let (p1, b1, _) = evaluate_thread_clutch_score(t_bg, 0, 4);
    let (p2, b2, _) = evaluate_thread_clutch_score(t_util, 0, 4);
    let (p3, b3, _) = evaluate_thread_clutch_score(t_leg, 0, 4);
    let (p4, b4, _) = evaluate_thread_clutch_score(t_uinit, 0, 4);
    let (p5, b5, _) = evaluate_thread_clutch_score(t_ui, 0, 4);

    assert_eq!([b0, b1, b2, b3, b4, b5], [0, 1, 2, 3, 4, 5]);
    assert!(p0 < p1 && p1 < p2 && p2 < p3 && p3 < p4 && p4 < p5);

    // 1. Dispatch `t_ui` on CPU 2 -> verify `last_cpu == Some(2)` cache affinity & quantum continuation against `t_bg`!
    commit_clutch_dispatch(t_ui, 2, 4, &[t_bg]);
    let (_, _, aff_cpu2) = evaluate_thread_clutch_score(t_ui, 2, 4);
    let (_, _, aff_cpu1) = evaluate_thread_clutch_score(t_ui, 1, 4);
    assert!(aff_cpu2 && !aff_cpu1, "last_cpu affinity must match CPU 2");

    // `t_ui` has remaining quantum and outranks `t_bg` (`15`), so timer tick continues on-core!
    assert!(on_running_thread_quantum_tick(t_ui, Some(p1)));

    // Drain `t_ui` quantum completely to verify CPU-hog priority decay engages, then wakeup boost clears decay!
    let mut saw_preempt = false;
    for _ in 0..12 {
        if !on_running_thread_quantum_tick(t_ui, Some(p1)) {
            saw_preempt = true;
            break;
        }
    }
    assert!(saw_preempt, "quantum expiration must yield and apply decay");
    assert!(clutch_thread_snapshot(t_ui).cpu_decay > 0);

    note_thread_interactive_wakeup(t_ui);
    let post_wake = clutch_thread_snapshot(t_ui);
    assert_eq!(post_wake.cpu_decay, 0);
    assert_eq!(post_wake.wakeup_boost, CLUTCH_WAKEUP_INTERACTIVE_BOOST);

    // 2. Anti-starvation aging: skip `t_maint` (`base = 4`) across 48 dispatches -> must age up to `4 + 28 = 32` (> `BASEPRI_DEFAULT = 31`!)
    for _ in 0..48 {
        commit_clutch_dispatch(t_uinit, 0, 4, &[t_maint]);
    }
    let (aged_maint_prio, _, _) = evaluate_thread_clutch_score(t_maint, 0, 4);
    assert_eq!(aged_maint_prio, MAXPRI_THROTTLE + CLUTCH_AGING_MAX_BOOST);
    assert!(aged_maint_prio > BASEPRI_DEFAULT, "aged MAINTENANCE thread must surpass DEFAULT to prevent starvation");

    // Once `t_maint` finally gets dispatched, its `aging_boost` resets cleanly back to `0`!
    commit_clutch_dispatch(t_maint, 0, 4, &[]);
    assert_eq!(clutch_thread_snapshot(t_maint).aging_boost, 0);
}

#[test]
fn test_m64_mig_3617_3618_thread_policy_qos_and_affinity_roundtrip() {
    ensure_mig_thread_policy_hooks_installed();
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let proc = BsdProcess::spawn_new(6410, 0, vfs, false);
    mig.register_task(&proc.task);
    let reply_p = proc.task.ipc.lock().allocate_receive_port();

    // 1. `MIG 3617`: `thread_policy_set(thread_self, THREAD_QOS_POLICY = 9, [6 (USER_INTERACTIVE), -3])`
    let mut req_set = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: proc.thread_self_port,
        msgh_local_port: reply_p,
        msgh_voucher_port: 0,
        msgh_id: 3617,
    }
    .encode(&mut req_set);
    req_set.extend_from_slice(&NDR_RECORD_X86_64);
    req_set.extend_from_slice(&THREAD_QOS_POLICY.to_le_bytes());
    req_set.extend_from_slice(&2u32.to_le_bytes());
    req_set.extend_from_slice(&(THREAD_QOS_USER_INTERACTIVE as i32).to_le_bytes());
    req_set.extend_from_slice(&(-3i32).to_le_bytes());
    finalize_mach_msg_size(&mut req_set);
    let rep_set = mig.handle_request_packet(&proc.task, &req_set);
    assert_eq!(i32::from_le_bytes(rep_set[32..36].try_into().unwrap()), 0);

    // 2. `MIG 3618`: `thread_policy_get(thread_self, THREAD_QOS_POLICY = 9, cnt=2, get_default=0)`
    let mut req_get = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: proc.thread_self_port,
        msgh_local_port: reply_p,
        msgh_voucher_port: 0,
        msgh_id: 3618,
    }
    .encode(&mut req_get);
    req_get.extend_from_slice(&NDR_RECORD_X86_64);
    req_get.extend_from_slice(&THREAD_QOS_POLICY.to_le_bytes());
    req_get.extend_from_slice(&2u32.to_le_bytes());
    req_get.extend_from_slice(&0u32.to_le_bytes());
    finalize_mach_msg_size(&mut req_get);
    let rep_get = mig.handle_request_packet(&proc.task, &req_get);
    assert_eq!(rep_get.len(), 52);
    assert_eq!(i32::from_le_bytes(rep_get[32..36].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(rep_get[36..40].try_into().unwrap()), 2);
    assert_eq!(
        i32::from_le_bytes(rep_get[40..44].try_into().unwrap()),
        THREAD_QOS_USER_INTERACTIVE as i32
    );
    assert_eq!(i32::from_le_bytes(rep_get[44..48].try_into().unwrap()), -3);

    // 3. `MIG 3617`: `THREAD_AFFINITY_POLICY = 4` (`tag = 3`) -> `preferred_cpu_for_thread(..., 4) == 3`!
    let mut req_aff = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: proc.thread_self_port,
        msgh_local_port: reply_p,
        msgh_voucher_port: 0,
        msgh_id: 3617,
    }
    .encode(&mut req_aff);
    req_aff.extend_from_slice(&NDR_RECORD_X86_64);
    req_aff.extend_from_slice(&THREAD_AFFINITY_POLICY.to_le_bytes());
    req_aff.extend_from_slice(&1u32.to_le_bytes());
    req_aff.extend_from_slice(&3i32.to_le_bytes());
    finalize_mach_msg_size(&mut req_aff);
    let rep_aff = mig.handle_request_packet(&proc.task, &req_aff);
    assert_eq!(i32::from_le_bytes(rep_aff[32..36].try_into().unwrap()), 0);
    assert_eq!(preferred_cpu_for_thread(proc.main_tid(), 0, 4), 3);

    let summary = sched_qos_telemetry_summary();
    assert!(summary.contains("aging_promos=") && summary.contains("mig_policy_ops="));
}
