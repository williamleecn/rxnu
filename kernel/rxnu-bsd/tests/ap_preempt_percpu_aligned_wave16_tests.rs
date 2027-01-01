#![forbid(unsafe_code)]

//! Wave 16 Track 7: 64B Cache-Line-Aligned `ap_preempt` Per-CPU Slot Alignment,
//! `IrqRwLock` + Atomic Mirror Zero-Lock Fast-Path, & 8-Thread Concurrent Stress Tests.

use std::thread;

use rxnu_bsd::sched::ap_preempt::{
    active_ap_runner_count, adjust_active_indices_after_remove, ap_preempt_cpu_active_pid_lockfree,
    ap_preempt_has_deferred_drop_lockfree, ap_preempt_has_handoff_lockfree,
    ap_preempt_slot_alignments, ap_preempt_slot_sizes, cpu_active_task_idx,
    has_other_active_cpu_or_handoff, idle_other_cpu_count, is_ap_preempt_session_active,
    record_last_main_exit_code, set_cpu_active_task_idx,
};
use rxnu_hal::smp_tlb::MAX_SMP_CPUS;
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};

fn total_locks(s: LockStatSnapshot) -> u64 {
    s.spin_fast
        .saturating_add(s.spin_contended)
        .saturating_add(s.rw_read_fast)
        .saturating_add(s.rw_read_contended)
        .saturating_add(s.rw_write_fast)
        .saturating_add(s.rw_write_contended)
}

#[test]
fn percpu_slot_structs_are_64b_aligned_and_sized() {
    let (a_proc, a_router, a_drop, a_handoff) = ap_preempt_slot_alignments();
    assert_eq!(a_proc, 64, "AlignedProcSlot must be 64-byte aligned");
    assert_eq!(a_router, 64, "AlignedRouterSlot must be 64-byte aligned");
    assert_eq!(
        a_drop, 64,
        "AlignedDeferredDropSlot must be 64-byte aligned"
    );
    assert_eq!(a_handoff, 64, "AlignedHandoffSlot must be 64-byte aligned");

    let (s_proc, s_router, s_drop, s_handoff) = ap_preempt_slot_sizes();
    assert!(s_proc >= 64 && s_proc % 64 == 0, "AlignedProcSlot size={s_proc}");
    assert!(
        s_router >= 64 && s_router % 64 == 0,
        "AlignedRouterSlot size={s_router}"
    );
    assert!(
        s_drop >= 64 && s_drop % 64 == 0,
        "AlignedDeferredDropSlot size={s_drop}"
    );
    assert!(
        s_handoff >= 64 && s_handoff % 64 == 0,
        "AlignedHandoffSlot size={s_handoff}"
    );
}

#[test]
fn empty_percpu_slot_checks_take_zero_locks() {
    // Warm up stats once so the snapshot itself is initialized.
    let before = snapshot_lock_stats();
    for cpu in 0..MAX_SMP_CPUS {
        assert_eq!(ap_preempt_cpu_active_pid_lockfree(cpu), 0);
        assert!(!ap_preempt_has_deferred_drop_lockfree(cpu));
        assert!(!ap_preempt_has_handoff_lockfree(cpu));
    }
    // Out-of-bounds CPU indices must also return sentinel values with 0 locks.
    assert_eq!(ap_preempt_cpu_active_pid_lockfree(MAX_SMP_CPUS), 0);
    assert_eq!(ap_preempt_cpu_active_pid_lockfree(usize::MAX), 0);
    assert!(!ap_preempt_has_deferred_drop_lockfree(MAX_SMP_CPUS));
    assert!(!ap_preempt_has_deferred_drop_lockfree(usize::MAX));
    assert!(!ap_preempt_has_handoff_lockfree(MAX_SMP_CPUS));
    assert!(!ap_preempt_has_handoff_lockfree(usize::MAX));

    let after = snapshot_lock_stats();
    assert_eq!(
        total_locks(after).saturating_sub(total_locks(before)),
        0,
        "empty per-CPU slot checks must acquire 0 locks"
    );
}

#[test]
fn active_pid_and_pending_flags_default_to_idle_across_all_cpus() {
    assert!(!is_ap_preempt_session_active());
    assert_eq!(active_ap_runner_count(), 0);
    assert!(!has_other_active_cpu_or_handoff(0));
    for cpu in 0..MAX_SMP_CPUS {
        assert_eq!(cpu_active_task_idx(cpu), usize::MAX);
        assert_eq!(ap_preempt_cpu_active_pid_lockfree(cpu), 0);
        assert!(!ap_preempt_has_deferred_drop_lockfree(cpu));
        assert!(!ap_preempt_has_handoff_lockfree(cpu));
    }
}

#[test]
fn active_task_idx_and_exit_code_transitions_lockfree() {
    let before = snapshot_lock_stats();
    set_cpu_active_task_idx(0, 3);
    set_cpu_active_task_idx(1, 5);
    set_cpu_active_task_idx(2, 1);

    assert_eq!(cpu_active_task_idx(0), 3);
    assert_eq!(cpu_active_task_idx(1), 5);
    assert_eq!(cpu_active_task_idx(2), 1);
    assert_eq!(active_ap_runner_count(), 2);

    adjust_active_indices_after_remove(2);
    assert_eq!(cpu_active_task_idx(0), 2);
    assert_eq!(cpu_active_task_idx(1), 4);
    assert_eq!(cpu_active_task_idx(2), 1);

    record_last_main_exit_code(42);
    record_last_main_exit_code(0);

    for cpu in 0..3 {
        set_cpu_active_task_idx(cpu, usize::MAX);
    }
    assert_eq!(active_ap_runner_count(), 0);
    let after = snapshot_lock_stats();
    assert_eq!(
        total_locks(after).saturating_sub(total_locks(before)),
        0,
        "task index transitions must execute lock-free"
    );
}

#[test]
fn eight_thread_concurrent_percpu_slot_stress() {
    let before = snapshot_lock_stats();
    let handles: Vec<_> = (0..MAX_SMP_CPUS)
        .map(|cpu| {
            thread::spawn(move || {
                for _ in 0..2_000 {
                    assert_eq!(ap_preempt_cpu_active_pid_lockfree(cpu), 0);
                    assert!(!ap_preempt_has_deferred_drop_lockfree(cpu));
                    assert!(!ap_preempt_has_handoff_lockfree(cpu));
                    let _ = has_other_active_cpu_or_handoff(cpu);
                    let _ = idle_other_cpu_count();
                    let _ = is_ap_preempt_session_active();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();
    assert_eq!(
        total_locks(after).saturating_sub(total_locks(before)),
        0,
        "8-thread concurrent empty slot polling must acquire 0 locks"
    );
}

#[test]
fn slot_arrays_have_zero_shared_cache_line_overlap() {
    let (a_proc, a_router, a_drop, a_handoff) = ap_preempt_slot_alignments();
    let (s_proc, s_router, s_drop, s_handoff) = ap_preempt_slot_sizes();
    for (name, align, size) in [
        ("AlignedProcSlot", a_proc, s_proc),
        ("AlignedRouterSlot", a_router, s_router),
        ("AlignedDeferredDropSlot", a_drop, s_drop),
        ("AlignedHandoffSlot", a_handoff, s_handoff),
    ] {
        assert_eq!(align, 64, "{name} alignment must be 64B");
        assert!(size >= 64 && size % 64 == 0, "{name} stride must be a non-zero multiple of 64B: {size}B");
        assert!(size <= 2048, "{name} unexpectedly bloated: {size}B");
    }
}
