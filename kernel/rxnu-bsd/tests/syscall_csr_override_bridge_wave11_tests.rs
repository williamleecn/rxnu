//! Wave 11 Track 4 — External Host Integration Tests for:
//! `SyscallRejectSubsystem` (16-shard 64B-aligned `IrqRwLock`),
//! `CsrMaplinkSubsystem`, `SysOverrideSubsystem`, `GraftPgoSubsystem`,
//! `StackshotSubsystem`, & `MachBridgeTimeSubsystem` Lock-Free Fast-Paths.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_bsd::csr_maplink::CsrMaplinkSubsystem;
use rxnu_bsd::graft_pgo::GraftPgoSubsystem;
use rxnu_bsd::mach_bridge_time::MachBridgeTimeSubsystem;
use rxnu_bsd::stackshot::StackshotSubsystem;
use rxnu_bsd::sys_override::SysOverrideSubsystem;
use rxnu_bsd::syscall_reject::{
    syscall_reject_shard_index, SyscallRejectShard, SyscallRejectSubsystem,
    SYSCALL_REJECT_SHARDS,
};
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};

fn total_all_acqs(s: &LockStatSnapshot) -> u64 {
    s.spin_fast
        .saturating_add(s.spin_contended)
        .saturating_add(s.rw_read_fast)
        .saturating_add(s.rw_read_contended)
        .saturating_add(s.rw_write_fast)
        .saturating_add(s.rw_write_contended)
        .saturating_add(s.seqlock_reads)
}

fn assert_zero_lock_acqs(label: &str, f: impl FnOnce()) {
    let before = snapshot_lock_stats();
    f();
    let after = snapshot_lock_stats();
    assert_eq!(
        total_all_acqs(&after).saturating_sub(total_all_acqs(&before)),
        0,
        "{label}: expected 0 lock/seqlock acquisitions on lock-free fast-path"
    );
}

#[test]
fn test_w11_t4_syscall_reject_shard_alignment_and_distribution() {
    assert_eq!(SYSCALL_REJECT_SHARDS, 16);
    assert!(
        core::mem::align_of::<SyscallRejectShard>() >= 64,
        "SyscallRejectShard must be at least 64-byte aligned"
    );
    assert_eq!(
        core::mem::size_of::<SyscallRejectShard>() % 64,
        0,
        "SyscallRejectShard size must be a multiple of 64 bytes"
    );

    let mut seen = BTreeSet::new();
    for pid in 1u32..512u32 {
        let idx = syscall_reject_shard_index(pid);
        assert!(idx < SYSCALL_REJECT_SHARDS);
        seen.insert(idx);
    }
    assert_eq!(seen.len(), SYSCALL_REJECT_SHARDS);
}

#[test]
fn test_w11_t4_zero_lock_fastpaths_across_all_6_subsystems() {
    let sr = SyscallRejectSubsystem::new();
    let csr = CsrMaplinkSubsystem::new();
    let ovr = SysOverrideSubsystem::new();
    let graft = GraftPgoSubsystem::new();
    let shot = StackshotSubsystem::new();
    let bridge = MachBridgeTimeSubsystem::new();

    // SyscallReject empty fast-paths
    assert_zero_lock_acqs("syscall_reject.pid_mask_snapshot(empty)", || {
        assert!(sr.pid_mask_snapshot(42).is_none());
    });
    assert_zero_lock_acqs("syscall_reject.remove_pid(empty)", || {
        sr.remove_pid(42);
    });
    assert_zero_lock_acqs("syscall_reject.inherit_on_fork(empty)", || {
        sr.inherit_on_fork(10, 20);
    });
    assert_zero_lock_acqs("syscall_reject.validate_mach_msg2_options", || {
        assert!(sr.validate_mach_msg2_options(0).is_ok());
    });

    // CsrMaplink lock-free CSR checks & empty coalition policy lookup
    assert_zero_lock_acqs("csr_maplink.active_csr_config", || {
        let _ = csr.active_csr_config();
    });
    assert_zero_lock_acqs("csr_maplink.csr_check_mask", || {
        let _ = csr.csr_check_mask(0x01);
    });
    assert_zero_lock_acqs("csr_maplink.lookup_coalition_policy(empty)", || {
        assert_eq!(csr.lookup_coalition_policy(1, 0), 0);
    });

    // MachBridgeTime lock-free remote time & telemetry summary (0 locks, 0 seqlock_reads)
    assert_zero_lock_acqs("mach_bridge_time.translate_local_to_remote", || {
        let r = bridge.translate_local_to_remote(1_000_000);
        assert!(r > 1_000_000);
    });
    assert_zero_lock_acqs("mach_bridge_time.telemetry_summary", || {
        let s = bridge.telemetry_summary();
        assert!(s.contains("bridge_queries="));
    });

    // Stackshot lock-free telemetry inspections
    assert_zero_lock_acqs("stackshot.telemetry_accessors", || {
        assert_eq!(shot.stackshots_taken(), 0);
        assert_eq!(shot.kcdata_bytes_emitted(), 0);
        assert_eq!(shot.tasks_sampled(), 0);
        assert_eq!(shot.micro_calls(), 0);
        assert_eq!(shot.pmu_records_emitted(), 0);
        assert!(shot.telemetry_summary().contains("stackshots=0"));
    });

    // SysOverride lock-free queries & empty cleanup
    assert_zero_lock_acqs("sys_override.active_mask_and_deadline", || {
        assert_eq!(ovr.active_mask(), 0);
        assert_eq!(ovr.deadline_ns(), 0);
        assert!(!ovr.is_override_flag_active(1, 100));
    });
    assert_zero_lock_acqs("sys_override.lookup_rlimit_monitor(empty)", || {
        assert!(ovr.lookup_rlimit_monitor(10, 1).is_none());
    });
    assert_zero_lock_acqs("sys_override.lookup_delegated_epid(empty)", || {
        assert!(ovr.lookup_delegated_epid(10, 3).is_none());
    });
    assert_zero_lock_acqs("sys_override.clear_delegated_fd(empty)", || {
        assert!(ovr.clear_delegated_fd(10, 3).is_none());
    });
    assert_zero_lock_acqs("sys_override.cleanup_pid(empty)", || {
        ovr.cleanup_pid(10);
    });

    // GraftPgo lock-free empty lookups & telemetry
    assert_zero_lock_acqs("graft_pgo.lookup_graft(empty)", || {
        assert!(graft.lookup_graft("/tmp/graft").is_none());
    });
    assert_zero_lock_acqs("graft_pgo.lookup_special_node(empty)", || {
        assert!(graft.lookup_special_node("/tmp/fifo").is_none());
    });
    assert_zero_lock_acqs("graft_pgo.telemetry_summary", || {
        assert!(graft.telemetry_summary().contains("active_grafts=0"));
    });
}

#[test]
fn test_w11_t4_8thread_barrier_concurrent_stress() {
    let sr = Arc::new(SyscallRejectSubsystem::new());
    let csr = Arc::new(CsrMaplinkSubsystem::new());
    let ovr = Arc::new(SysOverrideSubsystem::new());
    let graft = Arc::new(GraftPgoSubsystem::new());
    let shot = Arc::new(StackshotSubsystem::new());
    let bridge = Arc::new(MachBridgeTimeSubsystem::new());

    let nthreads = 8usize;
    let barrier = Arc::new(Barrier::new(nthreads));
    let mut handles = Vec::with_capacity(nthreads);

    for tid in 0..nthreads {
        let sr = Arc::clone(&sr);
        let csr = Arc::clone(&csr);
        let ovr = Arc::clone(&ovr);
        let graft = Arc::clone(&graft);
        let shot = Arc::clone(&shot);
        let bridge = Arc::clone(&bridge);
        let barrier = Arc::clone(&barrier);

        handles.push(thread::spawn(move || {
            barrier.wait();
            for iter in 0..200u32 {
                let pid = (tid as u32) * 1000 + iter + 1;
                let _ = sr.pid_mask_snapshot(pid);
                sr.inherit_on_fork(pid, pid + 500);
                sr.remove_pid(pid + 500);
                let _ = sr.validate_mach_msg2_options(0);

                let _ = csr.active_csr_config();
                let _ = csr.csr_check_mask(0x01);
                let _ = csr.lookup_coalition_policy(pid as u64, 0);

                let _ = ovr.is_override_flag_active(1, iter as u64);
                let _ = ovr.lookup_rlimit_monitor(pid, 1);
                let _ = ovr.lookup_delegated_epid(pid, 3);
                ovr.cleanup_pid(pid);

                let _ = graft.lookup_graft("/tmp/nonexistent");
                let _ = graft.lookup_special_node("/tmp/nonexistent_fifo");
                let _ = graft.active_grafts_count();
                let _ = graft.active_special_nodes_count();

                let _ = shot.stackshots_taken();
                let _ = shot.kcdata_bytes_emitted();

                let r = bridge.translate_local_to_remote(1_000_000 + (iter as u64) * 100);
                assert!(r > 0);
                let _ = bridge.discipline_snapshot();
            }
        }));
    }

    for h in handles {
        h.join().expect("stress worker thread panicked");
    }

    assert_eq!(sr.active_polarized_pids(), 0);
    assert_eq!(csr.active_coalition_policies_count(), 0);
    assert_eq!(ovr.active_rlimit_monitors_count(), 0);
    assert_eq!(ovr.active_delegated_sockets_count(), 0);
    assert_eq!(graft.active_grafts_count(), 0);
    assert_eq!(graft.active_special_nodes_count(), 0);
}
