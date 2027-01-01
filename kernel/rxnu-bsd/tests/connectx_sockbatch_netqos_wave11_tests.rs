//! Wave 11 Track 3 Integration Tests (`tests/` only):
//! - `ConnectxSubsystem` 16-shard 64B-aligned `IrqRwLock` layout & zero-active fast-paths.
//! - `SockBatchNetagentSubsystem` `IrqRwLock` upgrade & `Drop`-synced `AtomicUsize` zero-active fast-paths.
//! - `NetTrackerQosSubsystem` 16-shard 64B-aligned `IrqRwLock` layout & zero-active fast-paths.
//! - `snapshot_lock_stats()` delta == 0 verification on empty fast-paths.
//! - 8-thread `Barrier` concurrent stress across all 3 subsystems.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_bsd::connectx::{ConnectxSocketTarget, ConnectxSubsystem, CONNECTX_SHARDS};
use rxnu_bsd::net_tracker_qos::{NetTrackerQosSubsystem, NET_TRACKER_SHARDS};
use rxnu_bsd::sock_batch::SockBatchNetagentSubsystem;
use rxnu_hal::sync::snapshot_lock_stats;

#[test]
fn test_wave11_t3_shard_alignment_and_distinct_cache_lines() {
    let cx = ConnectxSubsystem::new();
    let cx_addrs = cx.shard_addrs();
    assert_eq!(cx_addrs.len(), CONNECTX_SHARDS);
    assert_eq!(CONNECTX_SHARDS, 16);
    let mut cx_lines = BTreeSet::new();
    for addr in cx_addrs {
        assert_eq!(
            addr % 64,
            0,
            "ConnectxSubsystem shard {addr:#x} not 64B aligned"
        );
        assert!(
            cx_lines.insert(addr / 64),
            "ConnectxSubsystem shards share cache line at {addr:#x}"
        );
    }

    let nq = NetTrackerQosSubsystem::new();
    let nq_addrs = nq.shard_addrs();
    assert_eq!(nq_addrs.len(), NET_TRACKER_SHARDS);
    assert_eq!(NET_TRACKER_SHARDS, 16);
    let mut nq_lines = BTreeSet::new();
    for addr in nq_addrs {
        assert_eq!(
            addr % 64,
            0,
            "NetTrackerQosSubsystem shard {addr:#x} not 64B aligned"
        );
        assert!(
            nq_lines.insert(addr / 64),
            "NetTrackerQosSubsystem shards share cache line at {addr:#x}"
        );
    }
}

#[test]
fn test_wave11_t3_zero_active_fast_paths_take_zero_locks() {
    let cx = ConnectxSubsystem::new();
    let sb = SockBatchNetagentSubsystem::new();
    let nq = NetTrackerQosSubsystem::new();

    let before = snapshot_lock_stats();

    // ConnectxSubsystem empty fast-paths
    assert_eq!(cx.active_assoc_count(), 0);
    assert!(cx
        .lookup_socket_assoc(ConnectxSocketTarget::NetSocket(42))
        .is_none());
    assert!(cx
        .lookup_socket_assoc(ConnectxSocketTarget::Vsock(7))
        .is_none());
    cx.cleanup_for_pid(1234);
    let cx_sum = cx.telemetry_summary();
    assert!(cx_sum.contains("active_assocs=0"));

    // SockBatchNetagentSubsystem empty fast-paths
    let uuid = [0xAAu8; 16];
    assert_eq!(sb.registered_agent_count(), 0);
    assert_eq!(sb.active_packet_queue_count(), 0);
    assert_eq!(sb.agent_trigger_count(&uuid), 0);
    assert!(sb.inspect_agent(&uuid).is_none());
    sb.cleanup_socket_queue(99);
    let sb_sum = sb.telemetry_summary();
    assert!(sb_sum.contains("send_x_calls=0"));

    // NetTrackerQosSubsystem empty fast-paths
    assert_eq!(nq.entry_count(), 0);
    assert!(nq.snapshot_records().is_empty());
    assert_eq!(
        nq.evaluate_tracker_domain("tracker.example.com", Some([192, 0, 2, 1])),
        (false, false)
    );
    let nq_sum = nq.telemetry_summary();
    assert!(nq_sum.contains("entries=0"));

    let after = snapshot_lock_stats();
    assert_eq!(
        after.rw_read_fast - before.rw_read_fast,
        0,
        "unexpected rw_read_fast lock on empty fast-paths"
    );
    assert_eq!(
        after.rw_read_contended - before.rw_read_contended,
        0,
        "unexpected rw_read_contended lock on empty fast-paths"
    );
    assert_eq!(
        after.rw_write_fast - before.rw_write_fast,
        0,
        "unexpected rw_write_fast lock on empty fast-paths"
    );
    assert_eq!(
        after.rw_write_contended - before.rw_write_contended,
        0,
        "unexpected rw_write_contended lock on empty fast-paths"
    );
    assert_eq!(
        after.spin_fast - before.spin_fast,
        0,
        "unexpected spin_fast lock on empty fast-paths"
    );
    assert_eq!(
        after.spin_contended - before.spin_contended,
        0,
        "unexpected spin_contended lock on empty fast-paths"
    );
}

#[test]
fn test_wave11_t3_eight_thread_barrier_stress() {
    const THREADS: usize = 8;
    const ITERS: usize = 200;

    let cx = Arc::new(ConnectxSubsystem::new());
    let sb = Arc::new(SockBatchNetagentSubsystem::new());
    let nq = Arc::new(NetTrackerQosSubsystem::new());
    let barrier = Arc::new(Barrier::new(THREADS));

    let mut handles = Vec::with_capacity(THREADS);
    for tid in 0..THREADS {
        let cx = Arc::clone(&cx);
        let sb = Arc::clone(&sb);
        let nq = Arc::clone(&nq);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..ITERS {
                // ConnectxSubsystem concurrent lookups & cleanups
                let sid = ((tid * ITERS) + i) as u32;
                assert!(cx
                    .lookup_socket_assoc(ConnectxSocketTarget::NetSocket(sid))
                    .is_none());
                assert_eq!(cx.active_assoc_count(), 0);
                cx.cleanup_for_pid(1000 + tid as u32);

                // SockBatchNetagentSubsystem concurrent agent writes & reads (within MAX_NETAGENTS = 64)
                let mut uuid = [0u8; 16];
                uuid[0] = (tid + 1) as u8;
                uuid[1] = (i % 8) as u8;
                sb.register_netagent_uuid(uuid, "com.apple.test.wave11");
                assert!(sb.inspect_agent(&uuid).is_some());
                assert_eq!(sb.agent_trigger_count(&uuid), 0);
                sb.cleanup_socket_queue(sid);

                // NetTrackerQosSubsystem concurrent evals, snapshots & timestamp cmsg
                assert_eq!(
                    nq.evaluate_tracker_domain("example.org", Some([198, 51, 100, 1])),
                    (false, false)
                );
                assert_eq!(nq.entry_count(), 0);
                let _cmsg = nq.encode_scm_timestamp_monotonic_cmsg((tid * ITERS + i + 1) as u64);
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    assert_eq!(cx.active_assoc_count(), 0);
    assert_eq!(sb.registered_agent_count(), 64);
    assert_eq!(sb.active_packet_queue_count(), 0);
    assert_eq!(nq.entry_count(), 0);
    assert!(nq
        .telemetry_summary()
        .contains(&format!("ts_cmsgs={}", THREADS * ITERS)));
}
