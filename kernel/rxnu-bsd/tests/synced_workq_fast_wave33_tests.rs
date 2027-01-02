#![forbid(unsafe_code)]

//! Wave 33 Track 9 (Phase 217) — `SyncedWorkqFast` integration tests.
//!
//! Verifies:
//! - `Drop`-synced `slots_len_lockfree` & `pending_plain_len_lockfree` across push/pop/clear.
//! - Zero `rw_read_*` and zero `rw_write_*` lock acquisitions on empty fast-paths.
//! - Zero `rw_write_*` lock acquisitions on `.read()` slot lookups.
//! - 8-thread `Barrier` concurrent `.read()` slot lookup stress test.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_bsd::proc::{FastPlainReq, FastWqSlot, FastWqSlotState, SyncedWorkqFast};
use rxnu_hal::sync::snapshot_lock_stats;

static LOCK_STAT_GUARD: Mutex<()> = Mutex::new(());

fn sample_slot(tid: u64, task_idx: usize) -> FastWqSlot {
    FastWqSlot {
        task_idx,
        tid,
        kport: 0,
        stacklow_va: 0,
        initial_rsp: 0,
        self_va: 0,
        sigmask_epoch: 0,
        state: FastWqSlotState::Parked,
    }
}

fn sample_req(prio: i32) -> FastPlainReq {
    FastPlainReq {
        prio,
        cooperative: false,
    }
}

#[test]
fn w33_t9_drop_synced_counts_across_push_pop_and_clear() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let wq = SyncedWorkqFast::new();
    assert_eq!(wq.slots_len_lockfree(), 0);
    assert!(!wq.has_slots_lockfree());
    assert_eq!(wq.pending_plain_len_lockfree(), 0);
    assert!(!wq.has_pending_plain_lockfree());

    {
        let mut g = wq.lock();
        g.slots.push(sample_slot(1001, 1));
        g.slots.push(sample_slot(1002, 2));
        g.pending_plain.push_back(sample_req(31));
        g.pending_plain.push_back(sample_req(37));
        g.pending_plain.push_back(sample_req(47));
    }
    assert_eq!(wq.slots_len_lockfree(), 2);
    assert!(wq.has_slots_lockfree());
    assert_eq!(wq.pending_plain_len_lockfree(), 3);
    assert!(wq.has_pending_plain_lockfree());

    {
        let mut g = wq.lock();
        assert_eq!(g.slots.pop().map(|s| s.tid), Some(1002));
        assert_eq!(g.pending_plain.pop_front().map(|r| r.prio), Some(31));
    }
    assert_eq!(wq.slots_len_lockfree(), 1);
    assert_eq!(wq.pending_plain_len_lockfree(), 2);

    {
        let mut g = wq.lock();
        g.slots.clear();
        g.pending_plain.clear();
    }
    assert_eq!(wq.slots_len_lockfree(), 0);
    assert!(!wq.has_slots_lockfree());
    assert_eq!(wq.pending_plain_len_lockfree(), 0);
    assert!(!wq.has_pending_plain_lockfree());
}

#[test]
fn w33_t9_empty_fastpath_acquires_zero_rw_locks() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap();
    let wq = SyncedWorkqFast::new();

    let before = snapshot_lock_stats();
    for _ in 0..128 {
        assert!(!wq.has_slots_lockfree());
        assert!(!wq.has_pending_plain_lockfree());
        assert_eq!(wq.slots_len_lockfree(), 0);
        assert_eq!(wq.pending_plain_len_lockfree(), 0);
    }
    let after = snapshot_lock_stats();

    assert_eq!(after.rw_read_fast.saturating_sub(before.rw_read_fast), 0);
    assert_eq!(
        after.rw_read_contended.saturating_sub(before.rw_read_contended),
        0
    );
    assert_eq!(after.rw_write_fast.saturating_sub(before.rw_write_fast), 0);
    assert_eq!(
        after.rw_write_contended.saturating_sub(before.rw_write_contended),
        0
    );
}

#[test]
fn w33_t9_read_slot_lookup_acquires_zero_write_locks() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap();
    let wq = SyncedWorkqFast::new();
    {
        let mut g = wq.lock();
        for i in 0..8u64 {
            g.slots.push(sample_slot(2000 + i, i as usize));
        }
    }

    let before = snapshot_lock_stats();
    for i in 0..8u64 {
        assert!(wq.has_slots_lockfree());
        let g = wq.read();
        assert!(g.slots.iter().any(|s| s.tid == 2000 + i));
    }
    let after = snapshot_lock_stats();

    assert_eq!(after.rw_write_fast.saturating_sub(before.rw_write_fast), 0);
    assert_eq!(
        after.rw_write_contended.saturating_sub(before.rw_write_contended),
        0
    );
    assert!(
        after.rw_read_fast.saturating_sub(before.rw_read_fast)
            + after.rw_read_contended.saturating_sub(before.rw_read_contended)
            >= 8
    );
}

#[test]
fn w33_t9_default_matches_new_and_is_empty() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let wq = SyncedWorkqFast::default();
    assert_eq!(wq.slots_len_lockfree(), 0);
    assert_eq!(wq.pending_plain_len_lockfree(), 0);
    assert!(!wq.has_slots_lockfree());
    assert!(!wq.has_pending_plain_lockfree());
    let g = wq.read();
    assert!(g.slots.is_empty());
    assert!(g.pending_plain.is_empty());
}

#[test]
fn w33_t9_pending_plain_fifo_order_and_count_sync() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let wq = SyncedWorkqFast::new();
    {
        let mut g = wq.lock();
        g.pending_plain.push_back(sample_req(20));
        g.pending_plain.push_back(sample_req(31));
        g.pending_plain.push_back(sample_req(47));
    }
    assert_eq!(wq.pending_plain_len_lockfree(), 3);
    assert_eq!(wq.slots_len_lockfree(), 0);

    let popped: Vec<i32> = (0..3)
        .filter_map(|_| {
            if wq.has_pending_plain_lockfree() {
                wq.lock().pending_plain.pop_front().map(|r| r.prio)
            } else {
                None
            }
        })
        .collect();
    assert_eq!(popped, vec![20, 31, 47]);
    assert!(!wq.has_pending_plain_lockfree());
    assert_eq!(wq.pending_plain_len_lockfree(), 0);
}

#[test]
fn w33_t9_concurrent_8_thread_read_slot_lookup_stress() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap();
    let wq = Arc::new(SyncedWorkqFast::new());
    {
        let mut g = wq.lock();
        for i in 0..16u64 {
            g.slots.push(sample_slot(3000 + i, i as usize));
        }
        g.pending_plain.push_back(sample_req(31));
    }

    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for t in 0..8u64 {
        let wq_c = Arc::clone(&wq);
        let b_c = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b_c.wait();
            for iter in 0..128u64 {
                let target = 3000 + ((t + iter) % 16);
                assert!(wq_c.has_slots_lockfree());
                assert!(wq_c.has_pending_plain_lockfree());
                let g = wq_c.read();
                assert!(g.slots.iter().any(|s| s.tid == target));
                assert_eq!(g.slots.len(), 16);
                assert_eq!(g.pending_plain.len(), 1);
            }
        }));
    }
    for h in handles {
        h.join().expect("reader thread");
    }
    let after = snapshot_lock_stats();

    assert_eq!(after.rw_write_fast.saturating_sub(before.rw_write_fast), 0);
    assert_eq!(
        after.rw_write_contended.saturating_sub(before.rw_write_contended),
        0
    );
    assert_eq!(wq.slots_len_lockfree(), 16);
    assert_eq!(wq.pending_plain_len_lockfree(), 1);
}
