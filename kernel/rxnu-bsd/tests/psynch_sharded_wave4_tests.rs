#![forbid(unsafe_code)]

//! Wave 4 Track 3: 64-Shard Global `psynch` Synchronization Engine Tests.
//!
//! Verifies mutex, condvar, and rwlock correctness across distinct shards and
//! same-shard hash collisions, plus cross-shard `detach_thread`, `stats_snapshot`,
//! and `reset_global_psynch_for_tests` aggregation.

use rxnu_bsd::psynch::{
    global_psynch_cv_clear_prepost, global_psynch_cv_wait, global_psynch_cv_wake,
    global_psynch_detach_thread, global_psynch_mutex_drop, global_psynch_mutex_wait,
    global_psynch_rw_downgrade, global_psynch_rw_rdlock, global_psynch_rw_rdlock_seq,
    global_psynch_rw_unlock, global_psynch_rw_unlock_seq, global_psynch_rw_upgrade,
    global_psynch_rw_wrlock, global_psynch_rw_wrlock_seq, global_psynch_rw_yieldwrlock,
    global_psynch_stats_snapshot, reset_global_psynch_for_tests, MutexWaitDecision,
    RwLockDecision,
};
use rxnu_bsd::psynch_consts::PTHRW_INC;

static TEST_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[inline]
fn shard_idx(key: u64) -> usize {
    ((key >> 3) ^ (key >> 12)) as usize & 63
}

#[test]
fn sharded_mutex_distinct_and_colliding_keys() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    reset_global_psynch_for_tests();

    // Two distinct keys on different shards, plus one colliding with k0.
    let k0: u64 = 0x1000_0008;
    let k_diff: u64 = 0x1000_0010;
    let k_collide: u64 = k0 + (64 << 3); // same (key >> 3) & 63, adjust bit 12 below
    let k_same_shard = if shard_idx(k_collide) == shard_idx(k0) {
        k_collide
    } else {
        k0 ^ (1u64 << 18)
    };
    assert_ne!(shard_idx(k0), shard_idx(k_diff));
    assert_eq!(shard_idx(k0), shard_idx(k_same_shard));

    // Park waiters on k0, k_diff, and k_same_shard.
    assert!(matches!(
        global_psynch_mutex_wait(k0, PTHRW_INC, 0, 10, 1, false),
        MutexWaitDecision::Block { .. }
    ));
    assert!(matches!(
        global_psynch_mutex_wait(k_diff, PTHRW_INC, 0, 11, 2, true),
        MutexWaitDecision::Block { .. }
    ));
    assert!(matches!(
        global_psynch_mutex_wait(k_same_shard, PTHRW_INC, 0, 12, 3, false),
        MutexWaitDecision::Block { .. }
    ));

    // Dropping k0 must wake only tid 10 and leave k_same_shard waiter intact.
    let d0 = global_psynch_mutex_drop(k0, PTHRW_INC, 0, 1, false, |_| true, |_| 31);
    assert_eq!(d0.woken.map(|(t, _)| t), Some(10));

    let d_same = global_psynch_mutex_drop(k_same_shard, PTHRW_INC, 0, 3, false, |_| true, |_| 31);
    assert_eq!(d_same.woken.map(|(t, _)| t), Some(12));

    let d_diff = global_psynch_mutex_drop(k_diff, PTHRW_INC, 0, 2, true, |_| true, |_| 31);
    assert_eq!(d_diff.woken.map(|(t, _)| t), Some(11));

    let stats = global_psynch_stats_snapshot();
    assert_eq!(stats.mtx_waits, 3);
    assert_eq!(stats.mtx_drops, 3);
    assert_eq!(stats.prio_wakes, 3);
    assert_eq!(stats.pshared_ops, 2);
}

#[test]
fn sharded_condvar_wake_and_prepost_isolation() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    reset_global_psynch_for_tests();

    let cv_a: u64 = 0x2000_0008;
    let cv_b: u64 = cv_a + 0x18; // different shard
    let cv_c: u64 = cv_a ^ (1u64 << 20); // same shard as cv_a
    assert_ne!(shard_idx(cv_a), shard_idx(cv_b));
    assert_eq!(shard_idx(cv_a), shard_idx(cv_c));

    assert!(!global_psynch_cv_wait(cv_a, 100, false));
    assert!(!global_psynch_cv_wait(cv_b, 101, false));
    assert!(!global_psynch_cv_wait(cv_c, 102, false));

    let (_, woken_a) = global_psynch_cv_wake(cv_a, false, None, false, |_| true, |_| 20);
    assert_eq!(woken_a, vec![100]);

    // Clearing prepost on cv_b must not affect waiter on cv_c.
    assert_eq!(global_psynch_cv_clear_prepost(cv_b, false), 0);
    let (_, woken_c) = global_psynch_cv_wake(cv_c, true, None, false, |_| true, |_| 20);
    assert_eq!(woken_c, vec![102]);
    let (_, woken_b) = global_psynch_cv_wake(cv_b, false, None, false, |_| true, |_| 20);
    assert_eq!(woken_b, vec![101]);

    let stats = global_psynch_stats_snapshot();
    assert_eq!(stats.cv_waits, 3);
    assert_eq!(stats.cv_signals, 3);
}

#[test]
fn sharded_rwlock_and_seq_and_global_detach() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    reset_global_psynch_for_tests();

    let rw_a: u64 = 0x3000_0008;
    let rw_b: u64 = 0x3000_0040;
    let rw_c: u64 = 0x3000_0088;
    assert_ne!(shard_idx(rw_a), shard_idx(rw_b));

    // Classic rwlock write -> downgrade -> upgrade -> yield -> unlock on rw_a.
    assert!(matches!(
        global_psynch_rw_wrlock(rw_a, PTHRW_INC, 200, false, |_| true),
        RwLockDecision::GrantedImmediate(_)
    ));
    let _ = global_psynch_rw_rdlock(rw_a, PTHRW_INC * 2, 201, false, |_| true);
    let dg = global_psynch_rw_downgrade(rw_a, PTHRW_INC * 2, 200, false, |_| true);
    assert_eq!(dg.woken_threads.len(), 1);
    let _ = global_psynch_rw_unlock(rw_a, PTHRW_INC * 3, 201, false, |_| true, |_| 31);
    assert!(matches!(
        global_psynch_rw_upgrade(rw_a, PTHRW_INC * 3, 200, false, |_| true),
        RwLockDecision::GrantedImmediate(_)
    ));
    let _ = global_psynch_rw_yieldwrlock(rw_a, PTHRW_INC * 3, 200, false, |_| true, |_| 31);
    let _ = global_psynch_rw_unlock(rw_a, PTHRW_INC * 4, 200, false, |_| true, |_| 31);

    // Sequence-aware rwlock on rw_b.
    assert!(matches!(
        global_psynch_rw_wrlock_seq(rw_b, PTHRW_INC, 0, 0, 300, false, |_| true),
        RwLockDecision::GrantedImmediate(_)
    ));
    assert!(matches!(
        global_psynch_rw_rdlock_seq(rw_b, PTHRW_INC * 2, 0, PTHRW_INC, 301, false, |_| true),
        RwLockDecision::Block { .. }
    ));
    let ul = global_psynch_rw_unlock_seq(rw_b, PTHRW_INC * 2, PTHRW_INC, PTHRW_INC, 300, false, |_| true, |_| 31);
    assert_eq!(ul.woken_threads.len(), 1);

    // Global detach across all 64 shards must remove tid 400 from rw_c and cv/mtx waitqueues.
    assert!(matches!(
        global_psynch_rw_wrlock(rw_c, PTHRW_INC, 400, false, |_| true),
        RwLockDecision::GrantedImmediate(_)
    ));
    global_psynch_detach_thread(400, None, true);
    assert!(matches!(
        global_psynch_rw_wrlock(rw_c, PTHRW_INC * 2, 401, false, |_| true),
        RwLockDecision::GrantedImmediate(_)
    ));

    let stats = global_psynch_stats_snapshot();
    assert_eq!(stats.rw_downgrades, 1);
    assert_eq!(stats.rw_upgrades, 1);
    assert_eq!(stats.rw_yields, 1);
    assert!(stats.rw_wr_fast >= 4);
    assert_eq!(stats.rw_rd_blocked, 2);
}
