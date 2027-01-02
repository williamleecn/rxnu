#![forbid(unsafe_code)]

use core::cmp::Ordering;
use rxnu_hal::smr_epoch_pqueue_remotetime_darwin25::*;

#[test]
fn smr_constants_and_modular_wraparound_cmp() {
    assert_eq!(SMR_SEQ_INVALID, 0);
    assert_eq!(SMR_SEQ_SLEEPABLE, 1);
    assert_eq!(SMR_SEQ_INIT, 2);
    assert_eq!(SMR_SEQ_INC, 4);

    let before_wrap = u64::MAX - 5; // 0xFFFF_FFFF_FFFF_FFFA
    let after_wrap = before_wrap.wrapping_add(SMR_SEQ_INC * 3); // wrapped past 0
    assert!(smr_seq_lt(before_wrap, after_wrap));
    assert!(smr_seq_le(before_wrap, after_wrap));
    assert_eq!(smr_seq_cmp(before_wrap, after_wrap), Ordering::Less);
    assert_eq!(smr_seq_cmp(after_wrap, before_wrap), Ordering::Greater);
    assert_eq!(smr_seq_cmp(before_wrap, before_wrap), Ordering::Equal);
}

#[test]
fn smr_domain_grace_period_poll_and_wraparound() {
    let start = u64::MAX - 5;
    let smr: SmrDomain<4> = SmrDomain::new_at_seq(start);

    // CPU 1 enters before advance.
    let s1 = smr.enter(1).expect("cpu 1 enter");
    assert_eq!(s1, start);
    let goal = smr.advance();
    assert_eq!(goal, start.wrapping_add(SMR_SEQ_INC));

    // Grace period cannot complete while CPU 1 holds old seq.
    assert!(!smr.poll(goal));
    assert!(!smr.try_wait(goal, 2));

    // Once CPU 1 leaves, grace period advances past wraparound.
    assert!(smr.leave(1));
    assert!(smr.poll(goal));
    assert_eq!(smr.enter(99), None);
    assert!(!smr.leave(99));
}

#[test]
fn epoch_sync_stale_wait_preposted_wake_and_owner_handoff() {
    assert!(EsyncStateMachine::new(ESYNC_SPACE_MAX + 1, 1, ESYNC_POLICY_KERNEL).is_none());
    let mut es = EsyncStateMachine::new(ESYNC_SPACE_EXCLAVES_Q, 42, ESYNC_POLICY_KERNEL).unwrap();

    // Stale epoch never blocks.
    assert_eq!(es.wait(10, 1, 2, 9), EsyncWaitResult::NotWaitingStaleEpoch);
    assert_eq!(es.waiter_count(), 0);

    // Wake with no waiter pre-posts a wake; next fresh wait consumes it without blocking.
    assert_eq!(es.wake(EsyncWakeMode::WakeOne, 0), EsyncWakeResult::NotWaitingPrePosted);
    assert_eq!(es.wait(10, 2, 2, 9), EsyncWaitResult::NotWaitingPrePosted);
    assert_eq!(es.waiter_count(), 0);

    // Two waiters block, then WakeOneWithOwner transfers ownership to ctid 77.
    assert_eq!(es.wait(10, 3, 3, 9), EsyncWaitResult::Blocked);
    assert_eq!(es.wait(20, 3, 3, 9), EsyncWaitResult::Blocked);
    assert_eq!(es.owner_ctid, Some(9));
    assert_eq!(
        es.wake(EsyncWakeMode::WakeOneWithOwner, 77),
        EsyncWakeResult::Woken {
            count: 1,
            new_owner: Some(77)
        }
    );
    assert_eq!(es.waiter_count(), 1);
    assert_eq!(
        es.wake(EsyncWakeMode::WakeAll, 0),
        EsyncWakeResult::Woken {
            count: 1,
            new_owner: None
        }
    );
    assert_eq!(es.waiter_count(), 0);
}

#[test]
fn epoch_sync_wake_specific_thread() {
    let mut es = EsyncStateMachine::new(ESYNC_SPACE_TEST, 7, ESYNC_POLICY_USER).unwrap();
    assert_eq!(es.wait(101, 1, 1, 10), EsyncWaitResult::Blocked);
    assert_eq!(es.wait(202, 1, 1, 10), EsyncWaitResult::Blocked);
    assert_eq!(
        es.wake(EsyncWakeMode::WakeThread, 202),
        EsyncWakeResult::Woken {
            count: 1,
            new_owner: None
        }
    );
    assert_eq!(es.waiter_count(), 1);
    assert_eq!(
        es.wake(EsyncWakeMode::WakeThread, 999),
        EsyncWakeResult::NotWaitingPrePosted
    );
}

#[test]
fn pairing_heap_max_and_min_ordering() {
    assert_eq!(PRIORITY_QUEUE_KEY_NONE, 0);

    let mut max_pq: PairingHeapMax<u16, &'static str> = PairingHeapMax::new();
    for (k, v) in [(30, "a"), (80, "b"), (10, "c"), (60, "d"), (80, "e"), (45, "f")] {
        max_pq.insert(k, v);
    }
    assert_eq!(max_pq.len(), 6);
    assert_eq!(max_pq.peek().map(|(k, _)| *k), Some(80));
    let mut out = [0u16; 6];
    for slot in &mut out {
        *slot = max_pq.pop().unwrap().0;
    }
    assert_eq!(out, [80, 80, 60, 45, 30, 10]);
    assert!(max_pq.is_empty());

    let mut min_pq: PairingHeapMin<u16, u8> = PairingHeapMin::new();
    for k in [50u16, 12, 99, 1, 42] {
        min_pq.insert(k, k as u8);
    }
    let mut mout = [0u16; 5];
    for slot in &mut mout {
        *slot = min_pq.pop().unwrap().0;
    }
    assert_eq!(mout, [1, 12, 42, 50, 99]);
}

#[test]
fn pairing_heap_stable_scheduler_key_tie_breaking() {
    let mut pq: PairingHeapMax<SchedStableKey, &'static str> = PairingHeapMax::new();
    pq.insert(SchedStableKey { prio: 31, preempted: false, timestamp: 10 }, "t10");
    pq.insert(SchedStableKey { prio: 31, preempted: true, timestamp: 20 }, "pre20");
    pq.insert(SchedStableKey { prio: 31, preempted: true, timestamp: 15 }, "pre15");
    pq.insert(SchedStableKey { prio: 47, preempted: false, timestamp: 99 }, "hi99");
    pq.insert(SchedStableKey { prio: 31, preempted: false, timestamp: 5 }, "t5");

    assert_eq!(pq.pop().unwrap().1, "hi99");
    assert_eq!(pq.pop().unwrap().1, "pre15");
    assert_eq!(pq.pop().unwrap().1, "pre20");
    assert_eq!(pq.pop().unwrap().1, "t5");
    assert_eq!(pq.pop().unwrap().1, "t10");
}

#[test]
fn remote_time_bridge_rate_cases_and_overflow() {
    assert_eq!(mach_bridge_compute_timestamp(1000, None), 0);

    // rate == 0.0 (and -0.0) -> 0
    let zero = BtParams::from_rate_bits(0.0f64.to_bits(), 100, 500);
    let neg_zero = BtParams::from_rate_bits((-0.0f64).to_bits(), 100, 500);
    assert_eq!(mach_bridge_compute_timestamp(200, Some(&zero)), 0);
    assert_eq!(mach_bridge_compute_timestamp(200, Some(&neg_zero)), 0);

    // rate == 1.0 (exact integer delta, no precision loss)
    let one = BtParams::from_rate_bits(1.0f64.to_bits(), 1_000, 5_000);
    assert_eq!(mach_bridge_compute_timestamp(1_250, Some(&one)), 5_250);
    assert_eq!(mach_bridge_compute_timestamp(750, Some(&one)), 4_750);

    // rate == 1.5
    let one_half = BtParams::from_rate_bits(1.5f64.to_bits(), 1_000, 10_000);
    assert_eq!(mach_bridge_compute_timestamp(1_200, Some(&one_half)), 10_300);

    // rate == 0.5 with negative delta
    let half = BtParams::from_rate_bits(0.5f64.to_bits(), 2_000, 10_000);
    assert_eq!(mach_bridge_compute_timestamp(1_600, Some(&half)), 9_800);

    // Signed add overflow -> 0
    let ovf = BtParams::from_rate_bits(1.0f64.to_bits(), 0, (i64::MAX - 10) as u64);
    assert_eq!(mach_bridge_compute_timestamp(100, Some(&ovf)), 0);
}
