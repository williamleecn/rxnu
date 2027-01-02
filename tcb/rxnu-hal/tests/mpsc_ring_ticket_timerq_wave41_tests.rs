#![forbid(unsafe_code)]

use std::sync::Arc;
use std::thread;

use rxnu_hal::mpsc_ring_ticket_timerq_darwin25::{
    percpu_align_stride, percpu_slot_offset, ticket_cticket, ticket_is_valid, ticket_nticket,
    ticket_pack, ticket_queue_depth, IndexMpscQueue, MpQueueHead, MpscRing, PerCpuMaskIter,
    TicketLockWord, TimerQueue, NUM_LATENCY_QOS_TIERS, PERCPU_CACHELINE_BYTES,
    TICKET_LOCK_POISON_WORD, TICKET_LOCK_TYPE,
};

#[test]
fn mpsc_queue_multithreaded_batch_drain() {
    let q = Arc::new(IndexMpscQueue::new(512));
    let mut handles = Vec::new();
    for t in 0u64..8 {
        let q_ref = Arc::clone(&q);
        handles.push(thread::spawn(move || {
            for i in 0u64..32 {
                while q_ref.enqueue(t * 100 + i).is_err() {
                    thread::yield_now();
                }
            }
        }));
    }
    let mut got = Vec::new();
    for h in handles {
        h.join().unwrap();
        got.extend(q.dequeue_batch());
    }
    got.extend(q.dequeue_batch());
    assert_eq!(got.len(), 256);
    got.sort_unstable();
    let mut expected = Vec::with_capacity(256);
    for t in 0u64..8 {
        for i in 0u64..32 {
            expected.push(t * 100 + i);
        }
    }
    expected.sort_unstable();
    assert_eq!(got, expected);
}

#[test]
fn mpsc_ring_multithreaded_producer_stress() {
    let ring = Arc::new(MpscRing::new(10));
    assert_eq!(ring.capacity(), 1024);

    let mut handles = Vec::new();
    for t in 0u64..4 {
        let r = Arc::clone(&ring);
        handles.push(thread::spawn(move || {
            for i in 0u64..100 {
                assert!(r.try_write(t * 1000 + i));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let mut drained = ring.drain_all();
    assert_eq!(drained.len(), 400);
    drained.sort_unstable();
    assert_eq!(drained[0], 0);
    assert_eq!(drained[399], 3099);
}

#[test]
fn mpsc_ring_full_backpressure_and_wraparound() {
    let ring = MpscRing::new(2);
    assert_eq!(ring.capacity(), 4);
    assert!(ring.try_write(1));
    assert!(ring.try_write(2));
    assert!(ring.try_write(3));
    assert!(ring.try_write(4));
    assert!(!ring.try_write(5));
    assert_eq!(ring.drain_all(), vec![1, 2, 3, 4]);
    assert!(ring.try_write(5));
    assert!(ring.try_write(6));
    assert_eq!(ring.drain_all(), vec![5, 6]);
}

#[test]
fn mpqueue_earliest_deadline_and_cancel() {
    let mut mq = MpQueueHead::new();
    assert!(mq.is_empty());
    mq.enqueue(1, 500);
    mq.enqueue(2, 200);
    mq.enqueue(3, 800);
    assert_eq!(mq.count(), 3);
    assert_eq!(mq.earliest_soft_deadline, 200);

    assert!(mq.cancel(2));
    assert_eq!(mq.earliest_soft_deadline, 500);
    assert_eq!(mq.dequeue_earliest().map(|e| e.id), Some(1));
    assert_eq!(mq.dequeue_earliest().map(|e| e.id), Some(3));
    assert!(mq.is_empty());
}

#[test]
fn ticket_lock_wraparound_invalidation_and_poison() {
    let packed = ticket_pack(TICKET_LOCK_TYPE, true, false, 254, 2);
    assert!(ticket_is_valid(packed));
    assert_eq!(ticket_cticket(packed), 254);
    assert_eq!(ticket_nticket(packed), 2);
    assert_eq!(ticket_queue_depth(packed), 4);

    let t = TicketLockWord::new();
    let (t0, immediate0) = t.reserve_ticket().unwrap();
    assert_eq!(t0, 0);
    assert!(immediate0);
    let (t1, immediate1) = t.reserve_ticket().unwrap();
    assert_eq!(t1, 1);
    assert!(!immediate1);
    assert!(t.is_turn(t0));
    assert!(!t.is_turn(t1));
    assert_eq!(ticket_queue_depth(t.load()), 2);

    assert_eq!(t.unlock(), 1);
    assert!(t.is_turn(t1));
    assert_eq!(t.unlock(), 2);
    assert_eq!(ticket_queue_depth(t.load()), 0);

    t.invalidate();
    assert!(t.reserve_ticket().is_err());
    t.destroy();
    assert_eq!(t.load(), TICKET_LOCK_POISON_WORD);
}

#[test]
fn percpu_cacheline_stride_offsets_and_mask_iter() {
    assert_eq!(PERCPU_CACHELINE_BYTES, 64);
    assert_eq!(percpu_align_stride(1), 64);
    assert_eq!(percpu_align_stride(64), 64);
    assert_eq!(percpu_align_stride(65), 128);
    assert_eq!(percpu_slot_offset(0, 72), 0);
    assert_eq!(percpu_slot_offset(3, 72), 384);

    let cpus: Vec<u32> = PerCpuMaskIter::new(0b1010_0101).collect();
    assert_eq!(cpus, vec![0, 2, 5, 7]);
}

#[test]
fn timer_queue_leeway_coalescing_and_batch_expiry() {
    assert_eq!(NUM_LATENCY_QOS_TIERS, 6);
    let mut tq = TimerQueue::new();
    tq.assign(1, 100, 20); // hard=120
    tq.assign(2, 115, 50); // soft<=120, hard=165 -> coalesces when now=120
    tq.assign(3, 200, 10); // future
    assert_eq!(tq.len(), 3);
    assert_eq!(tq.earliest_hard_deadline(), Some(120));

    let (exp_nc, next_nc) = tq.expire_with_options(120, false);
    assert_eq!(exp_nc, vec![1]);
    assert_eq!(next_nc, Some(165));

    // Re-add timer 1 and test coalescing batch expiry at now=120.
    tq.assign(1, 100, 20);
    let (exp_c, next_c) = tq.expire_with_options(120, true);
    assert_eq!(exp_c, vec![1, 2]);
    assert_eq!(next_c, Some(210));
    assert_eq!(tq.len(), 1);
}
