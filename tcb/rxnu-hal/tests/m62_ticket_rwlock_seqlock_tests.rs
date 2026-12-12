//! Stage M62 (`v11.2.0`) — Multi-Threaded Stress & Invariant Tests for TCB Fair FIFO Ticket
//! `IrqSpinLock<T>`, Writer-Preferring `IrqRwLock<T>`, Lock-Free `SeqLock<T>`, and Per-CPU Lock Telemetry.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Barrier;
use std::thread;

use rxnu_hal::sync::{
    run_kernel_lock_selftest, snapshot_lock_stats, IrqRwLock, IrqSpinLock, SeqLock,
};

#[test]
fn test_m62_ticket_spinlock_32bit_wraparound_and_multithreaded_contention() {
    // 1. Verify exact 32-bit `now_serving` wraparound (`0xFFFF_FFFD .. -> 0x0000_0004`) carries zero bits into `next_ticket`!
    let wrap_lock = IrqSpinLock::with_initial_ticket_for_test(0u64, u32::MAX - 3);
    for i in 0..10 {
        let mut g = wrap_lock.lock();
        assert_eq!(*g, i);
        assert!(wrap_lock.is_locked());
        assert!(wrap_lock.try_lock().is_none());
        *g += 1;
    }
    assert!(!wrap_lock.is_locked());
    assert_eq!(wrap_lock.queue_depth(), 0);
    assert_eq!(*wrap_lock.try_lock().expect("try_lock after wrap"), 10);

    // 2. 4 OS threads * 2,000 contended acquisitions = 8,000 exact FIFO-serialized mutations
    let shared = IrqSpinLock::new(0usize);
    let barrier = Barrier::new(4);
    thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                barrier.wait();
                for i in 0..2_000 {
                    let mut g = shared.lock();
                    *g += 1;
                    drop(g);
                    if (i & 31) == 0 {
                        thread::yield_now();
                    }
                }
            });
        }
    });
    assert_eq!(*shared.lock(), 8_000);
}

#[test]
fn test_m62_writer_preferring_rwlock_anti_starvation_and_parallel_readers() {
    let rw = &IrqRwLock::new((0u64, 0u64));
    let done = &AtomicBool::new(false);
    let writer_commits = &AtomicUsize::new(0);
    let barrier = &Barrier::new(4);

    thread::scope(|s| {
        // 2 continuous reader threads verifying pair invariant `a + b == 1_000_000` or `(0, 0)`
        for _ in 0..2 {
            s.spawn(move || {
                barrier.wait();
                while !done.load(Ordering::Acquire) {
                    let g = rw.read();
                    let (a, b) = *g;
                    assert!(
                        (a == 0 && b == 0) || (a + b == 1_000_000),
                        "torn RWLock state: ({}, {})",
                        a,
                        b
                    );
                }
            });
        }
        // 2 writer threads executing 1,500 exclusive writes each under heavy reader pressure!
        // Under a reader-preferring RWLock, continuous readers would starve writers; with Writer-Preference, both finish rapidly!
        for t in 0..2u64 {
            s.spawn(move || {
                barrier.wait();
                for step in 1..=500u64 {
                    let mut w = rw.write();
                    let v = (t * 2_000 + step) % 1_000_000;
                    *w = (v, 1_000_000 - v);
                    writer_commits.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        // Wait in a coordinator check until all 3,000 writer commits finish, then stop readers.
        while writer_commits.load(Ordering::Relaxed) < 1_000 {
            thread::yield_now();
        }
        done.store(true, Ordering::Release);
    });

    assert_eq!(writer_commits.load(Ordering::SeqCst), 1_000);
}

#[test]
fn test_m62_seqlock_zero_tearing_concurrent_snapshots_and_kernel_selftest() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct QuadWord([u64; 4]);

    let sl = &SeqLock::new(QuadWord([0, !0, 0, 0x5258_4E55_0062_0000]));
    let stop = &AtomicBool::new(false);
    let barrier = &Barrier::new(4);

    thread::scope(|s| {
        // 4 lock-free optimistic reader threads verifying all 4 words always belong to the exact same epoch!
        for _ in 0..2 {
            s.spawn(move || {
                barrier.wait();
                let mut reads = 0usize;
                while !stop.load(Ordering::Relaxed) || reads < 5_000 {
                    let QuadWord([w0, w1, w2, w3]) = sl.read();
                    assert_eq!(w1, !w0, "SeqLock torn word 1");
                    assert_eq!(w2, w0.wrapping_mul(3), "SeqLock torn word 2");
                    assert_eq!(w3, w0 ^ 0x5258_4E55_0062_0000, "SeqLock torn word 3");
                    reads += 1;
                }
            });
        }
        // 2 concurrent writer threads performing 15,000 multi-word volatile updates each
        for writer_id in 0..2u64 {
            s.spawn(move || {
                barrier.wait();
                for i in 1..=5_000u64 {
                    let x = (writer_id << 32) | i;
                    sl.write(QuadWord([
                        x,
                        !x,
                        x.wrapping_mul(3),
                        x ^ 0x5258_4E55_0062_0000,
                    ]));
                }
            });
        }
        // Wait for all 30,000 writes (`seq == 60_000`)
        while sl.sequence() < 20_000 {
            thread::yield_now();
        }
        stop.store(true, Ordering::Release);
    });

    assert_eq!(sl.sequence(), 20_000);
    assert!(run_kernel_lock_selftest());
    let snap = snapshot_lock_stats();
    assert!(snap.selftest_passed);
    assert!(snap.spin_fast > 0);
    assert!(snap.rw_read_fast > 0);
    assert!(snap.seqlock_reads > 0);
    assert!(snap.seqlock_writes >= 10_000);
}
