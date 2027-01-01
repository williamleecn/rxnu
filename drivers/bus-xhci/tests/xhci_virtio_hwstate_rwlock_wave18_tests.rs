//! Wave 18 Track 8 — `IrqRwLock` inner `HwState` read-scalability and non-blocking `try_write()`
//! integration tests for the 11 USB/Intel/VirtIO/Watchdog/AHCI Group D drivers (`tests/` only).

use std::sync::{Arc, Barrier};
use std::thread;

use bus_xhci::bulk::{parse_usb_config_descriptor, TrbRingCursor};
use bus_xhci::consts::{RING_TRBS, XHCI_IOVA_BASE};
use rxnu_hal::sync::{snapshot_lock_stats, IrqRwLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MockHwState {
    timer1_preload: u32,
    timer2_preload: u32,
    gintsr: u32,
    rx_cur: usize,
    tx_tail: usize,
    updates: u64,
}

#[test]
fn wave18_eight_thread_shared_read_uses_rw_read_fast_with_zero_spin_fast() {
    let state = Arc::new(IrqRwLock::new(MockHwState {
        timer1_preload: 0x1_2345,
        timer2_preload: 0x2_3456,
        gintsr: 0x0,
        rx_cur: 0,
        tx_tail: 0,
        updates: 7,
    }));
    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();

    let mut handles = Vec::new();
    for _ in 0..8 {
        let st = Arc::clone(&state);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let mut sum = 0u64;
            for _ in 0..250 {
                let g = st.read();
                sum += u64::from(g.timer1_preload) + u64::from(g.timer2_preload) + g.updates;
            }
            sum
        }));
    }

    let expected = 250u64 * (0x1_2345u64 + 0x2_3456u64 + 7u64);
    for h in handles {
        assert_eq!(h.join().expect("reader thread panicked"), expected);
    }

    let after = snapshot_lock_stats();
    assert!(
        after.rw_read_fast > before.rw_read_fast,
        "expected rw_read_fast to advance under 8-thread shared read"
    );
    assert_eq!(
        after.spin_fast, before.spin_fast,
        "pure IrqRwLock reader path must not touch IrqSpinLock spin_fast"
    );
}

#[test]
fn wave18_try_write_is_non_blocking_under_read_and_write_guards() {
    let state = IrqRwLock::new(MockHwState {
        timer1_preload: 100,
        timer2_preload: 200,
        gintsr: 1,
        rx_cur: 3,
        tx_tail: 4,
        updates: 0,
    });

    {
        let r1 = state.read();
        let r2 = state.read();
        assert_eq!(r1.rx_cur, r2.rx_cur);
        assert!(
            state.try_write().is_none(),
            "try_write must fail immediately while shared readers hold the lock"
        );
    }

    {
        let mut w = state.try_write().expect("try_write must succeed when uncontended");
        w.rx_cur = (w.rx_cur + 1) % 64;
        w.updates += 1;
        assert!(
            state.try_write().is_none(),
            "try_write must fail immediately while another writer holds the lock"
        );
    }

    let after = state.read();
    assert_eq!(after.rx_cur, 4);
    assert_eq!(after.updates, 1);
}

#[test]
fn wave18_trb_ring_cursor_write_serialization_preserves_wrap_integrity() {
    let ring = Arc::new(IrqRwLock::new(TrbRingCursor::new(XHCI_IOVA_BASE + 0x4_0000)));
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();

    for _ in 0..4 {
        let r = Arc::clone(&ring);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let mut links = 0usize;
            for _ in 0..63 {
                let mut cur = r.write();
                let (slot, _pcs, link) = cur.next_slot_and_optional_link();
                assert!(slot < RING_TRBS - 1);
                if link.is_some() {
                    links += 1;
                }
            }
            links
        }));
    }

    let total_links: usize = handles.into_iter().map(|h| h.join().expect("writer")).sum();
    assert_eq!(total_links, 4, "252 total advances must emit exactly 4 Link TRBs");
}

#[test]
fn wave18_bot_style_unit_rwlock_serializes_exclusive_transactions() {
    let bot_lock = Arc::new(IrqRwLock::new(()));
    let counter = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();

    for _ in 0..4 {
        let lk = Arc::clone(&bot_lock);
        let c = Arc::clone(&counter);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..100 {
                let _g = lk.write();
                let v = c.load(std::sync::atomic::Ordering::Relaxed);
                c.store(v + 1, std::sync::atomic::Ordering::Relaxed);
            }
        }));
    }

    for h in handles {
        h.join().expect("bot writer");
    }
    assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), 400);
}

#[test]
fn wave18_eight_thread_shared_read_of_usb_descriptor_state() {
    let raw: [u8; 44] = [
        9, 2, 44, 0, 1, 1, 0, 0x80, 50,
        9, 4, 0, 0, 2, 0x08, 0x06, 0x50, 0,
        7, 5, 0x81, 0x02, 0x00, 0x04, 0,
        6, 0x30, 15, 0, 0, 0,
        7, 5, 0x02, 0x02, 0x00, 0x04, 0,
        6, 0x30, 7, 0, 0, 0,
    ];
    let parsed = parse_usb_config_descriptor(&raw).expect("valid descriptor");
    let shared = Arc::new(IrqRwLock::new(parsed));
    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();

    let mut handles = Vec::new();
    for _ in 0..8 {
        let s = Arc::clone(&shared);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..128 {
                let g = s.read();
                assert_eq!(g.bulk_in_ep, 0x81);
                assert_eq!(g.bulk_out_ep, 0x02);
                assert_eq!(g.bulk_in_max_pkt, 1024);
            }
        }));
    }
    for h in handles {
        h.join().expect("reader");
    }

    let after = snapshot_lock_stats();
    assert!(after.rw_read_fast > before.rw_read_fast);
    assert_eq!(after.spin_fast, before.spin_fast);
}

#[test]
fn wave18_mixed_seven_readers_one_writer_monotonic_state() {
    let state = Arc::new(IrqRwLock::new(MockHwState {
        timer1_preload: 10,
        timer2_preload: 20,
        gintsr: 0,
        rx_cur: 0,
        tx_tail: 0,
        updates: 0,
    }));
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();

    for _ in 0..7 {
        let st = Arc::clone(&state);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let mut prev = 0u64;
            for _ in 0..200 {
                let g = st.read();
                assert!(g.updates >= prev, "updates must be monotonic");
                assert_eq!(g.tx_tail as u64, g.updates % 64);
                prev = g.updates;
            }
        }));
    }

    {
        let st = Arc::clone(&state);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..100 {
                let mut w = st.write();
                w.updates += 1;
                w.tx_tail = (w.updates % 64) as usize;
            }
        }));
    }

    for h in handles {
        h.join().expect("worker");
    }

    let final_st = state.read();
    assert_eq!(final_st.updates, 100);
    assert_eq!(final_st.tx_tail, 100 % 64);
}
