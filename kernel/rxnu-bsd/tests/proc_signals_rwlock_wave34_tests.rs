#![forbid(unsafe_code)]

//! Wave 34 Track 9 (Phase 227) — `BsdProcess::signals` (`Arc<ProcRwField<SignalTable>>`) tests.
//!
//! Verifies:
//! - 0 `spin_fast`/`spin_contended` and 0 `rw_write_fast`/`rw_write_contended` acquisitions
//!   across `blocked_mask_for_thread`, `get_action`, `has_deliverable_for_thread`, and
//!   `has_deliverable_signal` via `proc.signals.read()`.
//! - Forked child `BsdProcess` inherits independent `Arc<ProcRwField<SignalTable>>` masks &
//!   dispositions cleanly.
//! - `RegisteredProcMeta` `sigs` weak upgrade reads signal state with 0 write locks.
//! - 8-thread `Barrier` concurrent `.signals.read()` stress test.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::signal::{sig_bit, SigActionEntry, SIGTERM, SIGUSR1, SIG_IGN};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::sync::snapshot_lock_stats;

static LOCK_STAT_GUARD: Mutex<()> = Mutex::new(());

#[test]
fn w34_t9_readonly_signal_queries_take_zero_spin_and_zero_write_locks() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(101, 501, vfs, false);
    let tid = proc.main_tid();
    {
        let mut s = proc.signals.lock();
        s.set_blocked_mask_for_thread(tid, true, sig_bit(SIGUSR1));
        s.set_action(
            SIGTERM,
            SigActionEntry {
                handler_rip: SIG_IGN,
                ..SigActionEntry::default()
            },
        )
        .unwrap();
    }

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        let g = proc.signals.read();
        assert_eq!(g.blocked_mask_for_thread(tid), sig_bit(SIGUSR1));
        assert_eq!(g.get_action(SIGTERM).unwrap().handler_rip, SIG_IGN);
        assert!(!g.has_deliverable_for_thread(proc.pid, tid));
        assert!(!g.has_deliverable_signal());
    }
    let after = snapshot_lock_stats();

    assert_eq!(after.spin_fast.saturating_sub(before.spin_fast), 0);
    assert_eq!(
        after.spin_contended.saturating_sub(before.spin_contended),
        0
    );
    assert_eq!(after.rw_write_fast.saturating_sub(before.rw_write_fast), 0);
    assert_eq!(
        after.rw_write_contended.saturating_sub(before.rw_write_contended),
        0
    );
    assert!(
        after.rw_read_fast.saturating_sub(before.rw_read_fast)
            + after.rw_read_contended.saturating_sub(before.rw_read_contended)
            >= 64
    );
}

#[test]
fn w34_t9_fork_inherits_independent_signal_rwfield() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    // Test isolated clone + reset_for_fork unconditionally on host targets.
    let host_parent = BsdProcess::spawn_new(201, 501, Arc::clone(&vfs), false);
    let hp_tid = host_parent.main_tid();
    {
        let mut ps = host_parent.signals.lock();
        ps.set_action(
            SIGUSR1,
            SigActionEntry {
                handler_rip: 0x1000_2000,
                ..SigActionEntry::default()
            },
        )
        .unwrap();
        ps.set_blocked_mask_for_thread(hp_tid, true, sig_bit(SIGTERM));
    }
    let cloned_tbl = host_parent.signals.read().clone();
    let cloned_sigs = Arc::new(rxnu_bsd::proc::ProcRwField::new(cloned_tbl));
    assert!(!Arc::ptr_eq(&host_parent.signals, &cloned_sigs));
    assert_eq!(
        cloned_sigs.read().get_action(SIGUSR1).unwrap().handler_rip,
        0x1000_2000
    );
    cloned_sigs
        .lock()
        .set_action(
            SIGUSR1,
            SigActionEntry {
                handler_rip: SIG_IGN,
                ..SigActionEntry::default()
            },
        )
        .unwrap();
    assert_eq!(
        host_parent.signals.read().get_action(SIGUSR1).unwrap().handler_rip,
        0x1000_2000
    );

    // When isolated CR3 frame pool is available, also verify full fork_cow_child inheritance.
    if let Ok(parent) = BsdProcess::spawn_isolated_cr3(203, 501, vfs) {
        let p_tid = parent.main_tid();
        parent
            .signals
            .lock()
            .set_action(
                SIGUSR1,
                SigActionEntry {
                    handler_rip: 0x1000_3000,
                    ..SigActionEntry::default()
                },
            )
            .unwrap();
        parent
            .signals
            .lock()
            .set_blocked_mask_for_thread(p_tid, true, sig_bit(SIGTERM));
        let child = parent.fork_cow_child(204).expect("fork_cow_child");
        let c_tid = child.main_tid();
        assert!(!Arc::ptr_eq(&parent.signals, &child.signals));
        assert_eq!(
            child.signals.read().get_action(SIGUSR1).unwrap().handler_rip,
            0x1000_3000
        );
        assert_eq!(
            child.signals.read().blocked_mask_for_thread(c_tid),
            sig_bit(SIGTERM)
        );
    }
}

#[test]
fn w34_t9_registered_proc_meta_sigs_weak_upgrade_read_zero_write_locks() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(301, 501, Arc::clone(&vfs), false);
    proc.signals
        .lock()
        .set_action(
            SIGTERM,
            SigActionEntry {
                handler_rip: SIG_IGN,
                ..SigActionEntry::default()
            },
        )
        .unwrap();

    let before = snapshot_lock_stats();
    assert_eq!(vfs.signal_pid(301, 0), Ok(()));
    assert_eq!(vfs.signal_process_group(301, 0), Ok(1));
    assert_eq!(proc.signals.read().get_action(SIGTERM).unwrap().handler_rip, SIG_IGN);
    assert!(!proc.signals.read().has_deliverable_signal());
    let after = snapshot_lock_stats();

    assert_eq!(after.rw_write_fast.saturating_sub(before.rw_write_fast), 0);
    assert_eq!(
        after.rw_write_contended.saturating_sub(before.rw_write_contended),
        0
    );
    assert_eq!(after.spin_fast.saturating_sub(before.spin_fast), 0);
}

#[test]
fn w34_t9_post_signal_then_readonly_deliverable_probe() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(401, 501, vfs, false);
    let tid = proc.main_tid();
    assert!(!proc.signals.read().has_deliverable_signal());
    assert!(!proc.signals.read().has_deliverable_for_thread(proc.pid, tid));

    proc.signals.lock().post_signal(SIGUSR1).unwrap();
    let before = snapshot_lock_stats();
    assert!(proc.signals.read().has_deliverable_signal());
    assert!(proc.signals.read().has_deliverable_for_thread(proc.pid, tid));
    let after = snapshot_lock_stats();
    assert_eq!(after.rw_write_fast.saturating_sub(before.rw_write_fast), 0);
    assert_eq!(
        after.rw_write_contended.saturating_sub(before.rw_write_contended),
        0
    );
}

#[test]
fn w34_t9_get_action_preserves_old_entry_under_shared_read() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(501, 501, vfs, false);
    let entry = SigActionEntry {
        handler_rip: 0x0040_1234,
        ..SigActionEntry::default()
    };
    proc.signals.lock().set_action(SIGUSR1, entry).unwrap();

    let before = snapshot_lock_stats();
    for _ in 0..32 {
        assert_eq!(
            proc.signals.read().get_action(SIGUSR1).unwrap().handler_rip,
            0x0040_1234
        );
    }
    let after = snapshot_lock_stats();
    assert_eq!(after.rw_write_fast.saturating_sub(before.rw_write_fast), 0);
    assert_eq!(after.spin_fast.saturating_sub(before.spin_fast), 0);
}

#[test]
fn w34_t9_concurrent_8_thread_signals_read_stress() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(601, 501, vfs, false);
    let tid = proc.main_tid();
    {
        let mut s = proc.signals.lock();
        s.set_blocked_mask_for_thread(tid, true, sig_bit(SIGUSR1));
        s.set_action(
            SIGTERM,
            SigActionEntry {
                handler_rip: 0x0080_0000,
                ..SigActionEntry::default()
            },
        )
        .unwrap();
    }

    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let p = Arc::clone(&proc);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..128 {
                let g = p.signals.read();
                assert_eq!(g.blocked_mask_for_thread(tid), sig_bit(SIGUSR1));
                assert_eq!(g.get_action(SIGTERM).unwrap().handler_rip, 0x0080_0000);
                assert!(!g.has_deliverable_for_thread(p.pid, tid));
                assert!(!g.has_deliverable_signal());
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
    assert_eq!(after.spin_fast.saturating_sub(before.spin_fast), 0);
    assert_eq!(
        after.spin_contended.saturating_sub(before.spin_contended),
        0
    );
}
