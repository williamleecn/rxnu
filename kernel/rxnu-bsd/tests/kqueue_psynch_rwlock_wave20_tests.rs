//! Wave 20 Track 5 (Phase 116) integration tests:
//! `KqueueInstance`, `LowatVmState`, `PsynchTable`, and 64-shard `GLOBAL_KSYN_SHARDS`
//! `0`-`IrqSpinLock` `IrqRwLock` Read-Scalability Upgrade.

use rxnu_bsd::kqueue::{
    KeventQosWire, KqueueInstance, EVFILT_MACHPORT, EVFILT_READ, EVFILT_USER, EVFILT_VM, EV_ADD,
    EV_DELETE, EV_ENABLE, NOTE_LOWAT, NOTE_VM_PRESSURE,
};
use rxnu_bsd::psynch::{
    global_ksyn_waiter_count_for_key, global_psynch_cv_wait, global_psynch_mutex_drop,
    global_psynch_mutex_wait, global_psynch_rw_rdlock, global_psynch_rw_unlock,
    global_psynch_rw_wrlock, global_psynch_stats_snapshot, reset_global_psynch_for_tests,
    MutexWaitDecision, PsynchTable, RwLockDecision,
};
use rxnu_hal::sync::snapshot_lock_stats;
use rxnu_mach::IpcSpace;
use std::sync::{Arc, Barrier};
use std::thread;

#[test]
fn kqueue_empty_lowat_vm_fastpath_zero_total_locks() {
    let kq = KqueueInstance::new();
    let before = snapshot_lock_stats();
    for _ in 0..64 {
        assert!(kq.is_empty());
        assert_eq!(kq.active_lowat_knotes(), 0);
        assert_eq!(kq.active_vm_knotes(), 0);
        assert_eq!(kq.lowat_threshold(EVFILT_READ, 7, 0), None);
        assert!(kq.satisfies_lowat(EVFILT_READ, 7, 0, 1));
        assert!(!kq.satisfies_lowat(EVFILT_READ, 7, 0, 0));
        assert_eq!(kq.vm_knote_watch_fflags(0, 0), None);
        assert_eq!(kq.may_have_ready_events_lockfree(100), Some(false));
    }
    let after = snapshot_lock_stats();
    assert_eq!(after.spin_fast - before.spin_fast, 0);
    assert_eq!(after.rw_read_fast - before.rw_read_fast, 0);
    assert_eq!(after.rw_write_fast - before.rw_write_fast, 0);
}

#[test]
fn kqueue_knote_count_and_lowat_reads_use_rwlock_zero_spin_8_threads() {
    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);
    let regs = [
        KeventQosWire {
            ident: 10,
            filter: EVFILT_USER,
            flags: EV_ADD | EV_ENABLE,
            qos: 0,
            udata: 0x1,
            fflags: 0,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
        KeventQosWire {
            ident: 7,
            filter: EVFILT_READ,
            flags: EV_ADD | EV_ENABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_LOWAT,
            xflags: 0,
            data: 64,
            ext: [0; 4],
        },
        KeventQosWire {
            ident: 1,
            filter: EVFILT_VM,
            flags: EV_ADD | EV_ENABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_VM_PRESSURE,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
    ];
    let _ = kq.process_qos_with_lowat_and_vm(&ipc, None, None, None, None, &regs, 8, false, None);
    assert_eq!(kq.knote_count(), 1);
    assert_eq!(kq.active_lowat_knotes(), 1);
    assert_eq!(kq.active_vm_knotes(), 1);

    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let kq_c = Arc::clone(&kq);
        let b_c = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b_c.wait();
            for _ in 0..200 {
                assert_eq!(kq_c.knote_count(), 1);
                assert_eq!(kq_c.lowat_threshold(EVFILT_READ, 7, 0), Some(64));
                assert!(!kq_c.satisfies_lowat(EVFILT_READ, 7, 0, 63));
                assert!(kq_c.satisfies_lowat(EVFILT_READ, 7, 0, 64));
                assert_eq!(kq_c.vm_knote_watch_fflags(1, 0), Some(NOTE_VM_PRESSURE));
            }
        }));
    }
    for h in handles {
        h.join().expect("reader thread panicked");
    }
    let after = snapshot_lock_stats();
    assert_eq!(
        after.spin_fast - before.spin_fast,
        0,
        "KqueueInstance read queries must acquire 0 IrqSpinLock"
    );
    assert!(
        after.rw_read_fast > before.rw_read_fast,
        "KqueueInstance read queries must use IrqRwLock shared reads"
    );
}

#[test]
fn kqueue_may_have_ready_events_uses_shared_read_lock_for_multi_machport() {
    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);
    let regs = [
        KeventQosWire {
            ident: 0x103,
            filter: EVFILT_MACHPORT,
            flags: EV_ADD | EV_ENABLE,
            qos: 0,
            udata: 1,
            fflags: 0,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
        KeventQosWire {
            ident: 0x203,
            filter: EVFILT_MACHPORT,
            flags: EV_ADD | EV_ENABLE,
            qos: 0,
            udata: 2,
            fflags: 0,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
    ];
    let _ = kq.process_qos_changes_and_poll(&ipc, &regs, 4);
    assert_eq!(kq.knote_count(), 2);

    let before = snapshot_lock_stats();
    for _ in 0..32 {
        assert!(!kq.may_have_ready_events(&ipc, 100));
    }
    let after = snapshot_lock_stats();
    assert_eq!(after.spin_fast - before.spin_fast, 0);
    assert!(after.rw_read_fast > before.rw_read_fast);
    assert_eq!(after.rw_write_fast - before.rw_write_fast, 0);
}

#[test]
fn psynch_table_waiter_count_zero_lock_empty_and_rw_read_populated() {
    let tbl = PsynchTable::new();
    let before_empty = snapshot_lock_stats();
    for _ in 0..16 {
        assert_eq!(tbl.waiter_count(0x5000), 0);
    }
    let after_empty = snapshot_lock_stats();
    assert_eq!(after_empty.spin_fast - before_empty.spin_fast, 0);
    assert_eq!(after_empty.rw_read_fast - before_empty.rw_read_fast, 0);
    assert_eq!(after_empty.rw_write_fast - before_empty.rw_write_fast, 0);

    let (enq, _) = tbl.enqueue_mutex_waiter(0x5000, 0x100, 0, 42);
    assert!(enq);
    let (enq2, _) = tbl.enqueue_mutex_waiter(0x5000, 0x200, 0, 43);
    assert!(enq2);

    let before_read = snapshot_lock_stats();
    for _ in 0..32 {
        assert_eq!(tbl.waiter_count(0x5000), 2);
        assert_eq!(tbl.waiter_count(0x6000), 0);
    }
    let after_read = snapshot_lock_stats();
    assert_eq!(after_read.spin_fast - before_read.spin_fast, 0);
    assert!(after_read.rw_read_fast > before_read.rw_read_fast);
    assert_eq!(after_read.rw_write_fast - before_read.rw_write_fast, 0);

    tbl.reset_for_exec();
    let before_reset = snapshot_lock_stats();
    assert_eq!(tbl.waiter_count(0x5000), 0);
    let after_reset = snapshot_lock_stats();
    assert_eq!(after_reset.rw_read_fast - before_reset.rw_read_fast, 0);
    assert_eq!(after_reset.spin_fast - before_reset.spin_fast, 0);
}

#[test]
fn global_ksyn_64_shard_concurrent_ops_zero_spin_lock() {
    reset_global_psynch_for_tests();
    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for idx in 0..8u64 {
        let b_c = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b_c.wait();
            let tid = 100 + idx;
            let mtx_key = 0x10_0000 + (idx << 6);
            let rw_key = 0x20_0000 + (idx << 6);
            for iter in 0..50u32 {
                let mgen = (iter + 1) << 8;
                let _ = global_psynch_mutex_wait(mtx_key, mgen, 0, tid, tid + 1000, false);
                let _ = global_ksyn_waiter_count_for_key(mtx_key);
                let _ = global_psynch_mutex_drop(mtx_key, mgen, 0, tid + 1000, false, |_| true, |_| 31);

                let _ = global_psynch_rw_rdlock(rw_key, mgen, tid, false, |_| true);
                let _ = global_ksyn_waiter_count_for_key(rw_key);
                let _ = global_psynch_rw_unlock(rw_key, mgen, tid, false, |_| true, |_| 31);

                let _ = global_psynch_rw_wrlock(rw_key, mgen, tid, false, |_| true);
                let _ = global_psynch_rw_unlock(rw_key, mgen, tid, false, |_| true, |_| 31);
            }
        }));
    }
    for h in handles {
        h.join().expect("psynch worker thread panicked");
    }
    let after = snapshot_lock_stats();
    assert_eq!(
        after.spin_fast - before.spin_fast,
        0,
        "64-shard GLOBAL_KSYN_SHARDS must acquire 0 IrqSpinLock"
    );
    assert!(after.rw_read_fast > before.rw_read_fast);
    assert!(after.rw_write_fast > before.rw_write_fast);
}

#[test]
fn global_ksyn_waiter_count_and_stats_snapshot_take_shared_rw_read() {
    reset_global_psynch_for_tests();
    let key = 0xDEAD_BEE0u64;
    assert_eq!(
        global_psynch_mutex_wait(key, 0x100, 0, 11, 10, false),
        MutexWaitDecision::Block {
            fallback_bits: 0x100 | 0x01,
            turnstile_owner: Some(10),
        }
    );
    assert!(!global_psynch_cv_wait(key, 12, false));
    assert!(matches!(
        global_psynch_rw_wrlock(key, 0x100, 20, false, |_| true),
        RwLockDecision::GrantedImmediate(_)
    ));
    assert!(matches!(
        global_psynch_rw_rdlock(key, 0x200, 21, false, |_| true),
        RwLockDecision::Block { .. }
    ));

    let before = snapshot_lock_stats();
    assert_eq!(global_ksyn_waiter_count_for_key(key), 3);
    let stats = global_psynch_stats_snapshot();
    assert!(stats.mtx_waits >= 1);
    assert!(stats.cv_waits >= 1);
    assert!(stats.rw_wr_fast >= 1);
    assert!(stats.rw_rd_blocked >= 1);
    let after = snapshot_lock_stats();
    assert_eq!(after.spin_fast - before.spin_fast, 0);
    assert_eq!(after.rw_write_fast - before.rw_write_fast, 0);
    assert!(after.rw_read_fast > before.rw_read_fast);
}

#[test]
fn kqueue_note_lowat_and_evfilt_vm_read_helpers_reflect_mutations() {
    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);
    let add = [
        KeventQosWire {
            ident: 5,
            filter: EVFILT_READ,
            flags: EV_ADD | EV_ENABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_LOWAT,
            xflags: 0,
            data: 32,
            ext: [0; 4],
        },
        KeventQosWire {
            ident: 2,
            filter: EVFILT_VM,
            flags: EV_ADD | EV_ENABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_VM_PRESSURE,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
    ];
    let _ = kq.process_qos_with_lowat_and_vm(&ipc, None, None, None, None, &add, 4, false, None);
    assert_eq!(kq.lowat_threshold(EVFILT_READ, 5, 0), Some(32));
    assert!(!kq.satisfies_lowat(EVFILT_READ, 5, 0, 16));
    assert!(kq.satisfies_lowat(EVFILT_READ, 5, 0, 32));
    assert_eq!(kq.vm_knote_watch_fflags(2, 0), Some(NOTE_VM_PRESSURE));

    let del = [
        KeventQosWire {
            ident: 5,
            filter: EVFILT_READ,
            flags: EV_DELETE,
            qos: 0,
            udata: 0,
            fflags: 0,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
        KeventQosWire {
            ident: 2,
            filter: EVFILT_VM,
            flags: EV_DELETE,
            qos: 0,
            udata: 0,
            fflags: 0,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
    ];
    let _ = kq.process_qos_with_lowat_and_vm(&ipc, None, None, None, None, &del, 4, false, None);
    assert_eq!(kq.lowat_threshold(EVFILT_READ, 5, 0), None);
    assert_eq!(kq.vm_knote_watch_fflags(2, 0), None);
}
