#![forbid(unsafe_code)]

//! Wave 32 Track 9 (Phase 207) — `SyncedProcSignals` & `SyncedExitedDirty` integration tests.
//!
//! Verifies:
//! - Lock-free counts for both `proc_signals` and `exited_dirty` across spawn, exit, and reap.
//! - Zero `rw_write_*` acquisitions in steady-state `snapshot_all_live_procs`,
//!   `snapshot_single_live_proc`, `format_proc_table`, and empty `peek_exited_or_missing_proc_wstatus`.
//! - `exited_dirty` `get_cloned` / `remove_if_nonempty` correctness on zombie snapshot & reap.
//! - 8-thread concurrent read-only `snapshot_all_live_procs` / `format_proc_table` queries.

use std::sync::{Arc, Barrier, Mutex};

static LOCK_STAT_GUARD: Mutex<()> = Mutex::new(());
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::macos_cli_top_ps::{snapshot_all_live_procs, snapshot_single_live_proc};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::sync::snapshot_lock_stats;

#[test]
fn w32_t9_proc_signals_count_tracks_spawn_and_exit_lockfree() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap();
    let vfs = RamFs::new(false);
    assert_eq!(vfs.proc_signals_count_lockfree(), 0);
    assert!(!vfs.has_proc_signals_lockfree());

    let p1 = BsdProcess::spawn_new(11, 501, Arc::clone(&vfs), false);
    assert_eq!(vfs.proc_signals_count_lockfree(), 1);
    assert!(vfs.has_proc_signals_lockfree());

    let p2 = BsdProcess::spawn_new(12, 501, Arc::clone(&vfs), false);
    assert_eq!(vfs.proc_signals_count_lockfree(), 2);

    vfs.record_child_exit_for_proc(11, 1, 11, 501, 0);
    drop(p1);
    assert_eq!(vfs.proc_signals_count_lockfree(), 1);
    assert_eq!(vfs.exited_dirty_count_lockfree(), 1);

    vfs.record_child_exit_for_proc(12, 1, 12, 501, 0);
    drop(p2);
    assert_eq!(vfs.proc_signals_count_lockfree(), 0);
    assert!(!vfs.has_proc_signals_lockfree());
    assert_eq!(vfs.exited_dirty_count_lockfree(), 2);
}

#[test]
fn w32_t9_empty_peek_wstatus_takes_zero_rw_locks() {
    let vfs = RamFs::new(false);
    assert_eq!(vfs.exited_children_count_lockfree(), 0);
    assert_eq!(vfs.proc_signals_count_lockfree(), 0);

    let _stat_g = LOCK_STAT_GUARD.lock().unwrap();
    let before = snapshot_lock_stats();
    for pid in 100..132 {
        assert_eq!(vfs.peek_exited_or_missing_proc_wstatus(pid), Some(0));
    }
    let after = snapshot_lock_stats();
    assert_eq!(after.rw_write_fast.saturating_sub(before.rw_write_fast), 0);
    assert_eq!(after.rw_write_contended.saturating_sub(before.rw_write_contended), 0);
    assert_eq!(after.rw_read_fast.saturating_sub(before.rw_read_fast), 0);
    assert_eq!(after.rw_read_contended.saturating_sub(before.rw_read_contended), 0);
}

#[test]
fn w32_t9_steady_state_top_ps_and_format_proc_table_zero_write_locks() {
    let vfs = RamFs::new(false);
    let _p1 = BsdProcess::spawn_new(21, 501, Arc::clone(&vfs), false);
    let _p2 = BsdProcess::spawn_new(22, 502, Arc::clone(&vfs), false);
    assert_eq!(vfs.proc_signals_count_lockfree(), 2);

    let _stat_g = LOCK_STAT_GUARD.lock().unwrap();
    let before = snapshot_lock_stats();
    let rows = snapshot_all_live_procs(&vfs);
    assert_eq!(rows.len(), 2);
    let single = snapshot_single_live_proc(&vfs, 21).expect("live row 21");
    assert_eq!(single.pid, 21);
    let tbl = vfs.format_proc_table();
    let tbl_str = String::from_utf8(tbl).expect("utf8 proc table");
    assert!(tbl_str.contains("21	"));
    assert!(tbl_str.contains("22	"));
    let after = snapshot_lock_stats();

    assert_eq!(
        after.rw_write_fast.saturating_sub(before.rw_write_fast),
        0,
        "steady-state top/ps and format_proc_table must take 0 write locks"
    );
    assert_eq!(
        after.rw_write_contended.saturating_sub(before.rw_write_contended),
        0,
        "steady-state top/ps and format_proc_table must not contend on write locks"
    );
}

#[test]
fn w32_t9_dead_entry_pruning_fallback_clears_dropped_proc() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap();
    let vfs = RamFs::new(false);
    let p_keep = BsdProcess::spawn_new(31, 501, Arc::clone(&vfs), false);
    let p_drop = BsdProcess::spawn_new(32, 501, Arc::clone(&vfs), false);
    assert_eq!(vfs.proc_signals_count_lockfree(), 2);

    drop(p_drop);
    // Still registered until pruned by snapshot_all_live_procs.
    let rows = snapshot_all_live_procs(&vfs);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].pid, 31);
    assert_eq!(vfs.proc_signals_count_lockfree(), 1);
    drop(p_keep);
}

#[test]
fn w32_t9_exited_dirty_tracks_zombie_snapshot_and_reap() {
    let vfs = RamFs::new(false);
    let p = BsdProcess::spawn_new(41, 501, Arc::clone(&vfs), false);
    assert_eq!(vfs.exited_dirty_count_lockfree(), 0);
    assert!(!vfs.has_exited_dirty_lockfree());

    vfs.record_child_exit_for_proc(41, 1, 41, 501, 0x0700);
    drop(p);
    assert_eq!(vfs.exited_dirty_count_lockfree(), 1);
    assert!(vfs.has_exited_dirty_lockfree());

    let _stat_g = LOCK_STAT_GUARD.lock().unwrap();
    let before = snapshot_lock_stats();
    let row = snapshot_single_live_proc(&vfs, 41).expect("zombie row 41");
    let after = snapshot_lock_stats();
    assert_eq!(row.pid, 41);
    assert_eq!(row.uid, 501);
    assert_eq!(after.rw_write_fast.saturating_sub(before.rw_write_fast), 0);
    assert_eq!(after.rw_write_contended.saturating_sub(before.rw_write_contended), 0);

    let reaped = vfs.reap_child_for_parent(1, 1, 41, false).expect("reap 41");
    assert_eq!(reaped.pid, 41);
    assert_eq!(vfs.exited_dirty_count_lockfree(), 0);
    assert!(!vfs.has_exited_dirty_lockfree());
    assert_eq!(snapshot_single_live_proc(&vfs, 41).unwrap_err(), Errno::Esrch);
}

#[test]
fn w32_t9_concurrent_8_thread_live_snapshots_and_format() {
    let _stat_g = LOCK_STAT_GUARD.lock().unwrap();
    let vfs = RamFs::new(false);
    let mut procs = Vec::new();
    for pid in 500..508 {
        procs.push(BsdProcess::spawn_new(pid, 501, Arc::clone(&vfs), false));
    }
    assert_eq!(vfs.proc_signals_count_lockfree(), 8);

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for t in 0..8u32 {
        let vfs_c = Arc::clone(&vfs);
        let b_c = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b_c.wait();
            for iter in 0..48u32 {
                let target = 500 + ((t + iter) % 8);
                let row = snapshot_single_live_proc(&vfs_c, target).expect("live row");
                assert_eq!(row.pid, target);
                if iter % 4 == 0 {
                    let all = snapshot_all_live_procs(&vfs_c);
                    assert_eq!(all.len(), 8);
                }
                if iter % 8 == 0 {
                    let tbl = vfs_c.format_proc_table();
                    assert!(!tbl.is_empty());
                }
                assert_eq!(vfs_c.proc_signals_count_lockfree(), 8);
            }
        }));
    }
    for h in handles {
        h.join().expect("reader thread");
    }
    drop(procs);
}

#[test]
fn w32_kq_wl_discover_owner_never_clobbers_wl_state_va() {
    use rxnu_bsd::kqueue::{
        EV_ADD, EV_ENABLE, EV_EXTIDX_WL_ADDR, EVFILT_WORKLOOP, KeventQosWire, KqueueInstance,
        NOTE_WL_DISCOVER_OWNER, NOTE_WL_THREAD_REQUEST,
    };
    use rxnu_bsd::psynch_consts::{
        DISPATCH_QUEUE_DRAIN_OWNER_MASK, DISPATCH_QUEUE_ENQUEUED, DISPATCH_QUEUE_ROLE_BASE_WLH,
    };
    use rxnu_mach::IpcSpace;

    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);
    let wl_va = 0x7ff0_1234_0000u64;
    let transient_once_lock_va = 0x7ff0_9999_8888u64;
    let wl_id = 0x6000_00aa_bb00u64;
    let mut ext = [0u64; 4];
    ext[EV_EXTIDX_WL_ADDR] = wl_va;
    let add_wl = KeventQosWire {
        ident: wl_id,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_ENABLE,
        qos: 0x21,
        udata: wl_id,
        fflags: NOTE_WL_THREAD_REQUEST,
        xflags: 0,
        data: 0,
        ext,
    };
    let _ = kq.process_qos_full(&ipc, None, None, &[add_wl], 0, true);
    assert_eq!(kq.effective_workloop_state_va(), wl_va);

    // A subsequent `NOTE_WL_DISCOVER_OWNER` carrying `&dispatch_once_t` / `&os_unfair_lock`
    // MUST NEVER clobber `wl_state_va`!
    let mut disc_ext = [0u64; 4];
    disc_ext[EV_EXTIDX_WL_ADDR] = transient_once_lock_va;
    let disc = KeventQosWire {
        ident: 0x200b,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_ENABLE,
        qos: 0,
        udata: wl_id,
        fflags: NOTE_WL_DISCOVER_OWNER,
        xflags: 0,
        data: 0,
        ext: disc_ext,
    };
    let _ = kq.process_qos_full(&ipc, None, None, &[disc], 0, true);
    assert_eq!(kq.effective_workloop_state_va(), wl_va);

    // Sync owner on `wl_va` MUST still be detected even when `*transient_once_lock_va == 0`!
    let owned_dq = DISPATCH_QUEUE_ROLE_BASE_WLH
        | DISPATCH_QUEUE_ENQUEUED
        | (0x0000_1304 & DISPATCH_QUEUE_DRAIN_OWNER_MASK);
    let read_cb = |addr: u64| -> Option<u64> {
        if addr == wl_va {
            Some(owned_dq)
        } else if addr == transient_once_lock_va {
            Some(0)
        } else {
            None
        }
    };
    assert!(kq.has_active_workloop_sync_owner(wl_id, Some(&read_cb)));
    let polled_while_owned =
        kq.process_workloop_qos_for_workq_with_sock(&ipc, None, None, Some(&read_cb), 4);
    assert!(polled_while_owned.is_empty());
}

#[test]
fn w32_kq_0x192_delete_ack_never_reenters_in_flight_oneshots() {
    use rxnu_bsd::kqueue::{
        EV_ADD, EV_DELETE, EV_DISPATCH, EV_ENABLE, EV_ERROR, EV_ONESHOT, EV_UDATA_SPECIFIC,
        EVFILT_TIMER, KeventQosWire, KqueueInstance, NOTE_ABSOLUTE, NOTE_MACHTIME,
    };
    use rxnu_mach::IpcSpace;

    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);
    let ud = 0x6000_02ef_5ce0u64;
    let add = KeventQosWire {
        ident: 0x303,
        filter: EVFILT_TIMER,
        flags: EV_ADD | EV_ENABLE | EV_DISPATCH | EV_UDATA_SPECIFIC,
        qos: 0x21,
        udata: ud,
        fflags: NOTE_ABSOLUTE | NOTE_MACHTIME,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    assert!(kq.process_qos_full(&ipc, None, None, &[add], 4, true).is_empty());

    // 1. Poll 0x190 event -> recorded in `in_flight_oneshots`.
    let mut ready =
        kq.process_qos_with_vnode_for_tid(&ipc, None, None, None, None, &[], 4, false, Some(0));
    assert_eq!(ready.len(), 1);
    assert_eq!(kq.in_flight_oneshot_count(), 1);
    kq.claim_or_prune_in_flight_oneshots_for_tid(0x41, &mut ready);
    assert_eq!(ready.len(), 1);

    // 2. Concurrent `EV_DELETE` (without `EV_ENABLE`) gets `EINPROGRESS` (36).
    let del = KeventQosWire {
        ident: 0x303,
        filter: EVFILT_TIMER,
        flags: EV_DELETE | EV_UDATA_SPECIFIC,
        qos: 0,
        udata: ud,
        fflags: 0,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let err = kq.process_qos_full(&ipc, None, None, &[del], 4, true);
    assert_eq!(err.len(), 1);
    assert_ne!(err[0].flags & EV_ERROR, 0);
    assert_eq!(err[0].data, Errno::Einprogress.code() as i64);

    // 3. `EV_ENABLE` arms the `0x192` (`EV_ONESHOT | EV_DELETE`) ack and pops `in_flight_oneshots`.
    let en = KeventQosWire {
        ident: 0x303,
        filter: EVFILT_TIMER,
        flags: EV_ENABLE | EV_UDATA_SPECIFIC,
        qos: 0x21,
        udata: ud,
        fflags: 0,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    assert!(kq.process_qos_full(&ipc, None, None, &[en], 4, true).is_empty());
    assert_eq!(kq.in_flight_oneshot_count(), 0);

    // 4. Polling the `0x192` delete-ack MUST deliver it AND MUST NOT re-insert into `in_flight_oneshots`!
    let mut ack =
        kq.process_qos_with_vnode_for_tid(&ipc, None, None, None, None, &[], 4, false, Some(0));
    assert_eq!(ack.len(), 1);
    assert_ne!(ack[0].flags & EV_ONESHOT, 0);
    assert_ne!(ack[0].flags & EV_DELETE, 0);
    assert_eq!(kq.in_flight_oneshot_count(), 0);
    kq.claim_or_prune_in_flight_oneshots_for_tid(0x42, &mut ack);
    assert_eq!(ack.len(), 1);
    assert_eq!(kq.in_flight_oneshot_count(), 0);
}

#[test]
fn w32_kq_undelivered_oneshot_rollback_restores_knote_or_preserves_einprogress_ack() {
    use rxnu_bsd::kqueue::{
        EV_ADD, EV_DELETE, EV_DISPATCH, EV_ENABLE, EV_ERROR, EV_ONESHOT, EV_UDATA_SPECIFIC,
        EVFILT_MACHPORT, KeventQosWire, KqueueInstance, MACH_RCV_MSG_FFLAG,
    };
    use rxnu_mach::{IpcSpace, MachMessage, PortName};

    let kq = KqueueInstance::new();
    let mut ipc = IpcSpace::new(1);
    let port = ipc.allocate_receive_port();
    let ud = 0x6000_00aa_5511u64;
    let add = KeventQosWire {
        ident: port.raw() as u64,
        filter: EVFILT_MACHPORT,
        flags: EV_ADD | EV_ENABLE | EV_DISPATCH | EV_UDATA_SPECIFIC | EV_ONESHOT,
        qos: 0x21,
        udata: ud,
        fflags: MACH_RCV_MSG_FFLAG,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let _ = kq.process_qos_full(&ipc, None, None, &[add], 0, true);
    ipc.post_message(
        port,
        MachMessage {
            msgh_bits: 0x13,
            msgh_id: 0x100,
            remote_port: port,
            local_port: PortName::NULL,
            payload: vec![1, 2, 3, 4],
        },
    )
    .unwrap();

    // Case A: Poll removes `EV_ONESHOT` knote, then undelivered rollback restores it so the queued msg fires again!
    let polled = kq.process_workloop_qos_for_workq(&ipc, None, None, 4);
    assert_eq!(polled.len(), 1);
    assert_eq!(kq.knote_count(), 0);
    assert_eq!(kq.in_flight_oneshot_count(), 1);
    kq.rollback_unarmed_workq_events(0, &polled);
    assert_eq!(kq.knote_count(), 1);
    assert_eq!(kq.in_flight_oneshot_count(), 0);

    // Case B: Poll again, concurrent thread hits `EINPROGRESS` on `EV_DELETE`, then rollback converts to `0x192` ack!
    let polled2 = kq.process_workloop_qos_for_workq(&ipc, None, None, 4);
    assert_eq!(polled2.len(), 1);
    let del = KeventQosWire {
        ident: port.raw() as u64,
        filter: EVFILT_MACHPORT,
        flags: EV_DELETE | EV_UDATA_SPECIFIC,
        qos: 0,
        udata: ud,
        fflags: 0,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let err = kq.process_qos_full(&ipc, None, None, &[del], 4, true);
    assert_eq!(err.len(), 1);
    assert_ne!(err[0].flags & EV_ERROR, 0);
    assert_eq!(err[0].data, Errno::Einprogress.code() as i64);

    kq.restore_or_retire_undelivered_oneshot(0, &polled2[0], true);
    assert_eq!(kq.in_flight_oneshot_count(), 0);
    let ack = kq.process_workloop_qos_for_workq(&ipc, None, None, 4);
    assert_eq!(ack.len(), 1);
    assert_ne!(ack[0].flags & (EV_ONESHOT | EV_DELETE), 0);
    assert_ne!(ack[0].flags & EV_DELETE, 0);
}
