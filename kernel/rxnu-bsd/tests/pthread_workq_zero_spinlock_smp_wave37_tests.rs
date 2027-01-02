#![forbid(unsafe_code)]

//! Wave 37 Track 9 (Phase 257): Darwin 25 `bsd/pthread/{bsdthread_private,priority_private,
//! workqueue_syscalls}.h` parity tests + 8-thread combined `SyncedWorkqFast` /
//! `ProcRwField<SignalTable>` / `WorkloopKqueueTable` zero-`IrqSpinLock` SMP stress suite.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use std::sync::{Barrier, Mutex};
use std::thread;

use rxnu_bsd::proc::pthread_workq_priority_darwin25::*;
use rxnu_bsd::proc::{BsdProcess, FastPlainReq, WorkloopKqueueTable};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::sync::snapshot_lock_stats;

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

fn stat_delta(before: u64, after: u64) -> u64 {
    after.saturating_sub(before)
}

#[test]
fn w37_t9_bsdthread_ctl_and_start_flags_parity() {
    assert_eq!(BSDTHREAD_CTL_SET_QOS, 0x10);
    assert_eq!(BSDTHREAD_CTL_GET_QOS, 0x20);
    assert_eq!(BSDTHREAD_CTL_QOS_OVERRIDE_START, 0x40);
    assert_eq!(BSDTHREAD_CTL_QOS_OVERRIDE_END, 0x80);
    assert_eq!(BSDTHREAD_CTL_SET_SELF, 0x100);
    assert_eq!(BSDTHREAD_CTL_QOS_OVERRIDE_RESET, 0x200);
    assert_eq!(BSDTHREAD_CTL_QOS_OVERRIDE_DISPATCH, 0x400);
    assert_eq!(BSDTHREAD_CTL_QOS_DISPATCH_ASYNCHRONOUS_OVERRIDE_ADD, 0x401);
    assert_eq!(BSDTHREAD_CTL_QOS_DISPATCH_ASYNCHRONOUS_OVERRIDE_RESET, 0x402);
    assert_eq!(BSDTHREAD_CTL_QOS_MAX_PARALLELISM, 0x800);
    assert_eq!(BSDTHREAD_CTL_WORKQ_ALLOW_KILL, 0x1000);
    assert_eq!(BSDTHREAD_CTL_DISPATCH_APPLY_ATTR, 0x2000);
    assert_eq!(BSDTHREAD_CTL_WORKQ_ALLOW_SIGMASK, 0x4000);

    assert_eq!(_PTHREAD_QOS_PARALLELISM_COUNT_LOGICAL, 0x1);
    assert_eq!(_PTHREAD_QOS_PARALLELISM_REALTIME, 0x2);
    assert_eq!(_PTHREAD_QOS_PARALLELISM_CLUSTER_SHARED_RSRC, 0x4);
    assert_eq!(_PTHREAD_DISPATCH_APPLY_ATTR_CLUSTER_SHARED_RSRC_SET, 0x1);
    assert_eq!(_PTHREAD_DISPATCH_APPLY_ATTR_CLUSTER_SHARED_RSRC_CLEAR, 0x2);

    assert_eq!(PTHREAD_START_CUSTOM, 0x0100_0000);
    assert_eq!(PTHREAD_START_SETSCHED, 0x0200_0000);
    assert_eq!(PTHREAD_START_DETACHED, 0x0400_0000);
    assert_eq!(PTHREAD_START_POLICY_BITSHIFT, 16);
    assert_eq!(PTHREAD_START_IMPORTANCE_MASK, 0x0000_ffff);
}

#[test]
fn w37_t9_workqueue_syscalls_constants_parity() {
    assert_eq!(WQOPS_THREAD_RETURN, 0x004);
    assert_eq!(WQOPS_QUEUE_NEWSPISUPP, 0x010);
    assert_eq!(WQOPS_QUEUE_REQTHREADS, 0x020);
    assert_eq!(WQOPS_QUEUE_REQTHREADS2, 0x030);
    assert_eq!(WQOPS_THREAD_KEVENT_RETURN, 0x040);
    assert_eq!(WQOPS_SET_EVENT_MANAGER_PRIORITY, 0x080);
    assert_eq!(WQOPS_THREAD_WORKLOOP_RETURN, 0x100);
    assert_eq!(WQOPS_SHOULD_NARROW, 0x200);
    assert_eq!(WQOPS_SETUP_DISPATCH, 0x400);

    assert_eq!(WQ_FLAG_THREAD_PRIO_SCHED, 0x0000_8000);
    assert_eq!(WQ_FLAG_THREAD_PRIO_QOS, 0x0000_4000);
    assert_eq!(WQ_FLAG_THREAD_PRIO_MASK, 0x0000_0fff);
    assert_eq!(WQ_FLAG_THREAD_OVERCOMMIT, 0x0001_0000);
    assert_eq!(WQ_FLAG_THREAD_REUSE, 0x0002_0000);
    assert_eq!(WQ_FLAG_THREAD_NEWSPI, 0x0004_0000);
    assert_eq!(WQ_FLAG_THREAD_KEVENT, 0x0008_0000);
    assert_eq!(WQ_FLAG_THREAD_EVENT_MANAGER, 0x0010_0000);
    assert_eq!(WQ_FLAG_THREAD_TSD_BASE_SET, 0x0020_0000);
    assert_eq!(WQ_FLAG_THREAD_WORKLOOP, 0x0040_0000);
    assert_eq!(WQ_FLAG_THREAD_OUTSIDEQOS, 0x0080_0000);
    assert_eq!(WQ_FLAG_THREAD_COOPERATIVE, 0x0100_0000);

    assert_eq!(WQ_KEVENT_LIST_LEN, 16);
    assert_eq!(WQ_KEVENT_DATA_SIZE, 32768);
    assert_eq!(KQ_WORKLOOP_CREATE, 0x01);
    assert_eq!(KQ_WORKLOOP_DESTROY, 0x02);
    assert_eq!(KQ_WORKLOOP_CREATE_WITH_BOUND_THREAD, 0x10);
}

#[test]
fn w37_t9_pthread_priority_roundtrip_all_qos_and_relpri() {
    for qos in THREAD_QOS_MAINTENANCE..THREAD_QOS_LAST {
        for relpri in _PTHREAD_PRIORITY_RELPRI_MIN..=_PTHREAD_PRIORITY_RELPRI_MAX {
            let pp = pthread_priority_make_from_thread_qos(
                qos,
                relpri,
                _PTHREAD_PRIORITY_OVERCOMMIT_FLAG,
            );
            assert!(pthread_priority_has_qos(pp));
            assert!(!pthread_priority_has_sched_pri(pp));
            assert!(pthread_priority_is_overcommit(pp));
            assert!(!pthread_priority_is_cooperative(pp));
            assert!(!pthread_priority_is_nonovercommit(pp));
            assert_eq!(pthread_priority_thread_qos(pp), qos);
            assert_eq!(pthread_priority_relpri(pp), relpri);
        }
    }

    let unspec = pthread_unspecified_priority();
    assert!(!pthread_priority_has_qos(unspec));
    assert_eq!(pthread_priority_thread_qos(unspec), THREAD_QOS_UNSPECIFIED);
    assert!(pthread_priority_is_nonovercommit(unspec));

    let def = pthread_default_priority(_PTHREAD_PRIORITY_COOPERATIVE_FLAG);
    assert_eq!(pthread_priority_thread_qos(def), THREAD_QOS_LEGACY);
    assert_eq!(pthread_priority_relpri(def), 0);
    assert!(pthread_priority_is_cooperative(def));
}

#[test]
fn w37_t9_pthread_priority_normalize_combine_override_and_fallback() {
    // Manager always wins and discards other flags/bits.
    let mgr = pthread_event_manager_priority() | _PTHREAD_PRIORITY_OVERCOMMIT_FLAG | 0x1234;
    assert_eq!(pthread_priority_normalize(mgr), _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG);
    assert_eq!(
        pthread_priority_normalize_for_ipc(mgr),
        _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG
    );
    assert_eq!(
        pthread_priority_combine(mgr, THREAD_QOS_USER_INTERACTIVE),
        _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG
    );

    // Normalize keeps only {overcommit, cooperative, fallback} and clamps relpri.
    let raw = pthread_priority_make_from_thread_qos(
        THREAD_QOS_UTILITY,
        -20,
        _PTHREAD_PRIORITY_OVERCOMMIT_FLAG
            | _PTHREAD_PRIORITY_FALLBACK_FLAG
            | _PTHREAD_PRIORITY_INHERIT_FLAG
            | _PTHREAD_PRIORITY_ENFORCE_FLAG,
    );
    let norm = pthread_priority_normalize(raw);
    assert!(pthread_priority_is_overcommit(norm));
    assert_eq!(norm & _PTHREAD_PRIORITY_FALLBACK_FLAG, _PTHREAD_PRIORITY_FALLBACK_FLAG);
    assert_eq!(norm & _PTHREAD_PRIORITY_INHERIT_FLAG, 0);
    assert_eq!(norm & _PTHREAD_PRIORITY_ENFORCE_FLAG, 0);
    assert_eq!(pthread_priority_thread_qos(norm), THREAD_QOS_UTILITY);
    assert_eq!(pthread_priority_relpri(norm), _PTHREAD_PRIORITY_RELPRI_MIN);

    // IPC normalize strips overcommit/fallback too.
    let ipc = pthread_priority_normalize_for_ipc(raw);
    assert_eq!(ipc & _PTHREAD_PRIORITY_FLAGS_MASK, 0);
    assert_eq!(pthread_priority_thread_qos(ipc), THREAD_QOS_UTILITY);

    // Combine takes max QoS and preserves flags.
    let raised = pthread_priority_combine(norm, THREAD_QOS_USER_INITIATED);
    assert_eq!(pthread_priority_thread_qos(raised), THREAD_QOS_USER_INITIATED);
    assert_eq!(pthread_priority_relpri(raised), 0);
    assert!(pthread_priority_is_overcommit(raised));

    // Combine with lower QoS preserves base QoS & relpri.
    let kept = pthread_priority_combine(norm, THREAD_QOS_BACKGROUND);
    assert_eq!(pthread_priority_thread_qos(kept), THREAD_QOS_UTILITY);
    assert_eq!(pthread_priority_relpri(kept), _PTHREAD_PRIORITY_RELPRI_MIN);

    // Override QoS & sched_pri accessors.
    let ovr = pthread_priority_make_from_thread_qos_and_override(
        THREAD_QOS_BACKGROUND,
        -2,
        THREAD_QOS_USER_INTERACTIVE,
        0,
    );
    assert!(pthread_priority_has_override_qos(ovr));
    assert_eq!(pthread_priority_thread_qos(ovr), THREAD_QOS_BACKGROUND);
    assert_eq!(pthread_priority_thread_override_qos(ovr), THREAD_QOS_USER_INTERACTIVE);

    let sp = pthread_priority_make_from_sched_pri(37, _PTHREAD_PRIORITY_NEEDS_UNBIND_FLAG);
    assert!(pthread_priority_has_sched_pri(sp));
    assert_eq!(pthread_priority_sched_pri(sp), 37);
    assert_eq!(pthread_priority_thread_qos(sp), THREAD_QOS_UNSPECIFIED);

    // XNU kern_event.c fallback vs floor semantics.
    let fb = pthread_priority_make_from_thread_qos(
        THREAD_QOS_LEGACY,
        0,
        _PTHREAD_PRIORITY_FALLBACK_FLAG,
    );
    assert_eq!(knote_effective_qos(fb, THREAD_QOS_UNSPECIFIED), THREAD_QOS_LEGACY);
    assert_eq!(knote_effective_qos(fb, THREAD_QOS_BACKGROUND), THREAD_QOS_BACKGROUND);
    let fl = pthread_priority_make_from_thread_qos(THREAD_QOS_USER_INITIATED, 0, 0);
    assert_eq!(knote_effective_qos(fl, THREAD_QOS_BACKGROUND), THREAD_QOS_USER_INITIATED);
    assert_eq!(knote_effective_qos(fl, THREAD_QOS_USER_INTERACTIVE), THREAD_QOS_USER_INTERACTIVE);
}

#[test]
fn w37_t9_kqueue_workloop_params_wire_36b_codec() {
    assert_eq!(KqueueWorkloopParamsWire::WIRE_SIZE, 36);
    let p = KqueueWorkloopParamsWire {
        kqwlp_version: 2,
        kqwlp_flags: (KQ_WORKLOOP_CREATE_SCHED_PRI | KQ_WORKLOOP_CREATE_WITH_BOUND_THREAD) as i32,
        kqwlp_id: 0x0102_0304_0506_0708,
        kqwlp_sched_pri: 47,
        kqwlp_sched_pol: 1,
        kqwlp_cpu_percent: 80,
        kqwlp_cpu_refillms: 100,
        kqwl_wi_port: 0x103,
    };
    let wire = p.encode();
    assert_eq!(wire.len(), 36);
    assert_eq!(KqueueWorkloopParamsWire::decode(&wire).unwrap(), p);
    assert!(KqueueWorkloopParamsWire::decode(&wire[..35]).is_err());
}

#[test]
fn w37_t9_workq_dispatch_config_wire_24b_codec() {
    assert_eq!(WorkqDispatchConfigWire::WIRE_SIZE, 24);
    let cfg = WorkqDispatchConfigWire {
        wdc_version: WORKQ_DISPATCH_CONFIG_VERSION,
        wdc_flags: 0,
        wdc_queue_serialno_offs: 0x38,
        wdc_queue_label_offs: 0x48,
    };
    let wire = cfg.encode();
    assert_eq!(wire.len(), 24);
    assert_eq!(WorkqDispatchConfigWire::decode_validated(&wire).unwrap(), cfg);
    assert!(WorkqDispatchConfigWire::decode_validated(&wire[..23]).is_err());

    let bad_ver = WorkqDispatchConfigWire {
        wdc_version: 0,
        ..cfg
    };
    assert!(WorkqDispatchConfigWire::decode_validated(&bad_ver.encode()).is_err());

    let bad_flags = WorkqDispatchConfigWire {
        wdc_flags: 1,
        ..cfg
    };
    assert!(WorkqDispatchConfigWire::decode_validated(&bad_flags.encode()).is_err());
}

#[test]
fn w37_t9_lockfree_fast_paths_zero_spinlock() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let proc_obj = BsdProcess::spawn_new(37001, 501, RamFs::new(false), false);
    let wl_table = WorkloopKqueueTable::new();

    let before = snapshot_lock_stats();
    assert!(!proc_obj.workq_fast.has_slots_lockfree());
    assert!(!proc_obj.workq_fast.has_pending_plain_lockfree());
    assert!(!proc_obj.may_have_deliverable_signal_lockfree());
    assert!(wl_table.is_empty());
    let _wq = proc_obj.workq_fast.read();
    let _sig = proc_obj.signals.read();
    let _miss = wl_table.get_workloop(0xdead_beef);
    let after = snapshot_lock_stats();

    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.spin_contended, after.spin_contended), 0);
    assert_eq!(stat_delta(before.rw_write_fast, after.rw_write_fast), 0);
    assert_eq!(stat_delta(before.rw_write_contended, after.rw_write_contended), 0);
}

#[test]
fn w37_t9_8thread_barrier_smp_workq_signals_workloop_zero_spinlock() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let proc_obj = BsdProcess::spawn_new(37008, 501, RamFs::new(false), false);
    let wl_table = Arc::new(WorkloopKqueueTable::new());
    let barrier = Arc::new(Barrier::new(8));

    let before = snapshot_lock_stats();
    let mut handles = Vec::new();
    for t in 0u64..8 {
        let p = Arc::clone(&proc_obj);
        let wl = Arc::clone(&wl_table);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            for i in 0u64..64 {
                // Lock-free empty checks + shared .read() on SyncedWorkqFast
                let _ = p.workq_fast.has_slots_lockfree();
                let _ = p.workq_fast.has_pending_plain_lockfree();
                {
                    let r = p.workq_fast.read();
                    let _ = r.slots.len() + r.pending_plain.len();
                }

                // Periodic push/pop via SyncedWorkqFast::lock() (IrqRwLock write guard)
                if (i & 7) == 0 {
                    let prio = pthread_priority_make_from_thread_qos(
                        THREAD_QOS_USER_INITIATED,
                        0,
                        _PTHREAD_PRIORITY_OVERCOMMIT_FLAG,
                    ) as i32;
                    let mut w = p.workq_fast.lock();
                    w.pending_plain.push_back(FastPlainReq {
                        prio,
                        cooperative: (t & 1) == 1,
                    });
                    let _ = w.pending_plain.pop_front();
                }

                // Lock-free signal probe + shared .read() on ProcRwField<SignalTable>
                assert!(!p.may_have_deliverable_signal_lockfree());
                let _has_sig = p.signals.read().has_deliverable_for_thread(37008, t + 1);

                // 8-shard WorkloopKqueueTable concurrent read lookup
                let wl_id = 0x1000_0000 + t * 0x100 + i;
                assert!(wl.get_workloop(wl_id).is_none());
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }
    let after = snapshot_lock_stats();

    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.spin_contended, after.spin_contended), 0);
    assert!(!proc_obj.workq_fast.has_pending_plain_lockfree());
    assert!(stat_delta(before.rw_read_fast + before.rw_read_contended, after.rw_read_fast + after.rw_read_contended) >= 512);
}
