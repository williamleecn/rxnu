use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::kqueue::{
    KeventQosWire, KqueueInstance, EVFILT_TIMER, EV_ADD, EV_DELETE, EV_DISPATCH, EV_ENABLE,
    EV_ERROR, EV_ONESHOT, EV_UDATA_SPECIFIC, NOTE_ABSOLUTE, NOTE_MACHTIME,
};
use rxnu_mach::IpcSpace;

fn make_timer_add(ident: u64, udata: u64) -> KeventQosWire {
    KeventQosWire {
        ident,
        filter: EVFILT_TIMER,
        flags: EV_ADD | EV_ENABLE | EV_DISPATCH | EV_UDATA_SPECIFIC,
        qos: 0x21,
        udata,
        fflags: NOTE_ABSOLUTE | NOTE_MACHTIME,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    }
}

fn make_timer_del(ident: u64, udata: u64, extra_flags: u16) -> KeventQosWire {
    KeventQosWire {
        ident,
        filter: EVFILT_TIMER,
        flags: EV_DELETE | EV_UDATA_SPECIFIC | extra_flags,
        qos: 0,
        udata,
        fflags: 0,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    }
}

#[test]
fn test_in_flight_oneshot_count_lifecycle_and_einprogress() {
    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);

    // 1. Initial zero-count invariant.
    assert_eq!(kq.in_flight_oneshot_count(), 0);
    assert!(!kq.has_in_flight_oneshots());

    // Calling clear/discard on empty fast-path stays at 0.
    kq.clear_in_flight_oneshots_for_tid(0x1001);
    kq.discard_in_flight_oneshot(0x1001, EVFILT_TIMER, 1, 0xaaaa);
    assert_eq!(kq.in_flight_oneshot_count(), 0);
    assert!(!kq.has_in_flight_oneshots());

    // 2. Deliver EV_ONESHOT | EV_DISPATCH | EV_UDATA_SPECIFIC with in_flight_owner_tid.
    let tid = 0x9001u64;
    let ud1 = 0x6000_0001_0001u64;
    let ud2 = 0x6000_0001_0002u64;
    let add1 = make_timer_add(101, ud1);
    let add2 = make_timer_add(102, ud2);
    assert!(kq
        .process_qos_full(&ipc, None, None, &[add1, add2], 4, true)
        .is_empty());
    assert_eq!(kq.in_flight_oneshot_count(), 0);

    let ready = kq.process_qos_with_vnode_for_tid(&ipc, None, None, None, None, &[], 4, false, Some(tid));
    assert_eq!(ready.len(), 2);
    for ev in &ready {
        assert_ne!(ev.flags & EV_ONESHOT, 0);
        assert_ne!(ev.flags & EV_DISPATCH, 0);
        assert_ne!(ev.flags & EV_UDATA_SPECIFIC, 0);
    }
    assert_eq!(kq.in_flight_oneshot_count(), 2);
    assert!(kq.has_in_flight_oneshots());

    // 3. Concurrent EV_DELETE returns EINPROGRESS while in-flight.
    let del1 = make_timer_del(101, ud1, 0);
    let err_evs = kq.process_qos_full(&ipc, None, None, &[del1], 4, true);
    assert_eq!(err_evs.len(), 1);
    assert_ne!(err_evs[0].flags & EV_ERROR, 0);
    assert_eq!(err_evs[0].data, Errno::Einprogress.code() as i64);
    assert_eq!(kq.in_flight_oneshot_count(), 2);

    // 4. Clearing a different tid does not drop entries.
    kq.clear_in_flight_oneshots_for_tid(0xdead_beef);
    assert_eq!(kq.in_flight_oneshot_count(), 2);

    // 5. EV_ADD re-arm clears the matching in-flight entry only.
    assert!(kq
        .process_qos_full(&ipc, None, None, &[make_timer_add(101, ud1)], 4, true)
        .is_empty());
    assert_eq!(kq.in_flight_oneshot_count(), 1);
    assert!(kq.has_in_flight_oneshots());

    // 6. clear_in_flight_oneshots_for_tid drops the remaining entry back to 0.
    kq.clear_in_flight_oneshots_for_tid(tid);
    assert_eq!(kq.in_flight_oneshot_count(), 0);
    assert!(!kq.has_in_flight_oneshots());

    // Deleting ident 102 now succeeds without EINPROGRESS.
    let del2 = make_timer_del(102, ud2, 0);
    assert!(kq
        .process_qos_full(&ipc, None, None, &[del2], 4, true)
        .is_empty());
}

#[test]
fn test_in_flight_oneshot_ev_delete_enable_and_discard_sync() {
    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);
    let tid = 0x7777u64;
    let ud = 0x5555_1234u64;

    assert!(kq
        .process_qos_full(&ipc, None, None, &[make_timer_add(200, ud)], 4, true)
        .is_empty());
    let ready = kq.process_qos_with_vnode_for_tid(&ipc, None, None, None, None, &[], 4, false, Some(tid));
    assert_eq!(ready.len(), 1);
    assert_eq!(kq.in_flight_oneshot_count(), 1);

    // EV_DELETE | EV_ENABLE | EV_UDATA_SPECIFIC clears the matching in-flight entry.
    let del_enable = make_timer_del(200, ud, EV_ENABLE);
    assert!(kq
        .process_qos_full(&ipc, None, None, &[del_enable], 4, true)
        .is_empty());
    assert_eq!(kq.in_flight_oneshot_count(), 0);
    assert!(!kq.has_in_flight_oneshots());

    // Explicit record + discard_in_flight_oneshot / discard_in_flight_oneshots_for_tid.
    kq.record_in_flight_oneshots_for_tid(tid, &ready);
    assert_eq!(kq.in_flight_oneshot_count(), 1);
    kq.discard_in_flight_oneshot(tid, ready[0].filter, ready[0].ident, ready[0].udata);
    assert_eq!(kq.in_flight_oneshot_count(), 0);

    kq.record_in_flight_oneshots_for_tid(tid, &ready);
    assert_eq!(kq.in_flight_oneshot_count(), 1);
    kq.discard_in_flight_oneshots_for_tid(tid, &ready);
    assert_eq!(kq.in_flight_oneshot_count(), 0);
    assert!(!kq.has_in_flight_oneshots());
}

#[test]
fn test_in_flight_oneshot_8_thread_barrier_stress() {
    let kq = KqueueInstance::new();
    let ipc = Arc::new(IpcSpace::new(1));
    let n_threads = 8usize;
    let iters = 200usize;
    let barrier = Arc::new(Barrier::new(n_threads));

    let mut handles = Vec::with_capacity(n_threads);
    for t in 0..n_threads {
        let kq = Arc::clone(&kq);
        let ipc = Arc::clone(&ipc);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let tid = 0x10_000 + t as u64;
            barrier.wait();
            for i in 0..iters {
                let ident = ((t as u64) << 16) | (i as u64);
                let udata = 0x4000_0000 | ident;
                let add = make_timer_add(ident, udata);
                let _ = kq.process_qos_changes_and_poll(&ipc, &[add], 0);
                let ready = kq.process_qos_with_vnode_for_tid(
                    &ipc,
                    None,
                    None,
                    None,
                    None,
                    &[],
                    16,
                    false,
                    Some(tid),
                );
                if !ready.is_empty() {
                    let _ = kq.has_in_flight_oneshots();
                }
                if i % 3 == 0 {
                    let _ = kq.process_qos_changes_and_poll(&ipc, &[make_timer_del(ident, udata, 0)], 4);
                }
                kq.clear_in_flight_oneshots_for_tid(tid);
            }
        }));
    }

    for h in handles {
        h.join().expect("stress worker panicked");
    }

    assert_eq!(kq.in_flight_oneshot_count(), 0);
    assert!(!kq.has_in_flight_oneshots());
}
