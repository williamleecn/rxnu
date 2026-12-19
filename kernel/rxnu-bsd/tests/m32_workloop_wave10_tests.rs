#![forbid(unsafe_code)]

//! Stage M32 / Wave 10 Integration Tests — `EVFILT_WORKLOOP` `NOTE_WL_DISCOVER_OWNER` /
//! `ESTALE` / `NOTE_WL_SYNC_WAIT` Ownership Handoff, `select()` `1024`-FD Bitsets, PTY
//! `FIONREAD` + `EV_EOF` + `POLLHUP` Slot Recycling, and `#243 initgroups` GID Set Decoding.

use rxnu_mach::IpcSpace;

#[test]
fn test_workloop_sync_wait_never_inherits_stale_wake_when_dq_state_unchanged_or_estale() {
    use rxnu_bsd::kqueue::{
        KeventQosWire, KqueueInstance, ESTALE_ERRNO, EVFILT_WORKLOOP, EV_ADD, EV_DISABLE,
        EV_ERROR, NOTE_WL_IGNORE_ESTALE, NOTE_WL_SYNC_WAIT, NOTE_WL_SYNC_WAKE,
    };

    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(9);
    let waiter_port = 0x200bu64;
    let dq_addr = 0x7fff_1000_2028u64;
    let owner_a_state = 0x001f_fe20_0000_1004u64;
    let owner_b_state = 0x001f_fe20_0000_2008u64;
    let owner_mask = 0x0000_0000_ffff_fffcu64;

    // 1. Pre-posted NOTE_WL_SYNC_WAKE followed by ESTALE on NOTE_WL_SYNC_WAIT (no DISCOVER_OWNER)
    //    must clear the stale wake so the next genuine NOTE_WL_SYNC_WAIT cannot wake early.
    let stale_wake = KeventQosWire {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: 0,
        fflags: NOTE_WL_SYNC_WAKE | NOTE_WL_IGNORE_ESTALE,
        xflags: 0,
        data: 0,
        ext: [0, dq_addr, owner_mask, owner_a_state],
    };
    let _ = kq.process_qos_full(&ipc, None, Some(&|_| Some(owner_b_state)), &[stale_wake], 4, true);

    let estale_wait = KeventQosWire {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: 0,
        fflags: NOTE_WL_SYNC_WAIT,
        xflags: 0,
        data: 0,
        ext: [0, dq_addr, owner_mask, owner_a_state],
    };
    let out = kq.process_qos_full(&ipc, None, Some(&|_| Some(owner_b_state)), &[estale_wait], 4, true);
    assert_eq!(out.len(), 1);
    assert_ne!(out[0].flags & EV_ERROR, 0);
    assert_eq!(out[0].data, ESTALE_ERRNO);

    // 2. Even if an orphaned NOTE_WL_SYNC_WAKE somehow existed, a NOTE_WL_SYNC_WAIT whose
    //    *WL_ADDR check proves owner_a still holds the queue MUST block until a fresh wake arrives.
    let orphan_wake = KeventQosWire {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: 0x1111,
        fflags: NOTE_WL_SYNC_WAKE,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let _ = kq.process_qos_full(&ipc, None, None, &[orphan_wake], 4, true);

    let real_wait = KeventQosWire {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: 0x1111,
        fflags: NOTE_WL_SYNC_WAIT,
        xflags: 0,
        data: 0,
        ext: [0, dq_addr, owner_mask, owner_a_state],
    };
    let wait_out = kq.process_qos_full(&ipc, None, Some(&|_| Some(owner_a_state)), &[real_wait], 4, true);
    assert!(wait_out.is_empty());
    assert!(
        !kq.try_consume_workloop_sync_wake(waiter_port),
        "Verified active-owner NOTE_WL_SYNC_WAIT must NOT wake early from stale NOTE_WL_SYNC_WAKE!"
    );

    // 3. Fresh NOTE_WL_SYNC_WAKE (even with different udata) wakes the waiter and leaves zero residue.
    let fresh_wake = KeventQosWire {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: 0x2222,
        fflags: NOTE_WL_SYNC_WAKE,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let _ = kq.process_qos_full(&ipc, None, None, &[fresh_wake], 4, true);
    assert!(kq.try_consume_workloop_sync_wake(waiter_port));
    assert!(!kq.has_active_workloop_sync_owner(0xdead_beef, None));
}

#[test]
fn test_waiter_discover_owner_batch_never_poisons_owner_or_skips_blocking() {
    use rxnu_bsd::kqueue::{
        KeventQosWire, KqueueInstance, EVFILT_WORKLOOP, EV_ADD, EV_DELETE, EV_DISABLE, EV_ENABLE,
        NOTE_WL_DISCOVER_OWNER, NOTE_WL_END_OWNERSHIP, NOTE_WL_IGNORE_ESTALE, NOTE_WL_SYNC_WAIT,
        NOTE_WL_SYNC_WAKE,
    };

    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(9);
    let port_a = 0x2407u64;
    let port_b = 0x200bu64;
    let dq_addr = 0x6000_0154_c1a8u64;
    let mask = 0x0000_0000_ffff_fffcu64;
    let dq_a = 0x0060_00a8_0000_2406u64;
    let dq_b = 0x0060_0020_0000_2008u64;

    let handoff_a_to_b = [
        KeventQosWire {
            ident: port_b,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_DISABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_DISCOVER_OWNER | NOTE_WL_SYNC_WAKE,
            xflags: 0,
            data: 0,
            ext: [0, dq_addr, mask, dq_b],
        },
        KeventQosWire {
            ident: port_a,
            filter: EVFILT_WORKLOOP,
            flags: EV_DELETE | EV_ENABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_END_OWNERSHIP | NOTE_WL_SYNC_WAKE,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
    ];
    let _ = kq.process_qos_full(&ipc, None, Some(&|_| Some(dq_b)), &handoff_a_to_b, 4, true);

    // Late waiter B arrives: ch0 discovers A (ESTALE because actual=dq_b), ch1 waits for B (wl_addr=0)
    let late_wait_b = [
        KeventQosWire {
            ident: port_a,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_DISABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_IGNORE_ESTALE | NOTE_WL_DISCOVER_OWNER | NOTE_WL_SYNC_WAKE,
            xflags: 0,
            data: 0,
            ext: [0, dq_addr, mask, dq_a],
        },
        KeventQosWire {
            ident: port_b,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_DISABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_SYNC_WAIT,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
    ];
    let out_b = kq.process_qos_full(&ipc, None, Some(&|_| Some(dq_b)), &late_wait_b, 4, true);
    assert!(out_b.is_empty());
    assert!(
        kq.try_consume_workloop_sync_wake(port_b),
        "Late waiter B must immediately consume A->B handoff wake when actual owner is already B"
    );

    // Now B owns dq_b and A waits on B: ch0 discovers B (!ESTALE), ch1 waits for A (wl_addr=0).
    let wait_a_on_b = [
        KeventQosWire {
            ident: port_b,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_DISABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_IGNORE_ESTALE | NOTE_WL_DISCOVER_OWNER | NOTE_WL_SYNC_WAKE,
            xflags: 0,
            data: 0,
            ext: [0, dq_addr, mask, dq_b],
        },
        KeventQosWire {
            ident: port_a,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_DISABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_SYNC_WAIT,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
    ];
    let out_a = kq.process_qos_full(&ipc, None, Some(&|_| Some(dq_b)), &wait_a_on_b, 4, true);
    assert!(out_a.is_empty());
    assert!(
        !kq.try_consume_workloop_sync_wake(port_a),
        "Waiter A MUST block while B still owns dq_state (must not inherit poisoned wake on port_a!)"
    );

    // Now B hands off to A -> A wakes cleanly.
    let handoff_b_to_a = [
        KeventQosWire {
            ident: port_a,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_DISABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_DISCOVER_OWNER | NOTE_WL_SYNC_WAKE,
            xflags: 0,
            data: 0,
            ext: [0, dq_addr, mask, dq_a],
        },
        KeventQosWire {
            ident: port_b,
            filter: EVFILT_WORKLOOP,
            flags: EV_DELETE | EV_ENABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_END_OWNERSHIP | NOTE_WL_SYNC_WAKE,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
    ];
    let _ = kq.process_qos_full(&ipc, None, Some(&|_| Some(dq_a)), &handoff_b_to_a, 4, true);
    assert!(kq.try_consume_workloop_sync_wake(port_a));
}
