#![forbid(unsafe_code)]

//! Wave 6 Track 1 — SMP `EVFILT_MACHPORT` & Mach Port Receive-Right Destruction Atomicity Tests.
//!
//! Covers:
//! 1. Post-`EV_DELETE` suppression of inline `MACH_RCV_MSG` dequeue (non-`EV_DISPATCH` and `EV_DISPATCH2`).
//! 2. `EV_DISABLE` and ABA `udata` replacement suppression.
//! 3. `mod_refs(RECEIVE, -1)` / `deallocate_port` / `destruct_port` detaching destroyed receive rights
//!    from port sets and returning `Err(InvalidRight)` / suppressing `EVFILT_MACHPORT` delivery.
//! 4. 8-thread SMP stress test racing `EV_ADD` / message send / `EV_DELETE` / `destruct_port` against
//!    `EVFILT_MACHPORT` `MACH_RCV_MSG` polling + atomic dequeue, proving `0` post-`EV_DELETE` deliveries.

use rxnu_bsd::kqueue::{
    KeventQosWire, KqueueInstance, EV_ADD, EV_CLEAR, EV_DELETE, EV_DISABLE, EV_DISPATCH,
    EV_ENABLE, EV_ONESHOT, EV_UDATA_SPECIFIC, EVFILT_MACHPORT, MACH_RCV_MSG_FFLAG,
};
use rxnu_mach::{IpcSpace, KernReturn, MachMessage, PortName};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

fn make_test_msg(id: i32) -> MachMessage {
    MachMessage {
        msgh_bits: 0,
        msgh_id: id,
        remote_port: PortName::NULL,
        local_port: PortName::NULL,
        payload: id.to_le_bytes().to_vec(),
    }
}

fn make_ev(port: PortName, flags: u16, udata: u64) -> KeventQosWire {
    KeventQosWire {
        ident: port.raw() as u64,
        filter: EVFILT_MACHPORT,
        flags,
        qos: 0,
        udata,
        fflags: MACH_RCV_MSG_FFLAG,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    }
}

#[test]
fn test_wave6_ev_delete_suppresses_inline_mach_rcv_msg() {
    let mut ipc = IpcSpace::new(42);
    let port = ipc.allocate_receive_port();
    assert!(ipc.is_live_receive_or_pset(port));
    ipc.post_message(port, make_test_msg(0x101)).unwrap();

    let kq = KqueueInstance::new();
    let udata = 0xDEAD_BEEF_CAFE_0001u64;
    let ev_add = make_ev(port, EV_ADD | EV_ENABLE | EV_CLEAR | EV_UDATA_SPECIFIC, udata);
    let ready = kq.process_qos_changes_and_poll(&ipc, &[ev_add], 4);
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].udata, udata);

    // Simulate concurrent Core 0 EV_DELETE before Core 1 executes inline MACH_RCV_MSG dequeue.
    let ev_del = make_ev(port, EV_DELETE | EV_UDATA_SPECIFIC, udata);
    let _ = kq.process_qos_changes_and_poll(&ipc, &[ev_del], 0);

    // Core 1 attempts atomic validation + dequeue: MUST suppress and leave message intact.
    assert!(kq
        .try_recv_machport_kmsg_if_knote_live(
            &mut ipc,
            port.raw() as u64,
            udata,
            EV_UDATA_SPECIFIC,
        )
        .is_err());
    assert_eq!(ipc.pending_messages_on_port_or_pset(port).unwrap(), 1);
}

#[test]
fn test_wave6_ev_disable_and_aba_udata_suppress_stale_mach_rcv_msg() {
    let mut ipc = IpcSpace::new(43);
    let port = ipc.allocate_receive_port();
    ipc.post_message(port, make_test_msg(0x202)).unwrap();

    let kq = KqueueInstance::new();
    let udata_old = 0x1111_2222_3333_4444u64;
    let udata_new = 0x5555_6666_7777_8888u64;

    // Non-EV_DISPATCH knote disabled concurrently must fail atomic check.
    let ready = kq.process_qos_changes_and_poll(
        &ipc,
        &[make_ev(port, EV_ADD | EV_ENABLE | EV_UDATA_SPECIFIC, udata_old)],
        4,
    );
    assert_eq!(ready.len(), 1);
    let _ = kq.process_qos_changes_and_poll(
        &ipc,
        &[make_ev(port, EV_DISABLE | EV_UDATA_SPECIFIC, udata_old)],
        0,
    );
    assert!(kq
        .try_recv_machport_kmsg_if_knote_live(
            &mut ipc,
            port.raw() as u64,
            udata_old,
            EV_UDATA_SPECIFIC,
        )
        .is_err());

    // ABA: delete old udata and register new udata on the same port ident.
    let _ = kq.process_qos_changes_and_poll(
        &ipc,
        &[
            make_ev(port, EV_DELETE | EV_UDATA_SPECIFIC, udata_old),
            make_ev(port, EV_ADD | EV_ENABLE | EV_DISPATCH | EV_UDATA_SPECIFIC, udata_new),
        ],
        0,
    );
    assert!(kq
        .try_recv_machport_kmsg_if_knote_live(
            &mut ipc,
            port.raw() as u64,
            udata_old,
            EV_DISPATCH | EV_UDATA_SPECIFIC,
        )
        .is_err());
    // New udata IS live and receives the queued message.
    let popped = kq
        .try_recv_machport_kmsg_if_knote_live(
            &mut ipc,
            port.raw() as u64,
            udata_new,
            EV_DISPATCH | EV_UDATA_SPECIFIC,
        )
        .expect("new udata should be valid")
        .expect("queued message should be dequeued");
    assert_eq!(popped.0.msg.msgh_id, 0x202);
    assert_eq!(popped.1, port);
}

#[test]
fn test_wave6_receive_destroy_detaches_from_pset_and_blocks_poll_and_recv() {
    let mut ipc = IpcSpace::new(44);
    let pset = ipc.allocate_port_set();
    let p1 = ipc.allocate_receive_port();
    let p2 = ipc.allocate_receive_port();
    ipc.move_pset_member(p1, pset).unwrap();
    ipc.move_pset_member(p2, pset).unwrap();
    ipc.post_message(p1, make_test_msg(1)).unwrap();
    ipc.post_message(p2, make_test_msg(2)).unwrap();
    assert!(ipc.is_live_receive_or_pset(pset));
    assert_eq!(ipc.get_pset_members(pset).unwrap().len(), 2);

    // Destroy p1 via mod_refs(MACH_PORT_RIGHT_RECEIVE=1, -1).
    ipc.mod_refs(p1, 1, -1).unwrap();
    assert!(!ipc.is_live_receive_or_pset(p1));
    assert_eq!(ipc.try_recv_message(p1), Err(KernReturn::InvalidRight));
    assert_eq!(ipc.get_pset_members(pset).unwrap(), vec![p2.raw()]);
    assert!(ipc.is_live_receive_or_pset(pset));

    // Destroy p2 via deallocate_port.
    ipc.deallocate_port(p2).unwrap();
    assert!(!ipc.is_live_receive_or_pset(p2));
    assert!(ipc.get_pset_members(pset).unwrap().is_empty());
    assert!(!ipc.is_live_receive_or_pset(pset));
    assert_eq!(ipc.try_recv_message(pset), Err(KernReturn::InvalidRight));

    // EVFILT_MACHPORT polling on empty/dead pset emits 0 events.
    let kq = KqueueInstance::new();
    let ready = kq.process_qos_changes_and_poll(
        &ipc,
        &[make_ev(pset, EV_ADD | EV_ENABLE | EV_UDATA_SPECIFIC, 0xABCD)],
        4,
    );
    assert!(ready.is_empty());
    assert!(kq
        .try_recv_machport_kmsg_if_knote_live(
            &mut ipc,
            pset.raw() as u64,
            0xABCD,
            EV_UDATA_SPECIFIC,
        )
        .is_err());
}

#[test]
fn test_wave6_smp_8_thread_evfilt_machport_no_post_delete_delivery() {
    const GEN_COUNT: usize = 512;
    const ITERS_PER_MUTATOR: usize = 200;

    let ipc = Arc::new(Mutex::new(IpcSpace::new(99)));
    let kq = Arc::new(KqueueInstance::new());
    let done = Arc::new(AtomicBool::new(false));
    let delivered_ok = Arc::new(AtomicUsize::new(0));
    let post_delete_violations = Arc::new(AtomicUsize::new(0));
    let active_port_raw = Arc::new(AtomicU64::new(0));
    let active_udata = Arc::new(AtomicU64::new(0));

    // Track whether a given udata has completed EV_DELETE.
    // Encode udata = 0x1000_0000 | (gen_idx as u64) where gen_idx in 0..GEN_COUNT.
    let retired: Arc<Vec<AtomicBool>> = Arc::new(
        (0..GEN_COUNT).map(|_| AtomicBool::new(false)).collect(),
    );
    let next_gen = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();

    // 4 poller threads simulating Core 1 kevent_qos/kevent_id EVFILT_MACHPORT MACH_RCV_MSG.
    for _ in 0..4 {
        let ipc = Arc::clone(&ipc);
        let kq = Arc::clone(&kq);
        let done = Arc::clone(&done);
        let delivered_ok = Arc::clone(&delivered_ok);
        let post_delete_violations = Arc::clone(&post_delete_violations);
        let retired = Arc::clone(&retired);

        handles.push(thread::spawn(move || {
            while !done.load(Ordering::Acquire) {
                let polled = {
                    let ipc_g = ipc.lock().unwrap();
                    kq.process_qos_changes_and_poll(&ipc_g, &[], 8)
                };
                for ev in polled {
                    if ev.filter != EVFILT_MACHPORT {
                        continue;
                    }
                    {
                        let mut ipc_g = ipc.lock().unwrap();
                        let popped_res = kq.try_recv_machport_kmsg_if_knote_live(
                            &mut ipc_g,
                            ev.ident,
                            ev.udata,
                            ev.flags,
                        );
                        if let Ok(Some(_)) = popped_res {
                            let idx = (ev.udata & 0xFFFF) as usize;
                            if idx < GEN_COUNT && retired[idx].load(Ordering::Acquire) {
                                post_delete_violations.fetch_add(1, Ordering::Relaxed);
                            } else {
                                delivered_ok.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
                thread::yield_now();
            }
        }));
    }

    // 2 sender threads continuously posting Mach messages to the currently active port.
    for _ in 0..2 {
        let ipc = Arc::clone(&ipc);
        let done = Arc::clone(&done);
        let active_port_raw = Arc::clone(&active_port_raw);

        handles.push(thread::spawn(move || {
            let mut seq = 1i32;
            while !done.load(Ordering::Acquire) {
                let praw = active_port_raw.load(Ordering::Acquire) as u32;
                if praw != 0 {
                    let mut ipc_g = ipc.lock().unwrap();
                    let _ = ipc_g.post_message(PortName(praw), make_test_msg(seq));
                    seq = seq.wrapping_add(1);
                }
                thread::yield_now();
            }
        }));
    }

    // 2 mutator threads cycling EV_ADD -> send -> EV_DELETE -> destruct_port / mod_refs(RECEIVE, -1).
    for tid in 0..2 {
        let ipc = Arc::clone(&ipc);
        let kq = Arc::clone(&kq);
        let active_port_raw = Arc::clone(&active_port_raw);
        let active_udata = Arc::clone(&active_udata);
        let retired = Arc::clone(&retired);
        let next_gen = Arc::clone(&next_gen);

        handles.push(thread::spawn(move || {
            for iter in 0..ITERS_PER_MUTATOR {
                let gen_idx = next_gen.fetch_add(1, Ordering::Relaxed) % GEN_COUNT;
                let udata = 0x1000_0000u64 | (gen_idx as u64);
                retired[gen_idx].store(false, Ordering::Release);

                let port = {
                    let mut ipc_g = ipc.lock().unwrap();
                    let p = ipc_g.allocate_receive_port();
                    let _ = ipc_g.post_message(p, make_test_msg((iter as i32) + 1));
                    let _ = kq.process_qos_changes_and_poll(
                        &ipc_g,
                        &[make_ev(p, EV_ADD | EV_ENABLE | EV_CLEAR | EV_UDATA_SPECIFIC, udata)],
                        0,
                    );
                    p
                };
                active_port_raw.store(port.raw() as u64, Ordering::Release);
                active_udata.store(udata, Ordering::Release);

                thread::yield_now();

                // Atomically EV_DELETE the knote, mark retired immediately after EV_DELETE
                // completes, and destroy the receive right.
                {
                    let mut ipc_g = ipc.lock().unwrap();
                    let _ = kq.process_qos_changes_and_poll(
                        &ipc_g,
                        &[make_ev(port, EV_DELETE | EV_UDATA_SPECIFIC, udata)],
                        0,
                    );
                    retired[gen_idx].store(true, Ordering::Release);
                    if (iter + tid) % 2 == 0 {
                        let _ = ipc_g.destruct_port(port, 0);
                    } else {
                        let _ = ipc_g.mod_refs(port, 1, -1);
                    }
                }
            }
        }));
    }

    // Wait for the 2 mutator threads (last two spawned).
    let mut mutator_handles = handles.split_off(6);
    for h in mutator_handles.drain(..) {
        h.join().expect("mutator thread panicked");
    }
    done.store(true, Ordering::Release);
    for h in handles {
        h.join().expect("worker thread panicked");
    }

    assert_eq!(
        post_delete_violations.load(Ordering::Relaxed),
        0,
        "detected post-EV_DELETE EVFILT_MACHPORT delivery!"
    );
}

#[test]
fn test_wave6_ev_dispatch2_oneshot_delivers_live_and_blocks_dead_port() {
    let mut ipc = IpcSpace::new(45);
    let p_live = ipc.allocate_receive_port();
    let p_dead = ipc.allocate_receive_port();
    ipc.post_message(p_live, make_test_msg(0x303)).unwrap();
    ipc.post_message(p_dead, make_test_msg(0x404)).unwrap();

    let kq = KqueueInstance::new();
    let flags = EV_ADD | EV_ENABLE | EV_DISPATCH | EV_UDATA_SPECIFIC | EV_ONESHOT;
    let ready = kq.process_qos_changes_and_poll(
        &ipc,
        &[make_ev(p_live, flags, 0x9001), make_ev(p_dead, flags, 0x9002)],
        8,
    );
    assert_eq!(ready.len(), 2);

    // Destroy p_dead concurrently before inline dequeue.
    ipc.deallocate_port(p_dead).unwrap();

    // p_live (already removed from kq.notes by EV_ONESHOT poll) must still deliver cleanly!
    let msg_live = kq
        .try_recv_machport_kmsg_if_knote_live(&mut ipc, p_live.raw() as u64, 0x9001, ready[0].flags)
        .expect("live EV_DISPATCH2 | EV_ONESHOT should succeed")
        .expect("queued message on p_live");
    assert_eq!(msg_live.0.msg.msgh_id, 0x303);

    // p_dead must be rejected because its receive right was destroyed concurrently.
    assert!(kq
        .try_recv_machport_kmsg_if_knote_live(&mut ipc, p_dead.raw() as u64, 0x9002, ready[1].flags)
        .is_err());
}
