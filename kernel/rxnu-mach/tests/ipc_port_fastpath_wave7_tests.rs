#![forbid(unsafe_code)]

//! Wave 7 Track 4 tests: lock-free `IpcPort` message-queue depth (`SyncedMsgQueue`)
//! and `Drop`-synced notification presence bitmask (`notify_mask`).

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use rxnu_mach::kmsg::QueuedKmsg;
use rxnu_mach::*;

fn make_msg(id: i32) -> MachMessage {
    MachMessage {
        msgh_bits: 0x13,
        msgh_id: id,
        remote_port: PortName::NULL,
        local_port: PortName::NULL,
        payload: vec![id as u8; 8],
    }
}

#[test]
fn test_lockfree_queue_depth_enqueue_requeue_dequeue_peek() {
    let port = IpcPort::new_message_queue();
    assert_eq!(port.queued_msg_count(), 0);
    assert_eq!(port.pending_messages(), 0);
    assert!(!port.has_pending_messages());
    assert!(port.peek_message(0).is_none());
    assert!(port.dequeue_kmsg().is_none());

    port.enqueue_message(make_msg(10)).unwrap();
    port.enqueue_message(make_msg(20)).unwrap();
    assert_eq!(port.queued_msg_count(), 2);
    assert_eq!(port.pending_messages(), 2);
    assert!(port.has_pending_messages());

    let head = port.peek_message(0).unwrap();
    assert_eq!(head.2, 10);
    assert_eq!(port.queued_msg_count(), 2);

    let first = port.dequeue_kmsg().unwrap();
    assert_eq!(first.msg.msgh_id, 10);
    assert_eq!(port.queued_msg_count(), 1);
    assert_eq!(port.pending_messages(), 1);

    // Non-destructive `MACH_RCV_LARGE` requeue-front keeps atomic count exact.
    port.requeue_kmsg_front(first);
    assert_eq!(port.queued_msg_count(), 2);
    assert_eq!(port.pending_messages(), 2);
    assert_eq!(port.peek_message(0).unwrap().2, 10);

    let d1 = port.dequeue_message().unwrap();
    let d2 = port.dequeue_message().unwrap();
    assert_eq!((d1.msgh_id, d2.msgh_id), (10, 20));
    assert_eq!(port.queued_msg_count(), 0);
    assert_eq!(port.pending_messages(), 0);
    assert!(!port.has_pending_messages());
    assert!(port.dequeue_kmsg().is_none());
}

#[test]
fn test_notify_mask_no_senders_dead_name_send_possible_and_port_destroyed() {
    let mut server = IpcSpace::new(10);
    let mut client = IpcSpace::new(20);

    let svc = server.allocate_receive_port();
    let notify = server.allocate_receive_port();
    let port = server.lookup_receive_or_send(svc).unwrap();

    // Fresh port: zero notification bits set.
    assert_eq!(port.notify_mask(), 0);
    assert!(!port.has_any_notify());
    assert!(!port.has_no_senders_notify());
    assert!(!port.has_dead_name_watchers());
    assert!(!port.has_send_possible_watchers());
    assert!(!port.has_port_destroyed_notify());

    let cli_send = client.insert_send_right(Arc::clone(&port)).unwrap();

    // Arm NO_SENDERS.
    server
        .request_port_notification(svc, MACH_NOTIFY_NO_SENDERS, 1, notify)
        .unwrap();
    assert!(port.has_no_senders_notify());
    assert_eq!(port.notify_mask() & NOTIFY_HAS_NO_SENDERS, NOTIFY_HAS_NO_SENDERS);
    assert!(port.has_any_notify());

    // Arm DEAD_NAME.
    let cli_notify = client.allocate_receive_port();
    client
        .request_port_notification(cli_send, MACH_NOTIFY_DEAD_NAME, 0, cli_notify)
        .unwrap();
    assert!(port.has_dead_name_watchers());
    assert_eq!(port.notify_mask() & NOTIFY_HAS_DEAD_NAME, NOTIFY_HAS_DEAD_NAME);

    // Arm PORT_DESTROYED, verify bit, then clear it.
    let pd_notify = server.allocate_receive_port();
    let pd_arc = server.lookup_receive_or_send(pd_notify).unwrap();
    let _ = port.set_port_destroyed_notify(Some(Arc::clone(&pd_arc)));
    assert!(port.has_port_destroyed_notify());
    assert_eq!(
        port.notify_mask() & NOTIFY_HAS_PORT_DESTROYED,
        NOTIFY_HAS_PORT_DESTROYED
    );
    let _ = port.set_port_destroyed_notify(None);
    assert!(!port.has_port_destroyed_notify());
    assert_eq!(port.notify_mask() & NOTIFY_HAS_PORT_DESTROYED, 0);

    // Arm deferred SEND_POSSIBLE (`sync == 0`), verify bit, then trigger qlimit backpressure check.
    port.set_qlimit(2);
    assert_eq!(port.qlimit(), 2);
    port.enqueue_message(make_msg(1)).unwrap();
    port.enqueue_message(make_msg(2)).unwrap();
    assert_eq!(port.queued_msg_count(), 2);

    let sp_notify = IpcPort::new_message_queue();
    let _ = port
        .request_notification_for_task(20, MACH_NOTIFY_SEND_POSSIBLE, 0, cli_send, Some(Arc::clone(&sp_notify)))
        .unwrap();
    assert!(port.has_send_possible_watchers());
    assert_eq!(
        port.notify_mask() & NOTIFY_HAS_SEND_POSSIBLE,
        NOTIFY_HAS_SEND_POSSIBLE
    );

    // Immediate SEND_POSSIBLE (`sync != 0`) delivers notification and clears deferred slot.
    let _ = port
        .request_notification_for_task(20, MACH_NOTIFY_SEND_POSSIBLE, 1, cli_send, Some(Arc::clone(&sp_notify)))
        .unwrap();
    assert!(!port.has_send_possible_watchers());
    assert_eq!(port.notify_mask() & NOTIFY_HAS_SEND_POSSIBLE, 0);
    let sp_msg = sp_notify.dequeue_message().unwrap();
    assert_eq!(sp_msg.msgh_id, MACH_NOTIFY_SEND_POSSIBLE);

    // Drop client send right -> fires NO_SENDERS and clears NOTIFY_HAS_NO_SENDERS bit.
    client.deallocate_port(cli_send).unwrap();
    assert!(!port.has_no_senders_notify());
    assert_eq!(port.notify_mask() & NOTIFY_HAS_NO_SENDERS, 0);
    assert_eq!(
        server.try_recv_message(notify).unwrap().unwrap().msgh_id,
        MACH_NOTIFY_NO_SENDERS
    );

    // Destroy server receive right -> drains mqueue, fires DEAD_NAME, clears all bits.
    server.deallocate_port(svc).unwrap();
    assert_eq!(port.queued_msg_count(), 0);
    assert_eq!(port.pending_messages(), 0);
    assert!(!port.has_dead_name_watchers());
    assert_eq!(port.notify_mask(), 0);
    assert!(!port.has_any_notify());
    assert_eq!(
        client.try_recv_message(cli_notify).unwrap().unwrap().msgh_id,
        MACH_NOTIFY_DEAD_NAME
    );
}

#[test]
fn test_8_thread_concurrent_sender_receiver_poller_zero_drift() {
    const SENDERS: usize = 3;
    const RECEIVERS: usize = 2;
    const POLLERS: usize = 3;
    const MSGS_PER_SENDER: usize = 400;
    const TOTAL_MSGS: usize = SENDERS * MSGS_PER_SENDER;

    assert_eq!(SENDERS + RECEIVERS + POLLERS, 8);

    let port = IpcPort::new_message_queue();
    let drained = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let max_observed = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::with_capacity(8);

    // 3 sender threads
    for s in 0..SENDERS {
        let p = Arc::clone(&port);
        handles.push(std::thread::spawn(move || {
            for i in 0..MSGS_PER_SENDER {
                let id = (s * 10_000 + i) as i32;
                let qmsg = QueuedKmsg {
                    msg: make_msg(id),
                    ext: None,
                };
                if i % 17 == 0 {
                    p.requeue_kmsg_front(qmsg);
                } else {
                    p.enqueue_kmsg(qmsg).unwrap();
                }
            }
        }));
    }

    // 2 receiver threads
    for _ in 0..RECEIVERS {
        let p = Arc::clone(&port);
        let drained = Arc::clone(&drained);
        let done = Arc::clone(&done);
        handles.push(std::thread::spawn(move || loop {
            if p.dequeue_kmsg().is_some() {
                drained.fetch_add(1, Ordering::Relaxed);
            } else if done.load(Ordering::Acquire) && p.queued_msg_count() == 0 {
                break;
            } else {
                std::thread::yield_now();
            }
        }));
    }

    // 3 lock-free poller threads checking `pending_messages()` and `queued_msg_count()`
    for _ in 0..POLLERS {
        let p = Arc::clone(&port);
        let done = Arc::clone(&done);
        let max_observed = Arc::clone(&max_observed);
        handles.push(std::thread::spawn(move || {
            let mut local_max = 0usize;
            while !done.load(Ordering::Acquire) {
                let c = p.pending_messages();
                let q = p.queued_msg_count();
                assert!(c <= TOTAL_MSGS);
                assert!(q <= TOTAL_MSGS);
                local_max = local_max.max(c).max(q);
                std::thread::yield_now();
            }
            max_observed.fetch_max(local_max, Ordering::Relaxed);
        }));
    }

    // Join senders first, then signal done to receivers/pollers.
    for h in handles.drain(..SENDERS) {
        h.join().unwrap();
    }
    done.store(true, Ordering::Release);
    for h in handles {
        h.join().unwrap();
    }

    // Drain any residual message race on shutdown.
    while port.dequeue_kmsg().is_some() {
        drained.fetch_add(1, Ordering::Relaxed);
    }

    assert_eq!(drained.load(Ordering::Acquire), TOTAL_MSGS);
    assert_eq!(port.queued_msg_count(), 0);
    assert_eq!(port.pending_messages(), 0);
    assert!(!port.has_pending_messages());
    assert!(port.dequeue_kmsg().is_none());
}
