//! Stage M35 (`v6.0.0` GA) Mach IPC Integration Tests:
//! - Non-destructive `MACH_RCV_LARGE` (`copyout_mach_message_with_trailer` + `IpcPort::requeue_kmsg_front`)
//!   preserving in-flight port rights (`InFlightPortRight`) across probe-then-receive cycles
//! - XNU `ipc_right_destruct` (`IpcSpace::destruct_port`) atomic receive destruction + `srdelta` adjustment
//! - `IpcSpace::is_active_receive_or_pset` lifecycle verification

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::vec::Vec;

use rxnu_mach::kmsg::{copyin_mach_message_from_task, copyout_mach_message_with_trailer};
use rxnu_mach::pset_notify::MACH_NOTIFY_DEAD_NAME;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    finalize_mach_msg_size, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE,
};
use rxnu_mach::{IpcSpace, PortName};

#[test]
fn test_m35_non_destructive_mach_rcv_large_preserves_reply_send_once_right() {
    let sender = MachTaskContext::new(100, 0, false);
    let receiver = MachTaskContext::new(200, 0, false);

    let recv_port_name = receiver.ipc.lock().allocate_receive_port();
    let recv_arc = receiver
        .ipc
        .lock()
        .lookup_receive_or_send(recv_port_name)
        .unwrap();
    let sender_dest = sender
        .ipc
        .lock()
        .insert_send_right(recv_arc.clone())
        .unwrap();
    let sender_reply = sender.ipc.lock().allocate_receive_port();

    // Build an 80-byte inline Mach RPC request with MAKE_SEND_ONCE reply right
    let mut pkt = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: (MACH_MSG_TYPE_COPY_SEND as u32) | ((MACH_MSG_TYPE_MAKE_SEND_ONCE as u32) << 8),
        msgh_size: 0,
        msgh_remote_port: sender_dest,
        msgh_local_port: sender_reply,
        msgh_voucher_port: 0,
        msgh_id: 0x4200,
    }
    .encode(&mut pkt);
    pkt.extend_from_slice(&[0xAB; 56]);
    finalize_mach_msg_size(&mut pkt);
    assert_eq!(pkt.len(), 80);

    let (dest_port, qmsg) = copyin_mach_message_from_task(&sender, &pkt).unwrap();
    dest_port.enqueue_kmsg(qmsg).unwrap();

    // 1. First receive attempt with too-small buffer (`rcv_limit = 64`, `requested_trailer_len = 52`)
    //    must fail non-destructively WITHOUT firing `MACH_NOTIFY_SEND_ONCE` on `sender_reply`!
    let (dq1, member1, ctx1) = receiver
        .ipc
        .lock()
        .try_recv_kmsg_from_port_or_pset(recv_port_name)
        .unwrap()
        .unwrap();
    let (unconsumed, reported_msg_len) =
        match copyout_mach_message_with_trailer(&receiver, dq1, member1, ctx1, 64, 52, 52) {
            Err(pair) => pair,
            Ok(_) => panic!("expected MACH_RCV_TOO_LARGE on 64-byte probe buffer"),
        };
    assert_eq!(reported_msg_len, 80);
    dest_port.requeue_kmsg_front(unconsumed);

    // Confirm no premature `MACH_NOTIFY_SEND_ONCE` arrived on `sender_reply`!
    assert!(sender
        .ipc
        .lock()
        .try_recv_kmsg_from_port_or_pset(sender_reply)
        .unwrap()
        .is_none());

    // 2. Second receive attempt with full `80 + 52 = 132` byte buffer succeeds and transfers reply send-once right!
    let (dq2, member2, ctx2) = receiver
        .ipc
        .lock()
        .try_recv_kmsg_from_port_or_pset(recv_port_name)
        .unwrap()
        .unwrap();
    let wire = match copyout_mach_message_with_trailer(&receiver, dq2, member2, ctx2, 132, 52, 52) {
        Ok(w) => w,
        Err((_, sz)) => panic!("unexpected copyout failure, needed={}", sz),
    };
    assert_eq!(wire.len(), 132);
    let reply_in_receiver = PortName(u32::from_le_bytes(wire[8..12].try_into().unwrap()));
    assert_ne!(reply_in_receiver, PortName::NULL);
}

#[test]
fn test_m35_ipc_space_destruct_port_and_active_receive_or_pset() {
    let mut server_ipc = IpcSpace::new(1);
    let mut client_ipc = IpcSpace::new(2);
    let pset = server_ipc.allocate_port_set();
    let target = server_ipc.allocate_receive_port();
    let target_arc = server_ipc.lookup_receive_or_send(target).unwrap();

    assert!(server_ipc.is_active_receive_or_pset(pset));
    assert!(server_ipc.is_active_receive_or_pset(target));

    server_ipc.insert_pset_member(target, pset).unwrap();

    // Watch `target` from `client_ipc` via `MACH_NOTIFY_DEAD_NAME`
    let cli_send = client_ipc.insert_send_right(target_arc).unwrap();
    let cli_notify = client_ipc.allocate_receive_port();
    client_ipc
        .request_port_notification(cli_send, MACH_NOTIFY_DEAD_NAME, 0, cli_notify)
        .unwrap();

    // Also add a send right on `target` in `server_ipc` (`MACH_MSG_TYPE_MAKE_SEND = 20`) and destruct both!
    server_ipc.make_send_from_receive(target).unwrap();
    server_ipc.destruct_port(target, -1).unwrap();
    assert!(!server_ipc.is_active_receive_or_pset(target));

    // Dead-name notification must have been delivered to `cli_notify`
    let (dead_notif, _, _) = client_ipc
        .try_recv_from_port_or_pset(cli_notify)
        .unwrap()
        .expect("expected MACH_NOTIFY_DEAD_NAME after destruct_port");
    assert_eq!(dead_notif.msgh_id, MACH_NOTIFY_DEAD_NAME);
}

#[test]
fn test_wave8ai_null_port_descriptor_copy_send_converts_to_move_send_for_carenderserver() {
    use rxnu_mach::wire::{
        MachPortDescriptorWire, MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_MOVE_SEND,
    };

    let sender = MachTaskContext::new(301, 0, false);
    let receiver = MachTaskContext::new(88, 88, false);
    let srv_port_name = receiver.ipc.lock().allocate_receive_port();
    let srv_arc = receiver.ipc.lock().lookup_receive_or_send(srv_port_name).unwrap();
    let cli_dest = sender.ipc.lock().insert_send_right(srv_arc).unwrap();
    let cli_live_port = sender.ipc.lock().allocate_receive_port();
    sender.ipc.lock().make_send_from_receive(cli_live_port).unwrap();

    // Emulate QuartzCore __CASRegisterClient (msgh_id = 40202): 4 port descriptors with COPY_SEND (0x13),
    // where descriptors #1 & #2 are live ports and descriptors #3 & #4 are MACH_PORT_NULL (0).
    let mut pkt = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX | (MACH_MSG_TYPE_COPY_SEND as u32),
        msgh_size: 0,
        msgh_remote_port: cli_dest,
        msgh_local_port: PortName::NULL,
        msgh_voucher_port: 0,
        msgh_id: 40202,
    }
    .encode(&mut pkt);
    pkt.extend_from_slice(&4u32.to_le_bytes());
    for pname in [cli_live_port, cli_live_port, PortName::NULL, PortName::NULL] {
        MachPortDescriptorWire {
            name: pname,
            disposition: MACH_MSG_TYPE_COPY_SEND,
        }
        .encode(&mut pkt);
    }
    finalize_mach_msg_size(&mut pkt);

    let (dest_arc, kmsg) = copyin_mach_message_from_task(&sender, &pkt).expect("copyin 40202");
    dest_arc.enqueue_kmsg(kmsg).unwrap();

    let (dq, member, ctx) = receiver
        .ipc
        .lock()
        .try_recv_kmsg_from_port_or_pset(srv_port_name)
        .unwrap()
        .unwrap();
    let wire = copyout_mach_message_with_trailer(&receiver, dq, member, ctx, 256, 8, 8).ok().expect("copyout 40202");

    // All 4 descriptors (including MACH_PORT_NULL at #3 and #4) MUST carry disposition 0x11 (MOVE_SEND / PORT_SEND)!
    for idx in 0..4usize {
        let off = 28 + idx * 12;
        let pd = MachPortDescriptorWire::decode(&wire[off..off + 12]).unwrap();
        assert_eq!(
            pd.disposition, MACH_MSG_TYPE_MOVE_SEND,
            "descriptor #{idx} disposition must convert 0x13 -> 0x11 even for MACH_PORT_NULL"
        );
        if idx >= 2 {
            assert_eq!(pd.name, PortName::NULL);
        } else {
            assert_ne!(pd.name, PortName::NULL);
        }
    }
}

#[test]
fn test_m35_failed_complex_copyin_never_fires_spurious_send_once_notify() {
    use rxnu_mach::wire::{mach_msgh_bits, MACH_MSGH_BITS_COMPLEX};
    let sender = MachTaskContext::new(3540, 0, false);
    let receiver = MachTaskContext::new(3541, 0, false);

    let srv_port_name = receiver.ipc.lock().allocate_receive_port();
    let srv_arc = receiver.ipc.lock().lookup_receive_or_send(srv_port_name).unwrap();
    let send_to_srv = sender.ipc.lock().insert_send_right(srv_arc.clone()).unwrap();
    let reply_name = sender.ipc.lock().allocate_receive_port();
    let reply_arc = sender.ipc.lock().lookup_receive_or_send(reply_name).unwrap();

    // Complex message with valid `msgh_local_port` (`MAKE_SEND_ONCE`) + truncated descriptor body!
    let mut bad_pkt = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 28, // claims 1 descriptor but omits its 12 bytes -> MACH_SEND_INVALID_HEADER
        msgh_remote_port: send_to_srv,
        msgh_local_port: reply_name,
        msgh_voucher_port: 0,
        msgh_id: 0x1000_0000,
    }
    .encode(&mut bad_pkt);
    bad_pkt.extend_from_slice(&1u32.to_le_bytes());

    let err = copyin_mach_message_from_task(&sender, &bad_pkt)
        .err()
        .expect("truncated complex message must fail copyin");
    assert_eq!(err, rxnu_mach::kmsg::MACH_SEND_INVALID_HEADER);

    // Reply port MUST NOT receive a spurious `MACH_NOTIFY_SEND_ONCE` (`71`)!
    assert!(
        reply_arc.dequeue_message().is_none(),
        "failed mach_msg copyin must never enqueue spurious MACH_NOTIFY_SEND_ONCE on reply port"
    );

    // Enqueueing to a dead port atomically rejects without stranding `qmsg` in `mqueue`.
    receiver.ipc.lock().destruct_port(srv_port_name, 0).unwrap();
    assert!(!srv_arc.is_active());
    let mut ok_pkt = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 24,
        msgh_remote_port: send_to_srv,
        msgh_local_port: reply_name,
        msgh_voucher_port: 0,
        msgh_id: 0x1000_0000,
    }
    .encode(&mut ok_pkt);
    let dead_err = copyin_mach_message_from_task(&sender, &ok_pkt)
        .err()
        .expect("dead destination must fail copyin with MACH_SEND_INVALID_DEST");
    assert_eq!(dead_err, rxnu_mach::kmsg::MACH_SEND_INVALID_DEST);
    assert!(
        reply_arc.dequeue_message().is_none(),
        "MACH_SEND_INVALID_DEST must never fire spurious MACH_NOTIFY_SEND_ONCE on reply port"
    );
}
