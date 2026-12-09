#![forbid(unsafe_code)]

extern crate alloc;
use alloc::vec;
use rxnu_mach::*;

#[test]
fn test_m29_mach_port_set_round_robin_and_no_senders_dead_name_notifications() {
    let mut server_ipc = IpcSpace::new(1);
    let mut client_ipc = IpcSpace::new(200);

    let pset = server_ipc.allocate_port_set();
    assert_eq!(server_ipc.port_type_mask(pset).unwrap(), MACH_PORT_TYPE_PORT_SET);

    let svc_a = server_ipc.allocate_receive_port();
    let svc_b = server_ipc.allocate_receive_port();
    let notify_recv = server_ipc.allocate_receive_port();

    let port_a_arc = server_ipc.lookup_receive_or_send(svc_a).unwrap();
    let port_b_arc = server_ipc.lookup_receive_or_send(svc_b).unwrap();
    port_a_arc.set_context(0xAAAA_1111);
    port_b_arc.set_context(0xBBBB_2222);

    server_ipc.insert_pset_member(svc_a, pset).unwrap();
    server_ipc.insert_pset_member(svc_b, pset).unwrap();

    // Client obtains send rights to `svc_a` and `svc_b`
    let cli_send_a = client_ipc.insert_send_right(port_a_arc).unwrap();
    let cli_send_b = client_ipc.insert_send_right(port_b_arc).unwrap();

    // Server registers `MACH_NOTIFY_NO_SENDERS` (`70`) on `svc_a`!
    server_ipc
        .request_port_notification(svc_a, MACH_NOTIFY_NO_SENDERS, 1, notify_recv)
        .unwrap();

    // Client registers `MACH_NOTIFY_DEAD_NAME` (`72`) on `cli_send_b` watching server's `svc_b`!
    let cli_notify = client_ipc.allocate_receive_port();
    client_ipc
        .request_port_notification(cli_send_b, MACH_NOTIFY_DEAD_NAME, 0, cli_notify)
        .unwrap();

    // Post messages to both services and verify Port Set round-robin demuxing + exact member `ip_context`!
    client_ipc
        .post_message(
            cli_send_a,
            MachMessage {
                msgh_bits: 0x13,
                msgh_id: 9001,
                remote_port: PortName::NULL,
                local_port: PortName::NULL,
                payload: vec![1, 2, 3, 4],
            },
        )
        .unwrap();
    client_ipc
        .post_message(
            cli_send_b,
            MachMessage {
                msgh_bits: 0x13,
                msgh_id: 9002,
                remote_port: PortName::NULL,
                local_port: PortName::NULL,
                payload: vec![5, 6, 7, 8],
            },
        )
        .unwrap();
    assert_eq!(server_ipc.pending_messages_on_port_or_pset(pset).unwrap(), 2);

    let (m1, member1, ctx1) = server_ipc.try_recv_from_port_or_pset(pset).unwrap().unwrap();
    let (m2, member2, ctx2) = server_ipc.try_recv_from_port_or_pset(pset).unwrap().unwrap();
    assert_eq!((m1.msgh_id, member1, ctx1), (9001, svc_a, 0xAAAA_1111));
    assert_eq!((m2.msgh_id, member2, ctx2), (9002, svc_b, 0xBBBB_2222));

    // Client drops its send right to `svc_a` -> Kernel automatically fires `MACH_NOTIFY_NO_SENDERS (70)`!
    client_ipc.deallocate_port(cli_send_a).unwrap();
    let no_snd = server_ipc.try_recv_message(notify_recv).unwrap().unwrap();
    assert_eq!(no_snd.msgh_id, MACH_NOTIFY_NO_SENDERS);
    assert_eq!(no_snd.payload.len(), 12);

    // Server destroys `svc_b` receive right -> Kernel automatically fires `MACH_NOTIFY_DEAD_NAME (72)` to client!
    server_ipc.deallocate_port(svc_b).unwrap();
    let dead_msg = client_ipc.try_recv_message(cli_notify).unwrap().unwrap();
    assert_eq!(dead_msg.msgh_id, MACH_NOTIFY_DEAD_NAME);
    let dead_port_raw = u32::from_le_bytes(dead_msg.payload[8..12].try_into().unwrap());
    assert_eq!(dead_port_raw, cli_send_b.raw());
}
