#![forbid(unsafe_code)]
extern crate alloc;

mod layer1_graphics_mig_part2_tests_p65;

use layer1_graphics_mig_part2_tests_p65::{MockAccelService, MockAppleDisplaySvc, MockDisplayConnectSvc, MockFbService, MockFbUserClient};

use rio_kit::*;
use rxnu_mach::wire::*;
use rxnu_mig_iokit::*;
use rxnu_mig_iokit::client_wire::*;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::{IpcPort, KernelObject, PortName};
use rxnu_mach::vm::MachTaskContext;
use rxnu_osserialize::{OsValue, PropMap, encode_binary};

#[test]
fn test_mig_2815_2817_2820_2840_2821_2828_and_pack4_2863_2864_2867_2871() {
    let reg = IoRegistry::new();
    let fb_uc = MockFbUserClient::new(Arc::clone(&reg));
    let pci = RegistryEntry::new("IGPU@2", "IOPCIDevice", PropMap::new());
    RegistryEntry::attach_child(reg.root(), Arc::clone(&pci));
    let fb = pci.publish_named_child(
        "AppleIntelFramebuffer@0",
        "com.apple.driver.AppleIntelKBLGraphicsFramebuffer",
        Arc::new(MockFbService {
            client: Arc::clone(&fb_uc),
        }),
    );
    let conn_node = fb.publish_child(Arc::new(MockDisplayConnectSvc));
    let disp_node = conn_node.publish_child(Arc::new(MockAppleDisplaySvc));
    let accel = pci.publish_child(Arc::new(MockAccelService));

    let srv = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(2002, 501, false);
    let (task_port, reply_port, notify_port, fb_svc_port, accel_svc_port, disp_port, root_port) = {
        let mut ipc = task.ipc.lock();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: 2002,
                uid: 501,
            }))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        // Receive-only port (like Apple `IONotificationPortCreate` with `MAKE_SEND`)!
        let np = ipc.allocate_receive_port();
        let fp = ipc.insert_send_right(fb.into_service_port()).unwrap();
        let ap = ipc.insert_send_right(accel.into_service_port()).unwrap();
        let dp = ipc.insert_send_right(disp_node.into_service_port()).unwrap();
        let rtp = ipc
            .insert_send_right(reg.root().into_service_port())
            .unwrap();
        (tp, rp, np, fp, ap, dp, rtp)
    };

    // 1. MIG 2862 (`io_service_open_extended`) -> 44B complex reply
    let req_2815 = build_req_2815_service_open(fb_svc_port, task_port, reply_port, 0);
    let rep_2815 = srv.handle_request_packet(&task, &req_2815);
    assert_eq!(rep_2815.len(), 52);
    let fb_conn = parse_single_port_complex_reply(&rep_2815, 2962).unwrap();

    // Open Accelerator UserClient via MIG 2862
    let req_2862 = build_req_2862_service_open(accel_svc_port, task_port, reply_port, 0);
    let accel_conn =
        parse_single_port_complex_reply(&srv.handle_request_packet(&task, &req_2862), 2962)
            .unwrap();

    // 2. MIG 2817 (`io_connect_get_service`) -> returns Send right to backing `RegistryEntry`
    let req_2817 = build_req_simple_no_args(MIG_IOKIT_CONNECT_GET_SERVICE, fb_conn, reply_port);
    let rep_2817 = srv.handle_request_packet(&task, &req_2817);
    assert_eq!(rep_2817.len(), 40);
    let got_svc_port = parse_single_port_complex_reply(&rep_2817, 2917).unwrap();

    // Verify via MIG 2871 (`#pragma pack(4)` 44B reply!) that it matches `fb.entry_id()`
    let req_2871 =
        build_req_simple_no_args(MIG_IOKIT_REGISTRY_ENTRY_GET_ID, got_svc_port, reply_port);
    let rep_2871 = srv.handle_request_packet(&task, &req_2871);
    assert_eq!(rep_2871.len(), 44, "MIG 2971 must be 44B #pragma pack(4)");
    let got_id = parse_2871_entry_id_reply(&rep_2871).unwrap();
    assert_eq!(got_id, fb.entry_id());

    // 3. MIG 2820 (`io_connect_add_client`) links `accel_conn` into `fb_conn`
    let req_2820 = build_req_2820_connect_add_client(fb_conn, accel_conn, reply_port);
    let rep_2820 = srv.handle_request_packet(&task, &req_2820);
    assert_eq!(MachMsgHeaderWire::decode(&rep_2820).unwrap().msgh_id, 2920);
    assert_eq!(i32::from_le_bytes(rep_2820[32..36].try_into().unwrap()), 0);
    assert_eq!(
        fb_uc.linked_clients.lock().as_slice(),
        &[String::from("IGAccelSharedUserClient")]
    );

    // 4. MIG 2814 (`io_registry_entry_get_parent_iterator`) + 2802 (`io_iterator_next`) walks `AppleDisplay -> IODisplayConnect -> FB`
    let req_2814_a = build_req_2840_get_parent_entry(disp_port, reply_port, "IOService");
    let p1_iter = parse_single_port_complex_reply(&srv.handle_request_packet(&task, &req_2814_a), 2914).unwrap();
    let parent1 = parse_single_port_complex_reply(
        &srv.handle_request_packet(&task, &build_req_simple_no_args(2802, p1_iter, reply_port)),
        2902,
    ).unwrap();
    let p1_id = parse_2871_entry_id_reply(&srv.handle_request_packet(
        &task,
        &build_req_simple_no_args(MIG_IOKIT_REGISTRY_ENTRY_GET_ID, parent1, reply_port),
    ))
    .unwrap();
    assert_eq!(p1_id, conn_node.entry_id());

    let req_2814_b = build_req_2840_get_parent_entry(parent1, reply_port, "IOService");
    let p2_iter = parse_single_port_complex_reply(&srv.handle_request_packet(&task, &req_2814_b), 2914).unwrap();
    let parent2 = parse_single_port_complex_reply(
        &srv.handle_request_packet(&task, &build_req_simple_no_args(2802, p2_iter, reply_port)),
        2902,
    ).unwrap();
    let p2_id = parse_2871_entry_id_reply(&srv.handle_request_packet(
        &task,
        &build_req_simple_no_args(MIG_IOKIT_REGISTRY_ENTRY_GET_ID, parent2, reply_port),
    ))
    .unwrap();
    assert_eq!(p2_id, fb.entry_id());

    // Root has no parent -> MIG 2814 + 2802 returns NULL port
    let root_iter = parse_single_port_complex_reply(
        &srv.handle_request_packet(&task, &build_req_2840_get_parent_entry(root_port, reply_port, "IOService")),
        2914,
    ).unwrap();
    let root_parent = parse_single_port_complex_reply(
        &srv.handle_request_packet(&task, &build_req_simple_no_args(2802, root_iter, reply_port)),
        2902,
    ).unwrap();
    assert_eq!(root_parent, PortName::NULL);

    // 5. MIG 2821 (`io_connect_set_properties`) & MIG 2828 (`io_registry_entry_set_properties`) on UserClient
    let mut props1 = PropMap::new();
    props1.insert("IOFBTransform", OsValue::u32(1));
    let bin1 = encode_binary(&props1.into_os_value()).unwrap();
    let ool1_va = task.vm.lock().map_ool_readonly(Arc::new(bin1.clone())).unwrap();
    let mut req_2821 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: fb_conn,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_CONNECT_SET_PROPERTIES,
    }
    .encode(&mut req_2821);
    req_2821.extend_from_slice(&1u32.to_le_bytes());
    MachOolDescriptor64Wire {
        address: ool1_va,
        deallocate: false,
        copy_options: MACH_MSG_VIRTUAL_COPY,
        size: bin1.len() as u32,
    }
    .encode(&mut req_2821);
    req_2821.extend_from_slice(&NDR_RECORD_X86_64);
    req_2821.extend_from_slice(&(bin1.len() as u32).to_le_bytes());
    finalize_mach_msg_size(&mut req_2821);

    let rep_2821 = srv.handle_request_packet(&task, &req_2821);
    assert_eq!(MachMsgHeaderWire::decode(&rep_2821).unwrap().msgh_id, 2921);
    assert_eq!(i32::from_le_bytes(rep_2821[36..40].try_into().unwrap()), 0);
    assert_eq!(
        fb_uc.last_prop_key.lock().as_deref(),
        Some("IOFBTransform")
    );

    // MIG 2828 targeting `IoUserClient` with XML payload
    let xml2 = b"<dict><key>IOFBGammaCount</key><integer>256</integer></dict>";
    let mut req_2828 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: fb_conn,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_REGISTRY_ENTRY_SET_PROPERTIES,
    }
    .encode(&mut req_2828);
    req_2828.extend_from_slice(&NDR_RECORD_X86_64);
    req_2828.extend_from_slice(&(xml2.len() as u32).to_le_bytes());
    req_2828.extend_from_slice(xml2);
    while (req_2828.len() & 3) != 0 {
        req_2828.push(0);
    }
    finalize_mach_msg_size(&mut req_2828);
    let rep_2828 = srv.handle_request_packet(&task, &req_2828);
    assert_eq!(MachMsgHeaderWire::decode(&rep_2828).unwrap().msgh_id, 2928);
    assert_eq!(i32::from_le_bytes(rep_2828[36..40].try_into().unwrap()), 0);
    assert_eq!(
        fb_uc.last_prop_key.lock().as_deref(),
        Some("IOFBGammaCount")
    );

    // 6. MIG 2863 (`#pragma pack(4)` 72B req -> 52B reply) + `client_memory_attrs` + `publish_resource`
    let req_2863 = build_req_2863_map_memory(fb_conn, task_port, reply_port, 1, 0);
    assert_eq!(req_2863.len(), 72, "MIG 2863 must be 72B #pragma pack(4)");
    let rep_2863 = srv.handle_request_packet(&task, &req_2863);
    assert_eq!(rep_2863.len(), 52, "MIG 2963 must be 52B #pragma pack(4)");
    let (mapped_va, mapped_len) = parse_2863_map_memory_reply(&rep_2863).unwrap();
    assert_eq!(mapped_len, 2048);
    assert_eq!(mapped_va & 0xFFF, 64);
    assert!(reg.has_resource("WindowServer"));

    // Legacy 76B padded MIG 2863 request must ALSO be accepted cleanly!
    let mut req_2863_padded = Vec::with_capacity(76);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: fb_conn,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_CONNECT_MAP_MEMORY_INTO_TASK,
    }
    .encode(&mut req_2863_padded);
    req_2863_padded.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: task_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut req_2863_padded);
    req_2863_padded.extend_from_slice(&NDR_RECORD_X86_64);
    req_2863_padded.extend_from_slice(&0u32.to_le_bytes()); // memory_type = 0
    req_2863_padded.extend_from_slice(&0u32.to_le_bytes()); // legacy 4B pad
    req_2863_padded.extend_from_slice(&0u64.to_le_bytes());
    req_2863_padded.extend_from_slice(&0u64.to_le_bytes());
    req_2863_padded.extend_from_slice(&0u32.to_le_bytes());
    finalize_mach_msg_size(&mut req_2863_padded);
    assert_eq!(req_2863_padded.len(), 76);
    let rep_2863_pad = srv.handle_request_packet(&task, &req_2863_padded);
    assert_eq!(rep_2863_pad.len(), 52);
    let (mapped_va2, mapped_len2) = parse_2863_map_memory_reply(&rep_2863_pad).unwrap();
    assert_eq!(mapped_len2, 8192);

    // 7. MIG 2864 (`#pragma pack(4)` 60B req) unmaps `mapped_va2`
    let req_2864 = build_req_2864_unmap_memory(fb_conn, task_port, reply_port, 0, mapped_va2);
    assert_eq!(req_2864.len(), 60, "MIG 2864 must be 60B #pragma pack(4)");
    let rep_2864 = srv.handle_request_packet(&task, &req_2864);
    assert_eq!(MachMsgHeaderWire::decode(&rep_2864).unwrap().msgh_id, 2964);
    assert_eq!(i32::from_le_bytes(rep_2864[32..36].try_into().unwrap()), 0);

    // 8. MIG 2867 (`#pragma pack(4)` 60B req) delivers real `Arc<IpcPort>` to `register_notification_port_arc`!
    let req_2867 = build_req_2867_set_notification_port(
        fb_conn,
        notify_port,
        reply_port,
        0x10,
        0xDEAD_BEEF_CAFE_0001,
    );
    assert_eq!(req_2867.len(), 60, "MIG 2867 must be 60B #pragma pack(4)");
    let rep_2867 = srv.handle_request_packet(&task, &req_2867);
    assert_eq!(MachMsgHeaderWire::decode(&rep_2867).unwrap().msgh_id, 2967);
    assert_eq!(i32::from_le_bytes(rep_2867[32..36].try_into().unwrap()), 0);
    assert_eq!(fb_uc.notify_type.load(Ordering::Acquire), 0x10);
    assert_eq!(
        fb_uc.notify_refcon.load(Ordering::Acquire),
        0xDEAD_BEEF_CAFE_0001
    );

    // Push a real Mach message directly onto the registered `Arc<IpcPort>` and receive it!
    fb_uc.emit_vblank_notification(42).unwrap();
    let msg = task
        .ipc
        .lock()
        .try_recv_message(notify_port)
        .unwrap()
        .expect("notification MachMessage must be queued on notify_port");
    assert_eq!(msg.msgh_id, K_OS_NOTIFICATION_MESSAGE_ID);
    assert_eq!(
        u64::from_le_bytes(msg.payload[0..8].try_into().unwrap()),
        0xDEAD_BEEF_CAFE_0001
    );
    assert_eq!(
        u64::from_le_bytes(msg.payload[8..16].try_into().unwrap()),
        42
    );
}
