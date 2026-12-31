#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use rio_kit::*;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::*;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::*;
use rxnu_mig_iokit::*;

use rxnu_mig_iokit::client_wire::*;
use alloc::boxed::Box;
use alloc::vec;
use core::future::Future;
use core::pin::Pin;
use rio_kit::{AsyncResult, CountSpec, MethodSpec, ServiceInstance, SizeSpec, UserClient};
use rxnu_hal::executor::YieldOnce;
use rxnu_mach::wire::decode_io_async_completion_payload;
use rxnu_mach::IpcPort;
use rxnu_osserialize::{encode_binary, OsValue, PropMap};

static MOCK_METHODS: [MethodSpec; 2] = [
    MethodSpec {
        selector: 0,
        scalar_in: CountSpec::Exact(1),
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Exact(2),
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
    MethodSpec {
        selector: 1,
        scalar_in: CountSpec::Exact(1),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(1),
        struct_out: SizeSpec::Exact(0),
        allow_async: true,
    },
];

struct MockClient;
impl UserClient for MockClient {
    fn client_class_name(&self) -> &'static str {
        "MockClient"
    }
    fn method_table(&self) -> &'static [MethodSpec] {
        &MOCK_METHODS
    }
    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        assert_eq!(selector, 0);
        args.scalars_out.push(args.scalars_in[0] + 100);
        args.scalars_out.push(args.struct_in.len() as u64);
        args.struct_out.extend_from_slice(b"OK_MIG_2865");
        Ok(())
    }
    fn call_async<'a>(
        &'a self,
        _selector: u32,
        args: OwnedMethodArgs,
    ) -> Pin<Box<dyn Future<Output = Result<AsyncResult, KernReturn>> + Send + 'a>> {
        Box::pin(async move {
            YieldOnce::new().await;
            Ok(AsyncResult {
                scalars_out: vec![args.scalars_in[0] * 7],
                struct_out: Vec::new(),
            })
        })
    }
}

struct MockService;
impl ServiceInstance for MockService {
    fn class_name(&self) -> &'static str {
        "MockService"
    }
    fn export_properties(&self, out: &mut PropMap) {
        out.insert("MockVersion", OsValue::u32(0x300));
    }
    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(MockClient))
    }
}

#[test]
fn test_mig_2800_wire_sync_ool_and_async_wake_port() {
    let reg = IoRegistry::new();
    let svc_node = RegistryEntry::with_service("Mock0", "org.rxnu.mock", Arc::new(MockService));
    RegistryEntry::attach_child(reg.root(), svc_node);

    let exec = Arc::new(KernelExecutor::new());
    let srv = IokitMigServer::new(reg, Arc::clone(&exec));
    let task = MachTaskContext::new(888, 501, false);

    let (main_port, task_port, reply_port, wake_port) = {
        let mut ipc = task.ipc.lock();
        let mp = ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Host)).unwrap();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 888, uid: 501 }))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        let wp = ipc.allocate_receive_port();
        let _ = ipc.make_send_from_receive(wp).unwrap();
        (mp, tp, rp, wp)
    };

    // 1. MIG 2881 (`io_service_get_matching_services_bin`) -> MIG 2802 (`io_iterator_next`) -> MIG 2862 (`io_service_open_extended`)
    let mut m = PropMap::new();
    m.insert("IOProviderClass", OsValue::sym("MockService"));
    let req_2881 = build_req_2881_matching_bin(
        main_port,
        reply_port,
        &encode_binary(&m.into_os_value()).unwrap(),
    );
    let iter_port = parse_single_port_complex_reply(&srv.handle_request_packet(&task, &req_2881), 2981).unwrap();

    let req_2802 = build_req_simple_no_args(MIG_IOKIT_ITERATOR_NEXT, iter_port, reply_port);
    let svc_port = parse_single_port_complex_reply(&srv.handle_request_packet(&task, &req_2802), 2902).unwrap();

    let req_2862 = build_req_2862_service_open(svc_port, task_port, reply_port, 0);
    let conn_port = parse_single_port_complex_reply(&srv.handle_request_packet(&task, &req_2862), 2962).unwrap();

    // 2. MIG 2865 with 8192-byte zero-copy OOL input (`> 4096B`)!
    let big_payload = Arc::new(vec![0x5Au8; 8192]);
    let ool_va = task.vm.lock().map_ool_readonly(big_payload).unwrap();
    let req_2865 = build_req_2865_connect_method(
        conn_port,
        reply_port,
        0,
        &[23],
        &[],
        ool_va,
        8192,
        64,
        4,
        0,
        0,
    );
    let (inb_out, sc_out, _) =
        parse_2865_connect_method_reply(&srv.handle_request_packet(&task, &req_2865)).unwrap();
    assert_eq!(&inb_out, b"OK_MIG_2865");
    assert_eq!(sc_out, vec![123, 8192]);

    // 3. MIG 2866 (`io_connect_async_method`) -> poll executor -> inspect `OSNotificationHeader64` on `wake_port`!
    let async_ref = [wake_port.raw() as u64, 0xCAFE_1234, 0x9999, 0, 0, 0, 0, 0];
    let req_2866 =
        build_req_2866_connect_async_method(conn_port, reply_port, wake_port, &async_ref, 1, &[6]);
    let rep_2866 = srv.handle_request_packet(&task, &req_2866);
    assert_eq!(MachMsgHeaderWire::decode(&rep_2866).unwrap().msgh_id, 2966);

    // 4. MIG 2881 with no matching services returns `PortName::NULL` (matching XNU `IOService::getMatchingServices`).
    let mut miss = PropMap::new();
    miss.insert("IOProviderClass", OsValue::sym("BNBMouseDevice"));
    let req_miss = build_req_2881_matching_bin(
        main_port,
        reply_port,
        &encode_binary(&miss.into_os_value()).unwrap(),
    );
    let miss_port =
        parse_single_port_complex_reply(&srv.handle_request_packet(&task, &req_miss), 2981)
            .unwrap();
    assert_eq!(miss_port, PortName::NULL);

    exec.run_until_idle();
    let wake_msg = task.ipc.lock().try_recv_message(wake_port).unwrap().unwrap();
    assert_eq!(wake_msg.msgh_id, K_OS_NOTIFICATION_MESSAGE_ID);
    let notif = decode_io_async_completion_payload(&wake_msg.payload).unwrap();
    assert_eq!(notif.async_reference[1], 0xCAFE_1234);
    assert_eq!(notif.result, 0);
    assert_eq!(notif.args, vec![42]);
}

#[test]
fn test_mach_port_peek_mig_3209_empty_and_queued_messages() {
    let reg = IoRegistry::new();
    let exec = Arc::new(KernelExecutor::new());
    let srv = IokitMigServer::new(reg, exec);
    let task = MachTaskContext::new(42, 501, false);
    let (task_port, reply_port, recv_port) = {
        let mut ipc = task.ipc.lock();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 42, uid: 501 }))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        let rcv = ipc.allocate_receive_port();
        (tp, rp, rcv)
    };

    let build_peek_req = |name: PortName, trailer_type: u32, req_seqno: u32, trailer_cnt: u32| {
        let mut req = Vec::with_capacity(48);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 48,
            msgh_remote_port: task_port,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id: MIG_MACH_PORT_PEEK,
        }
        .encode(&mut req);
        req.extend_from_slice(&NDR_RECORD_X86_64);
        req.extend_from_slice(&name.raw().to_le_bytes());
        req.extend_from_slice(&trailer_type.to_le_bytes());
        req.extend_from_slice(&req_seqno.to_le_bytes());
        req.extend_from_slice(&trailer_cnt.to_le_bytes());
        req
    };

    // 1. Empty receive port must return `KERN_FAILURE` (5) — required by Chromium WaitableEvent::PeekPort!
    let rep_empty = srv.handle_request_packet(&task, &build_peek_req(recv_port, 0, 0, 8));
    let hdr_empty = MachMsgHeaderWire::decode(&rep_empty).unwrap();
    assert_eq!(hdr_empty.msgh_id, MIG_MACH_PORT_PEEK + 100);
    assert_eq!(
        i32::from_le_bytes(rep_empty[32..36].try_into().unwrap()),
        KernReturn::Failure.code()
    );

    // 2. Enqueue one message and peek with MACH_RCV_TRAILER_AUDIT (elems=3, 52 bytes) without dequeuing!
    let port_obj = task.ipc.lock().lookup_receive_only(recv_port).unwrap();
    port_obj
        .enqueue_message(MachMessage {
            msgh_bits: 0,
            msgh_id: 0x1234,
            remote_port: PortName::NULL,
            local_port: PortName::NULL,
            payload: vec![0xAA; 16],
        })
        .unwrap();

    let trailer_audit = 3u32 << 24;
    let rep_ok = srv.handle_request_packet(&task, &build_peek_req(recv_port, trailer_audit, 0, 68));
    let hdr_ok = MachMsgHeaderWire::decode(&rep_ok).unwrap();
    assert_eq!(hdr_ok.msgh_id, MIG_MACH_PORT_PEEK + 100);
    assert_eq!(hdr_ok.msgh_size as usize, 52 + 52);
    assert_eq!(i32::from_le_bytes(rep_ok[32..36].try_into().unwrap()), 0); // KERN_SUCCESS
    assert_eq!(u32::from_le_bytes(rep_ok[36..40].try_into().unwrap()), 0); // seqno
    assert_eq!(u32::from_le_bytes(rep_ok[40..44].try_into().unwrap()), 40); // 24 + 16
    assert_eq!(i32::from_le_bytes(rep_ok[44..48].try_into().unwrap()), 0x1234);
    assert_eq!(u32::from_le_bytes(rep_ok[48..52].try_into().unwrap()), 52);
    // Message must still be queued (peek is non-destructive)!
    assert_eq!(port_obj.pending_messages(), 1);

    // 3. Invalid trailer size (< required) returns KERN_INVALID_VALUE (18).
    let rep_bad = srv.handle_request_packet(&task, &build_peek_req(recv_port, trailer_audit, 0, 8));
    assert_eq!(
        i32::from_le_bytes(rep_bad[32..36].try_into().unwrap()),
        KernReturn::InvalidValue.code()
    );
}

#[test]
fn test_vm_map_readonly_named_entry_write_request_returns_kern_invalid_right() {
    let reg = IoRegistry::new();
    let exec = Arc::new(KernelExecutor::new());
    let srv = IokitMigServer::new(reg, exec);
    let task = MachTaskContext::new(43, 501, false);
    let (task_port, reply_port, ro_entry_port) = {
        let mut ipc = task.ipc.lock();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 43, uid: 501 }))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        let entry = Arc::new(rxnu_mach::MachNamedMemoryEntry {
            byte_len: 4096,
            protection: 0x01, // VM_PROT_READ only
            data_offset: 0,
            backing: rxnu_mach::NamedEntryBacking::CopyBytes(Arc::new(vec![0u8; 4096])),
        });
        let ep = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::NamedMemoryEntry(entry)))
            .unwrap();
        (tp, rp, ep)
    };

    // Chromium CheckPlatformHandlePermissionsCorrespondToMode calls vm_map (3812) with
    // cur_prot=RW, max_prot=RW on a RO named entry and requires KERN_INVALID_RIGHT (17).
    let mut req = Vec::with_capacity(100);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: task_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: 3812,
    }
    .encode(&mut req);
    req.extend_from_slice(&1u32.to_le_bytes()); // msgh_descriptor_count
    MachPortDescriptorWire {
        name: ro_entry_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut req);
    req.extend_from_slice(&NDR_RECORD_X86_64);
    req.extend_from_slice(&0u64.to_le_bytes()); // address
    req.extend_from_slice(&4096u64.to_le_bytes()); // size
    req.extend_from_slice(&0u64.to_le_bytes()); // mask
    req.extend_from_slice(&1u32.to_le_bytes()); // VM_FLAGS_ANYWHERE
    req.extend_from_slice(&0u64.to_le_bytes()); // offset
    req.extend_from_slice(&0u32.to_le_bytes()); // copy = FALSE
    req.extend_from_slice(&3u32.to_le_bytes()); // cur_prot = VM_PROT_READ | VM_PROT_WRITE
    req.extend_from_slice(&3u32.to_le_bytes()); // max_prot = VM_PROT_READ | VM_PROT_WRITE
    req.extend_from_slice(&2u32.to_le_bytes()); // VM_INHERIT_NONE
    finalize_mach_msg_size(&mut req);

    let rep = srv.handle_request_packet(&task, &req);
    assert_eq!(
        i32::from_le_bytes(rep[32..36].try_into().unwrap()),
        KernReturn::InvalidRight.code()
    );
}

#[test]
fn test_mig_225_host_set_atm_diagnostic_flag_updates_config_and_enforces_root() {
    let reg = IoRegistry::new();
    let exec = Arc::new(KernelExecutor::new());
    let srv = IokitMigServer::new(reg, exec);

    let build_req_225 = |host_port: PortName, reply_port: PortName, flag: u32| -> Vec<u8> {
        let mut req = Vec::with_capacity(36);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: host_port,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id: MIG_HOST_SET_ATM_DIAGNOSTIC_FLAG,
        }
        .encode(&mut req);
        req.extend_from_slice(&NDR_RECORD_X86_64);
        req.extend_from_slice(&flag.to_le_bytes());
        finalize_mach_msg_size(&mut req);
        req
    };

    // Unprivileged caller (uid=501) receives KERN_NO_ACCESS without mutating atm_diagnostic_config.
    rxnu_hal::mm::set_atm_diagnostic_config(0);
    let user_task = MachTaskContext::new(501, 501, false);
    let (u_host, u_reply) = {
        let mut ipc = user_task.ipc.lock();
        let hp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        (hp, rp)
    };
    let rep_user = srv.handle_request_packet(&user_task, &build_req_225(u_host, u_reply, 0x0200_0001));
    assert_eq!(i32::from_le_bytes(rep_user[20..24].try_into().unwrap()), 325);
    assert_eq!(
        i32::from_le_bytes(rep_user[32..36].try_into().unwrap()),
        KernReturn::NoAccess.code()
    );
    assert_eq!(rxnu_hal::mm::atm_diagnostic_config(), 0);

    // Root caller (uid=0, e.g. diagnosticd) updates global atm_diagnostic_config cleanly.
    let root_task = MachTaskContext::new(100, 0, true);
    let (r_host, r_reply) = {
        let mut ipc = root_task.ipc.lock();
        let hp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        (hp, rp)
    };
    let rep_root = srv.handle_request_packet(&root_task, &build_req_225(r_host, r_reply, 0x0200_0001));
    assert_eq!(i32::from_le_bytes(rep_root[20..24].try_into().unwrap()), 325);
    assert_eq!(
        i32::from_le_bytes(rep_root[32..36].try_into().unwrap()),
        KernReturn::Success.code()
    );
    assert_eq!(rxnu_hal::mm::atm_diagnostic_config(), 0x0200_0001);

    // Reset back to 0 so other tests see a clean default state.
    let rep_clear = srv.handle_request_packet(&root_task, &build_req_225(r_host, r_reply, 0));
    assert_eq!(
        i32::from_le_bytes(rep_clear[32..36].try_into().unwrap()),
        KernReturn::Success.code()
    );
    assert_eq!(rxnu_hal::mm::atm_diagnostic_config(), 0);
}
