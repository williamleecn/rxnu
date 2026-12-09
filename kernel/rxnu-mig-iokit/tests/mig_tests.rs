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

    exec.run_until_idle();
    let wake_msg = task.ipc.lock().try_recv_message(wake_port).unwrap().unwrap();
    assert_eq!(wake_msg.msgh_id, K_OS_NOTIFICATION_MESSAGE_ID);
    let notif = decode_io_async_completion_payload(&wake_msg.payload).unwrap();
    assert_eq!(notif.async_reference[1], 0xCAFE_1234);
    assert_eq!(notif.result, 0);
    assert_eq!(notif.args, vec![42]);
}
