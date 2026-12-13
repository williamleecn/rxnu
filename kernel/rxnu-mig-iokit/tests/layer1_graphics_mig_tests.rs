#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use rio_kit::*;
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::*;
use rxnu_mach::{IpcPort, KernReturn, KernelObject, MachMessage, PortName};
use rxnu_mig_iokit::client_wire::*;
use rxnu_mig_iokit::*;
use rxnu_osserialize::{encode_binary, OsValue, PropMap};

struct MockFbUserClient {
    linked_clients: IrqSpinLock<Vec<String>>,
    last_prop_key: IrqSpinLock<Option<String>>,
    notify_port: IrqSpinLock<Option<Arc<IpcPort>>>,
    notify_type: AtomicU32,
    notify_refcon: AtomicU64,
    registry: Arc<IoRegistry>,
}

impl MockFbUserClient {
    fn new(registry: Arc<IoRegistry>) -> Arc<Self> {
        Arc::new(Self {
            linked_clients: IrqSpinLock::new(Vec::new()),
            last_prop_key: IrqSpinLock::new(None),
            notify_port: IrqSpinLock::new(None),
            notify_type: AtomicU32::new(0),
            notify_refcon: AtomicU64::new(0),
            registry,
        })
    }

    fn emit_vblank_notification(&self, seq: u64) -> Result<(), KernReturn> {
        let port = self
            .notify_port
            .lock()
            .clone()
            .ok_or(KernReturn::InvalidRight)?;
        let refcon = self.notify_refcon.load(Ordering::Acquire);
        let mut payload = Vec::with_capacity(16);
        payload.extend_from_slice(&refcon.to_le_bytes());
        payload.extend_from_slice(&seq.to_le_bytes());
        port.enqueue_message(MachMessage {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
            msgh_id: K_OS_NOTIFICATION_MESSAGE_ID,
            remote_port: PortName::NULL,
            local_port: PortName::NULL,
            payload,
        })
    }
}

impl UserClient for MockFbUserClient {
    fn client_class_name(&self) -> &'static str {
        "IOFramebufferUserClient"
    }
    fn method_table(&self) -> &'static [MethodSpec] {
        &[]
    }
    fn call_sync(&self, _selector: u32, _args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        Ok(())
    }
    fn client_memory_for_type(
        &self,
        memory_type: u32,
        _flags: u32,
    ) -> Result<SharedMemGrant, KernReturn> {
        if memory_type == 1 {
            // Simulate kIOFBCursorMemory publishing "WindowServer"
            self.registry.publish_resource("WindowServer");
        }
        Ok(SharedMemGrant {
            phys_frames: vec![0x9000_0000, 0x9000_1000],
            writable: true,
        })
    }
    fn client_memory_attrs(&self, memory_type: u32) -> (MemCacheMode, usize, usize) {
        if memory_type == 0 {
            (MemCacheMode::WriteCombining, 0, 8192)
        } else {
            (MemCacheMode::WriteBack, 64, 2048)
        }
    }
    fn add_client(&self, other: &Arc<dyn UserClient>) -> Result<(), KernReturn> {
        self.linked_clients
            .lock()
            .push(String::from(other.client_class_name()));
        Ok(())
    }
    fn register_notification_port_arc(
        &self,
        notify_type: u32,
        port: Arc<IpcPort>,
        refcon: u64,
    ) -> Result<(), KernReturn> {
        self.notify_type.store(notify_type, Ordering::Release);
        self.notify_refcon.store(refcon, Ordering::Release);
        *self.notify_port.lock() = Some(port);
        Ok(())
    }
    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        if let OsValue::Dict(entries) = props {
            if let Some((k, _)) = entries.first() {
                *self.last_prop_key.lock() = Some(k.clone());
                return Ok(());
            }
        }
        Err(KernReturn::IoBadArgument)
    }
}

struct MockAccelUserClient;
impl UserClient for MockAccelUserClient {
    fn client_class_name(&self) -> &'static str {
        "IGAccelSharedUserClient"
    }
    fn method_table(&self) -> &'static [MethodSpec] {
        &[]
    }
    fn call_sync(&self, _selector: u32, _args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        Ok(())
    }
}

struct MockFbService {
    client: Arc<MockFbUserClient>,
}
impl ServiceInstance for MockFbService {
    fn class_name(&self) -> &'static str {
        "AppleIntelFramebuffer"
    }
    fn superclasses(&self) -> &'static [&'static str] {
        &["IOFramebuffer", "IOGraphicsDevice", "IOService"]
    }
    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::clone(&self.client) as Arc<dyn UserClient>)
    }
}

struct MockDisplayConnectSvc;
impl ServiceInstance for MockDisplayConnectSvc {
    fn class_name(&self) -> &'static str {
        "IODisplayConnect"
    }
}

struct MockAppleDisplaySvc;
impl ServiceInstance for MockAppleDisplaySvc {
    fn class_name(&self) -> &'static str {
        "AppleDisplay"
    }
    fn superclasses(&self) -> &'static [&'static str] {
        &["IODisplay", "IOService"]
    }
}

struct MockAccelService;
impl ServiceInstance for MockAccelService {
    fn class_name(&self) -> &'static str {
        "IntelAccelerator"
    }
    fn superclasses(&self) -> &'static [&'static str] {
        &[
            "IOGraphicsAccelerator2",
            "IOAccelerator2",
            "IOAccelerator",
            "IOService",
        ]
    }
    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(MockAccelUserClient))
    }
}

struct MockHidSystemSvc;
impl ServiceInstance for MockHidSystemSvc {
    fn class_name(&self) -> &'static str {
        "IOHIDSystem"
    }
}

fn push_mig_cstring(buf: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    let cnt = (b.len() + 1) as u32;
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&cnt.to_le_bytes());
    buf.extend_from_slice(b);
    buf.push(0);
    while (buf.len() & 3) != 0 {
        buf.push(0);
    }
}

fn build_req_cstring_arg(
    msgh_id: i32,
    target_port: PortName,
    reply_port: PortName,
    arg: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: target_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    push_mig_cstring(&mut out, arg);
    finalize_mach_msg_size(&mut out);
    out
}

fn parse_mig_u32_reply(reply: &[u8], expected_id: i32) -> u32 {
    let hdr = MachMsgHeaderWire::decode(reply).unwrap();
    assert_eq!(hdr.msgh_id, expected_id);
    assert_eq!(i32::from_le_bytes(reply[32..36].try_into().unwrap()), 0);
    u32::from_le_bytes(reply[36..40].try_into().unwrap())
}

fn parse_mig_cstring_reply(reply: &[u8], expected_id: i32) -> String {
    let hdr = MachMsgHeaderWire::decode(reply).unwrap();
    assert_eq!(hdr.msgh_id, expected_id);
    assert_eq!(i32::from_le_bytes(reply[32..36].try_into().unwrap()), 0);
    let len = u32::from_le_bytes(reply[40..44].try_into().unwrap()) as usize;
    let raw = &reply[44..44 + len];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

#[test]
fn test_mig_2801_2860_graphics_and_hid_conformance_and_superclasses() {
    let reg = IoRegistry::new();
    let fb_uc = MockFbUserClient::new(Arc::clone(&reg));
    let pci = RegistryEntry::new("IGPU@2", "IOPCIDevice", PropMap::new());
    RegistryEntry::attach_child(reg.root(), Arc::clone(&pci));
    let fb = pci.publish_named_child(
        "AppleIntelFramebuffer@0",
        "com.apple.driver.AppleIntelKBLGraphicsFramebuffer",
        Arc::new(MockFbService { client: fb_uc }),
    );
    let conn = fb.publish_child(Arc::new(MockDisplayConnectSvc));
    let disp = conn.publish_child(Arc::new(MockAppleDisplaySvc));
    let accel = pci.publish_child(Arc::new(MockAccelService));
    let hid = reg.root().publish_child(Arc::new(MockHidSystemSvc));

    let srv = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(1001, 501, false);
    let (main_port, reply_port, fb_port, disp_port, accel_port, hid_port) = {
        let mut ipc = task.ipc.lock();
        let mp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        let fp = ipc.insert_send_right(fb.into_service_port()).unwrap();
        let dp = ipc.insert_send_right(disp.into_service_port()).unwrap();
        let ap = ipc.insert_send_right(accel.into_service_port()).unwrap();
        let hp = ipc.insert_send_right(hid.into_service_port()).unwrap();
        (mp, rp, fp, dp, ap, hp)
    };

    // MIG 2801 (`io_object_conforms_to`)
    for (port, cls, expected) in [
        (fb_port, "IOFramebuffer", 1),
        (fb_port, "IOGraphicsDevice", 1),
        (fb_port, "IOService", 1),
        (fb_port, "IOAccelerator", 0),
        (disp_port, "IODisplay", 1),
        (disp_port, "IOFramebuffer", 0),
        (accel_port, "IOGraphicsAccelerator2", 1),
        (accel_port, "IOAccelerator2", 1),
        (accel_port, "IOAccelerator", 1),
        (hid_port, "IOHIDSystem", 1),
        (hid_port, "IOService", 1),
    ] {
        let req = build_req_cstring_arg(MIG_IOKIT_OBJECT_CONFORMS_TO, port, reply_port, cls);
        let rep = srv.handle_request_packet(&task, &req);
        assert_eq!(parse_mig_u32_reply(&rep, 2901), expected, "2801 {cls}");
    }

    // MIG 2860 (`io_object_get_superclass`)
    for (cls, expected_sup) in [
        ("AppleIntelFramebuffer", "IOFramebuffer"),
        ("IOFramebuffer", "IOGraphicsDevice"),
        ("IOGraphicsDevice", "IOService"),
        ("AppleDisplay", "IODisplay"),
        ("IODisplay", "IOService"),
        ("IODisplayConnect", "IOService"),
        ("IODisplayWrangler", "IOService"),
        ("IntelAccelerator", "IOGraphicsAccelerator2"),
        ("IOGraphicsAccelerator2", "IOAccelerator2"),
        ("IOAccelerator2", "IOAccelerator"),
        ("IOAccelerator", "IOService"),
        ("IOHIDSystem", "IOService"),
        ("IOHIDEventService", "IOService"),
        ("IOSurfaceRoot", "IOService"),
        ("IOPCIDevice", "IOService"),
        ("IOMedia", "IOStorage"),
        ("AppleGUIDPartitionScheme", "IOPartitionScheme"),
    ] {
        let req = build_req_cstring_arg(MIG_IOKIT_OBJECT_GET_SUPERCLASS, main_port, reply_port, cls);
        let rep = srv.handle_request_packet(&task, &req);
        assert_eq!(
            parse_mig_cstring_reply(&rep, 2960),
            expected_sup,
            "2860 {cls}"
        );
    }
}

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

    // 1. MIG 2815 (`io_service_open` legacy open) -> 40B complex reply
    let req_2815 = build_req_2815_service_open(fb_svc_port, task_port, reply_port, 0);
    let rep_2815 = srv.handle_request_packet(&task, &req_2815);
    assert_eq!(rep_2815.len(), 40);
    let fb_conn = parse_single_port_complex_reply(&rep_2815, 2915).unwrap();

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

    // 4. MIG 2840 (`io_registry_entry_get_parent_entry`) walks `AppleDisplay -> IODisplayConnect -> FB`
    let req_2840_a = build_req_2840_get_parent_entry(disp_port, reply_port, "IOService");
    let rep_2840_a = srv.handle_request_packet(&task, &req_2840_a);
    let parent1 = parse_single_port_complex_reply(&rep_2840_a, 2940).unwrap();
    let p1_id = parse_2871_entry_id_reply(&srv.handle_request_packet(
        &task,
        &build_req_simple_no_args(MIG_IOKIT_REGISTRY_ENTRY_GET_ID, parent1, reply_port),
    ))
    .unwrap();
    assert_eq!(p1_id, conn_node.entry_id());

    let req_2840_b = build_req_2840_get_parent_entry(parent1, reply_port, "IOService");
    let parent2 =
        parse_single_port_complex_reply(&srv.handle_request_packet(&task, &req_2840_b), 2940)
            .unwrap();
    let p2_id = parse_2871_entry_id_reply(&srv.handle_request_packet(
        &task,
        &build_req_simple_no_args(MIG_IOKIT_REGISTRY_ENTRY_GET_ID, parent2, reply_port),
    ))
    .unwrap();
    assert_eq!(p2_id, fb.entry_id());

    // Root has no parent -> MIG 2840 returns `KernReturn::IoNotFound`
    let req_2840_root = build_req_2840_get_parent_entry(root_port, reply_port, "IOService");
    let rep_2840_root = srv.handle_request_packet(&task, &req_2840_root);
    assert_eq!(
        i32::from_le_bytes(rep_2840_root[32..36].try_into().unwrap()),
        KernReturn::IoNotFound.code()
    );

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
