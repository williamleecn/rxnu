#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use drv_iographics::*;
use rio_kit::*;
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::{KernReturn, PortName};
use rxnu_mig_iokit::client_wire::*;
use rxnu_mig_iokit::*;
use rxnu_osserialize::{encode_binary, OsValue};
use rxnu_osserialize::PropMap;

struct MockAccelBackend {
    allocs: IrqSpinLock<Vec<(u32, AccelResourceKind)>>,
    submissions: IrqSpinLock<Vec<AccelCommandSubmission>>,
    flips: IrqSpinLock<Vec<AccelDisplayPipeFlip>>,
    fence_seq: AtomicU64,
    flip_seq: AtomicU64,
}

impl MockAccelBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            allocs: IrqSpinLock::new(Vec::new()),
            submissions: IrqSpinLock::new(Vec::new()),
            flips: IrqSpinLock::new(Vec::new()),
            fence_seq: AtomicU64::new(100),
            flip_seq: AtomicU64::new(500),
        })
    }
}

impl AcceleratorBackend for MockAccelBackend {
    fn caps(&self) -> AccelDeviceCaps {
        AccelDeviceCaps {
            driver_class_name: "IntelAccelerator",
            model_name: "Intel UHD Graphics 630".to_string(),
            metal_plugin_name: "AppleIntelKBLGraphicsMTLDriver".to_string(),
            metal_plugin_class_name: "MTLIGAccelDevice".to_string(),
            iogl_bundle_name: "AppleIntelKBLGraphicsGLDriver".to_string(),
            accel_types: "IOAccel".to_string(),
            accel_index: 0,
            renderer_id: 0x0102_4500,
            vram_total_mb: 1536,
            vendor_id: 0x8086,
            device_id: 0x3E9B,
            max_buffer_length: 256 * 1024 * 1024,
            supports_metal: true,
        }
    }
    fn alloc_resource(
        &self,
        resource_id: u32,
        kind: AccelResourceKind,
        size_bytes: u64,
        width: u32,
        height: u32,
        bytes_per_row: u32,
        pixel_format: u32,
    ) -> Result<AccelResourceDesc, KernReturn> {
        self.allocs.lock().push((resource_id, kind));
        let iosurface_id = match kind {
            AccelResourceKind::IoSurface(sid) => Some(sid),
            _ => None,
        };
        Ok(AccelResourceDesc {
            resource_id,
            kind,
            size_bytes: size_bytes.max(4096),
            width,
            height,
            bytes_per_row,
            pixel_format,
            iosurface_id,
            gpu_va: K_IOACCEL_GPU_VA_BASE + (resource_id as u64) * 0x10_0000,
            phys_frames: Vec::new(),
        })
    }
    fn submit_command_buffer(&self, sub: &AccelCommandSubmission) -> Result<u64, KernReturn> {
        self.submissions.lock().push(sub.clone());
        Ok(self.fence_seq.fetch_add(1, Ordering::AcqRel))
    }
    fn display_pipe_flip(&self, flip: &AccelDisplayPipeFlip) -> Result<u64, KernReturn> {
        self.flips.lock().push(*flip);
        Ok(self.flip_seq.fetch_add(1, Ordering::AcqRel))
    }
}


fn call_uc(
    uc: &dyn UserClient,
    selector: u32,
    scalars_in: &[u64],
    struct_in: &[u8],
) -> Result<(Vec<u64>, Vec<u8>), KernReturn> {
    let mut scalars_out = Vec::new();
    let mut struct_out = Vec::new();
    let mut args = MethodArgs {
        scalars_in,
        struct_in,
        scalars_out: &mut scalars_out,
        struct_out: &mut struct_out,
    };
    dispatch_sync_checked(uc, selector, &mut args)?;
    Ok((scalars_out, struct_out))
}


fn read_u32_le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn read_i32_le(b: &[u8], o: usize) -> i32 {
    i32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn read_u64_le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]])
}


#[test]
fn test_ioaccelerator_all_connect_types_and_mig_roundtrip() {
    let registry = IoRegistry::new();
    let mig = IokitMigServer::new(Arc::clone(&registry), Arc::new(KernelExecutor::new()));
    let backend = MockAccelBackend::new();
    let accel = IoAcceleratorService::new(Arc::clone(&backend) as Arc<dyn AcceleratorBackend>);
    let accel_entry = registry.root().publish_named_child(
        "IntelAccelerator",
        "com.apple.driver.AppleIntelKBLGraphics",
        Arc::clone(&accel) as Arc<dyn ServiceInstance>,
    );
    accel.bind_entry(&accel_entry);

    assert!(accel_entry.conforms_to("IOGraphicsAccelerator2") && accel_entry.conforms_to("IOAccelerator"));
    let props = accel_entry.snapshot_properties();
    assert_eq!(props.get("IOAccelRevision").and_then(OsValue::as_u64), Some(2));
    assert_eq!(props.get("MetalPluginName").and_then(OsValue::as_str), Some("AppleIntelKBLGraphicsMTLDriver"));

    for &(ctype, cls) in &[
        (K_IOACCEL_CONNECT_SURFACE, "IOAccelSurface"),
        (K_IOACCEL_CONNECT_GL_CONTEXT, "IGAccelGLContext"),
        (K_IOACCEL_CONNECT_2D_CONTEXT, "IGAccel2DContext"),
        (K_IOACCEL_CONNECT_DISPLAY_PIPE, "IOAccelDisplayPipeUserClient2"),
        (K_IOACCEL_CONNECT_DEVICE, "IGAccelDevice"),
        (K_IOACCEL_CONNECT_SHARED, "IGAccelSharedUserClient"),
        (K_IOACCEL_CONNECT_CL_CONTEXT, "IGAccelCLContext"),
        (K_IOACCEL_CONNECT_COMMAND_QUEUE, "IGAccelCommandQueue"),
    ] {
        assert_eq!(accel.new_user_client(&TaskCredentials::KERNEL_SELF, ctype, None).unwrap().client_class_name(), cls);
    }
    assert_eq!(accel.new_user_client(&TaskCredentials::KERNEL_SELF, 3, None).err(), Some(KernReturn::IoBadArgument));

    let shared_uc = accel.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOACCEL_CONNECT_SHARED, None).unwrap();
    let (res_sc, res_st) = call_uc(
        shared_uc.as_ref(),
        K_IOACCEL_SHARED_NEW_RESOURCE,
        &[K_IOACCEL_RES_TYPE_IOSURFACE as u64, 0x42, 1280, 800, 5120, 0x4247_5241],
        &[],
    ).unwrap();
    let res_id = res_sc[0] as u32;
    assert_eq!((res_st.len(), read_u32_le(&res_st, 4)), (24, 1));
    assert_eq!(backend.allocs.lock().as_slice(), &[(res_id, AccelResourceKind::IoSurface(0x42))]);

    let (sh_sc, _) = call_uc(shared_uc.as_ref(), K_IOACCEL_SHARED_CREATE_SHMEM, &[8192], &[]).unwrap();
    let shmem_id = sh_sc[0] as u32;
    assert_eq!(shared_uc.client_memory_for_type(shmem_id, 0).unwrap().phys_frames.len(), 2);

    let ev_id = call_uc(shared_uc.as_ref(), K_IOACCEL_SHARED_CREATE_MTLEVENT, &[], &[]).unwrap().0[0] as u32;
    assert_eq!(call_uc(shared_uc.as_ref(), K_IOACCEL_SHARED_GET_STATE, &[], &[]).unwrap().0, vec![1, 1, 1]);
    assert_eq!(call_uc(shared_uc.as_ref(), K_IOACCEL_KBL_EXT_0, &[], &[]).unwrap().0, vec![0x100, 0x3E9B]);
    assert_eq!(call_uc(shared_uc.as_ref(), K_IOACCEL_TGL_EXT_0, &[], &[]).unwrap().0, vec![0x14, 0x3E9B]);
    call_uc(shared_uc.as_ref(), K_IOACCEL_SHARED_PAGE_OFF_RESOURCE, &[res_id as u64], &[]).unwrap();
    call_uc(shared_uc.as_ref(), K_IOACCEL_SHARED_DELETE_RESOURCE, &[res_id as u64], &[]).unwrap();
    call_uc(shared_uc.as_ref(), K_IOACCEL_SHARED_DESTROY_MTLEVENT, &[ev_id as u64], &[]).unwrap();
    call_uc(shared_uc.as_ref(), K_IOACCEL_SHARED_DESTROY_SHMEM, &[shmem_id as u64], &[]).unwrap();

    let pipe_uc = accel.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOACCEL_CONNECT_DISPLAY_PIPE, None).unwrap();
    assert_eq!(call_uc(pipe_uc.as_ref(), K_IOACCEL_PIPE_SET_TRANSACTION, &[0, 0x42, 1, 0], &[]).unwrap().0, vec![500]);
    assert_eq!(backend.flips.lock()[0].surface_id, 0x42);

    let dev_uc = accel.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOACCEL_CONNECT_DEVICE, None).unwrap();
    assert!(call_uc(dev_uc.as_ref(), K_IOACCEL_DEV_GET_NAME, &[], &[]).unwrap().1.starts_with(b"Intel UHD Graphics 630\0"));

    let task = MachTaskContext::new(77, 0, false);
    let svc_port = task.ipc.lock().insert_send_right(accel_entry.into_service_port()).unwrap();
    let reply_port = task.ipc.lock().allocate_receive_port();
    let fence_port = task.ipc.lock().allocate_receive_port();

    let shared_port = parse_single_port_complex_reply(
        &mig.handle_request_packet(&task, &build_req_2862_service_open(svc_port, PortName::NULL, reply_port, K_IOACCEL_CONNECT_SHARED)),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    ).unwrap();
    let cmdq_port = parse_single_port_complex_reply(
        &mig.handle_request_packet(&task, &build_req_2862_service_open(svc_port, PortName::NULL, reply_port, K_IOACCEL_CONNECT_COMMAND_QUEUE)),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    ).unwrap();

    let add_rep = mig.handle_request_packet(&task, &build_req_2820_connect_add_client(cmdq_port, shared_port, reply_port));
    assert_eq!(read_i32_le(&add_rep, 32), KernReturn::Success.code());
    assert_eq!(accel.linked_client_pairs(), vec![("IGAccelCommandQueue".to_string(), "IGAccelSharedUserClient".to_string())]);

    let n_rep = mig.handle_request_packet(&task, &build_req_2867_set_notification_port(cmdq_port, fence_port, reply_port, 0, 0xFACE_0001));
    assert_eq!(read_i32_le(&n_rep, 32), KernReturn::Success.code());

    let sub_rep = mig.handle_request_packet(
        &task,
        &build_req_2865_connect_method(cmdq_port, reply_port, K_IOACCEL_CMDQ_SUBMIT_COMMAND_BUFFERS, &[1, 0, 64], &[0xCC; 16], 0, 0, 0, 4, 0, 0),
    );
    assert_eq!(parse_2865_connect_method_reply(&sub_rep).unwrap().1, vec![100]);
    let fmsg = task.ipc.lock().try_recv_message(fence_port).unwrap().expect("fence msg");
    assert_eq!((fmsg.msgh_id, read_u64_le(&fmsg.payload, 0), read_u64_le(&fmsg.payload, 8)), (K_IOACCEL_FENCE_NOTIFY_ID, 0xFACE_0001, 100));
}

#[test]
fn test_iohid_system_evglobals_mig_2863_evdev_translation_and_mig_2867() {
    let registry = IoRegistry::new();
    let mig = IokitMigServer::new(Arc::clone(&registry), Arc::new(KernelExecutor::new()));
    let (hid_svc, hid_entry) = publish_hid_system(&registry);

    let match_dict = OsValue::Dict(vec![("IOProviderClass".to_string(), OsValue::string("IOHIDSystem"))]);
    assert!(!encode_binary(&match_dict).unwrap().is_empty());
    assert_eq!(registry.find_matching_services(&match_dict).next().unwrap().entry_id(), hid_entry.entry_id());

    let task = MachTaskContext::new(99, 0, false);
    let svc_port = task.ipc.lock().insert_send_right(hid_entry.into_service_port()).unwrap();
    let reply_port = task.ipc.lock().allocate_receive_port();
    let notify_port = task.ipc.lock().allocate_receive_port();

    let hid_conn = parse_single_port_complex_reply(
        &mig.handle_request_packet(&task, &build_req_2862_service_open(svc_port, PortName::NULL, reply_port, K_IOHID_USER_CONNECT_TYPE)),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    ).unwrap();

    let (mapped_va, mapped_size) = parse_2863_map_memory_reply(
        &mig.handle_request_packet(&task, &build_req_2863_map_memory(hid_conn, PortName::NULL, reply_port, K_IOHID_GLOBAL_MEMORY, 0)),
    ).unwrap();
    assert!(mapped_va != 0 && mapped_size == (EV_GLOBALS_PAGES * 4096) as u64);

    assert_eq!(
        read_i32_le(&mig.handle_request_packet(&task, &build_req_2867_set_notification_port(hid_conn, notify_port, reply_port, 0, 0x1234)), 32),
        KernReturn::Success.code()
    );
    let bounds = IoGBounds { minx: 0, maxx: 1920, miny: 0, maxy: 1080 };
    parse_2865_connect_method_reply(&mig.handle_request_packet(
        &task,
        &build_req_2865_connect_method(hid_conn, reply_port, K_IOHID_UC_SET_CURSOR_BOUNDS, &[], &bounds.encode(), 0, 0, 0, 0, 0, 0),
    )).unwrap();

    hid_svc.post_evdev_event(EV_KEY, 42, 1, 1000);
    hid_svc.post_evdev_event(EV_KEY, 30, 1, 2000);
    hid_svc.post_evdev_event(EV_ABS, ABS_X, 16384, 3000);
    hid_svc.post_evdev_event(EV_KEY, BTN_LEFT, 1, 4000);
    hid_svc.post_evdev_event(EV_REL, REL_X, 15, 5000);
    hid_svc.post_evdev_event(EV_REL, REL_WHEEL, -3, 6000);

    let raw = hid_svc.snapshot_ev_globals_bytes();
    assert_eq!(read_u32_le(&raw, EV_GLOBALS_OFF_STRUCT_SIZE), EV_GLOBALS_TOTAL_BYTES as u32);
    assert_eq!((read_u32_le(&raw, EV_GLOBALS_OFF_EVENT_HEAD), read_u32_le(&raw, EV_GLOBALS_OFF_EVENT_TAIL)), (0, 6));
    assert_eq!((read_u32_le(&raw, EV_GLOBALS_OFF_EVENT_FLAGS), read_u32_le(&raw, EV_GLOBALS_OFF_BUTTONS)), (NX_SHIFTMASK | NX_DEVICELSHIFTKEYMASK, 1));
    assert_eq!(read_u64_le(&raw, EV_GLOBALS_OFF_TOTAL_ENQUEUED), 6);
    assert_eq!((read_u32_le(&raw, EV_GLOBALS_OFF_RING_CAPACITY), read_u32_le(&raw, EV_GLOBALS_OFF_RING_OFFSET)), (EV_GLOBALS_RING_CAPACITY as u32, EV_GLOBALS_HEADER_SIZE as u32));

    let e1 = hid_svc.read_ring_event(1).unwrap();
    assert_eq!((e1.ev_type, e1.data0, e1.flags, e1.uni_chars[0]), (NX_KEYDOWN, 1 | ((b'A' as u64) << 48), NX_SHIFTMASK | NX_DEVICELSHIFTKEYMASK, b'A' as u16));
    let e2 = hid_svc.read_ring_event(2).unwrap();
    assert_eq!(e2.ev_type, NX_MOUSEMOVED);
    assert!((e2.x - 960).abs() <= 1);
    assert_eq!(hid_svc.read_ring_event(3).unwrap().ev_type, NX_LMOUSEDOWN);
    let e4 = hid_svc.read_ring_event(4).unwrap();
    assert_eq!((e4.ev_type, e4.x), (NX_LMOUSEDRAGGED, e2.x + 15));
    let e5 = hid_svc.read_ring_event(5).unwrap();
    assert_eq!((e5.ev_type, e5.data0 as i64), (NX_SCROLLWHEEL, -3));

    for _ in 0..6 {
        let m = task.ipc.lock().try_recv_message(notify_port).unwrap().expect("HID wakeup");
        assert_eq!((m.msgh_id, read_u64_le(&m.payload, 0)), (K_IOHID_EVENT_NOTIFY_ID, 0x1234));
    }

    assert_eq!((evdev_to_mac_keycode(28), evdev_to_mac_keycode(1), evdev_to_mac_keycode(103), evdev_to_mac_keycode(125)), (0x24, 0x35, 0x7E, 0x37));

    let param_uc = hid_svc.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOHID_PARAM_CONNECT_TYPE, None).unwrap();
    assert_eq!(param_uc.client_class_name(), "IOHIDParamUserClient");
    call_uc(param_uc.as_ref(), K_IOHID_PARAM_SET, &[777], b"HIDClickTime").unwrap();
    assert_eq!(call_uc(param_uc.as_ref(), K_IOHID_PARAM_GET, &[], b"HIDClickTime").unwrap().0, vec![777]);
}


#[test]
fn test_ioaccel_kbl_tgl_all_extensions_and_surface_context_pipe() {
    let accel = IoAcceleratorService::new(MockAccelBackend::new());
    let shared = accel.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOACCEL_CONNECT_SHARED, None).unwrap();
    for sel in K_IOACCEL_KBL_EXT_0..=K_IOACCEL_KBL_EXT_7 {
        assert_eq!(call_uc(shared.as_ref(), sel, &[], &[]).unwrap().0[0], sel as u64);
    }
    for sel in K_IOACCEL_TGL_EXT_0..=K_IOACCEL_TGL_EXT_8 {
        assert_eq!(call_uc(shared.as_ref(), sel, &[], &[]).unwrap().0[0], sel as u64);
    }

    let surf = accel.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOACCEL_CONNECT_SURFACE, None).unwrap();
    call_uc(surf.as_ref(), K_IOACCEL_SURF_SET_ID_MODE, &[99, 2], &[]).unwrap();
    call_uc(surf.as_ref(), K_IOACCEL_SURF_SET_SHAPE, &[], &[1, 2, 3, 4]).unwrap();
    assert_eq!(call_uc(surf.as_ref(), K_IOACCEL_SURF_FLUSH, &[], &[]).unwrap().0, vec![1]);
    assert_eq!(call_uc(surf.as_ref(), K_IOACCEL_SURF_READ_LOCK_OPTIONS, &[], &[]).unwrap().0, vec![99, 2]);

    let gl = accel.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOACCEL_CONNECT_GL_CONTEXT, None).unwrap();
    assert_eq!(call_uc(gl.as_ref(), K_IOACCEL_CTX_SUBMIT_DATA_BUFFERS, &[1, 0, 32], &[0x55; 8]).unwrap().0, vec![100]);
    assert_eq!(call_uc(gl.as_ref(), K_IOACCEL_CTX_FINISH, &[], &[]).unwrap().0, vec![1]);
    assert_eq!(call_uc(gl.as_ref(), K_IOACCEL_CTX_RECLAIM_RESOURCES, &[], &[]).unwrap().0, vec![0]);

    let pipe = accel.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOACCEL_CONNECT_DISPLAY_PIPE, None).unwrap();
    call_uc(pipe.as_ref(), K_IOACCEL_PIPE_SET_VBL_ENABLE, &[1], &[]).unwrap();
    assert_eq!(call_uc(pipe.as_ref(), K_IOACCEL_PIPE_GET_CAPABILITY, &[], &[]).unwrap().0, vec![0, 1, 1]);
}

#[test]
fn test_iohid_ring_pop_and_wraparound() {
    let hid = IoHidSystemService::new();
    let uc = hid.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOHID_USER_CONNECT_TYPE, None).unwrap();

    let (sh, _) = call_uc(uc.as_ref(), K_IOHID_UC_CREATE_SHMEM, &[], &[]).unwrap();
    assert_eq!(sh, vec![(EV_GLOBALS_PAGES * 4096) as u64, EV_GLOBALS_RING_CAPACITY as u64, EV_GLOBALS_HEADER_SIZE as u64]);

    for i in 0..245u64 {
        hid.post_evdev_event(EV_KEY, 30, 1, 10_000 + i);
    }
    let (head, tail, total) = hid.event_counts();
    assert_eq!(total, 245);
    assert_ne!(head, tail);

    let (pop_sc, pop_st) = call_uc(uc.as_ref(), K_IOHID_UC_POP_EVENT, &[], &[]).unwrap();
    assert_eq!((pop_sc, pop_st.len()), (vec![1], NX_EQ_ELEMENT_SIZE));
    let popped = NxEventRecord::decode(&pop_st).unwrap();
    assert_eq!((popped.ev_type, popped.data0, popped.uni_chars[0]), (NX_KEYDOWN, 1 | ((b'a' as u64) << 48), b'a' as u16));

    let (st_sc, _) = call_uc(uc.as_ref(), K_IOHID_UC_GET_EVENT_STATUS, &[], &[]).unwrap();
    assert_eq!(st_sc[6], 245);
}

struct DelegatingPciHidDevice {
    hid: IrqSpinLock<Option<Arc<IoHidSystemService>>>,
}

impl ServiceInstance for DelegatingPciHidDevice {
    fn class_name(&self) -> &'static str {
        "IOHIDSystem"
    }
    fn new_user_client(
        &self,
        creds: &TaskCredentials,
        connect_type: u32,
        init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        let svc = self.hid.lock().clone().ok_or(KernReturn::IoUnsupported)?;
        svc.new_user_client(creds, connect_type, init_props)
    }
}

#[test]
fn test_iohid_nxopen_event_status_mig_2809_2862_2817_with_pci_delegator() {
    use rxnu_mach::wire::{
        finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
        MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
    };
    use rxnu_mach::{IpcPort, KernelObject};
    use rxnu_osserialize::decode_binary;

    let registry = IoRegistry::new();
    let pci_bus = RegistryEntry::new("PCI", "AppleACPIPCI", PropMap::new());
    RegistryEntry::attach_child(registry.root(), Arc::clone(&pci_bus));
    let pci_hid_svc = Arc::new(DelegatingPciHidDevice {
        hid: IrqSpinLock::new(None),
    });
    let pci_hid_entry = pci_bus.publish_named_child(
        "virtio-hid@0",
        "com.rxnu.drv.virtio-hid",
        Arc::clone(&pci_hid_svc) as Arc<dyn ServiceInstance>,
    );

    // Publish canonical IOHIDSystem AFTER PCI + virtio-hid (reproducing production_boot order).
    let (hid_svc, hid_entry) = publish_hid_system(&registry);
    *pci_hid_svc.hid.lock() = Some(Arc::clone(&hid_svc));

    // 1. IOServiceMatching("IOHIDSystem") resolves to canonical `/IOResources/IOHIDSystem` FIRST!
    let match_dict = OsValue::Dict(vec![(
        "IOProviderClass".to_string(),
        OsValue::string("IOHIDSystem"),
    )]);
    assert_eq!(
        registry.find_matching_services(&match_dict).next().unwrap().entry_id(),
        hid_entry.entry_id()
    );

    // 2. MIG 2809("IOService:/IOResources/IOHIDSystem") -> MIG 2862(type=0 & type=1) -> MIG 2817 -> MIG 2879("HIDParameters")
    let mig = IokitMigServer::new(Arc::clone(&registry), Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(32, 88, false);
    let main_port = task
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
        .unwrap();
    let reply_port = task.ipc.lock().allocate_receive_port();

    let mut req_2809 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: main_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_REGISTRY_ENTRY_FROM_PATH,
    }
    .encode(&mut req_2809);
    req_2809.extend_from_slice(&NDR_RECORD_X86_64);
    let path_b = b"IOService:/IOResources/IOHIDSystem";
    req_2809.extend_from_slice(&0u32.to_le_bytes());
    req_2809.extend_from_slice(&((path_b.len() + 1) as u32).to_le_bytes());
    req_2809.extend_from_slice(path_b);
    req_2809.push(0);
    while (req_2809.len() & 3) != 0 {
        req_2809.push(0);
    }
    finalize_mach_msg_size(&mut req_2809);
    let svc_port = parse_single_port_complex_reply(
        &mig.handle_request_packet(&task, &req_2809),
        MIG_IOKIT_REGISTRY_ENTRY_FROM_PATH + 100,
    )
    .unwrap();

    // Also verify opening user client on `pci_hid_entry` STILL yields `hid_entry` on MIG 2817!
    let pci_port = task.ipc.lock().insert_send_right(pci_hid_entry.into_service_port()).unwrap();
    for (open_target, conn_type) in [(svc_port, 0u32), (svc_port, 1u32), (pci_port, 1u32)] {
        let conn = parse_single_port_complex_reply(
            &mig.handle_request_packet(
                &task,
                &build_req_2862_service_open(open_target, PortName::NULL, reply_port, conn_type),
            ),
            MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
        )
        .unwrap();

        let mut req_2817 = Vec::new();
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: conn,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id: 2817,
        }
        .encode(&mut req_2817);
        finalize_mach_msg_size(&mut req_2817);
        let owner_port = parse_single_port_complex_reply(
            &mig.handle_request_packet(&task, &req_2817),
            2917,
        )
        .unwrap();
        let port_arc = task.ipc.lock().lookup_send(owner_port).unwrap();
        let kobj = port_arc.kobject();
        let KernelObject::IoService(ops) = kobj else {
            panic!("expected IoService on MIG 2817");
        };
        let owner_entry = ops.as_any().downcast_ref::<RegistryEntry>().unwrap();
        assert_eq!(owner_entry.entry_id(), hid_entry.entry_id());

        let props = owner_entry.snapshot_user_properties();
        assert_eq!(
            props.get("HIDClickTime").and_then(|v| v.as_u64()),
            Some(500_000_000)
        );
        let Some(OsValue::Array(click_space)) = props.get("HIDClickSpace") else {
            panic!("expected 2-element Array for HIDClickSpace");
        };
        assert_eq!(click_space.len(), 2);
        let bin = owner_entry.serialize_properties_binary().unwrap();
        let decoded = decode_binary(&bin).unwrap();
        let hid_params = decoded.dict_get("HIDParameters").expect("HIDParameters dict");
        assert_eq!(hid_params.dict_get("HIDClickTime").and_then(|v| v.as_u64()), Some(500_000_000));
        assert!(matches!(hid_params.dict_get("HIDClickSpace"), Some(OsValue::Array(a)) if a.len() == 2));
    }
}
