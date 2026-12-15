#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use drv_iographics::*;
use rio_kit::*;
use rxnu_mach::{IpcPort, KernReturn};
use rxnu_osserialize::{encode_binary, OsValue};

struct MockGopFbBackend {
    vbl_ticks: AtomicU64,
}

impl MockGopFbBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            vbl_ticks: AtomicU64::new(0),
        })
    }
}

impl FramebufferBackend for MockGopFbBackend {
    fn driver_class_name(&self) -> &'static str {
        "AppleGOPFramebuffer"
    }
    fn display_modes(&self) -> Vec<DisplayModeDesc> {
        vec![DisplayModeDesc::simple_32bpp(1, 1280, 800, 60)]
    }
    fn current_mode(&self) -> (i32, i32) {
        (1, 0)
    }
    fn set_display_mode(&self, _mode_id: i32, _depth: i32) -> Result<DisplayModeDesc, KernReturn> {
        Ok(DisplayModeDesc::simple_32bpp(1, 1280, 800, 60))
    }
    fn vram_phys_frames(&self) -> Vec<u64> {
        vec![0xC000_0000, 0xC000_1000]
    }
    fn vram_size_bytes(&self) -> u64 {
        4_096_000
    }
    fn on_vblank_tick(&self) {
        self.vbl_ticks.fetch_add(1, Ordering::AcqRel);
    }
}

struct EmptyFrameAccelBackend;

impl AcceleratorBackend for EmptyFrameAccelBackend {
    fn caps(&self) -> AccelDeviceCaps {
        AccelDeviceCaps {
            driver_class_name: "IntelAccelerator",
            model_name: "Intel UHD 630".to_string(),
            metal_plugin_name: "AppleIntelKBLGraphicsMTLDriver".to_string(),
            metal_plugin_class_name: "MTLIGAccelDevice".to_string(),
            iogl_bundle_name: "AppleIntelKBLGraphicsGLDriver".to_string(),
            accel_types: "IOAccel".to_string(),
            accel_index: 0,
            renderer_id: 0x0102_4500,
            vram_total_mb: 1536,
            vendor_id: 0x8086,
            device_id: 0x3E9B,
            max_buffer_length: 64 * 1024 * 1024,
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
        Ok(AccelResourceDesc {
            resource_id,
            kind,
            size_bytes,
            width,
            height,
            bytes_per_row,
            pixel_format,
            iosurface_id: match kind {
                AccelResourceKind::IoSurface(sid) => Some(sid),
                _ => None,
            },
            gpu_va: K_IOACCEL_GPU_VA_BASE + (resource_id as u64) * 0x10_0000,
            phys_frames: Vec::new(),
        })
    }

    fn submit_command_buffer(&self, _sub: &AccelCommandSubmission) -> Result<u64, KernReturn> {
        Ok(1)
    }

    fn display_pipe_flip(&self, _flip: &AccelDisplayPipeFlip) -> Result<u64, KernReturn> {
        Ok(1)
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

#[test]
fn test_gop_framebuffer_omits_ioaccel_props_and_exports_boot_display_on_index_0() {
    let registry = IoRegistry::new();
    let gop0 = MockGopFbBackend::new();
    let gop1 = MockGopFbBackend::new();

    let tree0 = publish_framebuffer_tree(
        &registry,
        registry.root(),
        Arc::clone(&gop0) as Arc<dyn FramebufferBackend>,
        0,
        None,
    );
    let tree1 = publish_framebuffer_tree(
        &registry,
        registry.root(),
        Arc::clone(&gop1) as Arc<dyn FramebufferBackend>,
        1,
        None,
    );

    let p0 = tree0.fb_entry.snapshot_properties();
    assert!(!p0.contains_key("IOAccelTypes"));
    assert!(!p0.contains_key("IOAccelIndex"));
    assert!(!p0.contains_key("IOAccelRevision"));
    assert_eq!(p0.get("AAPL,boot-display"), Some(&OsValue::Bool(true)));

    let p1 = tree1.fb_entry.snapshot_properties();
    assert!(!p1.contains_key("IOAccelTypes"));
    assert!(!p1.contains_key("AAPL,boot-display"));

    let before0 = gop0.vbl_ticks.load(Ordering::Acquire);
    let ticked = tick_all_framebuffers_vblank(16_666_667);
    assert!(ticked >= 2);
    assert!(gop0.vbl_ticks.load(Ordering::Acquire) > before0);
}

#[test]
fn test_iofb_selector_20_ws_start_and_notify_type_rendezvous_gating() {
    let registry = IoRegistry::new();
    let gop = MockGopFbBackend::new();
    let fb = IoFramebufferService::new(gop as Arc<dyn FramebufferBackend>, 0, &registry);
    let uc = fb
        .new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SERVER_CONNECT_TYPE, None)
        .unwrap();

    call_uc(uc.as_ref(), K_IOFB_EXT_WS_START, &[], &[]).unwrap();
    let gamma = vec![0x22u8; 3 * 256 * 2];
    call_uc(uc.as_ref(), K_IOFB_EXT_WS_START, &[3, 256, 10], &gamma).unwrap();
    assert_eq!(fb.hibernate_gamma_len(), gamma.len());

    call_uc(uc.as_ref(), K_IOFB_EXT_END_CONNECTION_CHANGE, &[], &[]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_PROCESS_CONNECT_CHANGE, &[0], &[]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_HIBERNATE_GAMMA_TABLE_DARWIN24, &[3, 256, 10], &gamma).unwrap();

    let vsync_port = IpcPort::new_message_queue();
    uc.register_notification_port_arc(4, Arc::clone(&vsync_port), 0xABCD_EF01)
        .unwrap();
    assert!(vsync_port.dequeue_message().is_none());

    fb.notify_vblank_at(33_333_334);
    let msg = vsync_port.dequeue_message().expect("vsync OSNotificationHeader64");
    assert_eq!(msg.msgh_id, K_OS_NOTIFICATION_MESSAGE_ID);
    let (sz, ntype, refcon, _content) = decode_os_notification_header64(&msg.payload).unwrap();
    assert_eq!((sz as usize, ntype, refcon), (OS_NOTIFICATION_VBL_CONTENT_SIZE, 4, 0xABCD_EF01));

    let _ = uc.client_memory_for_type(K_IOFB_CURSOR_MEMORY, 0).unwrap();
    assert_eq!(registry.resource_property("WindowServer"), Some(OsValue::Bool(true)));
}

#[test]
fn test_iosurface_shared_backing_cross_task_and_ioaccelerator_0x82_zero_copy() {
    let registry = IoRegistry::new();
    let (shared_reg, root_entry, core_entry) = register_shared_iosurface_roots(&registry);
    assert!(root_entry.conforms_to("IOSurfaceRoot"));
    assert!(core_entry.conforms_to("IOCoreSurfaceRoot") && core_entry.conforms_to("IOSurfaceRoot"));

    let ws_creds = TaskCredentials { pid: 110, uid: 88, is_root: false };
    let app_creds = TaskCredentials { pid: 220, uid: 0, is_root: true };
    let ws_uc = root_entry.service_instance().unwrap().new_user_client(&ws_creds, 0, None).unwrap();
    let app_uc = root_entry.service_instance().unwrap().new_user_client(&app_creds, 0, None).unwrap();

    let create_dict = OsValue::Dict(vec![
        ("IOSurfaceWidth".to_string(), OsValue::u32(64)),
        ("IOSurfaceHeight".to_string(), OsValue::u32(64)),
        ("IOSurfaceBytesPerElement".to_string(), OsValue::u32(4)),
        ("IOSurfacePixelFormat".to_string(), OsValue::u32(K_IOSURFACE_PIXEL_FORMAT_BGRA)),
    ]);
    let dict_bin = encode_binary(&create_dict).unwrap();
    let (sc_out, st_out) = call_uc(app_uc.as_ref(), K_IOSURFACE_SEL_CREATE, &[], &dict_bin).unwrap();
    let sid = sc_out[0] as u32;
    assert!(sid >= 1 && st_out.len() >= K_IOSURFACE_MIN_LOCK_RESULT_SIZE);

    let app_grant = app_uc.client_memory_for_type(sid, 0).unwrap();
    let state_grant = app_uc
        .client_memory_for_type(sid | K_IOSURFACE_MEMTYPE_STATE_PAGE_BIT, 0)
        .unwrap();
    assert!(!app_grant.phys_frames.is_empty() && state_grant.phys_frames.len() == 1);

    assert_eq!(call_uc(app_uc.as_ref(), K_IOSURFACE_SEL_LOCK, &[sid as u64, 0], &[]).unwrap().0, vec![1]);
    shared_reg.get_surface(sid).unwrap().write_pixels(0, &[0x33, 0x66, 0x99, 0xFF]);
    assert_eq!(call_uc(app_uc.as_ref(), K_IOSURFACE_SEL_UNLOCK, &[sid as u64, 0], &[]).unwrap().0, vec![2]);

    let tok = call_uc(app_uc.as_ref(), K_IOSURFACE_SEL_CREATE_MACH_PORT_EXT, &[sid as u64], &[]).unwrap().0[0];
    let (ws_sc, _) = call_uc(ws_uc.as_ref(), K_IOSURFACE_SEL_LOOKUP_FROM_MACH_PORT, &[tok], &[]).unwrap();
    assert_eq!(ws_sc[0] as u32, sid);
    let ws_grant = ws_uc.client_memory_for_type(sid, 0).unwrap();
    assert_eq!(ws_grant.phys_frames, app_grant.phys_frames);

    let accel_svc = IoAcceleratorService::new(Arc::new(EmptyFrameAccelBackend));
    let accel_shared_uc = accel_svc
        .new_user_client(&ws_creds, K_IOACCEL_CONNECT_SHARED, None)
        .unwrap();
    let (res_sc, _) = call_uc(
        accel_shared_uc.as_ref(),
        K_IOACCEL_SHARED_NEW_RESOURCE,
        &[K_IOACCEL_RES_TYPE_IOSURFACE as u64, sid as u64, 64, 64, 256, K_IOSURFACE_PIXEL_FORMAT_BGRA as u64],
        &[],
    )
    .unwrap();
    let res_id = res_sc[0] as u32;
    let accel_grant = accel_shared_uc.client_memory_for_type(res_id, 0).unwrap();
    assert_eq!(accel_grant.phys_frames, app_grant.phys_frames);

    let mut dst_fb = SharedPageBuffer::new(4);
    let copied = shared_reg
        .composite_surface_rect_to_target(sid, 0, 0, 1, 1, &mut dst_fb, 256, 0, 0)
        .unwrap();
    assert_eq!(copied, 4);
    assert_eq!(dst_fb.read_bytes_vec(0, 4).unwrap(), vec![0x33, 0x66, 0x99, 0xFF]);
}

#[test]
fn test_iohid_connect_types_0_1_3_evoffsets_and_selectors_0_to_7() {
    let hid = IoHidSystemService::new();

    let p_uc = hid.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOHID_PARAM_CONNECT_TYPE, None).unwrap();
    let s_uc = hid.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOHID_SERVER_CONNECT_TYPE, None).unwrap();
    let e_uc = hid.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOHID_EVENT_SYSTEM_CONNECT_TYPE, None).unwrap();
    assert_eq!(p_uc.client_class_name(), "IOHIDParamUserClient");
    assert_eq!(s_uc.client_class_name(), "IOHIDUserClient");
    assert_eq!(e_uc.client_class_name(), "IOHIDEventSystemUserClient");
    assert!(p_uc.client_memory_for_type(K_IOHID_GLOBAL_MEMORY, 0).is_err());
    assert_eq!(
        s_uc.client_memory_for_type(K_IOHID_GLOBAL_MEMORY, 0).unwrap().phys_frames,
        e_uc.client_memory_for_type(K_IOHID_GLOBAL_MEMORY, 0).unwrap().phys_frames
    );

    let raw0 = hid.snapshot_ev_globals_bytes();
    assert_eq!(i32::from_le_bytes([raw0[0], raw0[1], raw0[2], raw0[3]]), 8);
    assert_eq!(
        i32::from_le_bytes([raw0[4], raw0[5], raw0[6], raw0[7]]),
        EV_GLOBALS_TOTAL_BYTES as i32
    );

    call_uc(s_uc.as_ref(), K_IOHID_UC_EXT_OPEN, &[0], &[]).unwrap();
    call_uc(s_uc.as_ref(), K_IOHID_UC_EXT_CREATE_SHMEM, &[K_IOHID_CURRENT_SHMEM_VERSION as u64], &[]).unwrap();
    call_uc(s_uc.as_ref(), K_IOHID_UC_EXT_SET_EVENTS_ENABLE, &[1], &[]).unwrap();
    call_uc(s_uc.as_ref(), K_IOHID_UC_EXT_SET_CURSOR_ENABLE, &[1], &[]).unwrap();
    call_uc(s_uc.as_ref(), K_IOHID_UC_EXT_SET_MOUSE_LOCATION, &[400, 300], &[]).unwrap();
    call_uc(s_uc.as_ref(), K_IOHID_UC_EXT_POST_EVENT, &[NX_LMOUSEDOWN as u64, 400, 300, 0], &[]).unwrap();

    let (status, _) = call_uc(s_uc.as_ref(), K_IOHID_UC_EXT_GET_BUTTON_EVENT_NUM, &[], &[]).unwrap();
    assert_eq!((status[0], status[1], status[4], status[5], status[6]), (0, 1, 400, 300, 1));
    call_uc(s_uc.as_ref(), K_IOHID_UC_EXT_CLOSE, &[], &[]).unwrap();
}

struct MockFullGop1280x800Backend;

impl FramebufferBackend for MockFullGop1280x800Backend {
    fn driver_class_name(&self) -> &'static str {
        "AppleGOPFramebuffer"
    }
    fn display_modes(&self) -> Vec<DisplayModeDesc> {
        vec![DisplayModeDesc::simple_32bpp(1, 1280, 800, 60)]
    }
    fn current_mode(&self) -> (i32, i32) {
        (1, 0)
    }
    fn set_display_mode(&self, _mode_id: i32, _depth: i32) -> Result<DisplayModeDesc, KernReturn> {
        Ok(DisplayModeDesc::simple_32bpp(1, 1280, 800, 60))
    }
    fn vram_phys_frames(&self) -> Vec<u64> {
        // 1280 * 800 * 4 = 4,096,000 bytes = 1,000 contiguous 4 KiB pages @ 0xc000_0000
        (0..1000u64).map(|i| 0xC000_0000 + i * 4096).collect()
    }
    fn vram_size_bytes(&self) -> u64 {
        1280 * 800 * 4
    }
}

#[test]
fn test_wave4_iopm_root_domain_mig_and_uid_88_gop_vram_0xc0000000_and_connect_type_3() {
    use rxnu_hal::executor::KernelExecutor;
    use rxnu_mach::vm::MachTaskContext;
    use rxnu_mach::PortName;
    use rxnu_mig_iokit::client_wire::*;
    use rxnu_mig_iokit::*;

    let registry = IoRegistry::new();
    let mig = IokitMigServer::new(Arc::clone(&registry), Arc::new(KernelExecutor::new()));
    let wrangler = IoDisplayWranglerService::new();
    let wrangler_entry = registry.root().publish_named_child(
        "IODisplayWrangler",
        "com.apple.iokit.IOGraphicsFamily",
        Arc::clone(&wrangler) as Arc<dyn ServiceInstance>,
    );
    let (_hid_svc, hid_entry) = publish_hid_system(&registry);
    let (_shared_ios, ios_root_entry, _ios_core) = register_shared_iosurface_roots(&registry);
    let gop_tree = publish_framebuffer_tree(
        &registry,
        registry.root(),
        Arc::new(MockFullGop1280x800Backend),
        0,
        Some(&wrangler),
    );

    // 1) `WindowServer -daemon` running as non-root `_windowserver` (`uid = 88, is_root = false`)!
    let ws_task = MachTaskContext::new(110, 88, false);
    assert_eq!(ws_task.effective_uid(), 88);
    let reply_port = ws_task.ipc.lock().allocate_receive_port();

    // `IORegisterForSystemPower`: match `IOPMrootDomain`, open via MIG 2862, call selectors 3/4/11, map shmem
    let pm_svc_port = ws_task
        .ipc
        .lock()
        .insert_send_right(registry.pm_root_domain_entry().into_service_port())
        .unwrap();
    let pm_conn = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &ws_task,
            &build_req_2862_service_open(pm_svc_port, PortName::NULL, reply_port, 0),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .expect("UID 88 open IOPMrootDomain");

    parse_2865_connect_method_reply(&mig.handle_request_packet(
        &ws_task,
        &build_req_2865_connect_method(pm_conn, reply_port, K_PM_ALLOW_POWER_CHANGE, &[0x1234], &[], 0, 0, 0, 0, 0, 0),
    ))
    .unwrap();
    let (_, sleep_sc, _) = parse_2865_connect_method_reply(&mig.handle_request_packet(
        &ws_task,
        &build_req_2865_connect_method(pm_conn, reply_port, K_PM_GET_SYSTEM_SLEEP_TYPE, &[], &[], 0, 0, 0, 2, 0, 0),
    ))
    .unwrap();
    assert_eq!(sleep_sc, vec![1]);
    let (pm_va, pm_sz) = parse_2863_map_memory_reply(&mig.handle_request_packet(
        &ws_task,
        &build_req_2863_map_memory(pm_conn, PortName::NULL, reply_port, 0, 0),
    ))
    .unwrap();
    assert!(pm_va != 0 && pm_sz == 4096);

    // 2) UID 88 opens `IODisplayWrangler` (MIG 2862)
    let wr_port = ws_task
        .ipc
        .lock()
        .insert_send_right(wrangler_entry.into_service_port())
        .unwrap();
    let wr_conn = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &ws_task,
            &build_req_2862_service_open(wr_port, PortName::NULL, reply_port, 0),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .expect("UID 88 open IODisplayWrangler");
    assert_ne!(wr_conn, PortName::NULL);

    // 3) UID 88 opens `AppleGOPFramebuffer@0` with BOTH `connect_type = 0` AND `connect_type = 3`!
    let fb_svc_port = ws_task
        .ipc
        .lock()
        .insert_send_right(gop_tree.fb_entry.into_service_port())
        .unwrap();
    let fb_shared_v3 = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &ws_task,
            &build_req_2862_service_open(
                fb_svc_port,
                PortName::NULL,
                reply_port,
                K_IOFB_SHARED_CONNECT_TYPE_V3,
            ),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .expect("UID 88 open AppleGOPFramebuffer@0 connect_type = 3");

    let fb_server_v0 = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &ws_task,
            &build_req_2862_service_open(
                fb_svc_port,
                PortName::NULL,
                reply_port,
                K_IOFB_SERVER_CONNECT_TYPE,
            ),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .expect("UID 88 open AppleGOPFramebuffer@0 connect_type = 0");

    // 0-scalar `extGetVRAMMapOffset` (selector 8) succeeds for Apple CoreDisplay
    let (_, vram_off_sc, _) = parse_2865_connect_method_reply(&mig.handle_request_packet(
        &ws_task,
        &build_req_2865_connect_method(
            fb_server_v0,
            reply_port,
            K_IOFB_EXT_GET_VRAM_MAP_OFFSET,
            &[],
            &[],
            0,
            0,
            0,
            1,
            0,
            0,
        ),
    ))
    .expect("0-arg selector 8 extGetVRAMMapOffset");
    assert_eq!(vram_off_sc, vec![0]);

    // `client_memory_for_type(0)` (`kIOFBSystemAperture`) maps physical `0xc0000000` (`4,096,000` bytes) RW!
    let (vram_va, vram_sz) = parse_2863_map_memory_reply(&mig.handle_request_packet(
        &ws_task,
        &build_req_2863_map_memory(fb_server_v0, PortName::NULL, reply_port, K_IOFB_SYSTEM_APERTURE, 0),
    ))
    .expect("UID 88 map kIOFBSystemAperture (0)");
    assert!(vram_va != 0 && vram_sz == 4_096_000);
    // Confirm writable in `ws_task.vm`!
    ws_task
        .vm
        .lock()
        .write_user_bytes(vram_va, &[0xFF, 0xAA, 0x55, 0xFF])
        .expect("Ring 3 UID 88 write into mapped GOP VRAM");

    // `connect_type = 3` (`kIOFBSharedConnectType`, `StdFBShmem_t`) maps shared cursor shmem RW cleanly!
    let (sh_va_100, sh_sz_100) = parse_2863_map_memory_reply(&mig.handle_request_packet(
        &ws_task,
        &build_req_2863_map_memory(fb_shared_v3, PortName::NULL, reply_port, K_IOFB_CURSOR_MEMORY, 0),
    ))
    .expect("UID 88 map StdFBShmem_t via connect_type=3 (100)");
    assert!(sh_va_100 != 0 && sh_sz_100 >= 4096);
    ws_task
        .vm
        .lock()
        .write_user_bytes(sh_va_100, &0i32.to_le_bytes())
        .expect("Ring 3 atomic cursorSema write on connect_type=3 StdFBShmem_t");

    let (sh_va_0, sh_sz_0) = parse_2863_map_memory_reply(&mig.handle_request_packet(
        &ws_task,
        &build_req_2863_map_memory(fb_shared_v3, PortName::NULL, reply_port, 0, 0),
    ))
    .expect("UID 88 map StdFBShmem_t via connect_type=3 (0)");
    assert_eq!(sh_sz_0, sh_sz_100);
    assert!(sh_va_0 != 0);

    // 4) UID 88 opens `IOHIDSystem` & `IOSurfaceRoot` + calls `IOSurfaceSetOwnership` (selector 29)
    let hid_port = ws_task
        .ipc
        .lock()
        .insert_send_right(hid_entry.into_service_port())
        .unwrap();
    let hid_conn = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &ws_task,
            &build_req_2862_service_open(hid_port, PortName::NULL, reply_port, K_IOHID_SERVER_CONNECT_TYPE),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .unwrap();
    assert_ne!(hid_conn, PortName::NULL);

    let ios_creds = TaskCredentials { pid: 110, uid: 88, is_root: false };
    let ios_uc = ios_root_entry
        .service_instance()
        .unwrap()
        .new_user_client(&ios_creds, 0, None)
        .unwrap();
    let (sc, _) = call_uc(ios_uc.as_ref(), K_IOSURFACE_SEL_CREATE, &[64, 64, 4], &[]).unwrap();
    let sid = sc[0];
    call_uc(ios_uc.as_ref(), 29, &[sid, 88], &[]).expect("UID 88 IOSurfaceSetOwnership");
    assert_eq!(call_uc(ios_uc.as_ref(), 19, &[sid], &[]).unwrap().0, vec![0]);
}

#[test]
fn test_coredisplay_x86_64_aperture_0_validate_204b_always_show_0x0f_and_sel21_4scalars() {
    let registry = IoRegistry::new();
    let fb = IoFramebufferService::new(
        Arc::new(MockFullGop1280x800Backend),
        0,
        &registry,
    );
    let ws_creds = TaskCredentials {
        pid: 110,
        uid: 88,
        is_root: false,
    };
    let uc = fb
        .new_user_client(&ws_creds, K_IOFB_SERVER_CONNECT_TYPE, None)
        .unwrap();

    // 1. Selector 8 (`extGetVRAMMapOffset`): CoreDisplay passes `scalars_in = &[0]` (`kIOFBSystemAperture`)
    //    even though `AppleGOPFramebuffer@0` has `mode_id == 1`!
    let (off_sc, _) = call_uc(uc.as_ref(), K_IOFB_EXT_GET_VRAM_MAP_OFFSET, &[0], &[])
        .expect("selector 8 with aperture=0 must not return IoBadArgument");
    assert_eq!(off_sc, vec![0]);

    // 2. Selector 5 (`getInformationForDisplayMode`): `DisplayModeDesc::simple_32bpp` sets `flags == 0x0f`
    //    (including `K_IO_DISPLAY_MODE_ALWAYS_SHOW_FLAG = 0x08`).
    let (_, mode_desc_204) =
        call_uc(uc.as_ref(), K_IOFB_EXT_GET_INFO_FOR_DISPLAY_MODE, &[1], &[]).unwrap();
    assert_eq!(mode_desc_204.len(), IO_FB_DISPLAY_MODE_DESC_SIZE);
    let parsed_desc = IoFbDisplayModeDescription::decode(&mode_desc_204).unwrap();
    assert_eq!(parsed_desc.info.flags, 0x0F);
    assert_ne!(parsed_desc.info.flags & K_IO_DISPLAY_MODE_ALWAYS_SHOW_FLAG, 0);

    // 3. Selector 17 (`0x11`, `validateDetailedTiming`): CoreDisplay `IOFBDriverPreflight` passes 204B (`0xcc`)
    let (_, val_204) = call_uc(
        uc.as_ref(),
        K_IOFB_EXT_VALIDATE_DETAILED_TIMING,
        &[],
        &mode_desc_204,
    )
    .expect("selector 17 must accept 204-byte IoFbDisplayModeDescription");
    assert_eq!(val_204.len(), 204);
    assert_eq!(
        IoFbDisplayModeDescription::decode(&val_204).unwrap(),
        parsed_desc
    );

    // Also test 168-byte `IOTimingInformation` slice (`[36..204]`)
    let (_, val_168) = call_uc(
        uc.as_ref(),
        K_IOFB_EXT_VALIDATE_DETAILED_TIMING,
        &[],
        &mode_desc_204[36..204],
    )
    .expect("selector 17 must accept 168-byte IOTimingInformation");
    assert_eq!(val_168.len(), 168);

    // 4. Selector 21 (`0x15`, `registerForInterruptType`): 4 scalar inputs `[1, 0, machPort, 0x20]`
    call_uc(
        uc.as_ref(),
        K_IOFB_EXT_END_CONNECTION_CHANGE,
        &[1, 0, 0x1303, 0x20],
        &[],
    )
    .expect("selector 21 with 4 scalars from CoreDisplay::Framebuffer must succeed");
}

#[test]
fn test_wave8af_unrestricted_zero_cursor_bounds_preserves_screen_scaling() {
    let registry = IoRegistry::new();
    let (hid, _entry) = publish_hid_system(&registry);
    hid.set_cursor_bounds(IoGBounds {
        minx: 0,
        maxx: 1280,
        miny: 0,
        maxy: 800,
    });
    let uc = hid
        .new_user_client(&TaskCredentials::KERNEL_SELF, K_IOHID_SERVER_CONNECT_TYPE, None)
        .unwrap();

    // CoreDisplay `0x97d21` ("IOHidSetCursorBounds unrestricted") passes `{0, 0, 0, 0}` on selector 6
    let unrestricted = IoGBounds::default().encode();
    call_uc(uc.as_ref(), K_IOHID_UC_SET_CURSOR_BOUNDS, &[], &unrestricted).unwrap();

    // Subsequent VirtIO-Tablet EV_ABS (720, 440) -> (18446, 18044) MUST scale to ~(720, 440), NEVER (0, 0)!
    hid.post_evdev_event(EV_ABS, ABS_X, 18446, 1_000);
    hid.post_evdev_event(EV_ABS, ABS_Y, 18044, 1_001);
    let (sc, _) = call_uc(uc.as_ref(), K_IOHID_UC_EXT_GET_BUTTON_EVENT_NUM, &[], &[]).unwrap();
    let (cx, cy) = (sc[4] as i32, sc[5] as i32);
    assert!((718..=722).contains(&cx), "expected cx ~720, got {}", cx);
    assert!((438..=442).contains(&cy), "expected cy ~440, got {}", cy);
}

#[test]
fn test_darwin24_iosurface_limits_wire_layout_40_bytes() {
    let reg = IoRegistry::new();
    let (_shared_reg, root_node, _core_node) = register_shared_iosurface_roots(&reg);
    let uc = root_node
        .service_instance()
        .unwrap()
        .new_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .unwrap();
    let (sc, lim) = call_uc(uc.as_ref(), K_IOSURFACE_SEL_GET_LIMITS_OR_MACH_PORT, &[], &[]).unwrap();
    assert!(sc.is_empty());
    assert_eq!(lim.len(), K_IOSURFACE_LIMITS_WIRE_SIZE);
    assert_eq!(lim.len(), 0x28);
    assert_eq!(u32::from_le_bytes(lim[0x00..0x04].try_into().unwrap()), 63);
    assert_eq!(u32::from_le_bytes(lim[0x04..0x08].try_into().unwrap()), 63);
    assert_eq!(
        u64::from_le_bytes(lim[0x08..0x10].try_into().unwrap()),
        K_IOSURFACE_MAX_BYTES_PER_ROW
    );
    assert_eq!(
        u64::from_le_bytes(lim[0x10..0x18].try_into().unwrap()),
        K_IOSURFACE_MAX_DIM as u64
    );
    assert_eq!(
        u64::from_le_bytes(lim[0x18..0x20].try_into().unwrap()),
        K_IOSURFACE_MAX_DIM as u64
    );
    assert_eq!(u16::from_le_bytes(lim[0x22..0x24].try_into().unwrap()), 1);
}
