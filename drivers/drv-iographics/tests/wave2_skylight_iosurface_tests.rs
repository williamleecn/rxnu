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
    call_uc(
        uc.as_ref(),
        K_IOFB_EXT_SET_HIBERNATE_GAMMA_TABLE_DARWIN24,
        &[3, 256, 10],
        &gamma,
    )
    .unwrap();

    let vsync_port = IpcPort::new_message_queue();
    uc.register_notification_port_arc(4, Arc::clone(&vsync_port), 0xABCD_EF01)
        .unwrap();
    assert!(vsync_port.dequeue_message().is_none());

    fb.notify_vblank_at(33_333_334);
    let msg = vsync_port
        .dequeue_message()
        .expect("vsync OSNotificationHeader64");
    assert_eq!(msg.msgh_id, K_OS_NOTIFICATION_MESSAGE_ID);
    let (sz, ntype, refcon, _content) = decode_os_notification_header64(&msg.payload).unwrap();
    assert_eq!(
        (sz as usize, ntype, refcon),
        (OS_NOTIFICATION_VBL_CONTENT_SIZE, 4, 0xABCD_EF01)
    );

    let _ = uc.client_memory_for_type(K_IOFB_CURSOR_MEMORY, 0).unwrap();
    assert_eq!(
        registry.resource_property("WindowServer"),
        Some(OsValue::Bool(true))
    );
}

#[test]
fn test_iosurface_shared_backing_cross_task_and_ioaccelerator_0x82_zero_copy() {
    let registry = IoRegistry::new();
    let (shared_reg, root_entry, core_entry) = register_shared_iosurface_roots(&registry);
    assert!(root_entry.conforms_to("IOSurfaceRoot"));
    assert!(core_entry.conforms_to("IOCoreSurfaceRoot") && core_entry.conforms_to("IOSurfaceRoot"));

    let ws_creds = TaskCredentials {
        pid: 110,
        uid: 88,
        is_root: false,
    };
    let app_creds = TaskCredentials {
        pid: 220,
        uid: 0,
        is_root: true,
    };
    let ws_uc = root_entry
        .service_instance()
        .unwrap()
        .new_user_client(&ws_creds, 0, None)
        .unwrap();
    let app_uc = root_entry
        .service_instance()
        .unwrap()
        .new_user_client(&app_creds, 0, None)
        .unwrap();

    let create_dict = OsValue::Dict(vec![
        ("IOSurfaceWidth".to_string(), OsValue::u32(64)),
        ("IOSurfaceHeight".to_string(), OsValue::u32(64)),
        ("IOSurfaceBytesPerElement".to_string(), OsValue::u32(4)),
        (
            "IOSurfacePixelFormat".to_string(),
            OsValue::u32(K_IOSURFACE_PIXEL_FORMAT_BGRA),
        ),
    ]);
    let dict_bin = encode_binary(&create_dict).unwrap();
    let (sc_out, st_out) =
        call_uc(app_uc.as_ref(), K_IOSURFACE_SEL_CREATE, &[], &dict_bin).unwrap();
    let sid = sc_out[0] as u32;
    assert!(sid >= 1 && st_out.len() >= K_IOSURFACE_MIN_LOCK_RESULT_SIZE);

    let app_grant = app_uc.client_memory_for_type(sid, 0).unwrap();
    let state_grant = app_uc
        .client_memory_for_type(sid | K_IOSURFACE_MEMTYPE_STATE_PAGE_BIT, 0)
        .unwrap();
    assert!(!app_grant.phys_frames.is_empty() && state_grant.phys_frames.len() == 1);

    assert_eq!(
        call_uc(app_uc.as_ref(), K_IOSURFACE_SEL_LOCK, &[sid as u64, 0], &[])
            .unwrap()
            .0,
        vec![1]
    );
    shared_reg
        .get_surface(sid)
        .unwrap()
        .write_pixels(0, &[0x33, 0x66, 0x99, 0xFF]);
    assert_eq!(
        call_uc(app_uc.as_ref(), K_IOSURFACE_SEL_UNLOCK, &[sid as u64, 0], &[])
            .unwrap()
            .0,
        vec![2]
    );

    let tok = call_uc(
        app_uc.as_ref(),
        K_IOSURFACE_SEL_CREATE_MACH_PORT_EXT,
        &[sid as u64],
        &[],
    )
    .unwrap()
    .0[0];
    let (ws_sc, _) = call_uc(
        ws_uc.as_ref(),
        K_IOSURFACE_SEL_LOOKUP_FROM_MACH_PORT,
        &[tok],
        &[],
    )
    .unwrap();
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
        &[
            K_IOACCEL_RES_TYPE_IOSURFACE as u64,
            sid as u64,
            64,
            64,
            256,
            K_IOSURFACE_PIXEL_FORMAT_BGRA as u64,
        ],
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
    assert_eq!(
        dst_fb.read_bytes_vec(0, 4).unwrap(),
        vec![0x33, 0x66, 0x99, 0xFF]
    );
}

#[test]
fn test_iohid_connect_types_0_1_3_evoffsets_and_selectors_0_to_7() {
    let hid = IoHidSystemService::new();

    let p_uc = hid
        .new_user_client(&TaskCredentials::KERNEL_SELF, K_IOHID_PARAM_CONNECT_TYPE, None)
        .unwrap();
    let s_uc = hid
        .new_user_client(&TaskCredentials::KERNEL_SELF, K_IOHID_SERVER_CONNECT_TYPE, None)
        .unwrap();
    let e_uc = hid
        .new_user_client(
            &TaskCredentials::KERNEL_SELF,
            K_IOHID_EVENT_SYSTEM_CONNECT_TYPE,
            None,
        )
        .unwrap();
    assert_eq!(p_uc.client_class_name(), "IOHIDParamUserClient");
    assert_eq!(s_uc.client_class_name(), "IOHIDUserClient");
    assert_eq!(e_uc.client_class_name(), "IOHIDEventSystemUserClient");
    assert!(p_uc.client_memory_for_type(K_IOHID_GLOBAL_MEMORY, 0).is_err());
    assert_eq!(
        s_uc.client_memory_for_type(K_IOHID_GLOBAL_MEMORY, 0)
            .unwrap()
            .phys_frames,
        e_uc.client_memory_for_type(K_IOHID_GLOBAL_MEMORY, 0)
            .unwrap()
            .phys_frames
    );

    let raw0 = hid.snapshot_ev_globals_bytes();
    assert_eq!(i32::from_le_bytes([raw0[0], raw0[1], raw0[2], raw0[3]]), 8);
    assert_eq!(
        i32::from_le_bytes([raw0[4], raw0[5], raw0[6], raw0[7]]),
        EV_GLOBALS_TOTAL_BYTES as i32
    );

    call_uc(s_uc.as_ref(), K_IOHID_UC_EXT_OPEN, &[0], &[]).unwrap();
    call_uc(
        s_uc.as_ref(),
        K_IOHID_UC_EXT_CREATE_SHMEM,
        &[K_IOHID_CURRENT_SHMEM_VERSION as u64],
        &[],
    )
    .unwrap();
    call_uc(s_uc.as_ref(), K_IOHID_UC_EXT_SET_EVENTS_ENABLE, &[1], &[]).unwrap();
    call_uc(s_uc.as_ref(), K_IOHID_UC_EXT_SET_CURSOR_ENABLE, &[1], &[]).unwrap();
    call_uc(s_uc.as_ref(), K_IOHID_UC_EXT_SET_MOUSE_LOCATION, &[400, 300], &[]).unwrap();
    call_uc(
        s_uc.as_ref(),
        K_IOHID_UC_EXT_POST_EVENT,
        &[NX_LMOUSEDOWN as u64, 400, 300, 0],
        &[],
    )
    .unwrap();

    let (status, _) = call_uc(s_uc.as_ref(), K_IOHID_UC_EXT_GET_BUTTON_EVENT_NUM, &[], &[]).unwrap();
    assert_eq!(
        (status[0], status[1], status[4], status[5], status[6]),
        (0, 1, 400, 300, 1)
    );
    call_uc(s_uc.as_ref(), K_IOHID_UC_EXT_CLOSE, &[], &[]).unwrap();
}

#[test]
fn test_iosurface_honors_explicit_non64_bpr_and_nonplanar_plane_count() {
    let reg = IoRegistry::new();
    let (_shared_reg, root_entry, _) = register_shared_iosurface_roots(&reg);
    let uc = root_entry
        .service_instance()
        .unwrap()
        .new_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .unwrap();

    // 1. Single-plane BGRA with explicit 16-byte-aligned bpr=2416 (SkyLight WSPaddedRowbytes for 603px wide window)
    let single_dict = OsValue::Dict(vec![
        ("IOSurfaceWidth".to_string(), OsValue::u32(603)),
        ("IOSurfaceHeight".to_string(), OsValue::u32(505)),
        ("IOSurfaceBytesPerElement".to_string(), OsValue::u32(4)),
        ("IOSurfaceBytesPerRow".to_string(), OsValue::u32(2416)),
        ("IOSurfacePixelFormat".to_string(), OsValue::u32(K_IOSURFACE_PIXEL_FORMAT_BGRA)),
    ]);
    let (sc1, st1) = call_uc(uc.as_ref(), K_IOSURFACE_SEL_CREATE, &[], &encode_binary(&single_dict).unwrap()).unwrap();
    assert_eq!(sc1[2], 2416, "explicit IOSurfaceBytesPerRow must not be rounded up past caller stride");
    let wire_bpr = u64::from_le_bytes(st1[0x38..0x40].try_into().unwrap());
    let wire_planes = u32::from_le_bytes(st1[0x58..0x5C].try_into().unwrap());
    assert_eq!(wire_bpr, 2416);
    assert_eq!(wire_planes, 0, "non-planar BGRA surface must report plane_count=0 on wire");

    // 2. Two-plane 420v video surface with explicit non-64-aligned plane bpr=540
    let p0 = OsValue::Dict(vec![
        ("IOSurfacePlaneWidth".to_string(), OsValue::u32(540)),
        ("IOSurfacePlaneHeight".to_string(), OsValue::u32(300)),
        ("IOSurfacePlaneBytesPerElement".to_string(), OsValue::u32(1)),
        ("IOSurfacePlaneBytesPerRow".to_string(), OsValue::u32(540)),
        ("IOSurfacePlaneOffset".to_string(), OsValue::u32(0)),
        ("IOSurfacePlaneSize".to_string(), OsValue::u32(540 * 300)),
    ]);
    let p1 = OsValue::Dict(vec![
        ("IOSurfacePlaneWidth".to_string(), OsValue::u32(270)),
        ("IOSurfacePlaneHeight".to_string(), OsValue::u32(150)),
        ("IOSurfacePlaneBytesPerElement".to_string(), OsValue::u32(2)),
        ("IOSurfacePlaneBytesPerRow".to_string(), OsValue::u32(540)),
        ("IOSurfacePlaneOffset".to_string(), OsValue::u32(540 * 300)),
        ("IOSurfacePlaneSize".to_string(), OsValue::u32(540 * 150)),
    ]);
    let planar_dict = OsValue::Dict(vec![
        ("IOSurfaceWidth".to_string(), OsValue::u32(540)),
        ("IOSurfaceHeight".to_string(), OsValue::u32(300)),
        ("IOSurfacePixelFormat".to_string(), OsValue::u32(0x34323076)),
        ("IOSurfacePlaneInfo".to_string(), OsValue::Array(vec![p0, p1])),
    ]);
    let (_sc2, st2) = call_uc(uc.as_ref(), K_IOSURFACE_SEL_CREATE, &[], &encode_binary(&planar_dict).unwrap()).unwrap();
    let p_cnt = u32::from_le_bytes(st2[0x58..0x5C].try_into().unwrap());
    let p0_bpr = u64::from_le_bytes(st2[K_IOSURFACE_CLIENT_HEADER_SIZE + 0x20..K_IOSURFACE_CLIENT_HEADER_SIZE + 0x28].try_into().unwrap());
    let p1_off = u64::from_le_bytes(st2[K_IOSURFACE_CLIENT_HEADER_SIZE + K_IOSURFACE_PLANE_CLIENT_SIZE + 0x18..K_IOSURFACE_CLIENT_HEADER_SIZE + K_IOSURFACE_PLANE_CLIENT_SIZE + 0x20].try_into().unwrap());
    let p1_bpr = u64::from_le_bytes(st2[K_IOSURFACE_CLIENT_HEADER_SIZE + K_IOSURFACE_PLANE_CLIENT_SIZE + 0x20..K_IOSURFACE_CLIENT_HEADER_SIZE + K_IOSURFACE_PLANE_CLIENT_SIZE + 0x28].try_into().unwrap());
    assert_eq!((p_cnt, p0_bpr, p1_bpr, p1_off), (2, 540, 540, 540 * 300));
}

#[test]
fn test_iosurface_darwin25_bulk_attachments_and_cv_bridged_keys() {
    let shared_reg = Arc::new(IoSurfaceSharedRegistry::new());
    let root_svc = IoSurfaceSharedRootService::new(Arc::clone(&shared_reg));
    let uc = root_svc
        .new_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .unwrap();

    // 1. Selector 57 (`IOSurfaceClientSetCoreVideoBridgedKeys`): 12-byte header + serialized key array
    let keys_bin = encode_binary(&OsValue::Array(vec![
        OsValue::string("CVImageBufferYCbCrMatrix"),
        OsValue::string("CVPixelBufferExtendedPixelsBottom"),
    ]))
    .unwrap();
    let mut bridged_in = vec![0u8; 12 + keys_bin.len()];
    bridged_in[12..].copy_from_slice(&keys_bin);
    call_uc(uc.as_ref(), K_IOSURFACE_SEL_SET_COREVIDEO_BRIDGED_KEYS, &[], &bridged_in).unwrap();
    assert_eq!(shared_reg.cv_bridged_keys().len(), 2);

    // 2. Create surface and push 160-byte Darwin 25 bulk attachments (`sid @ 0x98`, `size @ 0x88` = 132 -> `state_page + 0x34`)
    let (sc, _) = call_uc(uc.as_ref(), K_IOSURFACE_SEL_CREATE, &[808, 340, 4], &[]).unwrap();
    let sid = sc[0] as u32;
    let mut bulk1 = vec![0u8; K_IOSURFACE_BULK_WIRE_SIZE_D25];
    // Bit 1 (offset 32..48): ExtendedPixels = [0, 0, 0, 4]
    bulk1[44..48].copy_from_slice(&4u32.to_le_bytes());
    bulk1[0x88..0x90].copy_from_slice(&(K_IOSURFACE_BULK_PAYLOAD_SIZE_D25 as u64).to_le_bytes());
    bulk1[0x90..0x98].copy_from_slice(&(1u64 << 1).to_le_bytes());
    bulk1[0x98..0x9C].copy_from_slice(&sid.to_le_bytes());
    call_uc(uc.as_ref(), K_IOSURFACE_SEL_SET_BULK_ATTACHMENTS, &[], &bulk1).unwrap();

    // Second partial update touching ONLY bit 3 (offset 56, YCbCrMatrix=1) with zeroed bytes 32..48
    // MUST NOT clobber ExtendedPixels written in call 1!
    let mut bulk2 = vec![0u8; K_IOSURFACE_BULK_WIRE_SIZE_D25];
    bulk2[56] = 1;
    bulk2[0x88..0x90].copy_from_slice(&(K_IOSURFACE_BULK_PAYLOAD_SIZE_D25 as u64).to_le_bytes());
    bulk2[0x90..0x98].copy_from_slice(&(1u64 << 3).to_le_bytes());
    bulk2[0x98..0x9C].copy_from_slice(&sid.to_le_bytes());
    call_uc(uc.as_ref(), K_IOSURFACE_SEL_SET_BULK_ATTACHMENTS, &[], &bulk2).unwrap();

    // Verify traps 9 (`RemoveBulkAttachments`) and 8 (`RemoveCoreVideoBridgedValues`) succeed cleanly
    assert_eq!(uc.call_trap(9, sid as u64, 1 << 3, 0, 0, 0, 0).unwrap(), 0);
    assert_eq!(uc.call_trap(8, sid as u64, 0, 0, 0, 0, 0).unwrap(), 0);

    // 3. Verify planar 420v ExtendedPixels + PlaneBase/PlaneSize/Component info + Subsampling wire layout
    let p0 = OsValue::Dict(vec![
        ("IOSurfacePlaneWidth".to_string(), OsValue::u32(808)),
        ("IOSurfacePlaneHeight".to_string(), OsValue::u32(340)),
        ("IOSurfacePlaneBytesPerElement".to_string(), OsValue::u32(1)),
        ("IOSurfacePlaneBytesPerRow".to_string(), OsValue::u32(832)),
        ("IOSurfacePlaneBase".to_string(), OsValue::u32(32)),
        ("IOSurfacePlaneOffset".to_string(), OsValue::u32(2560)),
        ("IOSurfacePlaneSize".to_string(), OsValue::u32(289568)),
        ("IOSurfacePlaneExtendedPixelsOnRight".to_string(), OsValue::u32(2)),
        ("IOSurfacePlaneExtendedPixelsOnBottom".to_string(), OsValue::u32(4)),
        ("IOSurfacePlaneExtendedPixelsOnLeft".to_string(), OsValue::u32(1)),
        ("IOSurfacePlaneExtendedPixelsOnTop".to_string(), OsValue::u32(3)),
        ("IOSurfacePlaneComponentBitDepths".to_string(), OsValue::Array(vec![OsValue::u32(8)])),
        ("IOSurfacePlaneComponentNames".to_string(), OsValue::Array(vec![OsValue::u32(5)])),
        ("IOSurfacePlaneComponentRanges".to_string(), OsValue::Array(vec![OsValue::u32(2)])),
    ]);
    let dict = OsValue::Dict(vec![
        ("IOSurfaceWidth".to_string(), OsValue::u32(808)),
        ("IOSurfaceHeight".to_string(), OsValue::u32(340)),
        ("IOSurfacePixelFormat".to_string(), OsValue::u32(0x34323076)),
        ("IOSurfaceSubsampling".to_string(), OsValue::u32(3)),
        ("IOSurfacePlaneInfo".to_string(), OsValue::Array(vec![p0])),
    ]);
    let (_sc3, st3) = call_uc(uc.as_ref(), K_IOSURFACE_SEL_CREATE, &[], &encode_binary(&dict).unwrap()).unwrap();
    let subsampling = u32::from_le_bytes(st3[0x6C..0x70].try_into().unwrap());
    let b = K_IOSURFACE_CLIENT_HEADER_SIZE;
    let base = u64::from_le_bytes(st3[b + 0x10..b + 0x18].try_into().unwrap());
    let off = u64::from_le_bytes(st3[b + 0x18..b + 0x20].try_into().unwrap());
    let sz = u64::from_le_bytes(st3[b + 0x28..b + 0x30].try_into().unwrap());
    let er = u32::from_le_bytes(st3[b + 0x88..b + 0x8C].try_into().unwrap());
    let eb = u32::from_le_bytes(st3[b + 0x8C..b + 0x90].try_into().unwrap());
    let el = u32::from_le_bytes(st3[b + 0x90..b + 0x94].try_into().unwrap());
    let et = u32::from_le_bytes(st3[b + 0x94..b + 0x98].try_into().unwrap());
    assert_eq!((subsampling, base, off, sz), (3, 32, 2560, 289568));
    assert_eq!((st3[b + 0x38], st3[b + 0x40], st3[b + 0x48]), (8, 5, 2));
    assert_eq!((er, eb, el, et), (2, 4, 1, 3));
}
