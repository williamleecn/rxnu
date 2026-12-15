#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};

use drv_iographics::*;
use rio_kit::*;
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::{KernReturn, PortName};
use rxnu_mig_iokit::client_wire::*;
use rxnu_mig_iokit::*;
use rxnu_osserialize::{encode_binary, OsValue, PropMap};

struct MockFbBackend {
    modes: Vec<DisplayModeDesc>,
    cur_mode: AtomicI32,
    cur_depth: AtomicI32,
    last_cursor_img: IrqSpinLock<Option<(u32, u32, u32, i16, i16, Vec<u8>)>>,
    last_cursor_state: IrqSpinLock<Option<(i32, i32, bool, u32)>>,
    last_gamma: IrqSpinLock<Option<(u32, u32, u32, usize)>>,
    last_clut: IrqSpinLock<Option<(u32, u32, Vec<IoColorEntry>)>>,
    edid: Option<Vec<u8>>,
}

impl MockFbBackend {
    fn new(edid: Option<Vec<u8>>) -> Arc<Self> {
        Arc::new(Self {
            modes: vec![
                DisplayModeDesc::simple_32bpp(1, 1280, 800, 60),
                DisplayModeDesc::simple_32bpp(2, 1920, 1080, 60),
                DisplayModeDesc::simple_32bpp(3, 2560, 1440, 120),
            ],
            cur_mode: AtomicI32::new(1),
            cur_depth: AtomicI32::new(0),
            last_cursor_img: IrqSpinLock::new(None),
            last_cursor_state: IrqSpinLock::new(None),
            last_gamma: IrqSpinLock::new(None),
            last_clut: IrqSpinLock::new(None),
            edid,
        })
    }
}

impl FramebufferBackend for MockFbBackend {
    fn driver_class_name(&self) -> &'static str {
        "AppleIntelFramebuffer"
    }
    fn display_modes(&self) -> Vec<DisplayModeDesc> {
        self.modes.clone()
    }
    fn current_mode(&self) -> (i32, i32) {
        (self.cur_mode.load(Ordering::Acquire), self.cur_depth.load(Ordering::Acquire))
    }
    fn set_display_mode(&self, mode_id: i32, depth: i32) -> Result<DisplayModeDesc, KernReturn> {
        let mode = self.modes.iter().find(|m| m.mode_id == mode_id).copied().ok_or(KernReturn::IoBadArgument)?;
        self.cur_mode.store(mode_id, Ordering::Release);
        self.cur_depth.store(depth, Ordering::Release);
        Ok(mode)
    }
    fn vram_phys_frames(&self) -> Vec<u64> {
        vec![0xC000_0000, 0xC000_1000, 0xC000_2000, 0xC000_3000]
    }
    fn vram_size_bytes(&self) -> u64 {
        64 * 1024 * 1024
    }
    fn vram_aperture_offset(&self, mode_id: i32) -> u64 {
        (mode_id as u64).saturating_mul(0x1000)
    }
    fn edid_bytes(&self) -> Option<Vec<u8>> {
        self.edid.clone()
    }
    fn set_cursor_image(
        &self,
        frame: u32,
        w: u32,
        h: u32,
        hx: i16,
        hy: i16,
        rgba: &[u8],
    ) -> Result<(), KernReturn> {
        *self.last_cursor_img.lock() = Some((frame, w, h, hx, hy, rgba.to_vec()));
        Ok(())
    }
    fn set_cursor_state(&self, x: i32, y: i32, vis: bool, frame: u32) -> Result<(), KernReturn> {
        *self.last_cursor_state.lock() = Some((x, y, vis, frame));
        Ok(())
    }
    fn set_gamma_table(&self, ch: u32, cnt: u32, w: u32, data: &[u8]) -> Result<(), KernReturn> {
        *self.last_gamma.lock() = Some((ch, cnt, w, data.len()));
        Ok(())
    }
    fn set_clut(&self, start: u32, opts: u32, entries: &[IoColorEntry]) -> Result<(), KernReturn> {
        *self.last_clut.lock() = Some((start, opts, entries.to_vec()));
        Ok(())
    }
    fn extra_properties(&self, out: &mut PropMap) {
        out.insert("AAPL,ig-platform-id", OsValue::Data(vec![0x00, 0x00, 0x1B, 0x59]));
    }
}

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
fn test_iofb_all_21_selectors_and_wire_layouts() {
    let registry = IoRegistry::new();
    let backend = MockFbBackend::new(None);
    let fb = IoFramebufferService::new(Arc::clone(&backend) as Arc<dyn FramebufferBackend>, 0, &registry);
    let uc = fb
        .new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SERVER_CONNECT_TYPE, None)
        .expect("server open");
    assert_eq!(uc.client_class_name(), "IOFramebufferUserClient");

    call_uc(uc.as_ref(), K_IOFB_EXT_CREATE_SHARED_CURSOR, &[2, 32, 32], &[]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_CREATE_SHARED_CURSOR, &[(6u64 << 16) | 3, 32, 32], &[]).unwrap();
    assert_eq!(
        call_uc(uc.as_ref(), K_IOFB_EXT_CREATE_SHARED_CURSOR, &[99, 32, 32], &[]),
        Err(KernReturn::IoBadArgument)
    );

    assert_eq!(call_uc(uc.as_ref(), K_IOFB_EXT_GET_DISPLAY_MODE_COUNT, &[], &[]).unwrap().0, vec![3]);
    let mode_ids_raw = call_uc(uc.as_ref(), K_IOFB_EXT_GET_DISPLAY_MODES, &[], &[]).unwrap().1;
    assert_eq!(mode_ids_raw.len(), 12);
    assert_eq!([read_i32_le(&mode_ids_raw, 0), read_i32_le(&mode_ids_raw, 4), read_i32_le(&mode_ids_raw, 8)], [1, 2, 3]);

    let pix_raw = call_uc(uc.as_ref(), K_IOFB_EXT_GET_PIXEL_INFORMATION, &[2, 0, 0], &[]).unwrap().1;
    assert_eq!(pix_raw.len(), 172);
    assert_eq!(&pix_raw[0x58..0x58 + IO_32BPP_DIRECT_PIXELS.len()], IO_32BPP_DIRECT_PIXELS.as_bytes());
    let pix = IoPixelInformation::decode(&pix_raw).unwrap();
    assert_eq!((pix.bytes_per_row, pix.bits_per_pixel, pix.pixel_type), (1920 * 4, 32, 2));
    assert_eq!((pix.component_count, pix.bits_per_component), (3, 8));
    assert_eq!(&pix.component_masks[..3], &[0x00FF_0000, 0x0000_FF00, 0x0000_00FF]);

    assert_eq!(call_uc(uc.as_ref(), K_IOFB_EXT_GET_CURRENT_DISPLAY_MODE, &[], &[]).unwrap().0, vec![1, 0]);
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_STARTUP_DISPLAY_MODE, &[2, 0], &[]).unwrap();
    assert_eq!(fb.startup_mode(), (2, 0));
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_DISPLAY_MODE, &[2u64 | K_IOFB_DISPLAY_MODE_ALIAS_MASK as u64, 0], &[]).unwrap();
    assert_eq!(backend.current_mode(), (2, 0));
    assert_eq!(fb.bounds(), IoGBounds { minx: 0, maxx: 1920, miny: 0, maxy: 1080 });
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_DISPLAY_MODE, &[0, 0], &[]).unwrap();
    assert_eq!(backend.current_mode(), (2, 0));

    let desc_raw = call_uc(uc.as_ref(), K_IOFB_EXT_GET_INFO_FOR_DISPLAY_MODE, &[2], &[]).unwrap().1;
    assert_eq!(desc_raw.len(), 204);
    let expected_pclk: u64 = (1920 + 160) * (1080 + 45) * 60;
    assert_eq!(read_u64_le(&desc_raw, 84), expected_pclk);
    let desc = IoFbDisplayModeDescription::decode(&desc_raw).unwrap();
    assert_eq!((desc.info.nominal_width, desc.info.nominal_height, desc.info.refresh_rate), (1920, 1080, 60 << 16));
    assert_eq!(desc.detailed.pixel_clock, expected_pclk);

    assert_eq!(call_uc(uc.as_ref(), K_IOFB_EXT_GET_VRAM_MAP_OFFSET, &[2], &[]).unwrap().0, vec![0x2000]);

    let b1 = IoGBounds { minx: 0, maxx: 1920, miny: 0, maxy: 1080 };
    let b2 = IoGBounds { minx: 1920, maxx: 3840, miny: 0, maxy: 1080 };
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_BOUNDS, &[], &b1.encode()).unwrap();
    assert_eq!((fb.bounds(), fb.secondary_bounds()), (b1, None));
    let mut dbl = Vec::with_capacity(16);
    dbl.extend_from_slice(&b1.encode());
    dbl.extend_from_slice(&b2.encode());
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_BOUNDS, &[], &dbl).unwrap();
    assert_eq!(fb.secondary_bounds(), Some(b2));

    let cursor_px = vec![0xAAu8; 16 * 16 * 4];
    fb.write_shmem_cursor_frame(1, 16, 16, 4, 5, &cursor_px).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_NEW_CURSOR, &[0, 1, 0], &[]).unwrap();
    let got_cur = backend.last_cursor_img.lock().clone().unwrap();
    assert_eq!((got_cur.0, got_cur.1, got_cur.2, got_cur.3, got_cur.4), (1, 16, 16, 4, 5));
    assert_eq!(got_cur.5, cursor_px);

    let gamma_bytes = vec![0x11u8; 3 * 256 * 2];
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_GAMMA_TABLE, &[3, 256, 10, 0, 1], &gamma_bytes).unwrap();
    assert_eq!(*backend.last_gamma.lock(), Some((3, 256, 10, 1536)));
    assert_eq!(
        call_uc(uc.as_ref(), K_IOFB_EXT_SET_GAMMA_TABLE, &[2, 256, 10, 0, 1], &gamma_bytes),
        Err(KernReturn::IoBadArgument)
    );
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_HIBERNATE_GAMMA_TABLE, &[3, 256, 10], &gamma_bytes).unwrap();
    assert_eq!(fb.hibernate_gamma_len(), 1536);

    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CURSOR_VISIBLE, &[0], &[]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CURSOR_POSITION, &[320, 240, 1], &[]).unwrap();
    assert_eq!(*backend.last_cursor_state.lock(), Some((320, 240, false, 1)));

    call_uc(uc.as_ref(), K_IOFB_EXT_ACKNOWLEDGE_NOTIFICATION, &[], &[]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_ACKNOWLEDGE_NOTIFICATION, &[0x10, 0, 0], &[]).unwrap();
    assert_eq!(fb.ack_notify_mask(), 0x11);
    assert_eq!(
        call_uc(uc.as_ref(), K_IOFB_EXT_ACKNOWLEDGE_NOTIFICATION, &[1, 2, 3, 4], &[]),
        Err(KernReturn::IoBadArgument)
    );
    assert_eq!(
        call_uc(uc.as_ref(), K_IOFB_EXT_SET_COLOR_CONVERT_TABLE, &[], &[]),
        Err(KernReturn::IoUnsupported)
    );

    let entries = [
        IoColorEntry { index: 0, red: 0xFFFF, green: 0, blue: 0x1234 },
        IoColorEntry { index: 1, red: 0, green: 0xFFFF, blue: 0x5678 },
    ];
    let mut clut_raw = Vec::new();
    for e in &entries {
        clut_raw.extend_from_slice(&e.encode());
    }
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CLUT_WITH_ENTRIES, &[0, 1], &clut_raw).unwrap();
    assert_eq!(backend.last_clut.lock().as_ref().unwrap().2, entries);

    let timing_in = DisplayModeDesc::simple_32bpp(2, 1920, 1080, 60).to_detailed_timing_v2();
    let timing_out = call_uc(uc.as_ref(), K_IOFB_EXT_VALIDATE_DETAILED_TIMING, &[], &timing_in.encode()).unwrap().1;
    assert_eq!(timing_out.len(), 160);
    assert_eq!(IoDetailedTimingV2::decode(&timing_out).unwrap(), timing_in);

    for &attr in &[
        K_IO_ATTR_CRSR, K_IO_ATTR_WSRV, K_IO_ATTR_MIRR, K_IO_ATTR_WSCH, K_IO_ATTR_WSED,
        K_IO_ATTR_WSUP, K_IO_ATTR_GSLR, K_IO_ATTR_GSLG, K_IO_ATTR_GSLB, K_IO_ATTR_SOFT,
        K_IO_ATTR_DSTT, K_IO_ATTR_VRR, K_IO_ATTR_FLGS, K_IO_ATTR_DPLY, K_IO_ATTR_PWRD,
    ] {
        assert_eq!(call_uc(uc.as_ref(), K_IOFB_EXT_GET_ATTRIBUTE, &[attr as u64], &[]).unwrap().0.len(), 1);
    }
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_ATTRIBUTE, &[K_IO_ATTR_MIRR as u64, 1], &[]).unwrap();
    assert_eq!(call_uc(uc.as_ref(), K_IOFB_EXT_GET_ATTRIBUTE, &[K_IO_ATTR_MIRR as u64], &[]).unwrap().0, vec![1]);
    assert_eq!(
        call_uc(uc.as_ref(), K_IOFB_EXT_GET_ATTRIBUTE, &[fourcc(b"zzzz") as u64], &[]),
        Err(KernReturn::IoUnsupported)
    );
    uc.client_close();
}

#[test]
fn test_std_fb_shmem_offsets_and_window_server_resource() {
    let registry = IoRegistry::new();
    let fb = IoFramebufferService::new(MockFbBackend::new(None), 0, &registry);
    let uc = fb.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SERVER_CONNECT_TYPE, None).unwrap();

    assert!(!registry.has_resource("WindowServer"));
    let grant = uc.client_memory_for_type(K_IOFB_CURSOR_MEMORY, 0).unwrap();
    assert!(grant.writable && !grant.phys_frames.is_empty());
    assert!(registry.has_resource("WindowServer"));

    assert_eq!(uc.client_memory_attrs(K_IOFB_SYSTEM_APERTURE).0, MemCacheMode::WriteCombining);
    assert_eq!(uc.client_memory_attrs(K_IOFB_VRAM_MEMORY).0, MemCacheMode::WriteCombining);
    assert_eq!(uc.client_memory_attrs(K_IOFB_CURSOR_MEMORY).0, MemCacheMode::WriteBack);

    let bounds = IoGBounds { minx: 10, maxx: 1290, miny: 20, maxy: 820 };
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_BOUNDS, &[], &bounds.encode()).unwrap();
    fb.write_shmem_cursor_frame(0, 32, 32, 7, 9, &[0xFE; 32 * 32 * 4]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_NEW_CURSOR, &[0, 0, 0], &[]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CURSOR_VISIBLE, &[1], &[]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CURSOR_POSITION, &[111, 222, 0], &[]).unwrap();
    fb.notify_vblank();
    fb.notify_vblank();

    let raw = fb.snapshot_shmem_bytes().expect("shmem");
    // 1-byte `cursorShow` at 8, `cursorObscured` at 9, `shieldFlag` at 10, `shielded` at 11, `cursorLoc` at 28
    assert_eq!((read_i32_le(&raw, 0), read_i32_le(&raw, 4), raw[8] as i8), (0, 0, 1));
    assert_eq!((raw[9], raw[10], raw[11]), (0, 0, 0));
    assert_eq!(
        (i16::from_le_bytes([raw[28], raw[29]]), i16::from_le_bytes([raw[30], raw[31]])),
        (111, 222)
    );
    assert_eq!(IoGBounds::decode(&raw[48..56]).unwrap(), bounds);
    assert!(read_u64_le(&raw, 64) > 0 && read_u64_le(&raw, 72) > 0);
    assert_eq!(read_u32_le(&raw, 80), 2);
    assert_eq!((raw[200], raw[201]), (1, 1));
    assert_eq!((u16::from_le_bytes([raw[204], raw[205]]), u16::from_le_bytes([raw[206], raw[207]])), (32, 32));
    assert_eq!((i16::from_le_bytes([raw[220], raw[221]]), i16::from_le_bytes([raw[222], raw[223]])), (7, 9));
    assert_eq!((STD_FB_SHMEM_CURSOR_OFFSET, raw[236]), (236, 0xFE));
    uc.client_close();
}

#[test]
fn test_iofb_exclusive_lock_and_shared_client() {
    let registry = IoRegistry::new();
    let fb = IoFramebufferService::new(MockFbBackend::new(None), 0, &registry);

    assert_eq!(fb.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SHARED_CONNECT_TYPE, None).err(), Some(KernReturn::IoNotOpen));
    assert_eq!(fb.new_user_client(&TaskCredentials::KERNEL_SELF, 9, None).err(), Some(KernReturn::IoBadArgument));

    let server_uc = fb.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SERVER_CONNECT_TYPE, None).unwrap();
    assert!(fb.is_server_open());
    assert_eq!(
        fb.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SERVER_CONNECT_TYPE, None).err(),
        Some(KernReturn::IoExclusiveAccess)
    );

    let shared_uc = fb.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SHARED_CONNECT_TYPE, None).unwrap();
    assert_eq!(shared_uc.client_class_name(), "IOFramebufferSharedUserClient");
    assert!(shared_uc.method_table().is_empty());
    assert_eq!(call_uc(shared_uc.as_ref(), K_IOFB_EXT_GET_CURRENT_DISPLAY_MODE, &[], &[]), Err(KernReturn::IoUnsupported));
    assert_eq!(shared_uc.client_memory_for_type(K_IOFB_SYSTEM_APERTURE, 0).err(), Some(KernReturn::IoUnsupported));
    assert!(!shared_uc.client_memory_for_type(K_IOFB_CURSOR_MEMORY, 0).unwrap().writable);
    assert!(!shared_uc.client_memory_for_type(K_IOFB_VRAM_MEMORY, 0).unwrap().writable);

    server_uc.client_close();
    assert!(!fb.is_server_open());
    assert_eq!(fb.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SHARED_CONNECT_TYPE, None).err(), Some(KernReturn::IoNotOpen));
    fb.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SERVER_CONNECT_TYPE, None).unwrap().client_close();
}

#[test]
fn test_iofb_windowserver_rendezvous_and_vbl_via_mig_2867() {
    let registry = IoRegistry::new();
    let mig = IokitMigServer::new(Arc::clone(&registry), Arc::new(KernelExecutor::new()));
    let wrangler = IoDisplayWranglerService::new();
    let tree = publish_framebuffer_tree(&registry, registry.root(), MockFbBackend::new(None), 0, Some(&wrangler));

    let task = MachTaskContext::new(42, 0, false);
    let svc_port = task.ipc.lock().insert_send_right(tree.fb_entry.into_service_port()).unwrap();
    let reply_port = task.ipc.lock().allocate_receive_port();
    let notify_port = task.ipc.lock().allocate_receive_port();

    let open_rep = mig.handle_request_packet(
        &task,
        &build_req_2862_service_open(svc_port, PortName::NULL, reply_port, K_IOFB_SERVER_CONNECT_TYPE),
    );
    let conn_port = parse_single_port_complex_reply(&open_rep, MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100).unwrap();
    assert!(tree.fb_service.is_server_open());

    let reg_rep = mig.handle_request_packet(
        &task,
        &build_req_2867_set_notification_port(conn_port, notify_port, reply_port, 0, 0xDEAD_BEEF_CAFE_0001),
    );
    assert_eq!(read_i32_le(&reg_rep, 32), KernReturn::Success.code());

    let msg1 = task.ipc.lock().try_recv_message(notify_port).unwrap().expect("rendezvous 1");
    assert_eq!((msg1.msgh_id, msg1.payload.len()), (K_IOFB_NS_RENDEZVOUS, 0));
    let msg2 = task.ipc.lock().try_recv_message(notify_port).unwrap().expect("rendezvous 2");
    assert_eq!((msg2.msgh_id, msg2.payload.len()), (-76, 0));

    let vsync_port = task.ipc.lock().allocate_receive_port();
    let vsync_rep = mig.handle_request_packet(
        &task,
        &build_req_2867_set_notification_port(conn_port, vsync_port, reply_port, fourcc(b"vsnc"), 0xCAFE_BABE_0000_0053),
    );
    assert_eq!(read_i32_le(&vsync_rep, 32), KernReturn::Success.code());

    tree.fb_service.notify_vblank();
    let vbl = task.ipc.lock().try_recv_message(notify_port).unwrap().expect("vbl msg");
    assert_eq!(vbl.msgh_id, K_IOFB_VBL_NOTIFY_ID);
    assert_eq!(read_u64_le(&vbl.payload, 0), 0xDEAD_BEEF_CAFE_0001);

    let vsync_msg = task.ipc.lock().try_recv_message(vsync_port).unwrap().expect("vsync OSNotificationHeader64");
    assert_eq!(vsync_msg.msgh_id, K_OS_NOTIFICATION_MESSAGE_ID);
    let (content_sz, ntype, refcon, content) = decode_os_notification_header64(&vsync_msg.payload).unwrap();
    assert_eq!((content_sz as usize, ntype, refcon), (OS_NOTIFICATION_VBL_CONTENT_SIZE, fourcc(b"vsnc"), 0xCAFE_BABE_0000_0053));
    assert_eq!(read_u32_le(content, 16), 1);

    let close_rep = mig.handle_request_packet(
        &task,
        &build_req_simple_no_args(MIG_IOKIT_SERVICE_CLOSE, conn_port, reply_port),
    );
    assert_eq!(read_i32_le(&close_rep, 32), KernReturn::Success.code());
    assert!(!tree.fb_service.is_server_open());
}

#[test]
fn test_ioregistry_display_tree_edid_and_wrangler() {
    let registry = IoRegistry::new();
    let wrangler = IoDisplayWranglerService::new();
    let wrangler_entry = registry.root().publish_named_child(
        "IODisplayWrangler",
        "com.apple.iokit.IOGraphicsFamily",
        Arc::clone(&wrangler) as Arc<dyn ServiceInstance>,
    );

    let mut edid = synthesize_default_edid_128(2560, 1440, 60, "Studio Disp");
    edid[8..10].copy_from_slice(&0x0610u16.to_be_bytes());
    edid[10..12].copy_from_slice(&0xAE34u16.to_le_bytes());
    edid[12..16].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    edid[21] = 60;
    edid[22] = 34;
    let sum: u8 = edid[..127].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    edid[127] = 0u8.wrapping_sub(sum);

    let parsed = parse_edid_identity(&edid);
    assert!(parsed.checksum_valid);
    assert_eq!((parsed.vendor_id, parsed.product_id, parsed.serial_number), (0x0610, 0xAE34, 0x1234_5678));
    assert_eq!((parsed.width_cm, parsed.height_cm), (60, 34));

    let tree = publish_framebuffer_tree(&registry, registry.root(), MockFbBackend::new(Some(edid.to_vec())), 0, Some(&wrangler));
    assert!(tree.fb_entry.conforms_to("IOFramebuffer") && tree.fb_entry.conforms_to("IOGraphicsDevice"));
    assert!(tree.connect_entry.conforms_to("IODisplayConnect"));
    assert!(tree.display_entry.conforms_to("IODisplay") && tree.display_entry.conforms_to("AppleDisplay"));
    assert!(wrangler_entry.conforms_to("IODisplayWrangler"));

    let fb_props = tree.fb_entry.snapshot_properties();
    assert_eq!(fb_props.get("IOFBGammaWidth").and_then(OsValue::as_u64), Some(10));
    assert_eq!(fb_props.get("IOFBGammaCount").and_then(OsValue::as_u64), Some(256));
    assert_eq!(fb_props.get("IOAccelRevision").and_then(OsValue::as_u64), Some(2));
    assert_eq!(fb_props.get("AAPL,boot-display"), Some(&OsValue::Bool(true)));
    assert!(matches!(fb_props.get("IOFBCursorInfo"), Some(OsValue::Array(arr)) if matches!(arr.as_slice(), [OsValue::Data(d)] if d.len() == IO_HW_CURSOR_DESC_SIZE)));

    let disp_props = tree.display_entry.snapshot_properties();
    assert_eq!(disp_props.get("DisplayVendorID").and_then(OsValue::as_u64), Some(0x0610));
    assert_eq!(disp_props.get("DisplayProductID").and_then(OsValue::as_u64), Some(0xAE34));
    assert_eq!(disp_props.get("DisplaySerialNumber").and_then(OsValue::as_u64), Some(0x1234_5678));
    assert!(matches!(disp_props.get("IODisplayConnectFlags"), Some(OsValue::Data(b)) if b.len() == 4));
    assert!(disp_props.get("IODisplayParameters").and_then(|v| v.dict_get("brightness")).is_some());

    let new_br = OsValue::Dict(vec![("brightness".to_string(), OsValue::u32(512))]);
    tree.display_entry.set_properties(&TaskCredentials::KERNEL_SELF, &new_br).unwrap();
    assert_eq!(tree.display_service.brightness(), 512);

    assert_eq!(wrangler.attached_framebuffers(), vec![tree.fb_entry.entry_id()]);
    let pm = wrangler_entry.snapshot_properties().get("IOPowerManagement").cloned().unwrap();
    assert_eq!(pm.dict_get("MaxPowerState").and_then(OsValue::as_u64), Some(4));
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
fn test_iofb_mig_2863_2865_set_properties_and_cursor_desc_wire() {
    let registry = IoRegistry::new();
    let mig = IokitMigServer::new(Arc::clone(&registry), Arc::new(KernelExecutor::new()));
    let tree = publish_framebuffer_tree(&registry, registry.root(), MockFbBackend::new(None), 0, None);

    let task = MachTaskContext::new(55, 0, false);
    let svc_port = task.ipc.lock().insert_send_right(tree.fb_entry.into_service_port()).unwrap();
    let reply_port = task.ipc.lock().allocate_receive_port();

    let conn_port = parse_single_port_complex_reply(
        &mig.handle_request_packet(&task, &build_req_2862_service_open(svc_port, PortName::NULL, reply_port, K_IOFB_SERVER_CONNECT_TYPE)),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    ).unwrap();

    assert!(!registry.has_resource("WindowServer"));
    let (va, sz) = parse_2863_map_memory_reply(
        &mig.handle_request_packet(&task, &build_req_2863_map_memory(conn_port, PortName::NULL, reply_port, K_IOFB_CURSOR_MEMORY, 0)),
    ).unwrap();
    assert!(va != 0 && sz >= 4096 && registry.has_resource("WindowServer"));

    let (mode_desc, _, _) = parse_2865_connect_method_reply(&mig.handle_request_packet(
        &task,
        &build_req_2865_connect_method(conn_port, reply_port, K_IOFB_EXT_GET_INFO_FOR_DISPLAY_MODE, &[3], &[], 0, 0, 256, 0, 0, 0),
    )).unwrap();
    assert_eq!(mode_desc.len(), 204);
    assert_eq!(read_u64_le(&mode_desc, 84), (2560 + 160) * (1440 + 45) * 120);

    let (pix_buf, _, _) = parse_2865_connect_method_reply(&mig.handle_request_packet(
        &task,
        &build_req_2865_connect_method(conn_port, reply_port, K_IOFB_EXT_GET_PIXEL_INFORMATION, &[3, 0, 0], &[], 0, 0, 256, 0, 0, 0),
    )).unwrap();
    assert_eq!(pix_buf.len(), 172);
    assert_eq!(&pix_buf[0x58..0x58 + 32], IO_32BPP_DIRECT_PIXELS.as_bytes());

    let hc = IoHardwareCursorDescriptor { width: 64, height: 64, bit_depth: 32, flags: 7, ..IoHardwareCursorDescriptor::default() };
    let enc = hc.encode();
    assert_eq!(enc.len(), 104);
    assert_eq!(IoHardwareCursorDescriptor::decode(&enc).unwrap(), hc);

    let mut spb = SharedPageBuffer::new(1);
    let p0 = spb.phys_frames()[0];
    spb.write_u32(16, 0xCAFE_BABE);
    spb.ensure_pages(3);
    assert_eq!((spb.phys_frames().len(), spb.phys_frames()[0], spb.read_u32(16)), (3, p0, Some(0xCAFE_BABE)));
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
