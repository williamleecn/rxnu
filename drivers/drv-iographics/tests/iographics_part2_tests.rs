#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, Ordering};

use drv_iographics::*;
use rio_kit::*;
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::{KernReturn, PortName};
use rxnu_mig_iokit::client_wire::*;
use rxnu_mig_iokit::*;
use rxnu_osserialize::{OsValue, PropMap};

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
