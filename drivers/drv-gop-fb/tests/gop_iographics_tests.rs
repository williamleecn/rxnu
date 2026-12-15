//! External integration tests for UEFI GOP `IOGraphicsFamily` (`AppleGOPFramebuffer` ->
//! `display0` -> `AppleDisplay`) full-VRAM mapping, cursor tracking, `IOFramebufferUserClient`,
//! and WindowServer Mach rendezvous / VBL notifications.

#![forbid(unsafe_code)]

use std::sync::Arc;

use drv_gop_fb::iographics_consts::*;
use drv_gop_fb::{
    register_gop_iographics_framebuffer, GopFramebufferBackend,
};
use drv_iographics::*;
use rio_kit::{
    dispatch_sync_checked, IoRegistry, MethodArgs, ServiceInstance, TaskCredentials, UserClient,
};
use rxnu_hal::boot_proto::{FramebufferInfo, PixelFormat};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::{KernReturn, PortName};
use rxnu_mig_iokit::client_wire::*;
use rxnu_mig_iokit::*;
use rxnu_osserialize::OsValue;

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

fn read_i32_le(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[test]
fn test_gop_full_uefi_vram_removes_64kib_cap_and_caps_at_64mib() {
    // 1280x800x4 = 4,096,000 bytes = 1,000 pages (62.5x larger than old 16-page / 64 KiB cap)
    let fb_info = FramebufferInfo {
        phys_addr: 0xC000_0000,
        size_bytes: 1280 * 800 * 4,
        width: 1280,
        height: 800,
        pixels_per_scanline: 1280,
        format: PixelFormat::Bgrx8888,
    };
    let backend = GopFramebufferBackend::new(fb_info);
    assert_eq!(backend.driver_class_name(), "AppleGOPFramebuffer");
    assert_eq!(backend.vram_size_bytes(), 4_096_000);

    let frames = backend.vram_phys_frames();
    assert_eq!(frames.len(), 1_000);
    assert_eq!(frames[0], 0xC000_0000);
    assert_eq!(frames[1], 0xC000_1000);
    assert_eq!(frames[999], 0xC000_0000 + 999 * (PAGE_SIZE as u64));

    // Padded scanline pitch (`pixels_per_scanline > width`) is respected in bytes_per_row & VRAM
    let padded_info = FramebufferInfo {
        phys_addr: 0xD000_0000,
        size_bytes: 0,
        width: 1366,
        height: 768,
        pixels_per_scanline: 1408,
        format: PixelFormat::Rgbx8888,
    };
    let padded_backend = GopFramebufferBackend::new(padded_info);
    let modes = padded_backend.display_modes();
    assert_eq!(modes.len(), 1);
    assert_eq!(modes[0].bytes_per_row, 1408 * 4);
    assert_eq!(padded_backend.vram_size_bytes(), 1408 * 4 * 768);
    assert_eq!(padded_backend.vram_phys_frames().len(), 1056);

    // Oversized mode (> 64 MiB) is clamped safely at 16,384 pages (64 MiB)
    let huge_info = FramebufferInfo {
        phys_addr: 0xE000_0000,
        size_bytes: 0,
        width: 8192,
        height: 4096,
        pixels_per_scanline: 8192,
        format: PixelFormat::Bgrx8888,
    };
    let huge_backend = GopFramebufferBackend::new(huge_info);
    assert_eq!(huge_backend.vram_phys_frames().len(), GOP_MAX_VRAM_PAGES);
    assert_eq!(huge_backend.vram_size_bytes(), GOP_MAX_VRAM_BYTES);

    // Host/headless fallback when phys_addr == 0 uses SharedPageBuffer cleanly
    let headless_backend = GopFramebufferBackend::new(FramebufferInfo::NONE);
    assert_eq!(headless_backend.vram_phys_frames().len(), GOP_FALLBACK_VRAM_PAGES);
    assert_eq!(
        headless_backend.vram_size_bytes(),
        (GOP_FALLBACK_VRAM_PAGES * PAGE_SIZE) as u64
    );
    let painted = headless_backend.fill_rect(0, 0, 8, 2, 0x00FF_8040).unwrap();
    assert!(painted > 0);
}

#[test]
fn test_gop_ioregistry_tree_edid_and_properties() {
    let registry = IoRegistry::new();
    let wrangler = IoDisplayWranglerService::new();
    let fb_info = FramebufferInfo {
        phys_addr: 0xC000_0000,
        size_bytes: 1280 * 800 * 4,
        width: 1280,
        height: 800,
        pixels_per_scanline: 1280,
        format: PixelFormat::Rgbx8888,
    };

    let tree = register_gop_iographics_framebuffer(&registry, fb_info, Some(&wrangler))
        .expect("register GOP IOGraphics tree");

    assert_eq!(tree.fb_entry.name(), "AppleGOPFramebuffer@0");
    assert!(tree.fb_entry.conforms_to("AppleGOPFramebuffer"));
    assert!(tree.fb_entry.conforms_to("IOFramebuffer"));
    assert!(tree.fb_entry.conforms_to("IOGraphicsDevice"));
    assert!(tree.fb_entry.conforms_to("IOService"));

    assert_eq!(tree.connect_entry.name(), "display0");
    assert!(tree.connect_entry.conforms_to("IODisplayConnect"));

    assert_eq!(tree.display_entry.name(), "AppleDisplay");
    assert!(tree.display_entry.conforms_to("AppleDisplay"));
    assert!(tree.display_entry.conforms_to("IODisplay"));

    assert_eq!(wrangler.attached_framebuffers(), vec![tree.fb_entry.entry_id()]);

    // Verify IORegistry IOProviderClass matching for all three classes
    for cls in ["IOFramebuffer", "IODisplayConnect", "AppleDisplay"] {
        let dict = OsValue::Dict(vec![("IOProviderClass".to_string(), OsValue::string(cls))]);
        let iter = registry.find_matching_services(&dict);
        assert!(iter.next().is_some(), "expected match for {}", cls);
        assert!(iter.next().is_none(), "expected single match for {}", cls);
    }

    let fb_props = tree.fb_entry.snapshot_properties();
    assert_eq!(
        fb_props.get("FramebufferPhysAddr").and_then(OsValue::as_u64),
        Some(0xC000_0000)
    );
    assert_eq!(fb_props.get("Width").and_then(OsValue::as_u64), Some(1280));
    assert_eq!(fb_props.get("Height").and_then(OsValue::as_u64), Some(800));
    assert_eq!(
        fb_props.get("PixelsPerScanline").and_then(OsValue::as_u64),
        Some(1280)
    );
    assert_eq!(fb_props.get("BitsPerPixel").and_then(OsValue::as_u64), Some(32));
    assert_eq!(
        fb_props.get("PixelFormat").and_then(OsValue::as_str),
        Some("RGBX8888")
    );
    assert_eq!(
        fb_props.get("RXNU_GOP_VRAMBytes").and_then(OsValue::as_u64),
        Some(4_096_000)
    );
    assert_eq!(
        fb_props.get("IOFBMemorySize").and_then(OsValue::as_u64),
        Some(4_096_000)
    );
    assert_eq!(
        fb_props.get("RXNU_GOP_Primary"),
        Some(&OsValue::Bool(true))
    );

    // Verify AppleDisplay EDID & parameters
    let disp_props = tree.display_entry.snapshot_properties();
    let Some(OsValue::Data(edid)) = disp_props.get("IODisplayEDID") else {
        panic!("missing IODisplayEDID");
    };
    assert_eq!(edid.len(), EDID_BLOCK_SIZE);
    let parsed = parse_edid_identity(edid);
    assert!(parsed.checksum_valid);
    assert!(disp_props.get("DisplayVendorID").is_some());
    assert!(disp_props.get("DisplayProductID").is_some());
    assert!(disp_props.get("IODisplayConnectFlags").is_some());
    assert!(disp_props
        .get("IODisplayParameters")
        .and_then(|v| v.dict_get("brightness"))
        .is_some());
}

#[test]
fn test_gop_user_client_modes_cursor_vram_mapping_and_windowserver_rendezvous() {
    let registry = IoRegistry::new();
    let fb_info = FramebufferInfo {
        phys_addr: 0xC000_0000,
        size_bytes: 1280 * 800 * 4,
        width: 1280,
        height: 800,
        pixels_per_scanline: 1280,
        format: PixelFormat::Bgrx8888,
    };

    // Instantiate backend directly so we can inspect cursor telemetry snapshots too
    let backend = GopFramebufferBackend::new(fb_info);
    let tree = publish_framebuffer_tree(
        &registry,
        registry.root(),
        Arc::clone(&backend) as Arc<dyn FramebufferBackend>,
        0,
        None,
    );

    let uc = tree
        .fb_service
        .new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SERVER_CONNECT_TYPE, None)
        .expect("open IOFramebufferUserClient");
    assert_eq!(uc.client_class_name(), "IOFramebufferUserClient");

    // extGetCurrentDisplayMode -> (1, 0)
    let (cur_sc, _) = call_uc(uc.as_ref(), K_IOFB_EXT_GET_CURRENT_DISPLAY_MODE, &[], &[]).unwrap();
    assert_eq!(cur_sc, vec![1, 0]);

    // extGetPixelInformation -> exact 172B wire struct
    let (_, pix_raw) =
        call_uc(uc.as_ref(), K_IOFB_EXT_GET_PIXEL_INFORMATION, &[1, 0, 0], &[]).unwrap();
    assert_eq!(pix_raw.len(), IO_PIXEL_INFORMATION_SIZE);
    assert_eq!(
        &pix_raw[IO_PIXEL_INFORMATION_FORMAT_OFFSET
            ..IO_PIXEL_INFORMATION_FORMAT_OFFSET + IO_32BPP_DIRECT_PIXELS.len()],
        IO_32BPP_DIRECT_PIXELS.as_bytes()
    );
    let pix = IoPixelInformation::decode(&pix_raw).unwrap();
    assert_eq!((pix.bytes_per_row, pix.bits_per_pixel), (1280 * 4, 32));

    // extGetInformationForDisplayMode -> exact 204B wire struct
    let (_, desc_raw) =
        call_uc(uc.as_ref(), K_IOFB_EXT_GET_INFO_FOR_DISPLAY_MODE, &[1], &[]).unwrap();
    assert_eq!(desc_raw.len(), IO_FB_DISPLAY_MODE_DESC_SIZE);
    let desc = IoFbDisplayModeDescription::decode(&desc_raw).unwrap();
    assert_eq!((desc.info.nominal_width, desc.info.nominal_height), (1280, 800));
    assert_eq!(desc.info.refresh_rate, 60 << 16);
    assert_eq!(
        desc.info.flags,
        K_IO_DISPLAY_MODE_VALID_FLAG
            | K_IO_DISPLAY_MODE_SAFE_FLAG
            | K_IO_DISPLAY_MODE_DEFAULT_FLAG
    );

    // extSetDisplayMode: accepts mode 0/1 with depth 0, rejects unsupported modes/depths
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_DISPLAY_MODE, &[1, 0], &[]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_DISPLAY_MODE, &[0, 0], &[]).unwrap();
    assert_eq!(
        call_uc(uc.as_ref(), K_IOFB_EXT_SET_DISPLAY_MODE, &[2, 0], &[]),
        Err(KernReturn::IoBadArgument)
    );
    assert_eq!(
        call_uc(uc.as_ref(), K_IOFB_EXT_SET_DISPLAY_MODE, &[1, 1], &[]),
        Err(KernReturn::IoBadArgument)
    );

    // Cursor lifecycle: extCreateSharedCursor -> write cursor pixels -> extSetNewCursor
    // -> extSetCursorVisible -> extSetCursorPosition
    call_uc(uc.as_ref(), K_IOFB_EXT_CREATE_SHARED_CURSOR, &[2, 32, 32], &[]).unwrap();
    let cursor_rgba = vec![0xA5u8; 16 * 16 * 4];
    tree.fb_service
        .write_shmem_cursor_frame(0, 16, 16, 3, 5, &cursor_rgba)
        .unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_NEW_CURSOR, &[0, 0, 0], &[]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CURSOR_VISIBLE, &[0], &[]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CURSOR_POSITION, &[420, 310, 0], &[]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CURSOR_VISIBLE, &[1], &[]).unwrap();

    let snap = backend.cursor_snapshot();
    assert_eq!((snap.width, snap.height), (16, 16));
    assert_eq!((snap.hot_x, snap.hot_y), (3, 5));
    assert_eq!((snap.x, snap.y), (420, 310));
    assert!(snap.visible);
    assert_eq!(snap.image, cursor_rgba);
    assert_eq!(snap.image_updates, 1);
    assert_eq!(snap.state_updates, 3);

    // client_memory_for_type(0 / 100 / 110): full VRAM frames & WindowServer publication
    assert!(!registry.has_resource("WindowServer"));
    let ap_grant = uc.client_memory_for_type(K_IOFB_SYSTEM_APERTURE, 0).unwrap();
    assert_eq!(ap_grant.phys_frames.len(), 1_000);
    assert_eq!(ap_grant.phys_frames[0], 0xC000_0000);
    assert!(ap_grant.writable);

    let vram_grant = uc.client_memory_for_type(K_IOFB_VRAM_MEMORY, 0).unwrap();
    assert_eq!(vram_grant.phys_frames.len(), 1_000);
    assert_eq!(vram_grant.phys_frames[999], 0xC000_0000 + 999 * 4096);

    let cursor_grant = uc.client_memory_for_type(K_IOFB_CURSOR_MEMORY, 0).unwrap();
    assert!(!cursor_grant.phys_frames.is_empty());
    assert!(registry.has_resource("WindowServer"));

    uc.client_close();
    assert!(!tree.fb_service.is_server_open());

    // End-to-end MIG 2862 + 2867 WindowServer rendezvous & VBL notification
    let mig = IokitMigServer::new(Arc::clone(&registry), Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(101, 0, false);
    let svc_port = task
        .ipc
        .lock()
        .insert_send_right(tree.fb_entry.into_service_port())
        .unwrap();
    let reply_port = task.ipc.lock().allocate_receive_port();
    let notify_port = task.ipc.lock().allocate_receive_port();

    let open_rep = mig.handle_request_packet(
        &task,
        &build_req_2862_service_open(
            svc_port,
            PortName::NULL,
            reply_port,
            K_IOFB_SERVER_CONNECT_TYPE,
        ),
    );
    let conn_port =
        parse_single_port_complex_reply(&open_rep, MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100).unwrap();

    let reg_rep = mig.handle_request_packet(
        &task,
        &build_req_2867_set_notification_port(
            conn_port,
            notify_port,
            reply_port,
            0,
            0x00C0_FFEE_1234_5678,
        ),
    );
    assert_eq!(read_i32_le(&reg_rep, 32), KernReturn::Success.code());

    let msg1 = task
        .ipc
        .lock()
        .try_recv_message(notify_port)
        .unwrap()
        .expect("rendezvous msg 1");
    assert_eq!(msg1.msgh_id, K_IOFB_NS_RENDEZVOUS);
    let msg2 = task
        .ipc
        .lock()
        .try_recv_message(notify_port)
        .unwrap()
        .expect("rendezvous msg 2");
    assert_eq!(msg2.msgh_id, K_IOFB_NS_REV_ID);

    tree.fb_service.notify_vblank();
    let vbl = task
        .ipc
        .lock()
        .try_recv_message(notify_port)
        .unwrap()
        .expect("vbl notification");
    assert_eq!(vbl.msgh_id, K_IOFB_VBL_NOTIFY_ID);
    assert_eq!(read_u64_le(&vbl.payload, 0), 0x00C0_FFEE_1234_5678);
}

#[test]
fn test_gop_cursor_save_under_restore_and_concurrent_repaint_guard() {
    let registry = IoRegistry::new();
    // 64x64x4 = 16,384 bytes (exact 4-page GOP_FALLBACK_VRAM_PAGES headless buffer)
    let fb_info = FramebufferInfo {
        phys_addr: 0,
        size_bytes: 64 * 64 * 4,
        width: 64,
        height: 64,
        pixels_per_scanline: 64,
        format: PixelFormat::Bgrx8888,
    };
    let backend = GopFramebufferBackend::new(fb_info);
    let bg_pixel = u32::from_le_bytes([76, 76, 78, 0xFF]); // RecoveryOS charcoal BGRX
    backend.fill_rect(0, 0, 64, 64, bg_pixel).unwrap();
    assert_eq!(backend.read_pixel(10, 12), Some(bg_pixel));

    let tree = publish_framebuffer_tree(
        &registry,
        registry.root(),
        Arc::clone(&backend) as Arc<dyn FramebufferBackend>,
        0,
        None,
    );
    let uc = tree
        .fb_service
        .new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SERVER_CONNECT_TYPE, None)
        .unwrap();

    call_uc(uc.as_ref(), K_IOFB_EXT_CREATE_SHARED_CURSOR, &[2, 16, 16], &[]).unwrap();
    // 2x2 cursor: top-left opaque white, top-right transparent, bottom-left opaque black, bottom-right 50% shadow
    let cursor_bgra: Vec<u8> = vec![
        255, 255, 255, 255,   0, 0, 0, 0,
        0,   0,   0,   255,   0, 0, 0, 128,
    ];
    tree.fb_service
        .write_shmem_cursor_frame(0, 2, 2, 0, 0, &cursor_bgra)
        .unwrap();

    // Move cursor to (10, 12) WITHOUT calling selector 10 first -> lazy-syncs from StdFBShmem_t & blits!
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CURSOR_POSITION, &[10, 12, 0], &[]).unwrap();
    assert_eq!(backend.read_pixel(10, 12), Some(u32::from_le_bytes([255, 255, 255, 0xFF])));
    assert_eq!(backend.read_pixel(11, 12), Some(bg_pixel)); // transparent pixel untouched
    assert_eq!(backend.read_pixel(10, 13), Some(u32::from_le_bytes([0, 0, 0, 0xFF])));
    let shadow_px = backend.read_pixel(11, 13).unwrap().to_le_bytes();
    assert!(shadow_px[0] < 45 && shadow_px[0] > 30);

    // Move cursor to (28, 30) -> (10..12, 12..14) restored 100% to bg_pixel, new pixels blitted at (28, 30)!
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CURSOR_POSITION, &[28, 30, 0], &[]).unwrap();
    assert_eq!(backend.read_pixel(10, 12), Some(bg_pixel));
    assert_eq!(backend.read_pixel(10, 13), Some(bg_pixel));
    assert_eq!(backend.read_pixel(11, 13), Some(bg_pixel));
    assert_eq!(backend.read_pixel(28, 30), Some(u32::from_le_bytes([255, 255, 255, 0xFF])));

    // Simulate concurrent Ring-3 WindowServer window repaint over (28, 30) while cursor is there
    let aqua_white = u32::from_le_bytes([242, 242, 245, 0xFF]);
    backend.fill_rect(28, 30, 1, 1, aqua_white).unwrap();

    // Move cursor to (40, 42) -> (28, 30) keeps WindowServer's new aqua_white (never clobbered with stale bg_pixel!),
    // while un-repainted (28, 31) restores cleanly to bg_pixel!
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CURSOR_POSITION, &[40, 42, 0], &[]).unwrap();
    assert_eq!(backend.read_pixel(28, 30), Some(aqua_white));
    assert_eq!(backend.read_pixel(28, 31), Some(bg_pixel));
    assert_eq!(backend.read_pixel(40, 42), Some(u32::from_le_bytes([255, 255, 255, 0xFF])));

    // Verify high wait-cursor frame (frame = 17 >= 4, metadata written in slot 1 per CoreDisplay `setne al`)
    // moves and blits cleanly with 2x2 dimensions (never falling back to 16x16 max_w)!
    call_uc(uc.as_ref(), K_IOFB_EXT_CREATE_SHARED_CURSOR, &[(30u64 << 16) | 3, 16, 16], &[]).unwrap();
    tree.fb_service
        .write_shmem_cursor_frame(1, 2, 2, 0, 0, &cursor_bgra)
        .unwrap();
    tree.fb_service
        .write_shmem_cursor_frame(17, 2, 2, 0, 0, &cursor_bgra)
        .unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CURSOR_POSITION, &[50, 52, 17], &[]).unwrap();
    assert_eq!(backend.read_pixel(40, 42), Some(bg_pixel));
    assert_eq!(backend.read_pixel(50, 52), Some(u32::from_le_bytes([255, 255, 255, 0xFF])));
    assert_eq!(backend.cursor_snapshot().width, 2);
}

#[test]
fn test_gop_sparse_opaque_pixels_cursor_save_restore_across_moves() {
    let backend = GopFramebufferBackend::new(FramebufferInfo {
        phys_addr: 0,
        size_bytes: 64 * 64 * 4,
        width: 64,
        height: 64,
        pixels_per_scanline: 64,
        format: PixelFormat::Bgrx8888,
    });
    let bg = u32::from_le_bytes([32, 48, 64, 0xFF]);
    backend.fill_rect(0, 0, 64, 64, bg).unwrap();

    // 8x8 cursor (64 total pixels) with only 2 sparse non-transparent pixels and hotspot (1, 1)
    let mut sparse_rgba = vec![0u8; 8 * 8 * 4];
    let tip_off = (1 * 8 + 1) * 4;
    sparse_rgba[tip_off..tip_off + 4].copy_from_slice(&[255, 255, 255, 255]);
    let tail_off = (6 * 8 + 5) * 4;
    sparse_rgba[tail_off..tail_off + 4].copy_from_slice(&[0, 128, 255, 255]);
    backend.set_cursor_image(0, 8, 8, 1, 1, &sparse_rgba).unwrap();

    // Move 1 -> (10, 10): tip at (10, 10), tail at (14, 15); transparent neighbors untouched
    backend.set_cursor_state(10, 10, true, 0).unwrap();
    assert_eq!(backend.read_pixel(10, 10), Some(u32::from_le_bytes([255, 255, 255, 0xFF])));
    assert_eq!(backend.read_pixel(14, 15), Some(u32::from_le_bytes([0, 128, 255, 0xFF])));
    assert_eq!(backend.read_pixel(11, 10), Some(bg));

    // Move 2 -> (0, 0) (partial edge clipping) then hide -> restores every visited pixel to bg
    backend.set_cursor_state(0, 0, true, 0).unwrap();
    assert_eq!(backend.read_pixel(10, 10), Some(bg));
    assert_eq!(backend.read_pixel(14, 15), Some(bg));
    assert_eq!(backend.read_pixel(0, 0), Some(u32::from_le_bytes([255, 255, 255, 0xFF])));
    assert_eq!(backend.read_pixel(4, 5), Some(u32::from_le_bytes([0, 128, 255, 0xFF])));

    backend.set_cursor_state(0, 0, false, 0).unwrap();
    assert_eq!(backend.read_pixel(0, 0), Some(bg));
    assert_eq!(backend.read_pixel(4, 5), Some(bg));
}
