//! External integration tests for VirtIO-GPU `IOGraphicsFamily` (`AppleVirtIOFramebuffer` ->
//! `display0` -> `AppleDisplay`) and `IOAcceleratorFamily2` (`RXNUVirtIOAccelerator`) stack.

#![forbid(unsafe_code)]

use std::sync::Arc;

use drv_iographics::*;
use drv_virtio_gpu::iographics_bridge::{
    register_virtio_iographics_stack, VirtioAcceleratorBackend, VirtioFramebufferBackend,
};
use drv_virtio_gpu::{
    register_iosurface_root_with_service, IOSURFACE_PIXEL_FORMAT_BGRA, VIRTIO_ACCEL_RENDERER_ID,
    VIRTIO_GPU_DEVICE_ID, VIRTIO_GPU_VENDOR_ID,
};
use rio_kit::{
    dispatch_sync_checked, IoRegistry, MethodArgs, ServiceInstance, TaskCredentials, UserClient,
};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_mach::{IpcPort, KernReturn};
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

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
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
fn test_virtio_iographics_stack_tree_edid_and_mode_switching() {
    let registry = IoRegistry::new();
    let wrangler = IoDisplayWranglerService::new();
    let (_iosurf_entry, iosurf_svc) = register_iosurface_root_with_service(&registry);
    let expected_edid = iosurf_svc.edid_info().0;

    let published = register_virtio_iographics_stack(
        &registry,
        registry.root(),
        iosurf_svc.clone(),
        None,
        0,
        Some(&wrangler),
    );

    // Registry hierarchy & class conformance
    assert_eq!(published.fb_tree.fb_entry.name(), "AppleVirtIOFramebuffer@0");
    assert!(published.fb_tree.fb_entry.conforms_to("AppleVirtIOFramebuffer"));
    assert!(published.fb_tree.fb_entry.conforms_to("IOFramebuffer"));
    assert!(published.fb_tree.fb_entry.conforms_to("IOGraphicsDevice"));
    assert!(published.fb_tree.connect_entry.conforms_to("IODisplayConnect"));
    assert!(published.fb_tree.display_entry.conforms_to("AppleDisplay"));
    assert_eq!(
        wrangler.attached_framebuffers(),
        vec![published.fb_tree.fb_entry.entry_id()]
    );

    // AppleDisplay EDID propagation matches VirtIO EDID verbatim
    let disp_props = published.fb_tree.display_entry.snapshot_properties();
    let Some(OsValue::Data(edid)) = disp_props.get("IODisplayEDID") else {
        panic!("missing IODisplayEDID");
    };
    assert_eq!(edid.as_slice(), expected_edid.as_slice());
    let parsed_id = parse_edid_identity(edid);
    assert!(parsed_id.checksum_valid);
    assert_eq!(
        disp_props.get("DisplayProductID").and_then(OsValue::as_u64),
        Some(0x5400)
    );

    // Open IOFramebufferUserClient & inspect EDID mode table
    let fb_uc = published
        .fb_tree
        .fb_service
        .new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SERVER_CONNECT_TYPE, None)
        .expect("open VirtIO IOFramebufferUserClient");

    let (cnt_sc, _) = call_uc(fb_uc.as_ref(), K_IOFB_EXT_GET_DISPLAY_MODE_COUNT, &[], &[]).unwrap();
    let mode_count = cnt_sc[0] as usize;
    assert!(mode_count >= 5, "expected >= 5 EDID modes, got {}", mode_count);

    let (_, mode_ids_raw) =
        call_uc(fb_uc.as_ref(), K_IOFB_EXT_GET_DISPLAY_MODES, &[], &[]).unwrap();
    assert_eq!(mode_ids_raw.len(), mode_count * 4);

    // Locate 1920x1080 and 1024x768 modes from the EDID catalog
    let mut mode_1920 = None;
    let mut mode_1024 = None;
    for i in 0..mode_count {
        let mid = read_i32_le(&mode_ids_raw, i * 4);
        let (_, desc_raw) = call_uc(
            fb_uc.as_ref(),
            K_IOFB_EXT_GET_INFO_FOR_DISPLAY_MODE,
            &[mid as u64],
            &[],
        )
        .unwrap();
        let desc = IoFbDisplayModeDescription::decode(&desc_raw).unwrap();
        if (desc.info.nominal_width, desc.info.nominal_height) == (1920, 1080) {
            mode_1920 = Some(mid);
        } else if (desc.info.nominal_width, desc.info.nominal_height) == (1024, 768) {
            mode_1024 = Some(mid);
        }
    }
    let m1920 = mode_1920.expect("1920x1080 EDID mode");
    let m1024 = mode_1024.expect("1024x768 EDID mode");

    // Switch to 1920x1080 and verify active mode + updated VRAM frame count (2025 pages)
    call_uc(fb_uc.as_ref(), K_IOFB_EXT_SET_DISPLAY_MODE, &[m1920 as u64, 0], &[]).unwrap();
    assert_eq!(iosurf_svc.active_display_mode(), (1920, 1080));
    let (cur_sc, _) =
        call_uc(fb_uc.as_ref(), K_IOFB_EXT_GET_CURRENT_DISPLAY_MODE, &[], &[]).unwrap();
    assert_eq!(cur_sc, vec![m1920 as u64, 0]);
    let vram_1920 = fb_uc.client_memory_for_type(K_IOFB_VRAM_MEMORY, 0).unwrap();
    assert_eq!(vram_1920.phys_frames.len(), (1920 * 1080 * 4) / PAGE_SIZE);

    // Switch to 1024x768 and verify updated VRAM frame count (768 pages)
    call_uc(fb_uc.as_ref(), K_IOFB_EXT_SET_DISPLAY_MODE, &[m1024 as u64, 0], &[]).unwrap();
    assert_eq!(iosurf_svc.active_display_mode(), (1024, 768));
    let vram_1024 = fb_uc.client_memory_for_type(K_IOFB_SYSTEM_APERTURE, 0).unwrap();
    assert_eq!(vram_1024.phys_frames.len(), (1024 * 768 * 4) / PAGE_SIZE);

    // Reject unknown mode IDs
    assert_eq!(
        call_uc(fb_uc.as_ref(), K_IOFB_EXT_SET_DISPLAY_MODE, &[999, 0], &[]),
        Err(KernReturn::IoBadArgument)
    );
}

#[test]
fn test_virtio_framebuffer_cursor_clamping_and_damage_present() {
    let registry = IoRegistry::new();
    let (_entry, iosurf_svc) = register_iosurface_root_with_service(&registry);
    let backend = VirtioFramebufferBackend::new(iosurf_svc, None);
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

    call_uc(uc.as_ref(), K_IOFB_EXT_CREATE_SHARED_CURSOR, &[2, 64, 64], &[]).unwrap();
    let pixels = vec![0xCCu8; 32 * 32 * 4];
    tree.fb_service
        .write_shmem_cursor_frame(0, 32, 32, 4, 6, &pixels)
        .unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_NEW_CURSOR, &[0, 0, 0], &[]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CURSOR_VISIBLE, &[1], &[]).unwrap();
    // Out-of-bounds cursor coordinate (5000, 3000) clamps to active 1280x800 bounds (1279, 799)
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CURSOR_POSITION, &[5000, 3000, 0], &[]).unwrap();

    let snap = backend.cursor_snapshot();
    assert_eq!((snap.x, snap.y), (1279, 799));
    assert_eq!((snap.hot_x, snap.hot_y), (4, 6));
    assert!(snap.visible);
    assert_eq!(snap.image_len, 32 * 32 * 4);
    assert_eq!(snap.image_updates, 1);
    assert_eq!(snap.state_updates, 2);

    // Damage present works cleanly in headless mode
    backend.present_damage(10, 20, 100, 50).unwrap();
    assert_eq!(backend.damage_present_count(), 1);
}

#[test]
fn test_virtio_accelerator_iosurface_0x82_binding_cmdq_and_display_pipe_flip() {
    let registry = IoRegistry::new();
    let (_entry, iosurf_svc) = register_iosurface_root_with_service(&registry);
    let published = register_virtio_iographics_stack(
        &registry,
        registry.root(),
        iosurf_svc.clone(),
        None,
        0,
        None,
    );

    // Accelerator registry properties & superclass conformance
    assert_eq!(published.accel_entry.name(), "RXNUVirtIOAccelerator");
    assert!(published.accel_entry.conforms_to("RXNUVirtIOAccelerator"));
    assert!(published.accel_entry.conforms_to("IOGraphicsAccelerator2"));
    assert!(published.accel_entry.conforms_to("IOAccelerator"));

    let props = published.accel_entry.snapshot_properties();
    assert_eq!(
        props.get("MetalPluginName").and_then(OsValue::as_str),
        Some("RXNUVirtIOMTLDriver")
    );
    assert_eq!(
        props.get("MetalPluginClassName").and_then(OsValue::as_str),
        Some("RXNUVirtIOMTLDevice")
    );
    assert_eq!(
        props.get("IOGLBundleName").and_then(OsValue::as_str),
        Some("RXNUVirtIOGLDriver")
    );
    assert_eq!(
        props.get("IOAccelTypes").and_then(OsValue::as_str),
        Some("IOAccel")
    );
    assert_eq!(
        props.get("model").and_then(OsValue::as_str),
        Some("RXNU VirtIO-GPU 2D/IOAccelerator")
    );
    assert_eq!(
        props.get("IOVARendererID").and_then(OsValue::as_u64),
        Some(VIRTIO_ACCEL_RENDERER_ID as u64)
    );
    assert_eq!(props.get("VRAM,totalMB").and_then(OsValue::as_u64), Some(64));

    // Device client config check
    let dev_uc = published
        .accel_service
        .new_user_client(&TaskCredentials::KERNEL_SELF, K_IOACCEL_CONNECT_DEVICE, None)
        .unwrap();
    let (cfg, _) = call_uc(dev_uc.as_ref(), K_IOACCEL_DEV_GET_CONFIG, &[], &[]).unwrap();
    assert_eq!(cfg[0], VIRTIO_GPU_VENDOR_ID as u64);
    assert_eq!(cfg[1], VIRTIO_GPU_DEVICE_ID as u64);
    assert_eq!(cfg[2], VIRTIO_ACCEL_RENDERER_ID as u64);
    assert_eq!(cfg[3], 64);

    // Create a real IOSurface and bind it zero-copy via IGAccelSharedUserClient (type 0x82)
    let (surf_id, alloc_bytes, stride, page_cnt) = iosurf_svc
        .create_surface(640, 480, 4, IOSURFACE_PIXEL_FORMAT_BGRA)
        .unwrap();
    let (expected_frames, expected_bytes) = iosurf_svc.surface_phys_frames(surf_id).unwrap();
    assert_eq!((expected_frames.len(), expected_bytes), (page_cnt, alloc_bytes));

    let shared_uc = published
        .accel_service
        .new_user_client(&TaskCredentials::KERNEL_SELF, K_IOACCEL_CONNECT_SHARED, None)
        .unwrap();

    let (res_sc, res_st) = call_uc(
        shared_uc.as_ref(),
        K_IOACCEL_SHARED_NEW_RESOURCE,
        &[
            K_IOACCEL_RES_TYPE_IOSURFACE as u64,
            surf_id as u64,
            640,
            480,
            stride as u64,
            IOSURFACE_PIXEL_FORMAT_BGRA as u64,
        ],
        &[],
    )
    .unwrap();
    let res_id = res_sc[0] as u32;
    assert_eq!(read_u32_le(&res_st, 4), 1); // iosurf_flag == 1
    assert_eq!(read_u64_le(&res_st, 16), alloc_bytes as u64);

    let grant = shared_uc.client_memory_for_type(res_id, 0).unwrap();
    assert_eq!(grant.phys_frames, expected_frames);
    assert!(grant.writable);

    // Binding a non-existent IOSurface ID returns IoNotFound
    assert_eq!(
        call_uc(
            shared_uc.as_ref(),
            K_IOACCEL_SHARED_NEW_RESOURCE,
            &[K_IOACCEL_RES_TYPE_IOSURFACE as u64, 9999, 64, 64, 256, 0],
            &[],
        ),
        Err(KernReturn::IoNotFound)
    );

    // Allocate & free a generic GPU buffer resource
    let (buf_sc, _) = call_uc(
        shared_uc.as_ref(),
        K_IOACCEL_SHARED_NEW_RESOURCE,
        &[K_IOACCEL_RES_TYPE_BUFFER as u64, 8192],
        &[],
    )
    .unwrap();
    let buf_id = buf_sc[0] as u32;
    assert_eq!(
        shared_uc
            .client_memory_for_type(buf_id, 0)
            .unwrap()
            .phys_frames
            .len(),
        2
    );
    call_uc(
        shared_uc.as_ref(),
        K_IOACCEL_SHARED_DELETE_RESOURCE,
        &[buf_id as u64],
        &[],
    )
    .unwrap();

    // CommandQueue submission + monotonic fence completion + Mach fence wakeup
    let cmdq_uc = published
        .accel_service
        .new_user_client(
            &TaskCredentials::KERNEL_SELF,
            K_IOACCEL_CONNECT_COMMAND_QUEUE,
            None,
        )
        .unwrap();
    let notify_port = IpcPort::new_message_queue();
    cmdq_uc
        .register_notification_port_arc(0, Arc::clone(&notify_port), 0xFACE_0001)
        .unwrap();

    let (f1, _) = call_uc(
        cmdq_uc.as_ref(),
        K_IOACCEL_CMDQ_SUBMIT_COMMAND_BUFFERS,
        &[1, 0, 16],
        &[0xAA; 16],
    )
    .unwrap();
    let (f2, _) = call_uc(
        cmdq_uc.as_ref(),
        K_IOACCEL_CMDQ_SUBMIT_COMMAND_BUFFERS,
        &[1, 16, 16],
        &[0xBB; 16],
    )
    .unwrap();
    assert_eq!((f1[0], f2[0]), (1, 2));

    let m1 = notify_port.dequeue_message().expect("fence msg 1");
    let m2 = notify_port.dequeue_message().expect("fence msg 2");
    assert_eq!((m1.msgh_id, read_u64_le(&m1.payload, 0), read_u64_le(&m1.payload, 8)), (K_IOACCEL_FENCE_NOTIFY_ID, 0xFACE_0001, 1));
    assert_eq!((m2.msgh_id, read_u64_le(&m2.payload, 8)), (K_IOACCEL_FENCE_NOTIFY_ID, 2));

    // Display pipe flips increment monotonic software flip stamp when headless
    let accel_backend = VirtioAcceleratorBackend::new(iosurf_svc, None, 0);
    let accel_svc = IoAcceleratorService::new(Arc::clone(&accel_backend) as Arc<dyn AcceleratorBackend>);
    let pipe_uc = accel_svc
        .new_user_client(
            &TaskCredentials::KERNEL_SELF,
            K_IOACCEL_CONNECT_DISPLAY_PIPE,
            None,
        )
        .unwrap();

    let (fl1, _) = call_uc(
        pipe_uc.as_ref(),
        K_IOACCEL_PIPE_SET_TRANSACTION,
        &[0, surf_id as u64, 1, 0],
        &[],
    )
    .unwrap();
    let (fl2, _) = call_uc(
        pipe_uc.as_ref(),
        K_IOACCEL_PIPE_SET_TRANSACTION,
        &[0, surf_id as u64, 1, 0],
        &[],
    )
    .unwrap();
    assert_eq!((fl1[0], fl2[0]), (1, 2));
    assert_eq!(accel_backend.software_flip_count(), 2);
    assert_eq!(accel_backend.last_flipped_surface(), surf_id);
}

#[test]
fn test_virtio_fb_software_vram_vblank_flush_and_global_shared_iosurface_import() {
    let registry = IoRegistry::new();
    let (shared_reg, _, _) = drv_iographics::register_shared_iosurface_roots(&registry);
    let iosurf_svc = drv_virtio_gpu::IoSurfaceRootService::new();
    let fb_backend = VirtioFramebufferBackend::new(iosurf_svc.clone(), None);
    let fb_tree = publish_framebuffer_tree(
        &registry,
        registry.root(),
        Arc::clone(&fb_backend) as Arc<dyn FramebufferBackend>,
        0,
        None,
    );

    assert!(!fb_backend.is_software_vram_mapped());
    assert_eq!(fb_backend.software_vram_flush_count(), 0);

    // Mapping `kIOFBVRAMMemory` marks software VRAM active so VBL ticks flush scanout 0
    let fb_uc = fb_tree
        .fb_service
        .new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SERVER_CONNECT_TYPE, None)
        .unwrap();
    let vram_grant = fb_uc.client_memory_for_type(K_IOFB_VRAM_MEMORY, 0).unwrap();
    assert!(!vram_grant.phys_frames.is_empty());
    assert!(fb_backend.is_software_vram_mapped());

    fb_tree.fb_service.notify_vblank();
    assert_eq!(fb_backend.software_vram_flush_count(), 1);
    assert!(fb_backend.damage_present_count() >= 1);

    // `VirtioAcceleratorBackend` imports surfaces created in `IoSurfaceSharedRegistry` via `0x82`
    let spec = drv_iographics::IoSurfaceCreateSpec::from_raw_geometry(
        128,
        128,
        4,
        0,
        0,
        IOSURFACE_PIXEL_FORMAT_BGRA,
        0,
    )
    .unwrap();
    let shared_surf = shared_reg.create_surface(500, spec).unwrap();
    let accel_backend = VirtioAcceleratorBackend::new(iosurf_svc, None, 0);
    let accel_svc = IoAcceleratorService::new(accel_backend);
    let shared_uc = accel_svc
        .new_user_client(&TaskCredentials::KERNEL_SELF, K_IOACCEL_CONNECT_SHARED, None)
        .unwrap();
    let (res_sc, _) = call_uc(
        shared_uc.as_ref(),
        K_IOACCEL_SHARED_NEW_RESOURCE,
        &[
            K_IOACCEL_RES_TYPE_IOSURFACE as u64,
            shared_surf.surface_id as u64,
            128,
            128,
            512,
            IOSURFACE_PIXEL_FORMAT_BGRA as u64,
        ],
        &[],
    )
    .unwrap();
    let grant = shared_uc.client_memory_for_type(res_sc[0] as u32, 0).unwrap();
    assert_eq!(grant.phys_frames, shared_surf.phys_frames());
}

#[test]
fn test_virtio_primary_2d_cursor_packing_dirty_rect_diff_and_untruncated_sg_runs() {
    use drv_virtio_gpu::edid::coalesce_sg_page_runs;
    use drv_virtio_gpu::iographics_bridge::{
        diff_vram_words_dirty_rect, register_virtio_framebuffer_primary,
    };
    use drv_virtio_gpu::{pack_cursor_64x64_bgra, VIRTIO_GPU_CURSOR_BYTES};

    // 1. Primary 2D VirtIO framebuffer omits stub IOAccelTypes and publishes AAPL,boot-display
    let registry = IoRegistry::new();
    let wrangler = IoDisplayWranglerService::new();
    let (_entry, iosurf_svc) = register_iosurface_root_with_service(&registry);
    let tree = register_virtio_framebuffer_primary(
        &registry,
        registry.root(),
        iosurf_svc,
        None,
        0,
        Some(&wrangler),
    );
    assert_eq!(tree.fb_entry.name(), "AppleVirtIOFramebuffer@0");
    let props = tree.fb_entry.snapshot_properties();
    assert_eq!(props.get("AAPL,boot-display"), Some(&OsValue::Bool(true)));
    assert_eq!(
        props.get("RXNU_VirtIO_Primary2D"),
        Some(&OsValue::Bool(true))
    );
    assert!(
        !props.contains_key("IOAccelTypes"),
        "primary 2D VirtIO framebuffer must omit stub IOAccelTypes so SkyLight routes directly onto WB VRAM"
    );
    assert!(!tree.fb_service.backend().supports_hw_cursor());

    // 2. pack_cursor_64x64_bgra pads small 16x16 BGRA bitmaps cleanly and falls back when empty
    let mut small_cursor = vec![0u8; 16 * 16 * 4];
    small_cursor[0..4].copy_from_slice(&[0x11, 0x22, 0x33, 0xFF]);
    small_cursor[(15 * 16 + 15) * 4..(15 * 16 + 15) * 4 + 4]
        .copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xFF]);
    let packed = pack_cursor_64x64_bgra(16, 16, &small_cursor);
    assert_eq!(packed.len(), VIRTIO_GPU_CURSOR_BYTES);
    assert_eq!(&packed[0..4], &[0x11, 0x22, 0x33, 0xFF]);
    let dst_corner = (15 * 64 + 15) * 4;
    assert_eq!(&packed[dst_corner..dst_corner + 4], &[0xAA, 0xBB, 0xCC, 0xFF]);
    assert_eq!(&packed[16 * 4..16 * 4 + 4], &[0, 0, 0, 0]);
    let fallback = pack_cursor_64x64_bgra(0, 0, &[]);
    assert_eq!(fallback.len(), VIRTIO_GPU_CURSOR_BYTES);
    assert_eq!(fallback[3], 0xFF); // synthesized arrow top-left pixel is opaque

    // 3. diff_vram_words_dirty_rect skips static frames and computes tight dirty bounding boxes
    let (w, h, stride) = (64u32, 32u32, 256u32); // 32 u64 words per scanline
    let mut shadow = vec![0u64; (h as usize * stride as usize) / 8];
    let mut cur = shadow.clone();
    assert_eq!(
        diff_vram_words_dirty_rect(&mut shadow, &cur, w, h, stride),
        None
    );
    // Modify pixel pair at (x=10..11, y=5) and (x=24..25, y=12)
    cur[5 * 32 + 5] = 0xFFFF_FFFF_1122_3344;
    cur[12 * 32 + 12] = 0xFFFF_FFFF_5566_7788;
    assert_eq!(
        diff_vram_words_dirty_rect(&mut shadow, &cur, w, h, stride),
        Some((10, 5, 16, 8))
    );
    // Shadow is now synced -> next static VBL emits None (0 VirtIO commands!)
    assert_eq!(
        diff_vram_words_dirty_rect(&mut shadow, &cur, w, h, stride),
        None
    );

    // 4. diff_vram_words_dirty_rects splits distant cursor bands into disjoint minimal transfers
    let (bw, bh, bstride) = (64u32, 256u32, 256u32);
    let mut bshadow = vec![0u64; (bh as usize * bstride as usize) / 8];
    let mut bcur = bshadow.clone();
    bcur[10 * 32 + 4] = 0xFFFF_FFFF_AAAA_BBBB; // top band (y=10, x=8..9)
    bcur[200 * 32 + 20] = 0xFFFF_FFFF_CCCC_DDDD; // bottom band (y=200, x=40..41)
    let bands = drv_virtio_gpu::diff_vram_words_dirty_rects(&mut bshadow, &bcur, bw, bh, bstride);
    assert_eq!(bands, vec![(8, 10, 2, 1), (40, 200, 2, 1)]);

    // 5. coalesce_sg_page_runs preserves all 1,000 fragmented pages without truncating at 240
    let fragmented: Vec<u64> = (0..1000u64).map(|i| 0x1000_0000 + i * 0x2000).collect();
    let runs = coalesce_sg_page_runs(&fragmented, 4096);
    assert_eq!(runs.len(), 1000);
    assert_eq!(runs[999], (0x1000_0000 + 999 * 0x2000, 4096));
}
