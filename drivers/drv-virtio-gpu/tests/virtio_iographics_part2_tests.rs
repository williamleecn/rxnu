//! External integration tests for VirtIO-GPU software VRAM VBlank flush, global shared
//! `IOSurface` `0x82` import, primary 2D mode, `64x64` cursor packing, dirty-rect scanline
//! diffing, and untruncated scatter-gather runs (Part 2).

#![forbid(unsafe_code)]

use std::sync::Arc;

use drv_iographics::*;
use drv_virtio_gpu::edid::coalesce_sg_page_runs;
use drv_virtio_gpu::iographics_bridge::{
    diff_vram_words_dirty_rect, register_virtio_framebuffer_primary, VirtioAcceleratorBackend,
    VirtioFramebufferBackend,
};
use drv_virtio_gpu::{
    pack_cursor_64x64_bgra, register_iosurface_root_with_service, IOSURFACE_PIXEL_FORMAT_BGRA,
    VIRTIO_GPU_CURSOR_BYTES,
};
use rio_kit::{
    dispatch_sync_checked, IoRegistry, MethodArgs, ServiceInstance, TaskCredentials, UserClient,
};
use rxnu_mach::KernReturn;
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

    let fb_uc = fb_tree
        .fb_service
        .new_user_client(
            &TaskCredentials::KERNEL_SELF,
            K_IOFB_SERVER_CONNECT_TYPE,
            None,
        )
        .unwrap();
    let vram_grant = fb_uc.client_memory_for_type(K_IOFB_VRAM_MEMORY, 0).unwrap();
    assert!(!vram_grant.phys_frames.is_empty());
    assert!(fb_backend.is_software_vram_mapped());

    fb_tree.fb_service.notify_vblank();
    assert_eq!(fb_backend.software_vram_flush_count(), 1);
    assert!(fb_backend.damage_present_count() >= 1);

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
        .new_user_client(
            &TaskCredentials::KERNEL_SELF,
            K_IOACCEL_CONNECT_SHARED,
            None,
        )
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
    let grant = shared_uc
        .client_memory_for_type(res_sc[0] as u32, 0)
        .unwrap();
    assert_eq!(grant.phys_frames, shared_surf.phys_frames());
}

#[test]
fn test_virtio_primary_2d_cursor_packing_dirty_rect_diff_and_untruncated_sg_runs() {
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
    assert!(!props.contains_key("IOAccelTypes"));
    assert!(!tree.fb_service.backend().supports_hw_cursor());

    let mut small_cursor = vec![0u8; 16 * 16 * 4];
    small_cursor[0..4].copy_from_slice(&[0x11, 0x22, 0x33, 0xFF]);
    small_cursor[(15 * 16 + 15) * 4..(15 * 16 + 15) * 4 + 4]
        .copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xFF]);
    let packed = pack_cursor_64x64_bgra(16, 16, &small_cursor);
    assert_eq!(packed.len(), VIRTIO_GPU_CURSOR_BYTES);
    assert_eq!(&packed[0..4], &[0x11, 0x22, 0x33, 0xFF]);
    let dst_corner = (15 * 64 + 15) * 4;
    assert_eq!(
        &packed[dst_corner..dst_corner + 4],
        &[0xAA, 0xBB, 0xCC, 0xFF]
    );
    assert_eq!(&packed[16 * 4..16 * 4 + 4], &[0, 0, 0, 0]);
    let fallback = pack_cursor_64x64_bgra(0, 0, &[]);
    assert_eq!(fallback.len(), VIRTIO_GPU_CURSOR_BYTES);
    assert_eq!(fallback[3], 0xFF);

    let (w, h, stride) = (64u32, 32u32, 256u32);
    let mut shadow = vec![0u64; (h as usize * stride as usize) / 8];
    let mut cur = shadow.clone();
    assert_eq!(
        diff_vram_words_dirty_rect(&mut shadow, &cur, w, h, stride),
        None
    );
    cur[5 * 32 + 5] = 0xFFFF_FFFF_1122_3344;
    cur[12 * 32 + 12] = 0xFFFF_FFFF_5566_7788;
    assert_eq!(
        diff_vram_words_dirty_rect(&mut shadow, &cur, w, h, stride),
        Some((10, 5, 16, 8))
    );
    assert_eq!(
        diff_vram_words_dirty_rect(&mut shadow, &cur, w, h, stride),
        None
    );

    let (bw, bh, bstride) = (64u32, 256u32, 256u32);
    let mut bshadow = vec![0u64; (bh as usize * bstride as usize) / 8];
    let mut bcur = bshadow.clone();
    bcur[10 * 32 + 4] = 0xFFFF_FFFF_AAAA_BBBB;
    bcur[200 * 32 + 20] = 0xFFFF_FFFF_CCCC_DDDD;
    let bands = drv_virtio_gpu::diff_vram_words_dirty_rects(&mut bshadow, &bcur, bw, bh, bstride);
    assert_eq!(bands, vec![(8, 10, 2, 1), (40, 200, 2, 1)]);

    let fragmented: Vec<u64> = (0..1000u64).map(|i| 0x1000_0000 + i * 0x2000).collect();
    let runs = coalesce_sg_page_runs(&fragmented, 4096);
    assert_eq!(runs.len(), 1000);
    assert_eq!(runs[999], (0x1000_0000 + 999 * 0x2000, 4096));
}
