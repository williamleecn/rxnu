//! Part 2 of UEFI GOP `IOGraphicsFamily` integration tests: software cursor save-under/restore,
//! concurrent Ring-3 WindowServer repaint protection, high wait-cursor frame metadata, and sparse alpha blitting.

#![forbid(unsafe_code)]

use std::sync::Arc;

use drv_gop_fb::GopFramebufferBackend;
use drv_iographics::*;
use rio_kit::{
    dispatch_sync_checked, IoRegistry, MethodArgs, ServiceInstance, TaskCredentials, UserClient,
};
use rxnu_hal::boot_proto::{FramebufferInfo, PixelFormat};
use rxnu_mach::KernReturn;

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
        255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0, 128,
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
