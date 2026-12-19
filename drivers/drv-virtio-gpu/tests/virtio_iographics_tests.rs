//! External integration tests for VirtIO-GPU `IOGraphicsFamily` (`AppleVirtIOFramebuffer` ->
//! `display0` -> `AppleDisplay`) and `IOAcceleratorFamily2` (`RXNUVirtIOAccelerator`) stack (Part 1).

#![forbid(unsafe_code)]
use rio_kit::ServiceInstance;
// Phase LXV (< 400L modularity split — part 1).

use std::sync::Arc;
use drv_iographics::*;
use drv_virtio_gpu::iographics_bridge::{register_virtio_iographics_stack, VirtioFramebufferBackend};
use drv_virtio_gpu::register_iosurface_root_with_service;
use rio_kit::{
    dispatch_sync_checked,
    IoRegistry,
    MethodArgs,
    TaskCredentials,
    UserClient,
};
use rxnu_hal::mm::PAGE_SIZE;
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

fn read_i32_le(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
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

    assert_eq!(published.fb_tree.fb_entry.name(), "AppleVirtIOFramebuffer@0");
    assert!(published
        .fb_tree
        .fb_entry
        .conforms_to("AppleVirtIOFramebuffer"));
    assert!(published.fb_tree.fb_entry.conforms_to("IOFramebuffer"));
    assert!(published.fb_tree.fb_entry.conforms_to("IOGraphicsDevice"));
    assert!(published
        .fb_tree
        .connect_entry
        .conforms_to("IODisplayConnect"));
    assert!(published.fb_tree.display_entry.conforms_to("AppleDisplay"));
    assert_eq!(
        wrangler.attached_framebuffers(),
        vec![published.fb_tree.fb_entry.entry_id()]
    );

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

    let fb_uc = published
        .fb_tree
        .fb_service
        .new_user_client(
            &TaskCredentials::KERNEL_SELF,
            K_IOFB_SERVER_CONNECT_TYPE,
            None,
        )
        .expect("open VirtIO IOFramebufferUserClient");

    let (cnt_sc, _) =
        call_uc(fb_uc.as_ref(), K_IOFB_EXT_GET_DISPLAY_MODE_COUNT, &[], &[]).unwrap();
    let mode_count = cnt_sc[0] as usize;
    assert!(
        mode_count >= 5,
        "expected >= 5 EDID modes, got {}",
        mode_count
    );

    let (_, mode_ids_raw) = call_uc(fb_uc.as_ref(), K_IOFB_EXT_GET_DISPLAY_MODES, &[], &[]).unwrap();
    assert_eq!(mode_ids_raw.len(), mode_count * 4);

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

    call_uc(
        fb_uc.as_ref(),
        K_IOFB_EXT_SET_DISPLAY_MODE,
        &[m1920 as u64, 0],
        &[],
    )
    .unwrap();
    assert_eq!(iosurf_svc.active_display_mode(), (1920, 1080));
    let (cur_sc, _) =
        call_uc(fb_uc.as_ref(), K_IOFB_EXT_GET_CURRENT_DISPLAY_MODE, &[], &[]).unwrap();
    assert_eq!(cur_sc, vec![m1920 as u64, 0]);
    let vram_1920 = fb_uc.client_memory_for_type(K_IOFB_VRAM_MEMORY, 0).unwrap();
    assert_eq!(vram_1920.phys_frames.len(), (1920 * 1080 * 4) / PAGE_SIZE);

    call_uc(
        fb_uc.as_ref(),
        K_IOFB_EXT_SET_DISPLAY_MODE,
        &[m1024 as u64, 0],
        &[],
    )
    .unwrap();
    assert_eq!(iosurf_svc.active_display_mode(), (1024, 768));
    let vram_1024 = fb_uc
        .client_memory_for_type(K_IOFB_SYSTEM_APERTURE, 0)
        .unwrap();
    assert_eq!(vram_1024.phys_frames.len(), (1024 * 768 * 4) / PAGE_SIZE);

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
        .new_user_client(
            &TaskCredentials::KERNEL_SELF,
            K_IOFB_SERVER_CONNECT_TYPE,
            None,
        )
        .unwrap();

    call_uc(
        uc.as_ref(),
        K_IOFB_EXT_CREATE_SHARED_CURSOR,
        &[2, 64, 64],
        &[],
    )
    .unwrap();
    let pixels = vec![0xCCu8; 32 * 32 * 4];
    tree.fb_service
        .write_shmem_cursor_frame(0, 32, 32, 4, 6, &pixels)
        .unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_NEW_CURSOR, &[0, 0, 0], &[]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CURSOR_VISIBLE, &[1], &[]).unwrap();
    call_uc(
        uc.as_ref(),
        K_IOFB_EXT_SET_CURSOR_POSITION,
        &[5000, 3000, 0],
        &[],
    )
    .unwrap();

    let snap = backend.cursor_snapshot();
    assert_eq!((snap.x, snap.y), (1279, 799));
    assert_eq!((snap.hot_x, snap.hot_y), (4, 6));
    assert!(snap.visible);
    assert_eq!(snap.image_len, 32 * 32 * 4);
    assert_eq!(snap.image_updates, 1);
    assert_eq!(snap.state_updates, 2);

    backend.present_damage(10, 20, 100, 50).unwrap();
    assert_eq!(backend.damage_present_count(), 1);
}
