//! Stage M40 (`v7.0.0` GA) — Integration Tests for VirtIO-GPU 2D Wire Codecs & Cross-Process
//! Zero-Copy `IOSurfaceRoot` / `IOSurfaceRootUserClient` Shared Framebuffer Grants.

use drv_virtio_gpu::*;
use rio_kit::{IoRegistry, MethodArgs, ServiceInstance, TaskCredentials};

#[test]
fn test_m40_virtio_gpu_2d_wire_codecs_and_pci_matching() {
    assert_eq!(VIRTIO_GPU_PCI_MATCH_TABLE[0].vendor_id, Some(0x1AF4));
    assert_eq!(VIRTIO_GPU_PCI_MATCH_TABLE[0].device_id, Some(0x1050));

    let c2d = encode_resource_create_2d(7, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM, 1280, 800);
    let hdr = VirtioGpuCtrlHdr::decode(&c2d).unwrap();
    assert_eq!(hdr.cmd_type, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D);
    assert_eq!(u32::from_le_bytes(c2d[24..28].try_into().unwrap()), 7);
    assert_eq!(u32::from_le_bytes(c2d[32..36].try_into().unwrap()), 1280);
    assert_eq!(u32::from_le_bytes(c2d[36..40].try_into().unwrap()), 800);

    let sc = encode_set_scanout(0, 7, 0, 0, 1280, 800);
    assert_eq!(
        VirtioGpuCtrlHdr::decode(&sc).unwrap().cmd_type,
        VIRTIO_GPU_CMD_SET_SCANOUT
    );
    let xfer = encode_transfer_to_host_2d(7, 0, 0, 0, 1280, 800);
    assert_eq!(
        VirtioGpuCtrlHdr::decode(&xfer).unwrap().cmd_type,
        VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D
    );
    let fl = encode_resource_flush(7, 0, 0, 1280, 800);
    assert_eq!(
        VirtioGpuCtrlHdr::decode(&fl).unwrap().cmd_type,
        VIRTIO_GPU_CMD_RESOURCE_FLUSH
    );
}

#[test]
fn test_m40_iosurface_root_cross_client_zero_copy_shared_phys_frames() {
    let reg = IoRegistry::new();
    let node = register_iosurface_root(&reg);
    assert_eq!(node.class_name(), "IOSurfaceRoot");

    let svc = IoSurfaceRootService::new();
    let client_a = svc
        .new_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .unwrap();
    let client_b = svc
        .new_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .unwrap();

    // Process A creates a `640x480` 32-bpp BGRA `IOSurface`!
    let mut out_a = Vec::new();
    let mut out_struct = Vec::new();
    let in_create = [640u64, 480, 4, IOSURFACE_PIXEL_FORMAT_BGRA as u64];
    client_a
        .call_sync(
            K_IOSURFACE_CREATE,
            &mut MethodArgs {
                scalars_in: &in_create,
                struct_in: &[],
                scalars_out: &mut out_a,
                struct_out: &mut out_struct,
            },
        )
        .unwrap();
    let surface_id = out_a[0] as u32;
    assert_eq!(surface_id, 1);
    assert!(out_a[1] >= 640 * 480 * 4);

    // Process B looks up `surface_id = 1`, locks/unlocks (incrementing `seed`), and maps identical physical frames!
    let mut out_b = Vec::new();
    let in_id = [surface_id as u64];
    client_b
        .call_sync(
            K_IOSURFACE_LOOKUP,
            &mut MethodArgs {
                scalars_in: &in_id,
                struct_in: &[],
                scalars_out: &mut out_b,
                struct_out: &mut out_struct,
            },
        )
        .unwrap();
    assert_eq!(
        (out_b[0], out_b[1], out_b[4]),
        (640, 480, IOSURFACE_PIXEL_FORMAT_BGRA as u64)
    );

    let grant_a = client_a.client_memory_for_type(surface_id, 0).unwrap();
    let grant_b = client_b.client_memory_for_type(surface_id, 0).unwrap();
    assert_eq!(grant_a.phys_frames, grant_b.phys_frames);
    assert!(!grant_a.phys_frames.is_empty());

    let mut out_unlock = Vec::new();
    client_b
        .call_sync(
            K_IOSURFACE_UNLOCK,
            &mut MethodArgs {
                scalars_in: &[surface_id as u64, 0],
                struct_in: &[],
                scalars_out: &mut out_unlock,
                struct_out: &mut out_struct,
            },
        )
        .unwrap();
    assert_eq!(out_unlock[0], 2);
}
