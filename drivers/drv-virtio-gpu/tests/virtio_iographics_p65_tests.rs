//! External integration tests for VirtIO-GPU `IOGraphicsFamily` (`AppleVirtIOFramebuffer` ->
//! `display0` -> `AppleDisplay`) and `IOAcceleratorFamily2` (`RXNUVirtIOAccelerator`) stack (Part 1).

#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 2).
use rio_kit::ServiceInstance;

use std::sync::Arc;
use drv_iographics::*;
use drv_virtio_gpu::iographics_bridge::{register_virtio_iographics_stack, VirtioAcceleratorBackend};
use drv_virtio_gpu::{
    register_iosurface_root_with_service,
    IOSURFACE_PIXEL_FORMAT_BGRA,
    VIRTIO_ACCEL_RENDERER_ID,
    VIRTIO_GPU_DEVICE_ID,
    VIRTIO_GPU_VENDOR_ID,
};
use rio_kit::{
    dispatch_sync_checked,
    IoRegistry,
    MethodArgs,
    TaskCredentials,
    UserClient,
};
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
    assert_eq!(
        props.get("VRAM,totalMB").and_then(OsValue::as_u64),
        Some(64)
    );

    let dev_uc = published
        .accel_service
        .new_user_client(
            &TaskCredentials::KERNEL_SELF,
            K_IOACCEL_CONNECT_DEVICE,
            None,
        )
        .unwrap();
    let (cfg, _) = call_uc(dev_uc.as_ref(), K_IOACCEL_DEV_GET_CONFIG, &[], &[]).unwrap();
    assert_eq!(cfg[0], VIRTIO_GPU_VENDOR_ID as u64);
    assert_eq!(cfg[1], VIRTIO_GPU_DEVICE_ID as u64);
    assert_eq!(cfg[2], VIRTIO_ACCEL_RENDERER_ID as u64);
    assert_eq!(cfg[3], 64);

    let (surf_id, alloc_bytes, stride, page_cnt) = iosurf_svc
        .create_surface(640, 480, 4, IOSURFACE_PIXEL_FORMAT_BGRA)
        .unwrap();
    let (expected_frames, expected_bytes) = iosurf_svc.surface_phys_frames(surf_id).unwrap();
    assert_eq!(
        (expected_frames.len(), expected_bytes),
        (page_cnt, alloc_bytes)
    );

    let shared_uc = published
        .accel_service
        .new_user_client(
            &TaskCredentials::KERNEL_SELF,
            K_IOACCEL_CONNECT_SHARED,
            None,
        )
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
    assert_eq!(read_u32_le(&res_st, 4), 1);
    assert_eq!(read_u64_le(&res_st, 16), alloc_bytes as u64);

    let grant = shared_uc.client_memory_for_type(res_id, 0).unwrap();
    assert_eq!(grant.phys_frames, expected_frames);
    assert!(grant.writable);

    assert_eq!(
        call_uc(
            shared_uc.as_ref(),
            K_IOACCEL_SHARED_NEW_RESOURCE,
            &[K_IOACCEL_RES_TYPE_IOSURFACE as u64, 9999, 64, 64, 256, 0],
            &[],
        ),
        Err(KernReturn::IoNotFound)
    );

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
    assert_eq!(
        (
            m1.msgh_id,
            read_u64_le(&m1.payload, 0),
            read_u64_le(&m1.payload, 8)
        ),
        (K_IOACCEL_FENCE_NOTIFY_ID, 0xFACE_0001, 1)
    );
    assert_eq!(
        (m2.msgh_id, read_u64_le(&m2.payload, 8)),
        (K_IOACCEL_FENCE_NOTIFY_ID, 2)
    );

    let accel_backend = VirtioAcceleratorBackend::new(iosurf_svc, None, 0);
    let accel_svc =
        IoAcceleratorService::new(Arc::clone(&accel_backend) as Arc<dyn AcceleratorBackend>);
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
