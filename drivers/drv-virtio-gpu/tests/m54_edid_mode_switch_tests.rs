//! Stage M54 (`v9.4.0`) — External Tests for `VIRTIO_GPU_CMD_GET_EDID` (`0x010A`),
//! `VIRTIO_GPU_RESP_OK_EDID` (`0x1104`), VESA EDID 1.4 Parsing & Synthesis, Contiguous SG-Run
//! Coalescing, and `IOSurfaceRootUserClient` Dynamic Multi-Resolution Mode Switching (`Selectors 9 & 10`).

#![forbid(unsafe_code)]

use drv_virtio_gpu::edid::{
    coalesce_sg_page_runs, decode_edid_response, encode_get_edid, parse_vesa_edid,
    synthesize_vesa_edid_128,
};
use drv_virtio_gpu::{
    register_iosurface_root_with_service, VirtioGpuCtrlHdr, K_IOSURFACE_GET_EDID,
    K_IOSURFACE_SET_DISPLAY_MODE, VESA_EDID_MAGIC, VIRTIO_GPU_CMD_GET_EDID,
    VIRTIO_GPU_EDID_RESP_LEN, VIRTIO_GPU_RESP_OK_EDID,
};
use rio_kit::{dispatch_sync_checked, IoRegistry, MethodArgs, TaskCredentials, UserClientKObject};
use rxnu_mach::KernelObject;

#[test]
fn test_get_edid_wire_codec_and_vesa_edid_14_parser() {
    let cmd = encode_get_edid(0);
    let hdr = VirtioGpuCtrlHdr::decode(&cmd).unwrap();
    assert_eq!(hdr.cmd_type, VIRTIO_GPU_CMD_GET_EDID);
    assert_eq!(u32::from_le_bytes(cmd[24..28].try_into().unwrap()), 0);

    let edid_128 = synthesize_vesa_edid_128(1280, 800);
    assert_eq!(&edid_128[0..8], &VESA_EDID_MAGIC);

    let mut resp = vec![0u8; VIRTIO_GPU_EDID_RESP_LEN];
    resp[0..4].copy_from_slice(&VIRTIO_GPU_RESP_OK_EDID.to_le_bytes());
    resp[24..28].copy_from_slice(&128u32.to_le_bytes());
    resp[32..160].copy_from_slice(&edid_128);

    let raw_blob = decode_edid_response(&resp).unwrap();
    assert_eq!(raw_blob.len(), 128);

    let parsed = parse_vesa_edid(&raw_blob).unwrap();
    assert!(parsed.checksum_valid);
    assert_eq!((parsed.version, parsed.revision), (1, 4));
    assert_eq!(parsed.manufacturer_str(), "RXN");
    assert_eq!(parsed.monitor_name, "RXNU Display");
    assert_eq!((parsed.preferred_width, parsed.preferred_height), (1280, 800));
    assert!(parsed.supports_mode(1024, 768));
    assert!(parsed.supports_mode(1280, 800));
    assert!(parsed.supports_mode(1440, 900));
    assert!(parsed.supports_mode(1920, 1080));
}

#[test]
fn test_coalesce_sg_page_runs_merges_contiguous_physical_frames() {
    let pages = [
        0x1000_0000u64,
        0x1000_1000,
        0x1000_2000,
        0x2000_0000,
        0x2000_1000,
    ];
    let runs = coalesce_sg_page_runs(&pages, 4096);
    assert_eq!(runs, vec![(0x1000_0000, 12_288), (0x2000_0000, 8_192)]);
}

#[test]
fn test_iosurface_user_client_get_edid_and_dynamic_mode_switch() {
    let reg = IoRegistry::new();
    let (entry, svc) = register_iosurface_root_with_service(&reg);
    let port = entry
        .open_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .unwrap();
    let KernelObject::IoUserClient(ref k_uc) = *port.kobject() else {
        panic!("expected IoUserClient");
    };
    let uc = k_uc
        .as_any()
        .downcast_ref::<UserClientKObject>()
        .unwrap()
        .client();

    let mut sc_out = Vec::new();
    let mut st_out = Vec::new();
    dispatch_sync_checked(
        uc.as_ref(),
        K_IOSURFACE_GET_EDID,
        &mut MethodArgs {
            scalars_in: &[0],
            struct_in: &[],
            scalars_out: &mut sc_out,
            struct_out: &mut st_out,
        },
    )
    .unwrap();
    assert_eq!(sc_out[0], 128);
    assert_eq!((sc_out[2], sc_out[3]), (1280, 800));

    // Switch 1280x800 -> 1024x768 -> 1440x900
    sc_out.clear();
    dispatch_sync_checked(
        uc.as_ref(),
        K_IOSURFACE_SET_DISPLAY_MODE,
        &mut MethodArgs {
            scalars_in: &[1024, 768],
            struct_in: &[],
            scalars_out: &mut sc_out,
            struct_out: &mut st_out,
        },
    )
    .unwrap();
    assert_eq!((sc_out[0], sc_out[1], sc_out[2]), (1024, 768, 1));
    assert_eq!(svc.active_display_mode(), (1024, 768));

    sc_out.clear();
    dispatch_sync_checked(
        uc.as_ref(),
        K_IOSURFACE_SET_DISPLAY_MODE,
        &mut MethodArgs {
            scalars_in: &[1440, 900],
            struct_in: &[],
            scalars_out: &mut sc_out,
            struct_out: &mut st_out,
        },
    )
    .unwrap();
    assert_eq!((sc_out[0], sc_out[1], sc_out[2]), (1440, 900, 2));
    assert_eq!(svc.active_display_mode(), (1440, 900));
}
