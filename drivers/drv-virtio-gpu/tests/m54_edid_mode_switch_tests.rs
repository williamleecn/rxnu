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

#[test]
fn test_build_clean_monitor_edid_128_strips_tv_ext_and_preserves_hidpi_timings() {
    use drv_virtio_gpu::edid::build_clean_monitor_edid_128;

    // Simulate a 256-byte QEMU EDID containing a Block 1 CEA-861 TV extension (`raw[126] = 1`).
    let mut raw_256 = vec![0u8; 256];
    let base = synthesize_vesa_edid_128(1440, 900);
    raw_256[..128].copy_from_slice(&base);
    raw_256[126] = 1; // 1 extension block (triggers macOS IOFBtv)
    raw_256[128] = 0x02; // CEA-861 tag

    let clean = build_clean_monitor_edid_128(&raw_256, 2560, 1600);
    assert_eq!(clean.len(), 128);
    assert_eq!(clean[126], 0, "CEA-861 TV extension block must be stripped");
    let sum: u8 = clean.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    assert_eq!(sum, 0, "clean 128-byte EDID checksum must be valid");

    let parsed = parse_vesa_edid(&clean).unwrap();
    assert!(parsed.checksum_valid);
    assert_eq!((parsed.preferred_width, parsed.preferred_height), (2560, 1600));
    assert!(parsed.supports_mode(2560, 1600));
    assert!(parsed.supports_mode(1280, 800));
    assert!(parsed.supports_mode(1920, 1200));
    assert!(parsed.supports_mode(1440, 900));
}

#[test]
fn test_reconfigurable_primary_scanout_pool_preserves_vram_frames_across_mode_switches() {
    use drv_iographics::{
        FramebufferBackend, K_IO_DISPLAY_MODE_VALID_FOR_HIRES_FLAG,
        K_IO_DISPLAY_MODE_VALID_FOR_MIRRORING_FLAG, K_IO_TIMING_FLAG_VALID,
    };
    use drv_virtio_gpu::iographics_bridge::VirtioFramebufferBackend;

    assert_eq!(K_IO_TIMING_FLAG_VALID, 0x8000_0000);

    let reg = IoRegistry::new();
    let (_entry, svc) = register_iosurface_root_with_service(&reg);
    let backend = VirtioFramebufferBackend::new_primary_2d(svc, None);

    let modes = backend.display_modes();
    assert!(
        modes.len() >= 8,
        "primary 2D mode catalog must expose multi-resolution modes (got {})",
        modes.len()
    );
    for m in &modes {
        assert_eq!(
            m.flags & K_IO_DISPLAY_MODE_VALID_FOR_MIRRORING_FLAG,
            0,
            "SkyLight::initDisplayModeList hides non-current modes when ValidForMirroring is set"
        );
        assert_ne!(
            m.flags & K_IO_DISPLAY_MODE_VALID_FOR_HIRES_FLAG,
            0,
            "modes must advertise ValidForHiRes for native Retina HiDPI 2.0x"
        );
    }

    let initial_frames = backend.vram_phys_frames();
    assert!(
        backend.vram_size_bytes() >= 2560 * 1600 * 4,
        "reusable primary VRAM pool must hold at least 2560x1600x4 (16_384_000 B)"
    );

    let m_1920 = modes
        .iter()
        .find(|m| m.width == 1920 && m.height == 1200)
        .expect("1920x1200 mode");
    let m_2560 = modes
        .iter()
        .find(|m| m.width == 2560 && m.height == 1600)
        .expect("2560x1600 mode");
    let m_1280 = modes
        .iter()
        .find(|m| m.width == 1280 && m.height == 800)
        .expect("1280x800 mode");

    backend.set_display_mode(m_1920.mode_id, 0).unwrap();
    assert_eq!(
        backend.vram_phys_frames(),
        initial_frames,
        "in-place mode switch must preserve mapped physical VRAM frames"
    );
    backend.set_display_mode(m_2560.mode_id, 0).unwrap();
    assert_eq!(backend.vram_phys_frames(), initial_frames);
    backend.set_display_mode(m_1280.mode_id, 0).unwrap();
    assert_eq!(backend.vram_phys_frames(), initial_frames);
}
