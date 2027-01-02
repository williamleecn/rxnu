#![forbid(unsafe_code)]

use drv_gop_fb::*;

#[test]
fn uefi_gop_guid_and_pixel_blt_enum_constants() {
    assert_eq!(
        EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID,
        [
            0xde, 0xa9, 0x42, 0x90, 0xdc, 0x23, 0x38, 0x4a, 0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80,
            0x51, 0x6a
        ]
    );
    assert_eq!(EFI_PIXEL_RED_GREEN_BLUE_RESERVED_8BIT_PER_COLOR, 0);
    assert_eq!(EFI_PIXEL_BLUE_GREEN_RED_RESERVED_8BIT_PER_COLOR, 1);
    assert_eq!(EFI_PIXEL_BIT_MASK, 2);
    assert_eq!(EFI_PIXEL_BLT_ONLY, 3);
    assert_eq!(EFI_PIXEL_FORMAT_MAX, 4);

    assert_eq!(EFI_BLT_VIDEO_FILL, 0);
    assert_eq!(EFI_BLT_VIDEO_TO_BLT_BUFFER, 1);
    assert_eq!(EFI_BLT_BUFFER_TO_VIDEO, 2);
    assert_eq!(EFI_BLT_VIDEO_TO_VIDEO, 3);
}

#[test]
fn uefi_gop_mode_info_wire_36byte_roundtrip() {
    let info = EfiGopModeInfoWire {
        version: 0,
        horizontal_resolution: 1280,
        vertical_resolution: 800,
        pixel_format: EFI_PIXEL_BLUE_GREEN_RED_RESERVED_8BIT_PER_COLOR,
        red_mask: 0x00FF_0000,
        green_mask: 0x0000_FF00,
        blue_mask: 0x0000_00FF,
        reserved_mask: 0xFF00_0000,
        pixels_per_scan_line: 1280,
    };
    let raw = info.to_le_bytes();
    assert_eq!(raw.len(), 36);
    let parsed = EfiGopModeInfoWire::from_le_bytes(&raw).expect("mode info decode");
    assert_eq!(parsed, info);
    assert!(parsed.has_linear_framebuffer());
    assert_eq!(parsed.stride_bytes(), Some(5120));
    assert!(EfiGopModeInfoWire::from_le_bytes(&raw[..35]).is_none());
}

#[test]
fn uefi_gop_blt_only_mode_reports_no_linear_framebuffer() {
    let info = EfiGopModeInfoWire {
        version: 0,
        horizontal_resolution: 800,
        vertical_resolution: 600,
        pixel_format: EFI_PIXEL_BLT_ONLY,
        ..EfiGopModeInfoWire::default()
    };
    assert!(!info.has_linear_framebuffer());
    assert_eq!(info.stride_bytes(), None);
}

#[test]
fn vt100_vt220_decset_private_mode_constants() {
    assert_eq!(VT_DECSET_DECCKM, 1);
    assert_eq!(VT_DECSET_DECAWM, 7);
    assert_eq!(VT_DECSET_DECTCEM, 25);
    assert_eq!(VT_DECSET_ALT_SCREEN, 1049);
    assert_eq!(VT_SGR_RESET, 0);
    assert_eq!(VT_SGR_BOLD, 1);
    assert_eq!(VT_SGR_REVERSE, 7);
    assert_eq!(VT_SGR_FG_BASE, 30);
    assert_eq!(VT_SGR_BG_BASE, 40);
}
