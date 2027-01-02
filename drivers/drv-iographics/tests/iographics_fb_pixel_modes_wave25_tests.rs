#![forbid(unsafe_code)]
//! Wave 25 Track 4 (Phase 150) tests for `IOGraphicsTypes.h` display mode flags,
//! `IOSurface` / CoreVideo pixel format FourCCs, connection attributes, and power states.

use drv_iographics::*;

#[test]
fn display_mode_flags_are_distinct_single_bits() {
    let flags = [
        K_IO_DISPLAY_MODE_VALID_FLAG,
        K_IO_DISPLAY_MODE_SAFE_FLAG,
        K_IO_DISPLAY_MODE_DEFAULT_FLAG,
        K_IO_DISPLAY_MODE_ALWAYS_SHOW_FLAG,
        K_IO_DISPLAY_MODE_NOT_RESIZE_FLAG,
        K_IO_DISPLAY_MODE_REQUIRES_PAN_FLAG,
        K_IO_DISPLAY_MODE_INTERLACED_FLAG,
        K_IO_DISPLAY_MODE_NEVER_SHOW_FLAG,
        K_IO_DISPLAY_MODE_SIMULSCAN_FLAG,
        K_IO_DISPLAY_MODE_NOT_PRESET_FLAG,
        K_IO_DISPLAY_MODE_BUILT_IN_FLAG,
        K_IO_DISPLAY_MODE_STRETCHED_FLAG,
        K_IO_DISPLAY_MODE_NOT_GRAPHICS_QUALITY_FLAG,
        K_IO_DISPLAY_MODE_VALIDATE_AGAINST_DISPLAY_FLAG,
        K_IO_DISPLAY_MODE_TELEVISION_FLAG,
        K_IO_DISPLAY_MODE_VALID_FOR_MIRRORING_FLAG,
        K_IO_DISPLAY_MODE_ACCELERATOR_BACKED_FLAG,
        K_IO_DISPLAY_MODE_VALID_FOR_HIRES_FLAG,
        K_IO_DISPLAY_MODE_VALID_FOR_AIRPLAY_FLAG,
        K_IO_DISPLAY_MODE_NATIVE_FLAG,
    ];
    let mut union = 0u32;
    for f in flags {
        assert_eq!(f.count_ones(), 1, "flag 0x{f:08x} must be a single bit");
        assert_eq!(union & f, 0, "flag 0x{f:08x} collides with another flag");
        union |= f;
    }
    assert_eq!(K_IO_DISPLAY_MODE_NATIVE_FLAG, 0x0200_0000);
    assert_eq!(K_IO_DISPLAY_MODE_VALID_FOR_AIRPLAY_FLAG, 0x0100_0000);
}

#[test]
fn iosurface_pixel_format_fourccs_match_canonical_big_endian() {
    assert_eq!(K_IOSURFACE_PIXEL_FORMAT_BGRA, 0x4247_5241);
    assert_eq!(K_CV_PIXEL_FORMAT_32_ARGB, 0x0000_0020);
    assert_eq!(K_IOSURFACE_PIXEL_FORMAT_ARGB, 0x4152_4742);
    assert_eq!(K_IOSURFACE_PIXEL_FORMAT_RGBA, 0x5247_4241);
    assert_eq!(K_IOSURFACE_PIXEL_FORMAT_ABGR, 0x4142_4752);
    assert_eq!(K_IOSURFACE_PIXEL_FORMAT_W30R, 0x7733_3072);
    assert_eq!(K_IOSURFACE_PIXEL_FORMAT_L10R, 0x6C31_3072);
    assert_eq!(K_IOSURFACE_PIXEL_FORMAT_RGHA, 0x5247_6841);
    assert_eq!(K_IOSURFACE_PIXEL_FORMAT_RGFA, 0x5247_6641);
    assert_eq!(K_IOSURFACE_PIXEL_FORMAT_420V, 0x3432_3076);
    assert_eq!(K_IOSURFACE_PIXEL_FORMAT_420F, 0x3432_3066);
    assert_eq!(K_IOSURFACE_PIXEL_FORMAT_2VUY, 0x3276_7579);
    assert_eq!(K_IOSURFACE_PIXEL_FORMAT_L008, 0x4C30_3038);
}

#[test]
fn pixel_format_bytes_per_element_lookup() {
    for f in [
        K_IOSURFACE_PIXEL_FORMAT_BGRA,
        K_IOSURFACE_PIXEL_FORMAT_RGBA,
        K_IOSURFACE_PIXEL_FORMAT_ARGB,
        K_CV_PIXEL_FORMAT_32_ARGB,
        K_IOSURFACE_PIXEL_FORMAT_ABGR,
        K_IOSURFACE_PIXEL_FORMAT_W30R,
        K_IOSURFACE_PIXEL_FORMAT_L10R,
    ] {
        assert_eq!(iosurface_pixel_format_bytes_per_element(f), Some(4));
    }
    assert_eq!(
        iosurface_pixel_format_bytes_per_element(K_IOSURFACE_PIXEL_FORMAT_RGHA),
        Some(8)
    );
    assert_eq!(
        iosurface_pixel_format_bytes_per_element(K_IOSURFACE_PIXEL_FORMAT_RGFA),
        Some(16)
    );
    assert_eq!(
        iosurface_pixel_format_bytes_per_element(K_IOSURFACE_PIXEL_FORMAT_2VUY),
        Some(2)
    );
    assert_eq!(
        iosurface_pixel_format_bytes_per_element(K_IOSURFACE_PIXEL_FORMAT_L008),
        Some(1)
    );
    assert_eq!(
        iosurface_pixel_format_bytes_per_element(K_IOSURFACE_PIXEL_FORMAT_420V),
        Some(1)
    );
    assert_eq!(
        iosurface_pixel_format_bytes_per_element(K_IOSURFACE_PIXEL_FORMAT_420F),
        Some(1)
    );
    assert_eq!(iosurface_pixel_format_bytes_per_element(0xDEAD_BEEF), None);
}

#[test]
fn pixel_format_plane_counts_distinguish_biplanar_yuv() {
    assert_eq!(iosurface_pixel_format_plane_count(K_IOSURFACE_PIXEL_FORMAT_420V), 2);
    assert_eq!(iosurface_pixel_format_plane_count(K_IOSURFACE_PIXEL_FORMAT_420F), 2);
    assert_eq!(iosurface_pixel_format_plane_count(K_IOSURFACE_PIXEL_FORMAT_2VUY), 1);
    assert_eq!(iosurface_pixel_format_plane_count(K_IOSURFACE_PIXEL_FORMAT_BGRA), 1);
    assert_eq!(iosurface_pixel_format_plane_count(K_IOSURFACE_PIXEL_FORMAT_RGHA), 1);
    assert_eq!(iosurface_pixel_format_plane_count(K_IOSURFACE_PIXEL_FORMAT_RGFA), 1);
    assert_eq!(iosurface_pixel_format_plane_count(K_IOSURFACE_PIXEL_FORMAT_L008), 1);
}

#[test]
fn connection_attribute_fourccs_match_ascii() {
    assert_eq!(K_IO_ATTR_PWR, fourcc(b"pwr "));
    assert_eq!(K_IO_ATTR_VBLM, fourcc(b"vblm"));
    assert_eq!(K_IO_ATTR_CLMS, fourcc(b"clms"));
    assert_eq!(K_IO_ATTR_MIR, fourcc(b" mir"));
    assert_eq!(K_IO_ATTR_DITH, fourcc(b"dith"));
    assert_eq!(K_IO_ATTR_HDCP, fourcc(b"hdcp"));
    assert_eq!(K_IO_ATTR_CSWI, fourcc(b"cswi"));
    assert_eq!(K_IO_ATTR_GSLC, fourcc(b"gslc"));
}

#[test]
fn framebuffer_power_states_are_ordered() {
    assert_eq!(K_IOFB_POWER_STATE_OFF, 0);
    assert_eq!(K_IOFB_POWER_STATE_DOZE, 1);
    assert_eq!(K_IOFB_POWER_STATE_ON, 2);
    assert!(K_IOFB_POWER_STATE_OFF < K_IOFB_POWER_STATE_DOZE);
    assert!(K_IOFB_POWER_STATE_DOZE < K_IOFB_POWER_STATE_ON);
}
