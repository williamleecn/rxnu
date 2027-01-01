use rxnu_boot_proto::boot_splash::{
    draw_boot_logo, draw_boot_progress_bar, BOOT_LOGO_HEIGHT, BOOT_LOGO_RLE, BOOT_LOGO_WIDTH,
};
use rxnu_boot_proto::{FramebufferInfo, PixelFormat};

#[test]
fn test_boot_logo_rle_coverage_and_progress_bar() {
    let total_px: usize = BOOT_LOGO_RLE.iter().map(|&(c, _)| c as usize).sum();
    assert_eq!(total_px, BOOT_LOGO_WIDTH * BOOT_LOGO_HEIGHT);

    let fb = FramebufferInfo {
        phys_addr: 0xC000_0000,
        size_bytes: 1280 * 800 * 4,
        width: 1280,
        height: 800,
        pixels_per_scanline: 1280,
        format: PixelFormat::Bgrx8888,
    };
    let mut logo_painted = 0usize;
    draw_boot_logo(&fb, |x, y, px| {
        assert!(x < 1280 && y < 800);
        assert_ne!(px & 0x00FF_FFFF, 0);
        logo_painted += 1;
    });
    assert!(logo_painted > 3000, "logo_painted={logo_painted}");

    let mut bar_white = 0usize;
    let mut bar_track = 0usize;
    draw_boot_progress_bar(&fb, 50, |x, y, px| {
        assert!(x < 1280 && y < 800);
        if (px & 0xFF) > 150 {
            bar_white += 1;
        } else {
            bar_track += 1;
        }
    });
    assert!(bar_white > 500 && bar_track > 500);
}
