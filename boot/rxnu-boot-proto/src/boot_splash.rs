//! Pure `#![no_std]` + `#![forbid(unsafe_code)]` macOS-style UEFI/Kernel Boot Splash Renderer.
//!
//! Shared between `rxnu-boot-uefi` (`BOOTX64.EFI`) and `rxnu-kernel` (`production_boot`) so the
//! GOP framebuffer clears to pure black and renders a centered anti-aliased white boot logo plus
//! a rounded progress bar immediately upon entering boot, staying cleanly visible until
//! `WindowServer` paints the live desktop.

use crate::FramebufferInfo;

pub const BOOT_LOGO_WIDTH: usize = 88;
pub const BOOT_LOGO_HEIGHT: usize = 104;
pub const BOOT_BAR_WIDTH: usize = 220;
pub const BOOT_BAR_HEIGHT: usize = 6;
pub const BOOT_LOGO_Y_OFFSET_UP: usize = 28;
pub const BOOT_BAR_GAP_Y: usize = 44;

/// 4x4 supersampled 88x104 anti-aliased logo alpha mask encoded as `(run_len, alpha)` pairs.
const BOOT_LOGO_RLE: &[(u8, u8)] = &[
    (234,0), (1,48), (1,112), (1,159), (1,48), (81,0), (1,16), (1,112), (1,223), (3,255),
    (1,64), (80,0), (1,112), (1,239), (5,255), (1,64), (78,0), (1,32), (1,191), (7,255),
    (1,64), (77,0), (1,48), (1,239), (8,255), (77,0), (1,96), (9,255), (1,223), (76,0),
    (1,80), (10,255), (1,175), (75,0), (1,48), (1,239), (10,255), (1,112), (74,0), (1,16),
    (1,223), (11,255), (1,32), (74,0), (1,143), (11,255), (1,207), (74,0), (1,64), (12,255),
    (1,96), (74,0), (1,207), (11,255), (1,239), (74,0), (1,96), (12,255), (1,112), (74,0),
    (1,191), (11,255), (1,223), (74,0), (1,32), (12,255), (1,64), (74,0), (1,128), (11,255),
    (1,143), (75,0), (1,207), (10,255), (1,191), (76,0), (10,255), (1,207), (1,16), (75,0),
    (1,64), (9,255), (1,207), (1,16), (76,0), (1,96), (8,255), (1,159), (1,16), (77,0),
    (1,128), (6,255), (1,239), (1,96), (79,0), (1,128), (5,255), (1,159), (1,16), (80,0),
    (1,128), (2,255), (1,191), (1,112), (1,32), (82,0), (2,32), (66,0), (1,16), (1,96),
    (1,143), (4,191), (1,143), (1,96), (1,32), (24,0), (1,64), (1,128), (1,175), (4,191),
    (1,143), (1,112), (1,64), (42,0), (1,64), (1,175), (10,255), (1,207), (1,96), (1,16),
    (18,0), (1,96), (1,175), (11,255), (1,239), (1,159), (1,48), (37,0), (1,48), (1,191),
    (14,255), (1,239), (1,128), (1,16), (13,0), (1,32), (1,143), (1,239), (16,255), (1,191),
    (1,64), (34,0), (1,96), (18,255), (1,239), (1,159), (1,32), (8,0), (1,16), (1,96),
    (1,191), (21,255), (1,143), (1,16), (31,0), (1,159), (22,255), (1,191), (1,112), (1,64),
    (2,0), (1,64), (1,96), (1,175), (1,239), (24,255), (1,207), (1,48), (29,0), (1,159),
    (57,255), (1,239), (1,48), (27,0), (1,159), (59,255), (1,239), (1,48), (25,0), (1,96),
    (61,255), (1,239), (1,16), (23,0), (1,48), (1,239), (62,255), (1,191), (23,0), (1,207),
    (64,255), (1,128), (21,0), (1,112), (64,255), (1,207), (1,64), (20,0), (1,16), (1,239),
    (63,255), (1,128), (22,0), (1,128), (62,255), (1,239), (1,48), (22,0), (1,16), (1,239),
    (61,255), (1,207), (1,48), (23,0), (1,96), (61,255), (1,239), (1,32), (24,0), (1,207),
    (60,255), (1,239), (1,48), (24,0), (1,48), (61,255), (1,112), (25,0), (1,128), (60,255),
    (1,191), (26,0), (1,207), (60,255), (1,64), (25,0), (1,16), (60,255), (1,191), (26,0),
    (1,80), (60,255), (1,80), (26,0), (1,143), (59,255), (1,239), (27,0), (1,191), (59,255),
    (1,175), (27,0), (1,239), (59,255), (1,128), (26,0), (1,16), (60,255), (1,64), (26,0),
    (1,64), (60,255), (1,48), (26,0), (1,64), (60,255), (27,0), (1,128), (60,255), (27,0),
    (1,128), (60,255), (27,0), (1,128), (60,255), (1,16), (26,0), (1,128), (60,255), (1,64),
    (26,0), (1,128), (60,255), (1,96), (26,0), (1,128), (60,255), (1,143), (26,0), (1,128),
    (60,255), (1,223), (26,0), (1,128), (61,255), (1,48), (25,0), (1,112), (61,255), (1,159),
    (25,0), (1,64), (62,255), (1,32), (24,0), (1,64), (62,255), (1,159), (24,0), (1,32),
    (63,255), (1,64), (24,0), (63,255), (1,239), (1,16), (23,0), (1,223), (63,255), (1,207),
    (1,16), (22,0), (1,191), (64,255), (1,207), (1,16), (21,0), (1,128), (65,255), (1,207),
    (1,48), (20,0), (1,80), (66,255), (1,239), (1,112), (19,0), (1,32), (68,255), (1,191),
    (1,64), (18,0), (1,239), (69,255), (1,191), (1,80), (16,0), (1,175), (70,255), (1,239),
    (16,0), (1,112), (70,255), (1,159), (16,0), (1,48), (70,255), (1,64), (17,0), (1,223),
    (68,255), (1,223), (18,0), (1,143), (68,255), (1,112), (18,0), (1,48), (67,255), (1,239),
    (1,16), (19,0), (1,223), (66,255), (1,143), (20,0), (1,143), (66,255), (1,32), (20,0),
    (1,32), (65,255), (1,159), (22,0), (1,191), (64,255), (1,32), (22,0), (1,96), (63,255),
    (1,128), (24,0), (1,223), (61,255), (1,239), (1,16), (24,0), (1,96), (61,255), (1,96),
    (25,0), (1,16), (1,239), (59,255), (1,191), (27,0), (1,96), (59,255), (1,48), (28,0),
    (1,223), (57,255), (1,128), (29,0), (1,80), (56,255), (1,207), (31,0), (1,191), (54,255),
    (1,239), (1,48), (31,0), (1,32), (1,239), (53,255), (1,96), (33,0), (1,112), (52,255),
    (1,159), (35,0), (1,175), (50,255), (1,207), (1,16), (35,0), (1,16), (1,223), (48,255),
    (1,239), (1,32), (37,0), (1,48), (1,239), (46,255), (1,239), (1,48), (39,0), (1,80),
    (46,255), (1,80), (41,0), (1,96), (44,255), (1,96), (43,0), (1,96), (1,239), (40,255),
    (1,239), (1,96), (45,0), (1,48), (1,223), (16,255), (1,239), (1,191), (2,159), (1,191),
    (1,239), (16,255), (1,223), (1,48), (47,0), (1,16), (1,128), (1,239), (12,255), (1,191),
    (1,80), (6,0), (1,80), (1,191), (12,255), (1,239), (1,128), (1,16), (50,0), (1,16),
    (1,112), (1,207), (7,255), (1,239), (1,159), (1,32), (10,0), (1,32), (1,159), (1,239),
    (7,255), (1,207), (1,112), (1,16), (55,0), (1,16), (1,64), (1,96), (2,128), (1,96),
    (1,48), (16,0), (1,48), (1,96), (2,128), (1,96), (1,64), (1,16), (205,0),
];

/// Packs a grayscale luminance `luma` (`0..=255`) into an opaque 32-bit `BGRX`/`RGBX` pixel word.
/// Because `R == G == B`, the word is invariant across `PixelFormat::Rgbx8888` and `Bgrx8888`.
#[inline]
pub const fn pack_boot_gray_pixel(luma: u8) -> u32 {
    let c = luma as u32;
    0xFF00_0000 | (c << 16) | (c << 8) | c
}

/// Computes the `(logo_x, logo_y, bar_x, bar_y)` layout centered on `fb`.
#[inline]
pub const fn boot_splash_layout(fb: &FramebufferInfo) -> (usize, usize, usize, usize) {
    let w = fb.width as usize;
    let h = fb.height as usize;
    let lx = w.saturating_sub(BOOT_LOGO_WIDTH) / 2;
    let ly = (h.saturating_sub(BOOT_LOGO_HEIGHT) / 2).saturating_sub(BOOT_LOGO_Y_OFFSET_UP);
    let bx = w.saturating_sub(BOOT_BAR_WIDTH) / 2;
    let by = ly + BOOT_LOGO_HEIGHT + BOOT_BAR_GAP_Y;
    (lx, ly, bx, by)
}

/// Renders the centered anti-aliased white boot logo via caller-provided `put_pixel(x, y, px)`
/// callback (works identically on raw UEFI GOP VRAM and `rxnu-hal::io::IoMem`).
pub fn draw_boot_logo<F>(fb: &FramebufferInfo, mut put_pixel: F)
where
    F: FnMut(usize, usize, u32),
{
    if !fb.is_present() {
        return;
    }
    let fb_w = fb.width as usize;
    let fb_h = fb.height as usize;
    let (lx, ly, _, _) = boot_splash_layout(fb);
    let mut idx = 0usize;
    for &(cnt, a) in BOOT_LOGO_RLE {
        let count = cnt as usize;
        if a != 0 {
            let luma = (((a as u32) * 246) / 255) as u8;
            let px = pack_boot_gray_pixel(luma);
            for _ in 0..count {
                let x = lx + (idx % BOOT_LOGO_WIDTH);
                let y = ly + (idx / BOOT_LOGO_WIDTH);
                if x < fb_w && y < fb_h {
                    put_pixel(x, y, px);
                }
                idx += 1;
            }
        } else {
            idx += count;
        }
    }
}

/// Renders the sleek rounded pill progress bar (`progress_pct` in `0..=100`) beneath the logo.
pub fn draw_boot_progress_bar<F>(fb: &FramebufferInfo, progress_pct: u8, mut put_pixel: F)
where
    F: FnMut(usize, usize, u32),
{
    if !fb.is_present() {
        return;
    }
    let fb_w = fb.width as usize;
    let fb_h = fb.height as usize;
    let (_, _, bx, by) = boot_splash_layout(fb);
    let pct = (progress_pct.min(100)) as usize;
    let fill_w = (BOOT_BAR_WIDTH * pct) / 100;

    // Capsule anti-aliasing using integer half-pixel coordinates (height = 6 -> radius = 3.0 = 6 half-px)
    const R2: i32 = 6; // radius in half-pixels
    const R2_SQ: i32 = R2 * R2;
    const W2: i32 = (BOOT_BAR_WIDTH as i32) * 2;

    for dy in 0..BOOT_BAR_HEIGHT {
        let y = by + dy;
        if y >= fb_h {
            break;
        }
        let py2 = (dy as i32) * 2 + 1;
        let cy2 = R2;
        let ddy = py2 - cy2;
        for dx in 0..BOOT_BAR_WIDTH {
            let x = bx + dx;
            if x >= fb_w {
                break;
            }
            let px2 = (dx as i32) * 2 + 1;
            let cx2 = px2.clamp(R2, W2 - R2);
            let ddx = px2 - cx2;
            let dist_sq = ddx * ddx + ddy * ddy;
            if dist_sq <= R2_SQ {
                let base_luma: u32 = if dx < fill_w { 242 } else { 58 };
                // Soften the 1px rounded corners cleanly without floats
                let luma = if dist_sq <= (R2 - 2) * (R2 - 2) {
                    base_luma
                } else {
                    (base_luma * 210) / 255
                };
                put_pixel(x, y, pack_boot_gray_pixel(luma as u8));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PixelFormat;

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
}
