//! Constants for the UEFI GOP `IOGraphicsFamily` (`AppleGOPFramebuffer`) bridge.

use rxnu_hal::mm::PAGE_SIZE;

/// Maximum UEFI GOP VRAM pages mapped into user space (`16,384` pages = `64 MiB` safety cap).
pub const GOP_MAX_VRAM_PAGES: usize = 16_384;
/// Maximum UEFI GOP VRAM aperture bytes (`64 MiB`).
pub const GOP_MAX_VRAM_BYTES: u64 = (GOP_MAX_VRAM_PAGES as u64) * (PAGE_SIZE as u64);
/// Fallback `SharedPageBuffer` page count for headless/host tests when `phys_addr == 0`.
pub const GOP_FALLBACK_VRAM_PAGES: usize = 4;

/// Default synthetic mode geometry used when UEFI GOP metadata is absent (`width == 0`).
pub const GOP_DEFAULT_WIDTH: u32 = 1280;
pub const GOP_DEFAULT_HEIGHT: u32 = 800;
pub const GOP_DEFAULT_REFRESH_HZ: u32 = 60;
pub const GOP_DEFAULT_BPP: u32 = 32;

/// Native UEFI GOP display mode identifier (`mode_id = 1`).
pub const GOP_NATIVE_MODE_ID: i32 = 1;
/// Native color depth index (`0` = 32bpp direct RGB).
pub const GOP_NATIVE_DEPTH_INDEX: i32 = 0;

/// Maximum hardware/software cursor dimensions advertised in `IOFBCursorInfo`.
pub const GOP_MAX_CURSOR_W: u32 = 64;
pub const GOP_MAX_CURSOR_H: u32 = 64;

/// Canonical macOS 15.2 class name and synthesized EDID monitor label.
pub const GOP_DRIVER_CLASS_NAME: &str = "AppleGOPFramebuffer";
pub const GOP_DISPLAY_NAME: &str = "Apple GOP Display";
