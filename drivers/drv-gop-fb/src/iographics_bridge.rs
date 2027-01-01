#![forbid(unsafe_code)]

//! macOS `IOGraphicsFamily` (`AppleGOPFramebuffer` -> `display0` -> `AppleDisplay`)
//! bridge backed by full UEFI GOP linear VRAM (up to `64 MiB` / `16,384` pages).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use drv_iographics::SharedPageBuffer;
use rxnu_hal::boot_proto::FramebufferInfo;
use rxnu_hal::io::IoMem;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::{IrqRwLock, Revocable};
use rxnu_mach::KernReturn;

use crate::iographics_consts::*;
use crate::scanout_mirror::{
    blend_cursor_pixel, blit_cursor_spans_mmio, restore_saved_pixels_mmio, SavedCursorPixel,
};
pub use crate::scanout_mirror::{
    register_gop_iographics_framebuffer, register_gop_iographics_framebuffer_with_backend,
    GopScanoutMirror,
};

#[path = "iographics_bridge_ext.rs"]
mod iographics_bridge_ext;

/// Immutable snapshot of software/hardware cursor state tracked by `GopFramebufferBackend`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GopCursorSnapshot {
    pub frame: u32,
    pub width: u32,
    pub height: u32,
    pub hot_x: i16,
    pub hot_y: i16,
    pub x: i32,
    pub y: i32,
    pub visible: bool,
    pub image: Vec<u8>,
    pub image_updates: u64,
    pub state_updates: u64,
}

struct GopCursorState {
    frame: u32,
    width: u32,
    height: u32,
    hot_x: i16,
    hot_y: i16,
    x: i32,
    y: i32,
    visible: bool,
    image_dirty: bool,
    image: Vec<u8>,
    opaque_pixels: Vec<(i16, i16, [u8; 4])>,
    image_updates: u64,
    state_updates: u64,
    saved_pixels: Vec<SavedCursorPixel>,
}

impl Default for GopCursorState {
    fn default() -> Self {
        Self {
            frame: 0,
            width: 0,
            height: 0,
            hot_x: 0,
            hot_y: 0,
            x: 0,
            y: 0,
            visible: true,
            image_dirty: false,
            image: Vec::new(),
            opaque_pixels: Vec::new(),
            image_updates: 0,
            state_updates: 0,
            saved_pixels: Vec::new(),
        }
    }
}

/// Concrete `drv_iographics::FramebufferBackend` for UEFI GOP linear framebuffers.
///
/// Exposes the complete contiguous UEFI GOP VRAM physical frame list (rounded up to `PAGE_SIZE`,
/// capped safely at `64 MiB` / `16,384` pages) when `fb_info.phys_addr != 0`, or a page-backed
/// `SharedPageBuffer` fallback when `fb_info.phys_addr == 0` (host/headless tests).
pub struct GopFramebufferBackend {
    pub(crate) info: FramebufferInfo,
    effective_width: u32,
    effective_height: u32,
    effective_pps: u32,
    bytes_per_row: u32,
    vram_pages: usize,
    vram_bytes: u64,
    pub(crate) fallback_vram_bytes: u64,
    pub(crate) vram_mmio: Option<Revocable<IoMem>>,
    fallback_vram: Option<IrqRwLock<SharedPageBuffer>>,
    cursor: IrqRwLock<GopCursorState>,
    pub(crate) has_cursor_work: AtomicBool,
    pub(crate) vram_mapped: AtomicBool,
    pub(crate) vbl_tick_seq: AtomicU64,
    pub(crate) cursor_dirty_seq: AtomicU64,
    pub(crate) has_scanout_mirror: AtomicBool,
    pub(crate) scanout_mirror: IrqRwLock<Option<Arc<dyn GopScanoutMirror>>>,
}

impl GopFramebufferBackend {
    /// Creates a new UEFI GOP `FramebufferBackend` from boot handoff `FramebufferInfo`.
    pub fn new(fb_info: FramebufferInfo) -> Arc<Self> {
        Self::build(fb_info, None)
    }

    pub(crate) fn build(
        fb_info: FramebufferInfo,
        explicit_vram: Option<Revocable<IoMem>>,
    ) -> Arc<Self> {
        let effective_width = if fb_info.width > 0 {
            fb_info.width
        } else {
            GOP_DEFAULT_WIDTH
        };
        let effective_height = if fb_info.height > 0 {
            fb_info.height
        } else {
            GOP_DEFAULT_HEIGHT
        };
        let effective_pps = fb_info.pixels_per_scanline.max(effective_width);
        let bytes_per_row = effective_pps.saturating_mul(4);
        let raw_vram_bytes = (bytes_per_row as u64).saturating_mul(effective_height as u64);

        let page_offset = if fb_info.phys_addr != 0 {
            fb_info.phys_addr & ((PAGE_SIZE as u64) - 1)
        } else {
            0
        };
        let vram_pages = raw_vram_bytes
            .saturating_add(page_offset)
            .div_ceil(PAGE_SIZE as u64)
            .clamp(1, GOP_MAX_VRAM_PAGES as u64) as usize;
        let vram_bytes = (vram_pages as u64).saturating_mul(PAGE_SIZE as u64);

        let (vram_mmio, fallback_vram, fallback_vram_bytes) = if let Some(sim_rev) = explicit_vram {
            (Some(sim_rev), None, 0)
        } else if fb_info.phys_addr != 0 {
            let mmio = IoMem::map_framebuffer_wb(fb_info.phys_addr, vram_bytes as usize)
                .ok()
                .map(Revocable::new);
            (mmio, None, 0)
        } else {
            let buf = SharedPageBuffer::new(GOP_FALLBACK_VRAM_PAGES);
            let len = buf.len() as u64;
            (None, Some(IrqRwLock::new(buf)), len)
        };

        Arc::new(Self {
            info: fb_info,
            effective_width,
            effective_height,
            effective_pps,
            bytes_per_row,
            vram_pages,
            vram_bytes,
            fallback_vram_bytes,
            vram_mmio,
            fallback_vram,
            cursor: IrqRwLock::new(GopCursorState::default()),
            has_cursor_work: AtomicBool::new(false),
            vram_mapped: AtomicBool::new(false),
            vbl_tick_seq: AtomicU64::new(0),
            cursor_dirty_seq: AtomicU64::new(0),
            has_scanout_mirror: AtomicBool::new(false),
            scanout_mirror: IrqRwLock::new(None),
        })
    }

    #[inline]
    fn sync_cursor_work_flag(&self, g: &GopCursorState) {
        self.has_cursor_work.store(
            g.image_dirty || (g.visible && !g.saved_pixels.is_empty()),
            Ordering::Release,
        );
    }

    #[inline]
    pub fn framebuffer_info(&self) -> FramebufferInfo {
        self.info
    }

    #[inline]
    pub fn effective_dimensions(&self) -> (u32, u32, u32) {
        (self.effective_width, self.effective_height, self.effective_pps)
    }

    #[inline]
    pub fn has_live_vram_mmio(&self) -> bool {
        self.vram_mmio.is_some()
    }

    /// Returns a snapshot of the tracked cursor image, hotspot, position, and visibility.
    pub fn cursor_snapshot(&self) -> GopCursorSnapshot {
        let g = self.cursor.read();
        GopCursorSnapshot {
            frame: g.frame,
            width: g.width,
            height: g.height,
            hot_x: g.hot_x,
            hot_y: g.hot_y,
            x: g.x,
            y: g.y,
            visible: g.visible,
            image: g.image.clone(),
            image_updates: g.image_updates,
            state_updates: g.state_updates,
        }
    }

    /// Paints a clipped solid 32bpp rectangle directly into mapped GOP VRAM (or fallback buffer).
    pub fn fill_rect(&self, x: u32, y: u32, w: u32, h: u32, pixel: u32) -> Result<u64, KernReturn> {
        let x0 = x.min(self.effective_width);
        let y0 = y.min(self.effective_height);
        let x1 = x0.saturating_add(w).min(self.effective_width);
        let y1 = y0.saturating_add(h).min(self.effective_height);
        let stride = self.effective_pps as usize;

        if let Some(ref rev) = self.vram_mmio {
            let guard = rev.try_access().ok_or(KernReturn::IoNoDevice)?;
            let fill_chunk = [pixel; 64];
            let mut painted = 0u64;
            for py in y0..y1 {
                let (mut px, end_px) = (x0 as usize, x1 as usize);
                while px < end_px {
                    let off = (py as usize * stride + px) * 4;
                    if off >= guard.len() {
                        break;
                    }
                    let cnt = (end_px - px).min(64).min((guard.len() - off) / 4);
                    if cnt == 0 {
                        break;
                    }
                    guard
                        .write_u32_slice(off, &fill_chunk[..cnt])
                        .map_err(|_| KernReturn::Failure)?;
                    painted += cnt as u64;
                    px += cnt;
                }
            }
            return Ok(painted);
        }

        if let Some(ref fb_lock) = self.fallback_vram {
            let mut buf = fb_lock.write();
            let mut painted = 0u64;
            for py in y0..y1 {
                for px in x0..x1 {
                    let off = ((py as usize) * stride + (px as usize)) * 4;
                    if off + 4 <= buf.len() {
                        buf.write_u32(off, pixel);
                        painted += 1;
                    }
                }
            }
            return Ok(painted);
        }

        Err(KernReturn::IoNoDevice)
    }

    /// Reads a raw 32bpp pixel at `(x, y)` from mapped GOP VRAM or the headless fallback buffer.
    pub fn read_pixel(&self, x: u32, y: u32) -> Option<u32> {
        if x >= self.effective_width || y >= self.effective_height {
            return None;
        }
        let off = ((y as usize) * (self.effective_pps as usize) + (x as usize)) * 4;
        if let Some(ref rev) = self.vram_mmio {
            return rev.try_access()?.read_u32(off).ok();
        }
        if let Some(ref fb_lock) = self.fallback_vram {
            return fb_lock.read().read_u32(off);
        }
        None
    }

    /// Restores any previously saved under-cursor pixels (preserving concurrent Ring-3 window
    /// writes via `cur_u32 == sp.drawn_u32`) and alpha-blits the current cursor onto GOP VRAM.
    fn refresh_cursor_on_vram(&self, g: &mut GopCursorState) {
        g.image_dirty = false;
        let can_draw = g.visible && !g.opaque_pixels.is_empty();
        let origin_x = g.x.saturating_sub(g.hot_x as i32);
        let origin_y = g.y.saturating_sub(g.hot_y as i32);
        let (eff_w, eff_h) = (self.effective_width as i32, self.effective_height as i32);
        let stride = self.effective_pps as usize;
        let fmt = self.info.format;

        if let Some(ref rev) = self.vram_mmio {
            let Some(guard) = rev.try_access() else {
                g.saved_pixels.clear();
                self.sync_cursor_work_flag(g);
                return;
            };
            let restored = restore_saved_pixels_mmio(&guard, &g.saved_pixels);
            g.saved_pixels.clear();
            let blitted = if can_draw {
                g.saved_pixels.reserve(g.opaque_pixels.len());
                blit_cursor_spans_mmio(
                    &guard,
                    fmt,
                    eff_w,
                    eff_h,
                    stride,
                    origin_x,
                    origin_y,
                    &g.opaque_pixels,
                    &mut g.saved_pixels,
                )
            } else {
                false
            };
            if restored || blitted {
                self.cursor_dirty_seq.fetch_add(1, Ordering::AcqRel);
            }
            self.sync_cursor_work_flag(g);
            return;
        }

        if let Some(ref fb_lock) = self.fallback_vram {
            let mut buf = fb_lock.write();
            let mut touched = false;
            for sp in g.saved_pixels.drain(..) {
                if sp.byte_off + 4 <= buf.len() && buf.read_u32(sp.byte_off) == Some(sp.drawn_u32) {
                    buf.write_u32(sp.byte_off, sp.under_u32);
                    touched = true;
                }
            }
            if !can_draw {
                if touched {
                    self.cursor_dirty_seq.fetch_add(1, Ordering::AcqRel);
                }
                self.sync_cursor_work_flag(g);
                return;
            }
            for &(cx, cy, src_bgra) in &g.opaque_pixels {
                let (sx, sy) = (origin_x + (cx as i32), origin_y + (cy as i32));
                if sx < 0 || sx >= eff_w || sy < 0 || sy >= eff_h {
                    continue;
                }
                let vram_off = ((sy as usize) * stride + (sx as usize)) * 4;
                if vram_off + 4 <= buf.len() {
                    if let Some(under_u32) = buf.read_u32(vram_off) {
                        if let Some(drawn_u32) = blend_cursor_pixel(fmt, under_u32, src_bgra) {
                            buf.write_u32(vram_off, drawn_u32);
                            touched = true;
                            g.saved_pixels.push(SavedCursorPixel {
                                byte_off: vram_off,
                                under_u32,
                                drawn_u32,
                                src_bgra,
                            });
                        }
                    }
                }
            }
            if touched {
                self.cursor_dirty_seq.fetch_add(1, Ordering::AcqRel);
            }
            self.sync_cursor_work_flag(g);
            return;
        }

        g.saved_pixels.clear();
        self.sync_cursor_work_flag(g);
    }
}
