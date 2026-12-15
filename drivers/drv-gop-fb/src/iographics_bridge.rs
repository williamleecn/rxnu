//! macOS 15.2 `IOGraphicsFamily` (`AppleGOPFramebuffer` -> `display0` -> `AppleDisplay`)
//! bridge backed by full UEFI GOP linear VRAM (up to `64 MiB` / `16,384` pages).

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use drv_iographics::{
    publish_framebuffer_tree, synthesize_default_edid_128, DisplayModeDesc, FramebufferBackend,
    IoDisplayWranglerService, PublishedFramebufferTree, SharedPageBuffer,
    K_IO_DISPLAY_MODE_DEFAULT_FLAG, K_IO_DISPLAY_MODE_SAFE_FLAG, K_IO_DISPLAY_MODE_VALID_FLAG,
};
use rio_kit::IoRegistry;
use rxnu_hal::boot_proto::{FramebufferInfo, PixelFormat};
use rxnu_hal::io::IoMem;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::{IrqSpinLock, Revocable};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

use crate::iographics_consts::*;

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

#[derive(Clone, Copy)]
struct SavedCursorPixel {
    byte_off: usize,
    under_u32: u32,
    drawn_u32: u32,
    src_bgra: [u8; 4],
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

#[inline]
fn blend_cursor_pixel(format: PixelFormat, under_u32: u32, src_bgra: [u8; 4]) -> Option<u32> {
    let a = src_bgra[3];
    if a == 0 {
        return None;
    }
    if a == 0xFF {
        let opaque = match format {
            PixelFormat::Rgbx8888 => [src_bgra[2], src_bgra[1], src_bgra[0], 0xFF],
            PixelFormat::Bgrx8888 | PixelFormat::None => {
                [src_bgra[0], src_bgra[1], src_bgra[2], 0xFF]
            }
        };
        return Some(u32::from_le_bytes(opaque));
    }
    let inv_a = (255u32).saturating_sub(a as u32);
    let blend_ch = |src_c: u8, dst_c: u8| -> u8 {
        ((src_c as u32) + (((dst_c as u32) * inv_a + 127) / 255)).min(255) as u8
    };
    let dst = under_u32.to_le_bytes();
    let out = match format {
        PixelFormat::Rgbx8888 => [
            blend_ch(src_bgra[2], dst[0]),
            blend_ch(src_bgra[1], dst[1]),
            blend_ch(src_bgra[0], dst[2]),
            0xFF,
        ],
        PixelFormat::Bgrx8888 | PixelFormat::None => [
            blend_ch(src_bgra[0], dst[0]),
            blend_ch(src_bgra[1], dst[1]),
            blend_ch(src_bgra[2], dst[2]),
            0xFF,
        ],
    };
    Some(u32::from_le_bytes(out))
}

/// Concrete `drv_iographics::FramebufferBackend` for UEFI GOP linear framebuffers.
///
/// Exposes the complete contiguous UEFI GOP VRAM physical frame list (rounded up to `PAGE_SIZE`,
/// capped safely at `64 MiB` / `16,384` pages) when `fb_info.phys_addr != 0`, or a page-backed
/// `SharedPageBuffer` fallback when `fb_info.phys_addr == 0` (host/headless tests).
pub struct GopFramebufferBackend {
    info: FramebufferInfo,
    effective_width: u32,
    effective_height: u32,
    effective_pps: u32,
    bytes_per_row: u32,
    vram_pages: usize,
    vram_bytes: u64,
    vram_mmio: Option<Revocable<IoMem>>,
    fallback_vram: Option<IrqSpinLock<SharedPageBuffer>>,
    cursor: IrqSpinLock<GopCursorState>,
}

impl GopFramebufferBackend {
    /// Creates a new UEFI GOP `FramebufferBackend` from boot handoff `FramebufferInfo`.
    pub fn new(fb_info: FramebufferInfo) -> Arc<Self> {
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

        let page_mask = (PAGE_SIZE as u64) - 1;
        let page_offset = if fb_info.phys_addr != 0 {
            fb_info.phys_addr & page_mask
        } else {
            0
        };
        let covered_bytes = raw_vram_bytes.saturating_add(page_offset);
        let vram_pages = covered_bytes
            .div_ceil(PAGE_SIZE as u64)
            .clamp(1, GOP_MAX_VRAM_PAGES as u64) as usize;
        let vram_bytes = (vram_pages as u64).saturating_mul(PAGE_SIZE as u64);

        let (vram_mmio, fallback_vram) = if fb_info.phys_addr != 0 {
            let mmio = IoMem::map_framebuffer_wb(fb_info.phys_addr, vram_bytes as usize)
                .ok()
                .map(Revocable::new);
            (mmio, None)
        } else {
            (
                None,
                Some(IrqSpinLock::new(SharedPageBuffer::new(
                    GOP_FALLBACK_VRAM_PAGES,
                ))),
            )
        };

        Arc::new(Self {
            info: fb_info,
            effective_width,
            effective_height,
            effective_pps,
            bytes_per_row,
            vram_pages,
            vram_bytes,
            vram_mmio,
            fallback_vram,
            cursor: IrqSpinLock::new(GopCursorState::default()),
        })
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
        let g = self.cursor.lock();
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
    pub fn fill_rect(
        &self,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        pixel: u32,
    ) -> Result<u64, KernReturn> {
        let x0 = x.min(self.effective_width);
        let y0 = y.min(self.effective_height);
        let x1 = x0.saturating_add(w).min(self.effective_width);
        let y1 = y0.saturating_add(h).min(self.effective_height);
        let stride = self.effective_pps as usize;

        if let Some(ref rev) = self.vram_mmio {
            let guard = rev.try_access().ok_or(KernReturn::IoNoDevice)?;
            let mut painted = 0u64;
            for py in y0..y1 {
                for px in x0..x1 {
                    let off = ((py as usize) * stride + (px as usize)) * 4;
                    if off + 4 <= guard.len() {
                        guard.write_u32(off, pixel).map_err(|_| KernReturn::Failure)?;
                        painted += 1;
                    }
                }
            }
            return Ok(painted);
        }

        if let Some(ref fb_lock) = self.fallback_vram {
            let mut buf = fb_lock.lock();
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
            let guard = rev.try_access()?;
            return guard.read_u32(off).ok();
        }
        if let Some(ref fb_lock) = self.fallback_vram {
            return fb_lock.lock().read_u32(off);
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
        let eff_w = self.effective_width as i32;
        let eff_h = self.effective_height as i32;
        let stride = self.effective_pps as usize;
        let fmt = self.info.format;

        if let Some(ref rev) = self.vram_mmio {
            let Some(guard) = rev.try_access() else {
                g.saved_pixels.clear();
                return;
            };
            for sp in g.saved_pixels.drain(..) {
                if sp.byte_off + 4 <= guard.len() {
                    if let Ok(cur) = guard.read_u32(sp.byte_off) {
                        if cur == sp.drawn_u32 {
                            let _ = guard.write_u32(sp.byte_off, sp.under_u32);
                        }
                    }
                }
            }
            if !can_draw {
                return;
            }
            for &(cx, cy, src_bgra) in &g.opaque_pixels {
                let sx = origin_x + (cx as i32);
                let sy = origin_y + (cy as i32);
                if sx < 0 || sx >= eff_w || sy < 0 || sy >= eff_h {
                    continue;
                }
                let vram_off = ((sy as usize) * stride + (sx as usize)) * 4;
                if vram_off + 4 <= guard.len() {
                    if let Ok(under_u32) = guard.read_u32(vram_off) {
                        if let Some(drawn_u32) = blend_cursor_pixel(fmt, under_u32, src_bgra) {
                            if guard.write_u32(vram_off, drawn_u32).is_ok() {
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
            }
            return;
        }

        if let Some(ref fb_lock) = self.fallback_vram {
            let mut buf = fb_lock.lock();
            for sp in g.saved_pixels.drain(..) {
                if sp.byte_off + 4 <= buf.len() && buf.read_u32(sp.byte_off) == Some(sp.drawn_u32) {
                    buf.write_u32(sp.byte_off, sp.under_u32);
                }
            }
            if !can_draw {
                return;
            }
            for &(cx, cy, src_bgra) in &g.opaque_pixels {
                let sx = origin_x + (cx as i32);
                let sy = origin_y + (cy as i32);
                if sx < 0 || sx >= eff_w || sy < 0 || sy >= eff_h {
                    continue;
                }
                let vram_off = ((sy as usize) * stride + (sx as usize)) * 4;
                if vram_off + 4 <= buf.len() {
                    if let Some(under_u32) = buf.read_u32(vram_off) {
                        if let Some(drawn_u32) = blend_cursor_pixel(fmt, under_u32, src_bgra) {
                            buf.write_u32(vram_off, drawn_u32);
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
            return;
        }

        g.saved_pixels.clear();
    }

    /// Repairs ONLY stationary cursor pixels overwritten by Ring-3 `WindowServer` since the last
    /// blit (`cur_u32 != sp.drawn_u32`), performing zero VRAM writes when untouched.
    fn repair_stationary_cursor_on_vblank(&self, g: &mut GopCursorState) {
        if g.image_dirty {
            self.refresh_cursor_on_vram(g);
            return;
        }
        if !g.visible || g.saved_pixels.is_empty() {
            return;
        }
        let fmt = self.info.format;
        if let Some(ref rev) = self.vram_mmio {
            let Some(guard) = rev.try_access() else {
                return;
            };
            for sp in &mut g.saved_pixels {
                if sp.byte_off + 4 <= guard.len() {
                    if let Ok(cur_u32) = guard.read_u32(sp.byte_off) {
                        if cur_u32 != sp.drawn_u32 {
                            sp.under_u32 = cur_u32;
                            if let Some(drawn_u32) = blend_cursor_pixel(fmt, cur_u32, sp.src_bgra) {
                                if guard.write_u32(sp.byte_off, drawn_u32).is_ok() {
                                    sp.drawn_u32 = drawn_u32;
                                }
                            }
                        }
                    }
                }
            }
            return;
        }
        if let Some(ref fb_lock) = self.fallback_vram {
            let mut buf = fb_lock.lock();
            for sp in &mut g.saved_pixels {
                if sp.byte_off + 4 <= buf.len() {
                    if let Some(cur_u32) = buf.read_u32(sp.byte_off) {
                        if cur_u32 != sp.drawn_u32 {
                            sp.under_u32 = cur_u32;
                            if let Some(drawn_u32) = blend_cursor_pixel(fmt, cur_u32, sp.src_bgra) {
                                buf.write_u32(sp.byte_off, drawn_u32);
                                sp.drawn_u32 = drawn_u32;
                            }
                        }
                    }
                }
            }
        }
    }

    fn native_mode(&self) -> DisplayModeDesc {
        let mut mode = DisplayModeDesc::simple_32bpp(
            GOP_NATIVE_MODE_ID,
            self.effective_width,
            self.effective_height,
            GOP_DEFAULT_REFRESH_HZ,
        );
        mode.bits_per_pixel = GOP_DEFAULT_BPP;
        mode.bytes_per_row = self.bytes_per_row;
        mode.flags = K_IO_DISPLAY_MODE_VALID_FLAG
            | K_IO_DISPLAY_MODE_SAFE_FLAG
            | K_IO_DISPLAY_MODE_DEFAULT_FLAG;
        mode
    }

    fn pixel_format_str(&self) -> &'static str {
        match self.info.format {
            PixelFormat::Rgbx8888 => "RGBX8888",
            PixelFormat::Bgrx8888 | PixelFormat::None => "BGRX8888",
        }
    }
}

impl FramebufferBackend for GopFramebufferBackend {
    fn driver_class_name(&self) -> &'static str {
        GOP_DRIVER_CLASS_NAME
    }

    fn display_modes(&self) -> Vec<DisplayModeDesc> {
        vec![self.native_mode()]
    }

    fn current_mode(&self) -> (i32, i32) {
        (GOP_NATIVE_MODE_ID, GOP_NATIVE_DEPTH_INDEX)
    }

    fn set_display_mode(&self, mode_id: i32, depth: i32) -> Result<DisplayModeDesc, KernReturn> {
        if (mode_id == 0 || mode_id == GOP_NATIVE_MODE_ID) && depth == GOP_NATIVE_DEPTH_INDEX {
            Ok(self.native_mode())
        } else {
            Err(KernReturn::IoBadArgument)
        }
    }

    fn vram_phys_frames(&self) -> Vec<u64> {
        if self.info.phys_addr != 0 {
            let base_page = self.info.phys_addr & !((PAGE_SIZE as u64) - 1);
            let mut frames = Vec::with_capacity(self.vram_pages);
            for idx in 0..self.vram_pages {
                frames.push(base_page.saturating_add((idx as u64) * (PAGE_SIZE as u64)));
            }
            frames
        } else if let Some(ref fb_lock) = self.fallback_vram {
            fb_lock.lock().phys_frames()
        } else {
            Vec::new()
        }
    }

    fn vram_size_bytes(&self) -> u64 {
        if self.info.phys_addr != 0 {
            self.vram_bytes
        } else if let Some(ref fb_lock) = self.fallback_vram {
            fb_lock.lock().len() as u64
        } else {
            0
        }
    }

    fn edid_bytes(&self) -> Option<Vec<u8>> {
        Some(
            synthesize_default_edid_128(
                self.effective_width,
                self.effective_height,
                GOP_DEFAULT_REFRESH_HZ,
                GOP_DISPLAY_NAME,
            )
            .to_vec(),
        )
    }

    fn supports_hw_cursor(&self) -> bool {
        false
    }

    fn max_cursor_size(&self) -> (u32, u32) {
        (GOP_MAX_CURSOR_W, GOP_MAX_CURSOR_H)
    }

    fn set_cursor_image(
        &self,
        frame: u32,
        width: u32,
        height: u32,
        hot_x: i16,
        hot_y: i16,
        rgba_pixels: &[u8],
    ) -> Result<(), KernReturn> {
        let mut g = self.cursor.lock();
        g.frame = frame;
        g.width = width;
        g.height = height;
        g.hot_x = hot_x;
        g.hot_y = hot_y;
        g.image_dirty = true;
        g.image = rgba_pixels.to_vec();
        g.opaque_pixels.clear();
        let w = width as usize;
        let h = height as usize;
        if w > 0 && h > 0 && rgba_pixels.len() >= w.saturating_mul(h).saturating_mul(4) {
            for cy in 0..h {
                for cx in 0..w {
                    let off = (cy * w + cx) * 4;
                    let a = rgba_pixels[off + 3];
                    if a != 0 {
                        g.opaque_pixels.push((
                            cx as i16,
                            cy as i16,
                            [
                                rgba_pixels[off],
                                rgba_pixels[off + 1],
                                rgba_pixels[off + 2],
                                a,
                            ],
                        ));
                    }
                }
            }
        }
        g.image_updates = g.image_updates.saturating_add(1);
        if g.visible && !g.saved_pixels.is_empty() {
            self.refresh_cursor_on_vram(&mut g);
        }
        Ok(())
    }

    fn set_cursor_state(
        &self,
        x: i32,
        y: i32,
        visible: bool,
        frame: u32,
    ) -> Result<(), KernReturn> {
        let mut g = self.cursor.lock();
        let needs_blit = x != g.x
            || y != g.y
            || visible != g.visible
            || frame != g.frame
            || g.image_dirty
            || (visible && g.saved_pixels.is_empty() && !g.opaque_pixels.is_empty());
        g.x = x;
        g.y = y;
        g.visible = visible;
        g.frame = frame;
        g.state_updates = g.state_updates.saturating_add(1);
        if needs_blit {
            self.refresh_cursor_on_vram(&mut g);
        }
        Ok(())
    }

    fn on_vblank_tick(&self) {
        let mut g = self.cursor.lock();
        self.repair_stationary_cursor_on_vblank(&mut g);
    }

    fn extra_properties(&self, out: &mut PropMap) {
        out.insert("FramebufferPhysAddr", OsValue::u64(self.info.phys_addr));
        out.insert("Width", OsValue::u32(self.effective_width));
        out.insert("Height", OsValue::u32(self.effective_height));
        out.insert("PixelsPerScanline", OsValue::u32(self.effective_pps));
        out.insert("BitsPerPixel", OsValue::u32(GOP_DEFAULT_BPP));
        out.insert("PixelFormat", OsValue::string(self.pixel_format_str()));
        out.insert("RXNU_GOP_VRAMBytes", OsValue::u64(self.vram_size_bytes()));
        out.insert("RXNU_GOP_Primary", OsValue::Bool(true));
    }
}

/// Publishes the full macOS 15.2 UEFI GOP display tree:
/// `AppleGOPFramebuffer@0` (`IOFramebuffer`) -> `display0` (`IODisplayConnect`) -> `AppleDisplay`
/// under `registry.root()`, attaching to `wrangler` when provided.
pub fn register_gop_iographics_framebuffer(
    registry: &Arc<IoRegistry>,
    fb_info: FramebufferInfo,
    wrangler: Option<&Arc<IoDisplayWranglerService>>,
) -> Result<PublishedFramebufferTree, KernReturn> {
    let backend = GopFramebufferBackend::new(fb_info);
    let tree = publish_framebuffer_tree(registry, registry.root(), backend, 0, wrangler);
    Ok(tree)
}
