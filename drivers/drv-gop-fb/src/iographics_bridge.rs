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
            PixelFormat::Bgrx8888 | PixelFormat::None => [src_bgra[0], src_bgra[1], src_bgra[2], 0xFF],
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

#[inline]
fn flush_dirty_runs(
    guard: &IoMem,
    base_off: usize,
    row_buf: &[u32; 64],
    mut dirty_mask: u64,
    mut on_written: impl FnMut(usize, usize),
) {
    while dirty_mask != 0 {
        let run_start = dirty_mask.trailing_zeros() as usize;
        let run_len = (dirty_mask >> run_start).trailing_ones() as usize;
        if guard
            .write_u32_slice(base_off + run_start * 4, &row_buf[run_start..run_start + run_len])
            .is_ok()
        {
            on_written(run_start, run_len);
        }
        dirty_mask = if run_start + run_len >= 64 {
            0
        } else {
            dirty_mask & !(((1u64 << run_len) - 1) << run_start)
        };
    }
}

#[inline]
fn next_saved_span_end(saved: &[SavedCursorPixel], start: usize, base_off: usize, cap: usize) -> usize {
    let mut j = start + 1;
    while j < saved.len() {
        let off = saved[j].byte_off;
        if off < base_off || off - base_off >= 64 * 4 || off + 4 > cap {
            break;
        }
        j += 1;
    }
    j
}

/// Bulk scanline save-under restoration via `IoMem::read_u32_slice` / `write_u32_slice`,
/// writing ONLY contiguous runs where `cur_u32 == sp.drawn_u32` so concurrent Ring-3 window
/// repaints and transparent neighbor pixels are never clobbered.
fn restore_saved_pixels_mmio(guard: &IoMem, saved: &[SavedCursorPixel]) {
    let cap = guard.len();
    let mut row_buf = [0u32; 64];
    let mut i = 0usize;
    while i < saved.len() {
        let base_off = saved[i].byte_off;
        if base_off + 4 > cap {
            i += 1;
            continue;
        }
        let j = next_saved_span_end(saved, i, base_off, cap);
        let span_words = ((saved[j - 1].byte_off - base_off) / 4) + 1;
        if guard.read_u32_slice(base_off, &mut row_buf[..span_words]).is_ok() {
            let mut dirty_mask = 0u64;
            for sp in &saved[i..j] {
                let rel = (sp.byte_off - base_off) / 4;
                if row_buf[rel] == sp.drawn_u32 {
                    row_buf[rel] = sp.under_u32;
                    dirty_mask |= 1u64 << rel;
                }
            }
            flush_dirty_runs(guard, base_off, &row_buf, dirty_mask, |_, _| {});
        }
        i = j;
    }
}

/// Bulk scanline cursor save-under + premultiplied BGRA alpha-blit via `IoMem::read_u32_slice`
/// and `write_u32_slice` (`<= 64` pixels per stack slice).
#[allow(clippy::too_many_arguments)]
fn blit_cursor_spans_mmio(
    guard: &IoMem,
    fmt: PixelFormat,
    eff_w: i32,
    eff_h: i32,
    stride: usize,
    origin_x: i32,
    origin_y: i32,
    opaque_pixels: &[(i16, i16, [u8; 4])],
    saved_out: &mut Vec<SavedCursorPixel>,
) {
    let cap = guard.len();
    let mut row_buf = [0u32; 64];
    let mut staged = [SavedCursorPixel {
        byte_off: 0,
        under_u32: 0,
        drawn_u32: 0,
        src_bgra: [0; 4],
    }; 64];
    let mut i = 0usize;
    while i < opaque_pixels.len() {
        let (cx0, cy0, _) = opaque_pixels[i];
        let (sx0, sy0) = (origin_x + (cx0 as i32), origin_y + (cy0 as i32));
        if sx0 < 0 || sx0 >= eff_w || sy0 < 0 || sy0 >= eff_h {
            i += 1;
            continue;
        }
        let base_off = ((sy0 as usize) * stride + (sx0 as usize)) * 4;
        if base_off + 4 > cap {
            i += 1;
            continue;
        }
        let mut last_sx = sx0;
        let mut j = i + 1;
        while j < opaque_pixels.len() {
            let (cx, cy, _) = opaque_pixels[j];
            let sx = origin_x + (cx as i32);
            if cy != cy0 || sx < sx0 || sx >= eff_w || (sx - sx0) >= 64 {
                break;
            }
            if ((sy0 as usize) * stride + (sx as usize)) * 4 + 4 > cap {
                break;
            }
            last_sx = sx;
            j += 1;
        }
        let span_words = (last_sx - sx0 + 1) as usize;
        if guard.read_u32_slice(base_off, &mut row_buf[..span_words]).is_ok() {
            let mut dirty_mask = 0u64;
            for &(cx, _cy, src_bgra) in &opaque_pixels[i..j] {
                let rel = ((origin_x + (cx as i32)) - sx0) as usize;
                let under_u32 = row_buf[rel];
                if let Some(drawn_u32) = blend_cursor_pixel(fmt, under_u32, src_bgra) {
                    row_buf[rel] = drawn_u32;
                    dirty_mask |= 1u64 << rel;
                    staged[rel] = SavedCursorPixel {
                        byte_off: base_off + rel * 4,
                        under_u32,
                        drawn_u32,
                        src_bgra,
                    };
                }
            }
            flush_dirty_runs(guard, base_off, &row_buf, dirty_mask, |rs, rl| {
                saved_out.extend_from_slice(&staged[rs..rs + rl]);
            });
        }
        i = j;
    }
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
        let effective_width = if fb_info.width > 0 { fb_info.width } else { GOP_DEFAULT_WIDTH };
        let effective_height = if fb_info.height > 0 { fb_info.height } else { GOP_DEFAULT_HEIGHT };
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

        let (vram_mmio, fallback_vram) = if fb_info.phys_addr != 0 {
            let mmio = IoMem::map_framebuffer_wb(fb_info.phys_addr, vram_bytes as usize)
                .ok()
                .map(Revocable::new);
            (mmio, None)
        } else {
            (None, Some(IrqSpinLock::new(SharedPageBuffer::new(GOP_FALLBACK_VRAM_PAGES))))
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
            return rev.try_access()?.read_u32(off).ok();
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
        let (eff_w, eff_h) = (self.effective_width as i32, self.effective_height as i32);
        let stride = self.effective_pps as usize;
        let fmt = self.info.format;

        if let Some(ref rev) = self.vram_mmio {
            let Some(guard) = rev.try_access() else {
                g.saved_pixels.clear();
                return;
            };
            restore_saved_pixels_mmio(&guard, &g.saved_pixels);
            g.saved_pixels.clear();
            if can_draw {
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
                );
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
                let (sx, sy) = (origin_x + (cx as i32), origin_y + (cy as i32));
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

    /// Probes up to 5 sentinel pixels (first, quarter, middle, three-quarter, and last
    /// `SavedCursorPixel`) on 60 Hz VBlank ticks, skipping >98% of idle VGA BAR0 reads when
    /// untouched and running a full scanline repair pass whenever `WindowServer` overwrote any sentinel.
    fn repair_stationary_cursor_on_vblank(&self, g: &mut GopCursorState) {
        if g.image_dirty {
            self.refresh_cursor_on_vram(g);
            return;
        }
        if !g.visible || g.saved_pixels.is_empty() {
            return;
        }
        let fmt = self.info.format;
        let len = g.saved_pixels.len();
        let sentinels = [0, len / 4, len / 2, (len * 3) / 4, len - 1];

        if let Some(ref rev) = self.vram_mmio {
            let Some(guard) = rev.try_access() else {
                return;
            };
            let cap = guard.len();
            let mut prev_idx = usize::MAX;
            let any_overwritten = sentinels.into_iter().any(|idx| {
                if idx == prev_idx {
                    return false;
                }
                prev_idx = idx;
                let sp = g.saved_pixels[idx];
                sp.byte_off + 4 <= cap
                    && guard.read_u32(sp.byte_off).is_ok_and(|cur| cur != sp.drawn_u32)
            });
            if !any_overwritten {
                return;
            }
            let mut row_buf = [0u32; 64];
            let mut i = 0usize;
            while i < len {
                let base_off = g.saved_pixels[i].byte_off;
                if base_off + 4 > cap {
                    i += 1;
                    continue;
                }
                let j = next_saved_span_end(&g.saved_pixels, i, base_off, cap);
                let span_words = ((g.saved_pixels[j - 1].byte_off - base_off) / 4) + 1;
                if guard.read_u32_slice(base_off, &mut row_buf[..span_words]).is_ok() {
                    let mut dirty_mask = 0u64;
                    for sp in &mut g.saved_pixels[i..j] {
                        let rel = (sp.byte_off - base_off) / 4;
                        let cur_u32 = row_buf[rel];
                        if cur_u32 != sp.drawn_u32 {
                            sp.under_u32 = cur_u32;
                            if let Some(drawn_u32) = blend_cursor_pixel(fmt, cur_u32, sp.src_bgra) {
                                row_buf[rel] = drawn_u32;
                                dirty_mask |= 1u64 << rel;
                            }
                        }
                    }
                    let slice = &mut g.saved_pixels[i..j];
                    flush_dirty_runs(&guard, base_off, &row_buf, dirty_mask, |rs, rl| {
                        for sp in slice.iter_mut() {
                            let rel = (sp.byte_off - base_off) / 4;
                            if rel >= rs && rel < rs + rl {
                                sp.drawn_u32 = row_buf[rel];
                            }
                        }
                    });
                }
                i = j;
            }
            return;
        }

        if let Some(ref fb_lock) = self.fallback_vram {
            let mut buf = fb_lock.lock();
            let mut prev_idx = usize::MAX;
            let any_overwritten = sentinels.into_iter().any(|idx| {
                if idx == prev_idx {
                    return false;
                }
                prev_idx = idx;
                let sp = g.saved_pixels[idx];
                sp.byte_off + 4 <= buf.len() && buf.read_u32(sp.byte_off) != Some(sp.drawn_u32)
            });
            if !any_overwritten {
                return;
            }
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
            (0..self.vram_pages)
                .map(|idx| base_page.saturating_add((idx as u64) * (PAGE_SIZE as u64)))
                .collect()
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
        let (w, h) = (width as usize, height as usize);
        if w > 0 && h > 0 && rgba_pixels.len() >= w.saturating_mul(h).saturating_mul(4) {
            for cy in 0..h {
                for cx in 0..w {
                    let off = (cy * w + cx) * 4;
                    let a = rgba_pixels[off + 3];
                    if a != 0 {
                        g.opaque_pixels.push((
                            cx as i16,
                            cy as i16,
                            [rgba_pixels[off], rgba_pixels[off + 1], rgba_pixels[off + 2], a],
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
    Ok(publish_framebuffer_tree(registry, registry.root(), backend, 0, wrangler))
}
