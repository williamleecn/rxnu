#![forbid(unsafe_code)]

//! `FramebufferBackend` Trait Implementation & VBlank Stationary-Cursor Sentinel Repair
//! for `GopFramebufferBackend`.

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use drv_iographics::{
    synthesize_default_edid_128, DisplayModeDesc, FramebufferBackend,
    K_IO_DISPLAY_MODE_DEFAULT_FLAG, K_IO_DISPLAY_MODE_SAFE_FLAG, K_IO_DISPLAY_MODE_VALID_FLAG,
};
use rxnu_hal::boot_proto::PixelFormat;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

use super::{GopCursorState, GopFramebufferBackend};
use crate::iographics_consts::*;
use crate::scanout_mirror::{blend_cursor_pixel, flush_dirty_runs, next_saved_span_end};

impl GopFramebufferBackend {
    /// Probes up to 5 sentinel pixels (first, quarter, middle, three-quarter, and last
    /// `SavedCursorPixel`) on 60 Hz VBlank ticks, skipping >98% of idle VGA BAR0 reads when
    /// untouched and running a full scanline repair pass whenever `WindowServer` overwrote any sentinel.
    pub(super) fn repair_stationary_cursor_on_vblank(&self, g: &mut GopCursorState) {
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
            let mut repaired = false;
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
                    if flush_dirty_runs(&guard, base_off, &row_buf, dirty_mask, |rs, rl| {
                        for sp in slice.iter_mut() {
                            let rel = (sp.byte_off - base_off) / 4;
                            if rel >= rs && rel < rs + rl {
                                sp.drawn_u32 = row_buf[rel];
                            }
                        }
                    }) {
                        repaired = true;
                    }
                }
                i = j;
            }
            if repaired {
                self.cursor_dirty_seq.fetch_add(1, Ordering::AcqRel);
            }
            return;
        }

        if let Some(ref fb_lock) = self.fallback_vram {
            let mut buf = fb_lock.write();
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
            let mut repaired = false;
            for sp in &mut g.saved_pixels {
                if sp.byte_off + 4 <= buf.len() {
                    if let Some(cur_u32) = buf.read_u32(sp.byte_off) {
                        if cur_u32 != sp.drawn_u32 {
                            sp.under_u32 = cur_u32;
                            if let Some(drawn_u32) = blend_cursor_pixel(fmt, cur_u32, sp.src_bgra) {
                                buf.write_u32(sp.byte_off, drawn_u32);
                                sp.drawn_u32 = drawn_u32;
                                repaired = true;
                            }
                        }
                    }
                }
            }
            if repaired {
                self.cursor_dirty_seq.fetch_add(1, Ordering::AcqRel);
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
        self.vram_mapped.store(true, Ordering::Release);
        if self.info.phys_addr != 0 {
            let base_page = self.info.phys_addr & !((PAGE_SIZE as u64) - 1);
            (0..self.vram_pages)
                .map(|idx| base_page.saturating_add((idx as u64) * (PAGE_SIZE as u64)))
                .collect()
        } else if let Some(ref fb_lock) = self.fallback_vram {
            fb_lock.read().phys_frames()
        } else {
            Vec::new()
        }
    }

    fn vram_size_bytes(&self) -> u64 {
        if self.info.phys_addr != 0 {
            self.vram_bytes
        } else {
            self.fallback_vram_bytes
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
        let mut g = self.cursor.write();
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
        } else {
            self.sync_cursor_work_flag(&g);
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
        let mut g = self.cursor.write();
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
        } else {
            self.sync_cursor_work_flag(&g);
        }
        Ok(())
    }

    fn on_vblank_tick(&self) {
        if self.has_cursor_work.load(Ordering::Acquire) {
            let mut g = self.cursor.write();
            self.repair_stationary_cursor_on_vblank(&mut g);
        }
        self.notify_scanout_mirror_on_vblank();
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
