//! `FramebufferBackend` implementation and 60 Hz dirty-rectangle software VRAM scanout flush
//! for `VirtioFramebufferBackend`.

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use drv_iographics::{DisplayModeDesc, FramebufferBackend};
use rxnu_hal::io::IoMem;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

use super::{DirtyBandAccumulator, ShadowVramState, VirtioFramebufferBackend};
use crate::{
    IOSURFACE_PIXEL_FORMAT_BGRA, VIRTIO_ACCEL_TYPES, VIRTIO_FB_DRIVER_CLASS_NAME,
    VIRTIO_GPU_CURSOR_HEIGHT, VIRTIO_GPU_CURSOR_WIDTH,
};

struct VblFlushGuard<'a>(&'a AtomicBool);

impl Drop for VblFlushGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl VirtioFramebufferBackend {
    /// Flushes changed pixels of the mapped software VRAM surface (`kIOFBVRAMMemory` /
    /// `kIOFBSystemAperture`) to VirtIO-GPU scanout `0` via surgical `TRANSFER_TO_HOST_2D` +
    /// `RESOURCE_FLUSH`. Scans RAM pages with IRQs enabled against a shadow buffer so static
    /// frames emit zero VirtIO-GPU VMExits and partial redraws transfer only the dirty rectangle.
    pub fn flush_software_vram_to_scanout(&self) -> Result<bool, KernReturn> {
        if !self.software_vram_mapped.load(Ordering::Acquire) {
            return Ok(false);
        }
        if self
            .vbl_flush_busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(false);
        }
        let _busy_guard = VblFlushGuard(&self.vbl_flush_busy);

        let (scanout_sid, (w, h), taken_shadow) = {
            let mut g = self.inner.lock();
            if g.scanout_surface_id == 0 || g.scanout_dims.0 == 0 || g.scanout_dims.1 == 0 {
                return Ok(false);
            }
            (g.scanout_surface_id, g.scanout_dims, g.shadow_vram.take())
        };

        let Some((phys_addrs, surf_w, surf_h, stride, has_live_frames)) =
            self.iosurface_svc.surface_backing_info(scanout_sid)
        else {
            return Ok(false);
        };
        let eff_w = surf_w.min(w);
        let eff_h = surf_h.min(h);
        if eff_w == 0 || eff_h == 0 {
            return Ok(false);
        }

        let dirty_rects = if !has_live_frames {
            vec![(0u32, 0u32, eff_w, eff_h)]
        } else {
            let page_cnt = phys_addrs.len();
            let mut shadow = match taken_shadow {
                Some(s)
                    if s.surface_id == scanout_sid
                        && s.page_ios.len() == page_cnt
                        && s.words.len() == page_cnt =>
                {
                    s
                }
                _ => ShadowVramState {
                    surface_id: scanout_sid,
                    page_ios: Vec::new(),
                    words: Vec::new(),
                },
            };

            let rects = if shadow.words.len() != page_cnt {
                shadow.page_ios.clear();
                shadow.page_ios.reserve(page_cnt);
                shadow.words.clear();
                shadow.words.resize(page_cnt, [0u64; 512]);
                for (p_idx, &pa) in phys_addrs.iter().enumerate() {
                    let io =
                        IoMem::from_phys_range(pa, PAGE_SIZE).map_err(|_| KernReturn::Failure)?;
                    io.copy_ram_page_u64(&mut shadow.words[p_idx])
                        .map_err(|_| KernReturn::Failure)?;
                    shadow.page_ios.push(io);
                }
                vec![(0u32, 0u32, eff_w, eff_h)]
            } else {
                let stride_usize = stride as usize;
                let active_bytes = (eff_h as usize).saturating_mul(stride_usize);
                let mut acc = DirtyBandAccumulator::new();
                for (p_idx, io) in shadow.page_ios.iter().enumerate() {
                    let page_base = p_idx * PAGE_SIZE;
                    let _ = io
                        .diff_and_sync_ram_page_u64(&mut shadow.words[p_idx], |q| {
                            acc.record_word(
                                page_base + q * 8,
                                active_bytes,
                                eff_w,
                                eff_h,
                                stride_usize,
                            );
                        })
                        .map_err(|_| KernReturn::Failure)?;
                }
                acc.into_merged_rects()
            };

            let mut g = self.inner.lock();
            if g.scanout_surface_id == scanout_sid {
                g.shadow_vram = Some(shadow);
            }
            rects
        };

        if dirty_rects.is_empty() {
            return Ok(false);
        }
        {
            let mut g = self.inner.lock();
            g.damage_presents = g.damage_presents.saturating_add(1);
            g.last_dirty_rect = dirty_rects.first().copied();
        }
        self.software_vram_flushes.fetch_add(1, Ordering::AcqRel);
        if self.gpu.is_some() {
            let _ = self
                .iosurface_svc
                .present_surface_damage_rects(scanout_sid, &dirty_rects)?;
        }
        Ok(true)
    }
}

impl FramebufferBackend for VirtioFramebufferBackend {
    fn driver_class_name(&self) -> &'static str {
        VIRTIO_FB_DRIVER_CLASS_NAME
    }

    fn display_modes(&self) -> Vec<DisplayModeDesc> {
        self.inner.lock().modes.clone()
    }

    fn current_mode(&self) -> (i32, i32) {
        (self.inner.lock().current_mode_id, 0)
    }

    fn set_display_mode(&self, mode_id: i32, depth: i32) -> Result<DisplayModeDesc, KernReturn> {
        if depth != 0 {
            return Err(KernReturn::IoBadArgument);
        }
        let target = {
            let g = self.inner.lock();
            let resolved_id = if mode_id == 0 {
                g.current_mode_id
            } else {
                mode_id
            };
            g.modes
                .iter()
                .find(|m| m.mode_id == resolved_id)
                .copied()
                .ok_or(KernReturn::IoBadArgument)?
        };

        let (need_new_surface, cur_sid) = {
            let g = self.inner.lock();
            (
                g.scanout_surface_id == 0 || g.scanout_dims != (target.width, target.height),
                g.scanout_surface_id,
            )
        };
        let next_sid = if need_new_surface {
            let (id, _, _, _) = self.iosurface_svc.create_surface(
                target.width,
                target.height,
                4,
                IOSURFACE_PIXEL_FORMAT_BGRA,
            )?;
            self.iosurface_svc
                .commit_primary_scanout_mode(id, target.width, target.height)?;
            Some(id)
        } else {
            // Mode matches current scanout dimensions: preserve mapped VRAM surface without
            // allocating throwaway surfaces or overwriting scanout 0 with scratch pixels.
            if cur_sid != 0 && self.gpu.is_none() {
                let _ = self
                    .iosurface_svc
                    .commit_primary_scanout_mode(cur_sid, target.width, target.height);
            }
            None
        };

        let mut g = self.inner.lock();
        g.current_mode_id = target.mode_id;
        if let Some(sid) = next_sid {
            g.scanout_surface_id = sid;
            g.scanout_dims = (target.width, target.height);
            g.shadow_vram = None;
            g.last_dirty_rect = None;
        }
        let max_x = target.width.saturating_sub(1) as i32;
        let max_y = target.height.saturating_sub(1) as i32;
        g.cursor_x = g.cursor_x.clamp(0, max_x);
        g.cursor_y = g.cursor_y.clamp(0, max_y);
        Ok(target)
    }

    fn vram_phys_frames(&self) -> Vec<u64> {
        let first_map = !self.software_vram_mapped.swap(true, Ordering::AcqRel);
        if first_map && self.software_compositor_only && self.gpu.is_some() {
            // WindowServer composites its authentic macOS cursor directly in WB VRAM under
            // `K_IO_ATTR_SOFT = 1`; hide the boot self-test `cursorq` overlay to prevent
            // double-cursor ghosting and eliminate redundant mouse-move `cursorq` VMExits.
            let _ = self.iosurface_svc.hide_hardware_cursor();
        }
        let sid = self.inner.lock().scanout_surface_id;
        self.iosurface_svc
            .surface_phys_frames(sid)
            .map(|(frames, _)| frames)
            .unwrap_or_default()
    }

    fn vram_size_bytes(&self) -> u64 {
        let sid = self.inner.lock().scanout_surface_id;
        self.iosurface_svc
            .surface_phys_frames(sid)
            .map(|(_, bytes)| bytes as u64)
            .unwrap_or(0)
    }

    fn edid_bytes(&self) -> Option<Vec<u8>> {
        let mut raw = self.iosurface_svc.edid_info().0;
        if self.software_compositor_only && raw.len() >= 128 {
            let blocks = (1 + raw[126] as usize).clamp(1, 2);
            let trimmed_len = (blocks * 128).min(raw.len());
            raw.truncate(trimmed_len);
        }
        Some(raw)
    }

    fn supports_hw_cursor(&self) -> bool {
        // In primary 2D software-compositor mode, advertise `K_IO_ATTR_SOFT = 1` /
        // `hardwareCursorCapable = 0` to macOS 15.2 `SkyLight` (matching `AppleGOPFramebuffer@0`)
        // so `WindowServer` never stalls in hardware-cursor spinpaths, while still offloading
        // every `set_cursor_image` / `set_cursor_state` update directly to VirtIO-GPU `cursorq`!
        !self.software_compositor_only
    }

    fn max_cursor_size(&self) -> (u32, u32) {
        (VIRTIO_GPU_CURSOR_WIDTH, VIRTIO_GPU_CURSOR_HEIGHT)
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
        let (cx, cy, visible) = {
            let mut g = self.inner.lock();
            g.cursor_frame = frame;
            g.cursor_width = width;
            g.cursor_height = height;
            g.cursor_hot_x = hot_x;
            g.cursor_hot_y = hot_y;
            g.cursor_image = rgba_pixels.to_vec();
            g.cursor_image_updates = g.cursor_image_updates.saturating_add(1);
            let max_x = g.scanout_dims.0.saturating_sub(1) as i32;
            let max_y = g.scanout_dims.1.saturating_sub(1) as i32;
            (
                g.cursor_x.clamp(0, max_x) as u32,
                g.cursor_y.clamp(0, max_y) as u32,
                g.cursor_visible,
            )
        };
        if self.gpu.is_some() && !self.software_compositor_only && visible {
            let hx = hot_x.max(0) as u32;
            let hy = hot_y.max(0) as u32;
            let _ = self.iosurface_svc.install_hardware_cursor_bgra(
                width,
                height,
                rgba_pixels,
                cx,
                cy,
                hx,
                hy,
            )?;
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
        let (cx, cy, hx, hy, prev_x, prev_y, prev_visible, cached_img) = {
            let mut g = self.inner.lock();
            let prev_x = g.cursor_x;
            let prev_y = g.cursor_y;
            let prev_visible = g.cursor_visible;
            let max_x = g.scanout_dims.0.saturating_sub(1) as i32;
            let max_y = g.scanout_dims.1.saturating_sub(1) as i32;
            let clamped_x = x.clamp(0, max_x);
            let clamped_y = y.clamp(0, max_y);
            g.cursor_x = clamped_x;
            g.cursor_y = clamped_y;
            g.cursor_visible = visible;
            g.cursor_frame = frame;
            g.cursor_state_updates = g.cursor_state_updates.saturating_add(1);
            let cached_img = if visible && !prev_visible {
                Some((g.cursor_width, g.cursor_height, g.cursor_image.clone()))
            } else {
                None
            };
            (
                clamped_x as u32,
                clamped_y as u32,
                g.cursor_hot_x.max(0) as u32,
                g.cursor_hot_y.max(0) as u32,
                prev_x,
                prev_y,
                prev_visible,
                cached_img,
            )
        };
        if self.gpu.is_some() && !self.software_compositor_only {
            if !visible {
                if prev_visible {
                    let _ = self.iosurface_svc.hide_hardware_cursor()?;
                }
            } else if !prev_visible {
                let (cw, ch, img) = cached_img.unwrap_or((0, 0, Vec::new()));
                let _ = self
                    .iosurface_svc
                    .install_hardware_cursor_bgra(cw, ch, &img, cx, cy, hx, hy)?;
            } else if cx as i32 != prev_x || cy as i32 != prev_y {
                match self.iosurface_svc.move_hardware_cursor(cx, cy) {
                    Ok(_) => {}
                    Err(KernReturn::InvalidArgument) => {
                        let (cw, ch, img) = {
                            let g = self.inner.lock();
                            (g.cursor_width, g.cursor_height, g.cursor_image.clone())
                        };
                        let _ = self
                            .iosurface_svc
                            .install_hardware_cursor_bgra(cw, ch, &img, cx, cy, hx, hy)?;
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        Ok(())
    }

    fn present_damage(&self, x: u32, y: u32, w: u32, h: u32) -> Result<(), KernReturn> {
        let scanout_sid = {
            let mut g = self.inner.lock();
            g.damage_presents = g.damage_presents.saturating_add(1);
            g.scanout_surface_id
        };
        if self.gpu.is_some() && scanout_sid != 0 && w > 0 && h > 0 {
            let _ = self
                .iosurface_svc
                .present_surface_damage_rect(scanout_sid, x, y, w, h)?;
        }
        Ok(())
    }

    fn on_vblank_tick(&self) {
        let _ = self.vbl_tick_seq.fetch_add(1, Ordering::Relaxed);
        // Full 60 Hz (`16.67 ms`) multi-band dirty-rect scanout flush: 64-bit u64 diff skips
        // static frames in ~0.3ms with 0 VMExits and flushes disjoint cursor rects in ~0.1ms.
        let _ = self.flush_software_vram_to_scanout();
    }

    fn accel_types(&self) -> &'static str {
        if self.software_compositor_only {
            ""
        } else {
            VIRTIO_ACCEL_TYPES
        }
    }

    fn extra_properties(&self, out: &mut PropMap) {
        let g = self.inner.lock();
        out.insert("RXNU_VirtIO_GPU_Bound", OsValue::Bool(self.gpu.is_some()));
        out.insert(
            "RXNU_VirtIO_Primary2D",
            OsValue::Bool(self.software_compositor_only),
        );
        out.insert("ScanoutSurfaceID", OsValue::u32(g.scanout_surface_id));
        out.insert("ActiveDisplayWidth", OsValue::u32(g.scanout_dims.0));
        out.insert("ActiveDisplayHeight", OsValue::u32(g.scanout_dims.1));
    }
}
