//! `FramebufferBackend` implementation and 60 Hz dirty-rectangle software VRAM scanout flush
//! for `VirtioFramebufferBackend`.

#![forbid(unsafe_code)]


#[path = "iographics_fb_ops_p65.rs"]
mod iographics_fb_ops_p65;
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


impl FramebufferBackend for VirtioFramebufferBackend {
    fn driver_class_name(&self) -> &'static str {
        VIRTIO_FB_DRIVER_CLASS_NAME
    }

    fn display_modes(&self) -> Vec<DisplayModeDesc> {
        self.inner.read().modes.clone()
    }

    fn current_mode(&self) -> (i32, i32) {
        (self.current_mode_mirror.load(Ordering::Acquire), 0)
    }

    fn set_display_mode(&self, mode_id: i32, depth: i32) -> Result<DisplayModeDesc, KernReturn> {
        if depth != 0 {
            return Err(KernReturn::IoBadArgument);
        }
        let target = {
            let g = self.inner.read();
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
            let g = self.inner.read();
            (
                g.scanout_surface_id == 0 || g.scanout_dims != (target.width, target.height),
                g.scanout_surface_id,
            )
        };
        let next_sid = if need_new_surface {
            if self.software_compositor_only
                && cur_sid != 0
                && self
                    .iosurface_svc
                    .reconfigure_surface_geometry(cur_sid, target.width, target.height)
                    .is_ok()
            {
                self.iosurface_svc
                    .commit_primary_scanout_mode(cur_sid, target.width, target.height)?;
                Some(cur_sid)
            } else {
                let (id, _, _, _) = self.iosurface_svc.create_surface(
                    target.width,
                    target.height,
                    4,
                    IOSURFACE_PIXEL_FORMAT_BGRA,
                )?;
                self.iosurface_svc
                    .commit_primary_scanout_mode(id, target.width, target.height)?;
                Some(id)
            }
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

        let mut g = self.inner.write();
        g.current_mode_id = target.mode_id;
        self.current_mode_mirror
            .store(target.mode_id, Ordering::Release);
        if let Some(sid) = next_sid {
            g.scanout_surface_id = sid;
            g.scanout_dims = (target.width, target.height);
            g.shadow_vram = None;
            g.last_dirty_rect = None;
            self.scanout_sid_mirror.store(sid, Ordering::Release);
            self.scanout_dims_mirror
                .store(super::pack_dims(target.width, target.height), Ordering::Release);
        }
        self.consecutive_clean_ticks.store(0, Ordering::Release);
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
        let sid = self.scanout_sid_mirror.load(Ordering::Acquire);
        if sid == 0 {
            return Vec::new();
        }
        self.iosurface_svc
            .surface_phys_frames(sid)
            .map(|(frames, _)| frames)
            .unwrap_or_default()
    }

    fn vram_size_bytes(&self) -> u64 {
        let sid = self.scanout_sid_mirror.load(Ordering::Acquire);
        if sid == 0 {
            return 0;
        }
        self.iosurface_svc
            .surface_phys_frames(sid)
            .map(|(_, bytes)| bytes as u64)
            .unwrap_or(0)
    }

    fn edid_bytes(&self) -> Option<Vec<u8>> {
        let raw = self.iosurface_svc.edid_info().0;
        if self.software_compositor_only {
            let (w, h) = super::unpack_dims(self.scanout_dims_mirror.load(Ordering::Acquire));
            return Some(
                crate::edid::build_clean_monitor_edid_128(&raw, w.max(640), h.max(400)).to_vec(),
            );
        }
        Some(raw)
    }

    fn supports_hw_cursor(&self) -> bool {
        // In primary 2D software-compositor mode, advertise `K_IO_ATTR_SOFT = 1` /
        // `hardwareCursorCapable = 0` to macOS 26.7.3 Tahoe `SkyLight` (matching `AppleGOPFramebuffer@0`)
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
            let mut g = self.inner.write();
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
            let mut g = self.inner.write();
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
                            let g = self.inner.read();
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
        self.damage_presents_mirror.fetch_add(1, Ordering::AcqRel);
        let scanout_sid = self.scanout_sid_mirror.load(Ordering::Acquire);
        if self.gpu.is_some() && scanout_sid != 0 && w > 0 && h > 0 {
            let _ = self
                .iosurface_svc
                .present_surface_damage_rect(scanout_sid, x, y, w, h)?;
        }
        Ok(())
    }

    fn on_vblank_tick(&self) {
        let tick = self.vbl_tick_seq.fetch_add(1, Ordering::Relaxed);
        let act_seq = drv_iographics::display_activity_seq();
        if act_seq != self.last_seen_activity_seq.swap(act_seq, Ordering::AcqRel) {
            self.consecutive_clean_ticks.store(0, Ordering::Release);
        }
        let clean = self.consecutive_clean_ticks.load(Ordering::Acquire);
        // Idle-adaptive scan stride: full 60 Hz during active animation/input (< 0.5s clean),
        // dropping to 20 Hz (0.5s..2s static) and 10 Hz (> 2s static) to keep 2.5K/Retina idle
        // CPU near zero while waking immediately on the next HID/cursor/damage activity.
        let stride = if clean < 30 {
            1u64
        } else if clean < 120 {
            3u64
        } else {
            6u64
        };
        if stride > 1 && (tick % stride) != 0 {
            return;
        }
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
        let sid = self.scanout_sid_mirror.load(Ordering::Acquire);
        let (w, h) = super::unpack_dims(self.scanout_dims_mirror.load(Ordering::Acquire));
        out.insert("RXNU_VirtIO_GPU_Bound", OsValue::Bool(self.gpu.is_some()));
        out.insert(
            "RXNU_VirtIO_Primary2D",
            OsValue::Bool(self.software_compositor_only),
        );
        out.insert("ScanoutSurfaceID", OsValue::u32(sid));
        out.insert("ActiveDisplayWidth", OsValue::u32(w));
        out.insert("ActiveDisplayHeight", OsValue::u32(h));
    }
}
