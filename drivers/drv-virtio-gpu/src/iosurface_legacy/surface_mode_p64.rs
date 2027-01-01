#![forbid(unsafe_code)]

//! `IoSurfaceRootService` VESA EDID Mode Switching & Physical Frame Surface Allocation
//! (extracted from `iosurface_legacy/mod.rs`).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use rxnu_hal::mm::{alloc_frame, alloc_frames_batch, PAGE_SIZE};
use rxnu_mach::KernReturn;

use super::{pack_display_mode, unpack_display_mode, IoSurfaceEntry, IoSurfaceRootService};
use crate::consts::*;
use crate::edid;

impl IoSurfaceRootService {
    pub fn active_display_mode(&self) -> (u32, u32) {
        if let Some(gpu) = self.inner.bound_gpu_clone() {
            let t = gpu.telemetry();
            return (t.display_width, t.display_height);
        }
        unpack_display_mode(self.inner.active_mode.load(Ordering::Acquire))
    }

    /// Commits a display mode change directly onto an already-allocated primary scanout surface
    /// without creating extra scratch surfaces or overwriting the scanout with test patterns.
    pub fn commit_primary_scanout_mode(
        &self,
        surface_id: u32,
        width: u32,
        height: u32,
    ) -> Result<(), KernReturn> {
        let (_, parsed) = self.edid_info();
        if !parsed.supports_mode(width, height) {
            return Err(KernReturn::IoBadArgument);
        }
        if let Some(gpu) = self.inner.bound_gpu_clone() {
            let _ = self.present_surface_to_scanout(surface_id)?;
            let switches = gpu.commit_display_mode(width, height)?;
            self.inner
                .active_mode
                .store(pack_display_mode(width, height), Ordering::Release);
            self.inner.mode_switches.store(switches, Ordering::Release);
            return Ok(());
        }
        self.inner
            .active_mode
            .store(pack_display_mode(width, height), Ordering::Release);
        self.inner.mode_switches.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    pub fn edid_info(&self) -> (Vec<u8>, edid::ParsedVesaEdid) {
        if let Some(gpu) = self.inner.bound_gpu_clone() {
            return (gpu.edid_blob(), gpu.parsed_edid());
        }
        let raw = edid::synthesize_vesa_edid_128(1280, 800).to_vec();
        let parsed = edid::parse_vesa_edid(&raw).unwrap();
        (raw, parsed)
    }

    /// Dynamically reallocates a double-buffered `(front, back)` `IOSurface` scanout pair at
    /// `(width, height)`, commits the new VirtIO-GPU 2D scanout & page-flip, clamps the hardware
    /// cursor, and safely unrefs/frees any superseded mode's scanout surfaces!
    pub fn switch_display_mode(
        &self,
        width: u32,
        height: u32,
    ) -> Result<(u32, u32, u64, u64), KernReturn> {
        let (_, parsed) = self.edid_info();
        if !parsed.supports_mode(width, height) {
            return Err(KernReturn::IoBadArgument);
        }
        if let Some(gpu) = self.inner.bound_gpu_clone() {
            let (front_id, _, _, _) =
                self.create_surface(width, height, 4, IOSURFACE_PIXEL_FORMAT_BGRA)?;
            let (back_id, _, _, _) =
                self.create_surface(width, height, 4, IOSURFACE_PIXEL_FORMAT_BGRA)?;
            let dmg_w = width.min(64);
            let dmg_h = height.min(64);
            let _ = self.fill_surface_rect_bgra(front_id, 0, 0, dmg_w, dmg_h, 0xFF10_2848);
            let _ = self.present_surface_damage_rect(front_id, 0, 0, dmg_w, dmg_h)?;
            let _ = self.fill_surface_rect_bgra(back_id, 0, 0, dmg_w, dmg_h, 0xFF18_345C);
            let _ = self.present_surface_damage_rect(back_id, 0, 0, dmg_w, dmg_h)?;
            let switches = gpu.commit_display_mode(width, height)?;
            let prev_pair = self
                .inner
                .mode_surface_pair
                .write()
                .replace((front_id, back_id));
            if let Some((old_f, old_b)) = prev_pair {
                gpu.unref_resource(old_f);
                gpu.unref_resource(old_b);
                self.inner.remove_surface(old_f);
                self.inner.remove_surface(old_b);
            }
            self.inner
                .active_mode
                .store(pack_display_mode(width, height), Ordering::Release);
            self.inner.mode_switches.store(switches, Ordering::Release);
            let flips = gpu.telemetry().page_flips;
            return Ok((width, height, switches, flips));
        }
        self.inner
            .active_mode
            .store(pack_display_mode(width, height), Ordering::Release);
        let sw = self.inner.mode_switches.fetch_add(1, Ordering::AcqRel) + 1;
        Ok((width, height, sw, sw))
    }

    pub fn create_surface(
        &self,
        width: u32,
        height: u32,
        bytes_per_elem: u32,
        pixel_format: u32,
    ) -> Result<(u32, usize, u32, usize), KernReturn> {
        self.create_surface_with_min_backing(width, height, bytes_per_elem, pixel_format, 0)
    }

    /// Allocates a primary scanout surface with at least `min_backing_bytes` of WB RAM frames so
    /// live display mode switches can reconfigure `(width, height, stride)` in-place without
    /// changing physical VRAM frame addresses already mapped into `WindowServer`.
    pub fn create_reconfigurable_scanout_surface(
        &self,
        width: u32,
        height: u32,
        min_backing_bytes: usize,
    ) -> Result<(u32, usize, u32, usize), KernReturn> {
        let res = self.create_surface_with_min_backing(
            width,
            height,
            4,
            IOSURFACE_PIXEL_FORMAT_BGRA,
            min_backing_bytes,
        )?;
        self.inner
            .primary_scanout_id
            .store(res.0, Ordering::Release);
        Ok(res)
    }

    fn create_surface_with_min_backing(
        &self,
        width: u32,
        height: u32,
        bytes_per_elem: u32,
        pixel_format: u32,
        min_backing_bytes: usize,
    ) -> Result<(u32, usize, u32, usize), KernReturn> {
        if width == 0
            || height == 0
            || width > IOSURFACE_MAX_DIMENSION
            || height > IOSURFACE_MAX_DIMENSION
            || !(1..=16).contains(&bytes_per_elem)
        {
            return Err(KernReturn::IoBadArgument);
        }
        let raw_row = width
            .checked_mul(bytes_per_elem)
            .ok_or(KernReturn::IoBadArgument)?;
        let stride = (raw_row + 63) & !63u32;
        let active_bytes = (stride as usize)
            .checked_mul(height as usize)
            .ok_or(KernReturn::IoBadArgument)?;
        let total_bytes = active_bytes.max(min_backing_bytes);
        let page_cnt = total_bytes.div_ceil(PAGE_SIZE).max(1);
        if page_cnt > 8192 || self.inner.surface_count.load(Ordering::Acquire) >= IOSURFACE_MAX_SURFACES {
            return Err(KernReturn::ResourceShortage);
        }

        let mut owned_frames = Vec::new();
        let mut phys_addrs = Vec::with_capacity(page_cnt);
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let mut has_live = true;
        if alloc_frames_batch(page_cnt, &mut owned_frames).is_ok() {
            for frame in &owned_frames {
                phys_addrs.push(frame.phys_addr());
            }
        } else {
            owned_frames.clear();
            for idx in 0..page_cnt {
                if let Ok(frame) = alloc_frame() {
                    phys_addrs.push(frame.phys_addr());
                    owned_frames.push(frame);
                } else {
                    has_live = false;
                    phys_addrs
                        .push(0x9000_0000u64 + ((id as u64) << 20) + ((idx * PAGE_SIZE) as u64));
                }
            }
        }

        let alloc_bytes = page_cnt * PAGE_SIZE;
        let entry = Arc::new(IoSurfaceEntry {
            width,
            height,
            stride,
            pixel_format,
            alloc_bytes,
            seed: AtomicU32::new(1),
            phys_addrs,
            has_live_frames: has_live,
            _owned_frames: Arc::new(owned_frames),
        });
        self.inner.insert_surface(id, entry);
        Ok((id, alloc_bytes, stride, page_cnt))
    }

    /// Reconfigures `(width, height, stride)` on an existing scanout surface in-place, reusing
    /// its exact physical backing frames whenever `new_active_bytes <= alloc_bytes`.
    pub fn reconfigure_surface_geometry(
        &self,
        surface_id: u32,
        width: u32,
        height: u32,
    ) -> Result<u32, KernReturn> {
        if width == 0
            || height == 0
            || width > IOSURFACE_MAX_DIMENSION
            || height > IOSURFACE_MAX_DIMENSION
        {
            return Err(KernReturn::IoBadArgument);
        }
        let raw_row = width.checked_mul(4).ok_or(KernReturn::IoBadArgument)?;
        let stride = (raw_row + 63) & !63u32;
        let needed_bytes = (stride as usize)
            .checked_mul(height as usize)
            .ok_or(KernReturn::IoBadArgument)?;
        let mut surfaces = self.inner.shard(surface_id).map.write();
        let old = surfaces
            .get(&surface_id)
            .cloned()
            .ok_or(KernReturn::IoNotFound)?;
        if needed_bytes > old.alloc_bytes {
            return Err(KernReturn::NoSpace);
        }
        let next_seed = old.seed.load(Ordering::Acquire).wrapping_add(1);
        let updated = Arc::new(IoSurfaceEntry {
            width,
            height,
            stride,
            pixel_format: old.pixel_format,
            alloc_bytes: old.alloc_bytes,
            seed: AtomicU32::new(next_seed),
            phys_addrs: old.phys_addrs.clone(),
            has_live_frames: old.has_live_frames,
            _owned_frames: Arc::clone(&old._owned_frames),
        });
        surfaces.insert(surface_id, updated);
        Ok(stride)
    }
}
