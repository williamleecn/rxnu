#![forbid(unsafe_code)]

//! Zero-copy `IOSurface` full-frame, single damage-rectangle, and batched multi-rectangle
//! VirtIO-GPU 2D scanout presentation methods on `VirtioGpuController`.

use alloc::vec::Vec;
use rxnu_mach::KernReturn;

use super::VirtioGpuController;
use crate::{
    compute_damage_rect_byte_offset, encode_resource_flush, encode_set_scanout,
    encode_transfer_to_host_2d,
};

fn rect_area(r: (u32, u32, u32, u32)) -> u64 {
    (r.2 as u64).saturating_mul(r.3 as u64)
}

fn rect_union(a: (u32, u32, u32, u32), b: (u32, u32, u32, u32)) -> (u32, u32, u32, u32) {
    let min_x = a.0.min(b.0);
    let min_y = a.1.min(b.1);
    let max_x = a.0.saturating_add(a.2).max(b.0.saturating_add(b.2));
    let max_y = a.1.saturating_add(a.3).max(b.1.saturating_add(b.3));
    (min_x, min_y, max_x - min_x, max_y - min_y)
}

fn coalesce_damage_rects(clipped: &[(u32, u32, u32, u32)]) -> Vec<(u32, u32, u32, u32)> {
    if clipped.len() <= 1 {
        return clipped.to_vec();
    }
    let mut bbox = clipped[0];
    let mut sum_area = rect_area(clipped[0]);
    for &r in &clipped[1..] {
        bbox = rect_union(bbox, r);
        sum_area = sum_area.saturating_add(rect_area(r));
    }
    if rect_area(bbox).saturating_mul(100) <= sum_area.saturating_mul(135) {
        return alloc::vec![bbox];
    }
    let mut merged: Vec<(u32, u32, u32, u32)> = Vec::with_capacity(clipped.len());
    for &r in clipped {
        let r_area = rect_area(r);
        let mut combined = false;
        for existing in &mut merged {
            let u = rect_union(*existing, r);
            let pair_sum = rect_area(*existing).saturating_add(r_area);
            if rect_area(u).saturating_mul(100) <= pair_sum.saturating_mul(135) {
                *existing = u;
                combined = true;
                break;
            }
        }
        if !combined {
            merged.push(r);
        }
    }
    merged
}

impl VirtioGpuController {
    /// Maps `phys_pages` zero-copy into Intel VT-d Domain 7 and executes the full-frame
    /// VirtIO-GPU 2D hardware scanout pipeline!
    pub fn present_iosurface_zero_copy(
        &self,
        surface_id: u32,
        width: u32,
        height: u32,
        stride_bytes: u32,
        phys_pages: &[u64],
    ) -> Result<u64, KernReturn> {
        if width == 0 || height == 0 || phys_pages.is_empty() {
            return Err(KernReturn::IoBadArgument);
        }
        let pitch_pixels = (stride_bytes / 4).max(width);
        let resource_id = surface_id.max(1);
        let full_frame_bytes = (width as u64) * (height as u64) * 4;

        let mut st = self.state.write();
        Self::ensure_iosurface_resource_locked(
            &mut st,
            resource_id,
            pitch_pixels,
            height,
            phys_pages,
        )?;

        let prev_active = st.active_resource_id;
        let transfer_cmd = encode_transfer_to_host_2d(resource_id, 0, 0, 0, width, height);
        Self::submit_expect_ok_nodata_locked(&mut st, &transfer_cmd)?;

        let scanout_cmd = encode_set_scanout(0, resource_id, 0, 0, width, height);
        Self::submit_expect_ok_nodata_locked(&mut st, &scanout_cmd)?;

        let flush_cmd = encode_resource_flush(resource_id, 0, 0, width, height);
        Self::submit_expect_ok_nodata_locked(&mut st, &flush_cmd)?;

        if prev_active != 0 && prev_active != resource_id {
            st.backbuffer_resource_id = prev_active;
            st.double_buffered = true;
            st.page_flips += 1;
        }
        st.active_resource_id = resource_id;
        st.scanout_flushes += 1;
        st.transferred_bytes = st.transferred_bytes.saturating_add(full_frame_bytes);
        Ok(st.scanout_flushes)
    }

    /// Double-buffered damage-rect compositor path: transfers only the clipped rectangle
    /// `(rx, ry, rw, rh)` to host resource `surface_id`, atomically page-flips `SET_SCANOUT`
    /// if switching front/back `IOSurface` buffers, and flushes only the damaged rectangle!
    #[allow(clippy::too_many_arguments)]
    pub fn present_iosurface_damage_rect(
        &self,
        surface_id: u32,
        width: u32,
        height: u32,
        stride_bytes: u32,
        phys_pages: &[u64],
        rx: u32,
        ry: u32,
        rw: u32,
        rh: u32,
    ) -> Result<(u64, u64), KernReturn> {
        if width == 0
            || height == 0
            || phys_pages.is_empty()
            || rx >= width
            || ry >= height
            || rw == 0
            || rh == 0
        {
            return Err(KernReturn::IoBadArgument);
        }
        let eff_w = rw.min(width - rx);
        let eff_h = rh.min(height - ry);
        let pitch_pixels = (stride_bytes / 4).max(width);
        let resource_id = surface_id.max(1);
        let byte_off = compute_damage_rect_byte_offset(stride_bytes, rx, ry);
        let full_frame_bytes = (width as u64) * (height as u64) * 4;
        let dirty_bytes = (eff_w as u64) * (eff_h as u64) * 4;

        let mut st = self.state.write();
        Self::ensure_iosurface_resource_locked(
            &mut st,
            resource_id,
            pitch_pixels,
            height,
            phys_pages,
        )?;

        let transfer_cmd = encode_transfer_to_host_2d(resource_id, byte_off, rx, ry, eff_w, eff_h);
        Self::submit_expect_ok_nodata_locked(&mut st, &transfer_cmd)?;

        if st.active_resource_id != resource_id {
            let prev = st.active_resource_id;
            let scanout_cmd = encode_set_scanout(0, resource_id, 0, 0, width, height);
            Self::submit_expect_ok_nodata_locked(&mut st, &scanout_cmd)?;
            if prev != 0 {
                st.backbuffer_resource_id = prev;
                st.double_buffered = true;
                st.page_flips += 1;
            }
            st.active_resource_id = resource_id;
        }

        let flush_cmd = encode_resource_flush(resource_id, rx, ry, eff_w, eff_h);
        Self::submit_expect_ok_nodata_locked(&mut st, &flush_cmd)?;

        st.scanout_flushes += 1;
        st.damage_rect_flushes += 1;
        st.dirty_flushes += 1;
        st.transferred_bytes = st.transferred_bytes.saturating_add(dirty_bytes);
        st.saved_bytes = st
            .saved_bytes
            .saturating_add(full_frame_bytes.saturating_sub(dirty_bytes));
        Ok((st.damage_rect_flushes, st.page_flips))
    }

    /// Batches multiple disjoint damage rectangles `(rx, ry, rw, rh)` for `surface_id` under a
    /// single `state` lock acquisition, transferring all dirty regions via `TRANSFER_TO_HOST_2D`
    /// **before** any `SET_SCANOUT(0, resource_id, ...)` switch, followed by `RESOURCE_FLUSH`.
    #[allow(clippy::too_many_arguments)]
    pub fn present_iosurface_damage_rects(
        &self,
        surface_id: u32,
        width: u32,
        height: u32,
        stride_bytes: u32,
        phys_pages: &[u64],
        rects: &[(u32, u32, u32, u32)],
    ) -> Result<(u64, u64), KernReturn> {
        if width == 0 || height == 0 || phys_pages.is_empty() || rects.is_empty() {
            return Err(KernReturn::IoBadArgument);
        }
        let mut clipped: Vec<(u32, u32, u32, u32)> = Vec::with_capacity(rects.len());
        let mut dirty_bytes: u64 = 0;
        for &(rx, ry, rw, rh) in rects {
            if rx >= width || ry >= height || rw == 0 || rh == 0 {
                continue;
            }
            let eff_w = rw.min(width - rx);
            let eff_h = rh.min(height - ry);
            dirty_bytes = dirty_bytes.saturating_add((eff_w as u64) * (eff_h as u64) * 4);
            clipped.push((rx, ry, eff_w, eff_h));
        }
        if clipped.is_empty() {
            let st = self.state.read();
            return Ok((st.damage_rect_flushes, st.page_flips));
        }

        let coalesced = coalesce_damage_rects(&clipped);
        let full_frame_bytes = (width as u64) * (height as u64) * 4;
        let pitch_pixels = (stride_bytes / 4).max(width);
        let resource_id = surface_id.max(1);

        let mut st = self.state.write();
        Self::ensure_iosurface_resource_locked(
            &mut st,
            resource_id,
            pitch_pixels,
            height,
            phys_pages,
        )?;

        for &(rx, ry, eff_w, eff_h) in &coalesced {
            let byte_off = compute_damage_rect_byte_offset(stride_bytes, rx, ry);
            let transfer_cmd =
                encode_transfer_to_host_2d(resource_id, byte_off, rx, ry, eff_w, eff_h);
            Self::submit_expect_ok_nodata_locked(&mut st, &transfer_cmd)?;
        }

        if st.active_resource_id != resource_id {
            let prev = st.active_resource_id;
            let scanout_cmd = encode_set_scanout(0, resource_id, 0, 0, width, height);
            Self::submit_expect_ok_nodata_locked(&mut st, &scanout_cmd)?;
            if prev != 0 {
                st.backbuffer_resource_id = prev;
                st.double_buffered = true;
                st.page_flips += 1;
            }
            st.active_resource_id = resource_id;
        }

        for &(rx, ry, eff_w, eff_h) in &coalesced {
            let flush_cmd = encode_resource_flush(resource_id, rx, ry, eff_w, eff_h);
            Self::submit_expect_ok_nodata_locked(&mut st, &flush_cmd)?;
        }
        st.scanout_flushes += 1;
        st.damage_rect_flushes += 1;
        st.dirty_flushes += 1;
        st.transferred_bytes = st.transferred_bytes.saturating_add(dirty_bytes);
        st.saved_bytes = st
            .saved_bytes
            .saturating_add(full_frame_bytes.saturating_sub(dirty_bytes));
        Ok((st.damage_rect_flushes, st.page_flips))
    }
}
