//! External method handlers (`StdFBShmem_t` cursor synchronization, gamma/CLUT tables,
//! mode bounds, and `IOFBDisplayModeDescription` detailed timing preflight) for
//! `IoFramebufferUserClient`.

use alloc::vec::Vec;

use rio_kit::MethodArgs;
use rxnu_mach::KernReturn;

use super::IoFramebufferUserClient;
use crate::consts::*;
use crate::wire::{IoColorEntry, IoDetailedTimingV2, IoGBounds, StdFbShmemLayout};

#[inline]
fn compute_cursor_frame_loaded_mask(
    synced_mask: u32,
    hashes: &[u64; K_IOFB_MAX_CURSOR_FRAMES],
) -> u8 {
    let mut mask = 0u8;
    let mut idx = 0usize;
    while idx < 8 && idx < K_IOFB_MAX_CURSOR_FRAMES {
        if (synced_mask & (1u32 << idx)) != 0 && hashes[idx] != 0 {
            mask |= 1u8 << idx;
        }
        idx += 1;
    }
    mask
}

impl IoFramebufferUserClient {
    pub(super) fn handle_create_shared_cursor(
        &self,
        args: &MethodArgs<'_>,
    ) -> Result<(), KernReturn> {
        let cursor_version = args.scalars_in[0] as u32;
        let max_w = args.scalars_in[1] as u32;
        let max_h = args.scalars_in[2] as u32;
        if max_w == 0 || max_h == 0 || max_w > K_IOFB_MAX_CURSOR_DIM || max_h > K_IOFB_MAX_CURSOR_DIM
        {
            return Err(KernReturn::IoBadArgument);
        }
        let ver_low = cursor_version & 0xFFFF;
        let frames = match ver_low {
            K_IOFB_CURSOR_VERSION_2 => K_IOFB_DEFAULT_CURSOR_FRAMES,
            K_IOFB_CURSOR_VERSION_3 | K_IOFB_CURSOR_VERSION_4 => {
                let hi = ((cursor_version >> 16) & 0xFF) as usize;
                if hi == 0 {
                    K_IOFB_DEFAULT_CURSOR_FRAMES
                } else {
                    hi.clamp(1, K_IOFB_MAX_CURSOR_FRAMES)
                }
            }
            _ => return Err(KernReturn::IoBadArgument),
        };
        let hw = self.core.backend.supports_hw_cursor();
        let mut st = self.core.state.lock();
        st.cursor_version = ver_low as i32;
        st.cursor_frames_count = frames;
        st.loaded_backend_frame = None;
        st.cursor_image_synced_mask = 0;
        st.cursor_frame_hashes = [0; K_IOFB_MAX_CURSOR_FRAMES];
        st.explicit_new_cursor_called = false;
        st.cursor_max_w = max_w;
        st.cursor_max_h = max_h;
        let total = st.required_shmem_bytes();
        let bounds = st.bounds;
        let buf = st.ensure_shmem(hw);
        StdFbShmemLayout::init(
            buf,
            ver_low as i32,
            total as i32,
            bounds,
            hw,
            max_w as u16,
            max_h as u16,
        );
        Ok(())
    }

    pub(super) fn handle_set_display_mode(&self, args: &MethodArgs<'_>) -> Result<(), KernReturn> {
        let raw_mode = args.scalars_in[0] as u32;
        let depth = args.scalars_in[1] as i32;
        let clean = (raw_mode & !K_IOFB_DISPLAY_MODE_ALIAS_MASK) as i32;
        let target_mode = if clean == 0 {
            self.core.backend.current_mode().0
        } else {
            clean
        };
        let desc = self.core.backend.set_display_mode(target_mode, depth)?;
        let new_bounds = IoGBounds {
            minx: 0,
            maxx: desc.width as i16,
            miny: 0,
            maxy: desc.height as i16,
        };
        let mut st = self.core.state.lock();
        st.bounds = new_bounds;
        if let Some(ref mut buf) = st.shmem {
            StdFbShmemLayout::set_screen_bounds(buf, new_bounds);
        }
        Ok(())
    }

    pub(super) fn handle_set_bounds(&self, args: &MethodArgs<'_>) -> Result<(), KernReturn> {
        if args.struct_in.len() < IO_GBOUNDS_SIZE {
            return Err(KernReturn::IoBadArgument);
        }
        let primary = IoGBounds::decode(args.struct_in).ok_or(KernReturn::IoBadArgument)?;
        let secondary = if args.struct_in.len() >= IO_GBOUNDS_SIZE * 2 {
            IoGBounds::decode(&args.struct_in[IO_GBOUNDS_SIZE..])
        } else {
            None
        };
        let mut st = self.core.state.lock();
        st.bounds = primary;
        st.secondary_bounds = secondary;
        if let Some(ref mut buf) = st.shmem {
            StdFbShmemLayout::set_screen_bounds(buf, primary);
        }
        Ok(())
    }

    fn sync_cursor_frame_from_shmem(&self, frame: u32, force: bool) -> Result<(), KernReturn> {
        let hw = self.core.backend.supports_hw_cursor();
        let maybe_img = {
            let mut st = self.core.state.lock();
            let frame_idx = frame as usize;
            if frame_idx >= st.cursor_frames_count {
                return Err(KernReturn::IoBadArgument);
            }
            let bit = 1u32.checked_shl(frame).unwrap_or(0);
            let cached_hash = st
                .cursor_frame_hashes
                .get(frame_idx)
                .copied()
                .unwrap_or(0);
            let cursor_frame_loaded_mask: u8 = compute_cursor_frame_loaded_mask(
                st.cursor_image_synced_mask,
                &st.cursor_frame_hashes,
            );
            let frame_loaded = if frame < 8 {
                (cursor_frame_loaded_mask & (1u8 << frame)) != 0
            } else {
                (st.cursor_image_synced_mask & bit) != 0 && cached_hash != 0
            };
            let backend_has_frame = st.loaded_backend_frame == Some(frame);
            if !force && backend_has_frame && (frame_loaded || st.shmem.is_none()) {
                None
            } else {
                let max_w = st.cursor_max_w;
                let max_h = st.cursor_max_h;
                let stride = (max_w as usize).saturating_mul(max_h as usize).saturating_mul(4);
                let (w, h, hx, hy, pixel_bytes, live_hash) = {
                    let buf = st.ensure_shmem(hw);
                    let direct_sz = if frame_idx < STD_FB_SHMEM_CURSOR_META_SLOTS {
                        StdFbShmemLayout::cursor_size(buf, frame_idx).unwrap_or((0, 0))
                    } else {
                        (0, 0)
                    };
                    let slot = if direct_sz.0 > 0 && direct_sz.1 > 0 {
                        frame_idx
                    } else {
                        usize::from(frame != 0)
                    };
                    let (sw, sh) = StdFbShmemLayout::cursor_size(buf, slot).unwrap_or((0, 0));
                    let w = if sw == 0 { max_w } else { (sw as u32).min(max_w) };
                    let h = if sh == 0 { max_h } else { (sh as u32).min(max_h) };
                    let (hx, hy) = StdFbShmemLayout::hot_spot(buf, slot).unwrap_or((0, 0));
                    let pixel_bytes = (w as usize).saturating_mul(h as usize).saturating_mul(4);
                    let live_hash = StdFbShmemLayout::hash_cursor_frame_fnv1a(
                        buf,
                        frame_idx,
                        stride,
                        w,
                        h,
                        hx,
                        hy,
                        pixel_bytes,
                    );
                    (w, h, hx, hy, pixel_bytes, live_hash)
                };
                if backend_has_frame && cached_hash != 0 && cached_hash == live_hash {
                    st.cursor_image_synced_mask |= bit;
                    None
                } else {
                    let pixels = {
                        let buf = st.ensure_shmem(hw);
                        StdFbShmemLayout::read_cursor_frame(buf, frame_idx, stride, pixel_bytes)
                    };
                    let has_opaque = force
                        || st.explicit_new_cursor_called
                        || pixels.chunks_exact(4).any(|px| px[3] != 0);
                    st.loaded_backend_frame = Some(frame);
                    if has_opaque {
                        if frame_idx < K_IOFB_MAX_CURSOR_FRAMES {
                            st.cursor_frame_hashes[frame_idx] = live_hash.max(1);
                        }
                        st.cursor_image_synced_mask |= bit;
                    }
                    Some((w, h, hx, hy, pixels))
                }
            }
        };
        if let Some((w, h, hx, hy, pixels)) = maybe_img {
            self.core
                .backend
                .set_cursor_image(frame, w, h, hx, hy, &pixels)?;
        }
        Ok(())
    }

    pub(super) fn handle_set_new_cursor(&self, args: &MethodArgs<'_>) -> Result<(), KernReturn> {
        let frame = args.scalars_in[1] as u32;
        let hw = self.core.backend.supports_hw_cursor();
        {
            let mut st = self.core.state.lock();
            st.explicit_new_cursor_called = true;
            let bit = 1u32.checked_shl(frame).unwrap_or(0);
            st.cursor_image_synced_mask &= !bit;
            if (frame as usize) < K_IOFB_MAX_CURSOR_FRAMES {
                st.cursor_frame_hashes[frame as usize] = 0;
            }
        }
        self.sync_cursor_frame_from_shmem(frame, true)?;

        let mut st = self.core.state.lock();
        st.active_cursor_frame = frame;
        if let Some(ref mut buf) = st.shmem {
            StdFbShmemLayout::set_frame(buf, frame as i32);
            StdFbShmemLayout::set_hw_cursor_active(buf, hw);
        }
        Ok(())
    }

    pub(super) fn handle_set_cursor_visible(
        &self,
        args: &MethodArgs<'_>,
    ) -> Result<(), KernReturn> {
        let visible = args.scalars_in[0] != 0;
        let hw = self.core.backend.supports_hw_cursor();
        let (x, y, frame, explicit_new) = {
            let mut st = self.core.state.lock();
            st.cursor_visible = visible;
            if st.cursor_x == 0 && st.cursor_y == 0 {
                if let Some(ref buf) = st.shmem {
                    if let Some((sx, sy)) = StdFbShmemLayout::cursor_loc(buf) {
                        if sx != 0 || sy != 0 {
                            st.cursor_x = sx as i32;
                            st.cursor_y = sy as i32;
                        }
                    }
                }
            }
            let (x, y, f, exp) = (
                st.cursor_x,
                st.cursor_y,
                st.active_cursor_frame,
                st.explicit_new_cursor_called,
            );
            if let Some(ref mut buf) = st.shmem {
                StdFbShmemLayout::set_cursor_show(buf, i32::from(visible));
            }
            (x, y, f, exp)
        };
        if visible {
            let _ = self.sync_cursor_frame_from_shmem(frame, !hw && !explicit_new);
        }
        self.core.backend.set_cursor_state(x, y, visible, frame)
    }

    pub(super) fn handle_set_cursor_position(
        &self,
        args: &MethodArgs<'_>,
    ) -> Result<(), KernReturn> {
        if args.scalars_in.len() < 2 {
            return Err(KernReturn::IoBadArgument);
        }
        let x = args.scalars_in[0] as i32;
        let y = args.scalars_in[1] as i32;
        let frame = args.scalars_in.get(2).copied().unwrap_or(0) as u32;
        let hw = self.core.backend.supports_hw_cursor();
        let (visible, explicit_new, need_sync) = {
            let mut st = self.core.state.lock();
            if (frame as usize) >= st.cursor_frames_count {
                return Err(KernReturn::IoBadArgument);
            }
            let moved = x != st.cursor_x
                || y != st.cursor_y
                || frame != st.active_cursor_frame
                || st.cursor_image_synced_mask == 0;
            st.cursor_x = x;
            st.cursor_y = y;
            st.active_cursor_frame = frame;
            let (vis, exp) = (st.cursor_visible, st.explicit_new_cursor_called);
            if let Some(ref mut buf) = st.shmem {
                StdFbShmemLayout::set_frame(buf, frame as i32);
                StdFbShmemLayout::set_cursor_loc(
                    buf,
                    x.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                    y.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                );
            }
            (vis, exp, moved)
        };
        if visible && need_sync {
            let _ = self.sync_cursor_frame_from_shmem(frame, !hw && !explicit_new);
        }
        self.core.backend.set_cursor_state(x, y, visible, frame)
    }

    pub(super) fn handle_set_gamma_table(&self, args: &MethodArgs<'_>) -> Result<(), KernReturn> {
        if args.scalars_in.len() < 3 {
            return Err(KernReturn::IoBadArgument);
        }
        let ch = args.scalars_in[0] as u32;
        let count = args.scalars_in[1] as u32;
        let width = args.scalars_in[2] as u32;
        // Apple `IOFBSetGammaTable(fb, 0, 0, 0, NULL)` resets gamma to identity linear.
        if ch == 0 && count == 0 && args.struct_in.is_empty() {
            self.core.state.lock().gamma_table.clear();
            return Ok(());
        }
        if ch != K_IOFB_GAMMA_CHANNELS
            || !(1..=K_IOFB_MAX_GAMMA_ENTRIES).contains(&count)
            || !(1..=K_IOFB_MAX_GAMMA_WIDTH).contains(&width)
        {
            return Err(KernReturn::IoBadArgument);
        }
        let elem_bytes = if width <= 8 { 1usize } else { 2usize };
        let min_bytes = (ch as usize)
            .saturating_mul(count as usize)
            .saturating_mul(elem_bytes);
        if args.struct_in.len() < min_bytes {
            return Err(KernReturn::IoBadArgument);
        }
        self.core
            .backend
            .set_gamma_table(ch, count, width, args.struct_in)?;
        let mut st = self.core.state.lock();
        st.gamma_params = (ch, count, width);
        st.gamma_table = args.struct_in.to_vec();
        Ok(())
    }

    pub(super) fn handle_set_clut(&self, args: &MethodArgs<'_>) -> Result<(), KernReturn> {
        let start_index = args.scalars_in[0] as u32;
        let options = args.scalars_in[1] as u32;
        if args.struct_in.is_empty() || (args.struct_in.len() % IO_COLOR_ENTRY_SIZE) != 0 {
            return Err(KernReturn::IoBadArgument);
        }
        let count = args.struct_in.len() / IO_COLOR_ENTRY_SIZE;
        if (start_index as usize).saturating_add(count) > K_IOFB_CLUT_ENTRIES {
            return Err(KernReturn::IoBadArgument);
        }
        let mut entries = Vec::with_capacity(count);
        for chunk in args.struct_in.chunks_exact(IO_COLOR_ENTRY_SIZE) {
            entries.push(IoColorEntry::decode(chunk).ok_or(KernReturn::IoBadArgument)?);
        }
        self.core.backend.set_clut(start_index, options, &entries)?;
        let mut st = self.core.state.lock();
        for (i, entry) in entries.iter().enumerate() {
            let slot = (start_index as usize) + i;
            if slot < st.clut.len() {
                st.clut[slot] = *entry;
            }
        }
        Ok(())
    }

    pub(super) fn handle_validate_detailed_timing(
        &self,
        args: &mut MethodArgs<'_>,
    ) -> Result<(), KernReturn> {
        match args.struct_in.len() {
            IO_FB_DISPLAY_MODE_DESC_SIZE => {
                // CoreDisplay `IOFBDriverPreflight` passes full 204-byte (`0xcc`) `IOFBDisplayModeDescription`
                // (`36`-byte `IODisplayModeInformation` + `168`-byte `IOTimingInformation` at `[36..204]`).
                let mut out = [0u8; IO_FB_DISPLAY_MODE_DESC_SIZE];
                out.copy_from_slice(args.struct_in);
                let mut timing =
                    IoDetailedTimingV2::decode(&out[IO_FB_DISPLAY_MODE_DESC_DETAILED_OFFSET..])
                        .ok_or(KernReturn::IoBadArgument)?;
                let nom_w = u32::from_le_bytes([out[0], out[1], out[2], out[3]]);
                let nom_h = u32::from_le_bytes([out[4], out[5], out[6], out[7]]);
                if timing.horizontal_active == 0 {
                    timing.horizontal_active = nom_w;
                }
                if timing.vertical_active == 0 {
                    timing.vertical_active = nom_h;
                }
                if timing.horizontal_active == 0 || timing.vertical_active == 0 {
                    return Err(KernReturn::IoBadArgument);
                }
                if timing.horizontal_blanking == 0 {
                    timing.horizontal_blanking = 160;
                }
                if timing.vertical_blanking == 0 {
                    timing.vertical_blanking = 45;
                }
                if timing.pixel_clock == 0 {
                    let pclk = (timing.horizontal_active as u64
                        + timing.horizontal_blanking as u64)
                        * (timing.vertical_active as u64 + timing.vertical_blanking as u64)
                        * 60;
                    timing.pixel_clock = pclk;
                    timing.min_pixel_clock = pclk;
                    timing.max_pixel_clock = pclk;
                }
                let cur_tflags = u32::from_le_bytes([out[40], out[41], out[42], out[43]]);
                out[40..44].copy_from_slice(&(cur_tflags | K_IO_TIMING_FLAG_VALID).to_le_bytes());
                out[IO_FB_DISPLAY_MODE_DESC_DETAILED_OFFSET..].copy_from_slice(&timing.encode());
                args.struct_out.extend_from_slice(&out);
                Ok(())
            }
            168 => {
                // 168-byte `IOTimingInformation` (`8`-byte header + `160`-byte `IoDetailedTimingV2`).
                let mut out = [0u8; 168];
                out.copy_from_slice(args.struct_in);
                let mut timing =
                    IoDetailedTimingV2::decode(&out[8..]).ok_or(KernReturn::IoBadArgument)?;
                if timing.horizontal_active == 0 || timing.vertical_active == 0 {
                    return Err(KernReturn::IoBadArgument);
                }
                if timing.pixel_clock == 0 {
                    let pclk = (timing.horizontal_active as u64
                        + timing.horizontal_blanking.max(160) as u64)
                        * (timing.vertical_active as u64 + timing.vertical_blanking.max(45) as u64)
                        * 60;
                    timing.pixel_clock = pclk;
                    timing.min_pixel_clock = pclk;
                    timing.max_pixel_clock = pclk;
                }
                let cur_tflags = u32::from_le_bytes([out[4], out[5], out[6], out[7]]);
                out[4..8].copy_from_slice(&(cur_tflags | K_IO_TIMING_FLAG_VALID).to_le_bytes());
                out[8..].copy_from_slice(&timing.encode());
                args.struct_out.extend_from_slice(&out);
                Ok(())
            }
            IO_DETAILED_TIMING_V2_SIZE => {
                let timing = IoDetailedTimingV2::decode(args.struct_in)
                    .ok_or(KernReturn::IoBadArgument)?;
                if timing.horizontal_active == 0
                    || timing.vertical_active == 0
                    || timing.pixel_clock == 0
                {
                    return Err(KernReturn::IoBadArgument);
                }
                args.struct_out.extend_from_slice(&timing.encode());
                Ok(())
            }
            _ => Err(KernReturn::IoBadArgument),
        }
    }

    pub(super) fn handle_set_hibernate_gamma(
        &self,
        args: &MethodArgs<'_>,
    ) -> Result<(), KernReturn> {
        if args.scalars_in.len() < 3 {
            return Err(KernReturn::IoBadArgument);
        }
        let ch = args.scalars_in[0] as u32;
        let count = args.scalars_in[1] as u32;
        let width = args.scalars_in[2] as u32;
        if ch != K_IOFB_GAMMA_CHANNELS
            || !(1..=K_IOFB_MAX_GAMMA_ENTRIES).contains(&count)
            || !(1..=K_IOFB_MAX_GAMMA_WIDTH).contains(&width)
            || args.struct_in.is_empty()
        {
            return Err(KernReturn::IoBadArgument);
        }
        let mut st = self.core.state.lock();
        st.hibernate_gamma_params = (ch, count, width);
        st.hibernate_gamma_table = args.struct_in.to_vec();
        Ok(())
    }
}
