#![forbid(unsafe_code)]

use super::*;

impl VirtioGopScanoutMirror {
    pub(super) fn sync_with_busy_held(
        &self,
        gop_vram: &IoMem,
        fb_info: FramebufferInfo,
        dims_and_pps: (u32, u32, u32),
        force_full: bool,
    ) -> Result<bool, KernReturn> {
        let eff_w = if dims_and_pps.0 > 0 { dims_and_pps.0 } else { fb_info.width };
        let eff_h = if dims_and_pps.1 > 0 { dims_and_pps.1 } else { fb_info.height };
        let eff_pps = dims_and_pps.2.max(fb_info.pixels_per_scanline).max(eff_w);
        if eff_w == 0 || eff_h == 0 || gop_vram.is_empty() {
            return Ok(false);
        }
        let (prev_sid, prev_dims, prev_stride, mut page_ios, mut row_hashes, boot_cleaned) = {
            let mut g = self.inner.write();
            (
                g.surface_id,
                g.dims,
                g.stride_bytes,
                core::mem::take(&mut g.page_ios),
                core::mem::take(&mut g.row_hashes),
                g.boot_cleaned_up,
            )
        };
        let need_alloc = prev_sid == 0 || prev_dims != (eff_w, eff_h) || page_ios.is_empty();
        if need_alloc || force_full {
            let (sid, surf_stride) = if need_alloc {
                let (new_sid, _, _, _) = self.iosurface_svc.create_surface(
                    eff_w,
                    eff_h,
                    4,
                    IOSURFACE_PIXEL_FORMAT_BGRA,
                )?;
                let (phys_addrs, _, _, sb, has_live) = self
                    .iosurface_svc
                    .surface_backing_info(new_sid)
                    .ok_or(KernReturn::IoNotFound)?;
                page_ios.clear();
                page_ios.reserve(phys_addrs.len());
                for &pa in &phys_addrs {
                    let io = if has_live {
                        IoMem::from_phys_range(pa, PAGE_SIZE)
                    } else {
                        IoMem::alloc_simulated(PAGE_SIZE)
                    }
                    .map_err(|_| KernReturn::Failure)?;
                    page_ios.push(io);
                }
                if prev_sid != 0 && prev_sid != new_sid {
                    if let Some(ref gpu) = self.gpu {
                        gpu.unref_resource(prev_sid);
                    }
                }
                (new_sid, sb)
            } else {
                (prev_sid, prev_stride)
            };
            if !boot_cleaned {
                if let Some(ref gpu) = self.gpu {
                    let _ = gpu.hide_cursor();
                }
            }
            row_hashes.resize(eff_h as usize, SCANLINE_FNV1A64_OFFSET_BASIS);
            let copied_pages = if eff_pps.saturating_mul(4) == surf_stride {
                let cnt = page_ios.len().min(gop_vram.len() / PAGE_SIZE);
                for (i, dst) in page_ios[..cnt].iter().enumerate() {
                    gop_vram
                        .copy_page_to_ram_u64(i * PAGE_SIZE, dst, fb_info.format)
                        .map_err(|_| KernReturn::Failure)?;
                }
                let surf_bpr = surf_stride as usize;
                for (y, slot) in row_hashes.iter_mut().enumerate() {
                    if let Ok(h) = IoMem::hash_ram_scanline_u64(&page_ios, y * surf_bpr, eff_w) {
                        *slot = h;
                    }
                }
                cnt
            } else {
                let _ = diff_or_copy_scanlines(
                    gop_vram,
                    &page_ios,
                    &mut row_hashes,
                    eff_w,
                    eff_h,
                    eff_pps,
                    surf_stride,
                    fb_info.format,
                    true,
                )?;
                page_ios.len()
            };
            if self.gpu.is_some() {
                let _ = self.iosurface_svc.present_surface_to_scanout(sid)?;
            }
            if !boot_cleaned {
                if let Some(ref gpu) = self.gpu {
                    for rid in BOOT_SELFTEST_RESOURCE_IDS {
                        if rid < sid {
                            gpu.unref_resource(rid);
                        }
                    }
                }
            }
            let full_frame_bytes = (eff_w as u64) * (eff_h as u64) * 4;
            let mut g = self.inner.write();
            g.surface_id = sid;
            g.dims = (eff_w, eff_h);
            g.stride_bytes = surf_stride;
            g.page_ios = page_ios;
            g.row_hashes = row_hashes;
            g.boot_cleaned_up = true;
            g.active_cooldown = GOP_MIRROR_ACTIVE_COOLDOWN_SYNCS;
            g.full_syncs += 1;
            self.surface_id_mirror.store(sid, Ordering::Release);
            self.dims_mirror
                .store(pack_dims(eff_w, eff_h), Ordering::Release);
            g.transferred_bytes = g.transferred_bytes.saturating_add(full_frame_bytes);
            g.dirty_pages_copied += copied_pages as u64;
            g.last_dirty_rects = vec![(0, 0, eff_w, eff_h)];
            return Ok(true);
        }

        row_hashes.resize(eff_h as usize, SCANLINE_FNV1A64_OFFSET_BASIS);
        let res = diff_or_copy_scanlines(
            gop_vram,
            &page_ios,
            &mut row_hashes,
            eff_w,
            eff_h,
            eff_pps,
            prev_stride,
            fb_info.format,
            false,
        );
        let (rects, dirty_pages) = match res {
            Ok(pair) => pair,
            Err(e) => {
                let mut g = self.inner.write();
                g.page_ios = page_ios;
                g.row_hashes = row_hashes;
                return Err(e);
            }
        };

        if rects.is_empty() {
            let mut g = self.inner.write();
            g.page_ios = page_ios;
            g.row_hashes = row_hashes;
            g.static_syncs += 1;
            g.active_cooldown = g.active_cooldown.saturating_sub(1);
            g.last_dirty_rects.clear();
            return Ok(false);
        }
        if let Err(e) = if self.gpu.is_some() {
            self.iosurface_svc
                .present_surface_damage_rects(prev_sid, &rects)
                .map(|_| ())
        } else {
            Ok(())
        } {
            let mut g = self.inner.write();
            g.page_ios = page_ios;
            g.row_hashes = row_hashes;
            return Err(e);
        }

        let full_frame_bytes = (eff_w as u64) * (eff_h as u64) * 4;
        let dirty_bytes: u64 = rects
            .iter()
            .map(|&(_, _, rw, rh)| (rw as u64) * (rh as u64) * 4)
            .sum();
        let mut g = self.inner.write();
        g.page_ios = page_ios;
        g.row_hashes = row_hashes;
        g.incremental_flushes += 1;
        g.dirty_flushes += 1;
        g.transferred_bytes = g.transferred_bytes.saturating_add(dirty_bytes);
        g.saved_bytes = g
            .saved_bytes
            .saturating_add(full_frame_bytes.saturating_sub(dirty_bytes));
        g.dirty_pages_copied += dirty_pages;
        g.active_cooldown = GOP_MIRROR_ACTIVE_COOLDOWN_SYNCS;
        g.last_dirty_rects = rects;
        Ok(true)
    }
}
