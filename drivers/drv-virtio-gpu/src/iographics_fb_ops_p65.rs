#![forbid(unsafe_code)]

use super::*;

impl VirtioFramebufferBackend {
    /// Flushes changed pixels of the mapped software VRAM surface (`kIOFBVRAMMemory` /
    /// `kIOFBSystemAperture`) to VirtIO-GPU scanout `0` via surgical `TRANSFER_TO_HOST_2D` +
    /// `RESOURCE_FLUSH`. Scans RAM pages with IRQs enabled against a shadow buffer so static
    /// frames emit zero VirtIO-GPU VMExits and partial redraws transfer only the dirty rectangle.
    pub fn flush_software_vram_to_scanout(&self) -> Result<bool, KernReturn> {
        if !self.software_vram_mapped.load(Ordering::Acquire)
            || self.scanout_sid_mirror.load(Ordering::Acquire) == 0
        {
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
            let mut g = self.inner.write();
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
            let stride_usize = stride as usize;
            let active_bytes = (eff_h as usize).saturating_mul(stride_usize);
            // Scan only the active resolution's pages (skipping unused tail pages of a larger
            // reusable primary VRAM pool when running at a lower mode).
            let page_cnt = active_bytes.div_ceil(PAGE_SIZE).min(phys_addrs.len());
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

            let mut rects = if shadow.words.len() != page_cnt {
                shadow.page_ios.clear();
                shadow.page_ios.reserve(page_cnt);
                shadow.words.clear();
                shadow.words.resize(page_cnt, [0u64; 512]);
                for (p_idx, &pa) in phys_addrs[..page_cnt].iter().enumerate() {
                    let io =
                        IoMem::from_phys_range(pa, PAGE_SIZE).map_err(|_| KernReturn::Failure)?;
                    io.copy_ram_page_u64(&mut shadow.words[p_idx])
                        .map_err(|_| KernReturn::Failure)?;
                    shadow.page_ios.push(io);
                }
                vec![(0u32, 0u32, eff_w, eff_h)]
            } else {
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
            if rects.len() > 4 {
                crate::coalesce_damage_rects_cap(&mut rects, 4);
            }

            let mut g = self.inner.write();
            if g.scanout_surface_id == scanout_sid {
                g.shadow_vram = Some(shadow);
            }
            rects
        };

        if dirty_rects.is_empty() {
            let _ = self.consecutive_clean_ticks.try_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |c| Some(c.saturating_add(1)),
            );
            return Ok(false);
        }
        self.consecutive_clean_ticks.store(0, Ordering::Release);
        self.damage_presents_mirror.fetch_add(1, Ordering::AcqRel);
        {
            let mut g = self.inner.write();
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
