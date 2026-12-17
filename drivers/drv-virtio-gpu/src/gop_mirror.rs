//! Phase LVII (`M281a`) — Dual-Head `AppleGOPFramebuffer@0` -> `VirtIO-GPU` Live `1280x800`
//! `B8G8R8X8_UNORM` Scanout Mirror (`VirtioGopScanoutMirror`).

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::boot_proto::{FramebufferInfo, PixelFormat};
use rxnu_hal::io::{transform_gop_u64_to_bgrx, IoMem};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::KernReturn;

use crate::dirty_rect::DirtyBandAccumulator;
use crate::hw::VirtioGpuController;
use crate::{IoSurfaceRootService, IOSURFACE_PIXEL_FORMAT_BGRA};

pub const GOP_MIRROR_ACTIVE_VBL_STRIDE: u64 = 3;
pub const GOP_MIRROR_IDLE_VBL_STRIDE: u64 = 12;
pub const GOP_MIRROR_MAX_DAMAGE_RECTS: usize = 16;

const GOP_MIRROR_ACTIVE_COOLDOWN_SYNCS: u32 = 8;
const BOOT_SELFTEST_RESOURCE_IDS: [u32; 2] = [1, 2];

struct SyncBusyGuard<'a>(&'a AtomicBool);
impl Drop for SyncBusyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GopMirrorTelemetry {
    pub surface_id: u32,
    pub dims: (u32, u32),
    pub stride_bytes: u32,
    pub page_count: usize,
    pub full_syncs: u64,
    pub incremental_flushes: u64,
    pub static_syncs: u64,
    pub throttled_vblanks: u64,
    pub dirty_pages_copied: u64,
    pub current_vbl_stride: u64,
    pub last_dirty_rects: Vec<(u32, u32, u32, u32)>,
}

#[derive(Default)]
struct GopMirrorInner {
    surface_id: u32,
    dims: (u32, u32),
    stride_bytes: u32,
    page_ios: Vec<IoMem>,
    boot_cleaned_up: bool,
    last_sync_vbl_seq: u64,
    last_cursor_dirty_seq: u64,
    active_cooldown: u32,
    full_syncs: u64,
    incremental_flushes: u64,
    static_syncs: u64,
    throttled_vblanks: u64,
    dirty_pages_copied: u64,
    last_dirty_rects: Vec<(u32, u32, u32, u32)>,
}

/// Dual-Head UEFI GOP (`AppleGOPFramebuffer@0`) -> `VirtIO-GPU` live `B8G8R8X8_UNORM` scanout mirror.
pub struct VirtioGopScanoutMirror {
    iosurface_svc: IoSurfaceRootService,
    gpu: Option<Arc<VirtioGpuController>>,
    sync_busy: AtomicBool,
    inner: IrqSpinLock<GopMirrorInner>,
}

impl VirtioGopScanoutMirror {
    pub fn new(
        iosurface_svc: IoSurfaceRootService,
        gpu: Option<Arc<VirtioGpuController>>,
    ) -> Arc<Self> {
        if let Some(ref ctrl) = gpu {
            iosurface_svc.bind_virtio_gpu(Arc::clone(ctrl));
        }
        Arc::new(Self {
            iosurface_svc,
            gpu,
            sync_busy: AtomicBool::new(false),
            inner: IrqSpinLock::new(GopMirrorInner::default()),
        })
    }

    pub fn mirror_surface_id(&self) -> u32 {
        self.inner.lock().surface_id
    }

    pub fn telemetry(&self) -> GopMirrorTelemetry {
        let g = self.inner.lock();
        let current_vbl_stride = if g.surface_id == 0 || g.active_cooldown > 0 {
            GOP_MIRROR_ACTIVE_VBL_STRIDE
        } else {
            GOP_MIRROR_IDLE_VBL_STRIDE
        };
        GopMirrorTelemetry {
            surface_id: g.surface_id,
            dims: g.dims,
            stride_bytes: g.stride_bytes,
            page_count: g.page_ios.len(),
            full_syncs: g.full_syncs,
            incremental_flushes: g.incremental_flushes,
            static_syncs: g.static_syncs,
            throttled_vblanks: g.throttled_vblanks,
            dirty_pages_copied: g.dirty_pages_copied,
            current_vbl_stride,
            last_dirty_rects: g.last_dirty_rects.clone(),
        }
    }

    pub fn read_mirrored_pixel_bgrx(&self, x: u32, y: u32) -> Option<u32> {
        let g = self.inner.lock();
        if g.surface_id == 0 || x >= g.dims.0 || y >= g.dims.1 || g.stride_bytes == 0 {
            return None;
        }
        let byte_off = (y as usize) * (g.stride_bytes as usize) + (x as usize) * 4;
        g.page_ios.get(byte_off / PAGE_SIZE)?.read_u32(byte_off % PAGE_SIZE).ok()
    }

    pub fn on_gop_vblank(
        &self,
        gop_vram: &IoMem,
        fb_info: FramebufferInfo,
        dims_and_pps: (u32, u32, u32),
        vbl_seq: u64,
        cursor_dirty_seq: u64,
    ) {
        let eff_w = if dims_and_pps.0 > 0 { dims_and_pps.0 } else { fb_info.width };
        let eff_h = if dims_and_pps.1 > 0 { dims_and_pps.1 } else { fb_info.height };
        {
            let mut g = self.inner.lock();
            if g.surface_id != 0 && g.dims == (eff_w, eff_h) {
                let cursor_moved = cursor_dirty_seq != g.last_cursor_dirty_seq;
                if cursor_moved {
                    g.active_cooldown = GOP_MIRROR_ACTIVE_COOLDOWN_SYNCS;
                }
                let stride = if cursor_moved || g.active_cooldown > 0 {
                    GOP_MIRROR_ACTIVE_VBL_STRIDE
                } else {
                    GOP_MIRROR_IDLE_VBL_STRIDE
                };
                if vbl_seq != 0 && g.last_sync_vbl_seq != 0 && vbl_seq.saturating_sub(g.last_sync_vbl_seq) < stride {
                    g.throttled_vblanks += 1;
                    return;
                }
            }
        }
        if self.sync_busy.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return;
        }
        let _guard = SyncBusyGuard(&self.sync_busy);
        {
            let mut g = self.inner.lock();
            g.last_sync_vbl_seq = vbl_seq;
            g.last_cursor_dirty_seq = cursor_dirty_seq;
        }
        let _ = self.sync_with_busy_held(gop_vram, fb_info, dims_and_pps, false);
    }

    pub fn sync_now(
        &self,
        gop_vram: &IoMem,
        fb_info: FramebufferInfo,
        dims_and_pps: (u32, u32, u32),
        force_full: bool,
    ) -> Result<bool, KernReturn> {
        let mut acquired = false;
        for _ in 0..200_000 {
            if self.sync_busy.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                acquired = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !acquired {
            return Ok(false);
        }
        let _guard = SyncBusyGuard(&self.sync_busy);
        self.sync_with_busy_held(gop_vram, fb_info, dims_and_pps, force_full)
    }

    fn sync_with_busy_held(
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
        let (prev_sid, prev_dims, prev_stride, mut page_ios, boot_cleaned) = {
            let mut g = self.inner.lock();
            (g.surface_id, g.dims, g.stride_bytes, core::mem::take(&mut g.page_ios), g.boot_cleaned_up)
        };
        let need_alloc = prev_sid == 0 || prev_dims != (eff_w, eff_h) || page_ios.is_empty();
        if need_alloc || force_full {
            let (sid, surf_stride) = if need_alloc {
                let (new_sid, _, _, _) =
                    self.iosurface_svc.create_surface(eff_w, eff_h, 4, IOSURFACE_PIXEL_FORMAT_BGRA)?;
                let (phys_addrs, _, _, sb, has_live) = self
                    .iosurface_svc
                    .surface_backing_info(new_sid)
                    .ok_or(KernReturn::IoNotFound)?;
                page_ios.clear();
                page_ios.reserve(phys_addrs.len());
                for &pa in &phys_addrs {
                    let io = if has_live { IoMem::from_phys_range(pa, PAGE_SIZE) } else { IoMem::alloc_simulated(PAGE_SIZE) }
                        .map_err(|_| KernReturn::Failure)?;
                    page_ios.push(io);
                }
                if prev_sid != 0 && prev_sid != new_sid {
                    if let Some(ref gpu) = self.gpu { gpu.unref_resource(prev_sid); }
                }
                (new_sid, sb)
            } else {
                (prev_sid, prev_stride)
            };
            if !boot_cleaned {
                if let Some(ref gpu) = self.gpu { let _ = gpu.hide_cursor(); }
            }
            let copied_pages = if eff_pps.saturating_mul(4) == surf_stride {
                let cnt = page_ios.len().min(gop_vram.len() / PAGE_SIZE);
                for (i, dst) in page_ios[..cnt].iter().enumerate() {
                    gop_vram.copy_page_to_ram_u64(i * PAGE_SIZE, dst, fb_info.format).map_err(|_| KernReturn::Failure)?;
                }
                cnt
            } else {
                let _ = diff_or_copy_pitched(gop_vram, &page_ios, eff_w, eff_h, eff_pps, surf_stride, fb_info.format, true)?;
                page_ios.len()
            };
            if self.gpu.is_some() {
                let _ = self.iosurface_svc.present_surface_to_scanout(sid)?;
            }
            if !boot_cleaned {
                if let Some(ref gpu) = self.gpu {
                    for rid in BOOT_SELFTEST_RESOURCE_IDS {
                        if rid < sid { gpu.unref_resource(rid); }
                    }
                }
            }
            let mut g = self.inner.lock();
            g.surface_id = sid;
            g.dims = (eff_w, eff_h);
            g.stride_bytes = surf_stride;
            g.page_ios = page_ios;
            g.boot_cleaned_up = true;
            g.active_cooldown = GOP_MIRROR_ACTIVE_COOLDOWN_SYNCS;
            g.full_syncs += 1;
            g.dirty_pages_copied += copied_pages as u64;
            g.last_dirty_rects = vec![(0, 0, eff_w, eff_h)];
            return Ok(true);
        }

        let (mut rects, dirty_pages) = if eff_pps.saturating_mul(4) == prev_stride {
            let (stride_usize, cnt) = (prev_stride as usize, page_ios.len().min(gop_vram.len() / PAGE_SIZE));
            let active_bytes = (eff_h as usize).saturating_mul(stride_usize);
            let (mut acc, mut dp) = (DirtyBandAccumulator::new(), 0u64);
            for (p_idx, dst_page) in page_ios[..cnt].iter().enumerate() {
                let base = p_idx * PAGE_SIZE;
                if gop_vram
                    .diff_and_copy_page_to_ram_u64(base, dst_page, fb_info.format, |w_idx| {
                        acc.record_word(base + w_idx * 8, active_bytes, eff_w, eff_h, stride_usize);
                    })
                    .map_err(|_| KernReturn::Failure)?
                {
                    dp += 1;
                }
            }
            (acc.into_merged_rects(), dp)
        } else {
            diff_or_copy_pitched(gop_vram, &page_ios, eff_w, eff_h, eff_pps, prev_stride, fb_info.format, false)?
        };
        coalesce_damage_rects_cap(&mut rects, GOP_MIRROR_MAX_DAMAGE_RECTS);
        if rects.is_empty() {
            let mut g = self.inner.lock();
            g.page_ios = page_ios;
            g.static_syncs += 1;
            g.active_cooldown = g.active_cooldown.saturating_sub(1);
            g.last_dirty_rects.clear();
            return Ok(false);
        }
        if self.gpu.is_some() {
            let _ = self.iosurface_svc.present_surface_damage_rects(prev_sid, &rects)?;
        }
        let mut g = self.inner.lock();
        g.page_ios = page_ios;
        g.incremental_flushes += 1;
        g.dirty_pages_copied += dirty_pages;
        g.active_cooldown = GOP_MIRROR_ACTIVE_COOLDOWN_SYNCS;
        g.last_dirty_rects = rects;
        Ok(true)
    }
}

#[allow(clippy::too_many_arguments)]
fn diff_or_copy_pitched(
    gop_vram: &IoMem, page_ios: &[IoMem], width: u32, height: u32, gop_pps: u32, surf_stride: u32,
    format: PixelFormat, force_write: bool,
) -> Result<(Vec<(u32, u32, u32, u32)>, u64), KernReturn> {
    let (gop_bpr, surf_bpr) = ((gop_pps as usize) * 4, surf_stride as usize);
    let (active_bytes, words_per_row) = ((height as usize).saturating_mul(surf_bpr), (width as usize) / 2);
    let (mut acc, mut dirty_words) = (DirtyBandAccumulator::new(), 0u64);
    for y in 0..(height as usize) {
        for w_idx in 0..words_per_row {
            let (s_off, d_off) = (y * gop_bpr + w_idx * 8, y * surf_bpr + w_idx * 8);
            if s_off + 8 > gop_vram.len() { break; }
            let cur = transform_gop_u64_to_bgrx(gop_vram.read_u64(s_off).map_err(|_| KernReturn::Failure)?, format);
            let dst_page = page_ios.get(d_off / PAGE_SIZE).ok_or(KernReturn::Failure)?;
            let prev = dst_page.read_u64(d_off % PAGE_SIZE).map_err(|_| KernReturn::Failure)?;
            if force_write || cur != prev {
                dst_page.write_u64(d_off % PAGE_SIZE, cur).map_err(|_| KernReturn::Failure)?;
                acc.record_word(d_off, active_bytes, width, height, surf_bpr);
                dirty_words += 1;
            }
        }
    }
    Ok((acc.into_merged_rects(), dirty_words.div_ceil(512)))
}

fn coalesce_damage_rects_cap(rects: &mut Vec<(u32, u32, u32, u32)>, max_rects: usize) {
    let cap = max_rects.max(1);
    while rects.len() > cap {
        let (mut best_idx, mut best_waste) = (0usize, u64::MAX);
        for i in 0..(rects.len() - 1) {
            let ((ax, ay, aw, ah), (bx, by, bw, bh)) = (rects[i], rects[i + 1]);
            let ((ux0, uy0), (ux1, uy1)) = ((ax.min(bx), ay.min(by)), ((ax + aw).max(bx + bw), (ay + ah).max(by + bh)));
            let waste = (((ux1 - ux0) as u64) * ((uy1 - uy0) as u64))
                .saturating_sub((aw as u64) * (ah as u64) + (bw as u64) * (bh as u64));
            if waste < best_waste { best_waste = waste; best_idx = i; }
        }
        let ((ax, ay, aw, ah), (bx, by, bw, bh)) = (rects[best_idx], rects[best_idx + 1]);
        let ((ux0, uy0), (ux1, uy1)) = ((ax.min(bx), ay.min(by)), ((ax + aw).max(bx + bw), (ay + ah).max(by + bh)));
        rects[best_idx] = (ux0, uy0, ux1 - ux0, uy1 - uy0);
        rects.remove(best_idx + 1);
    }
}
