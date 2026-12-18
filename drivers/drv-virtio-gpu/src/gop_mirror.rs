//! Phase LVII..LVIII (`M281a..M286a`) — Dual-Head `AppleGOPFramebuffer@0` -> `VirtIO-GPU` Live
//! `1280x800` `B8G8R8X8_UNORM` Dirty-Tile Bounding-Box Scanout Mirror (`VirtioGopScanoutMirror`).

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::boot_proto::{FramebufferInfo, PixelFormat};
use rxnu_hal::io::{
    fnv1a64_mix_u64, transform_gop_u64_to_bgrx, IoMem, SCANLINE_FNV1A64_OFFSET_BASIS,
};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::KernReturn;

use crate::dirty_rect::{DIRTY_TILES_PER_ROW, TileSpanBoundingBoxBuilder};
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
    pub dirty_flushes: u64,
    pub transferred_bytes: u64,
    pub saved_bytes: u64,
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
    row_hashes: Vec<u64>,
    boot_cleaned_up: bool,
    last_sync_vbl_seq: u64,
    last_cursor_dirty_seq: u64,
    active_cooldown: u32,
    full_syncs: u64,
    incremental_flushes: u64,
    dirty_flushes: u64,
    transferred_bytes: u64,
    saved_bytes: u64,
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

    /// Returns the most recent 64-bit FNV-1a scanline digest for row `y`.
    pub fn scanline_hash(&self, y: u32) -> Option<u64> {
        self.inner.lock().row_hashes.get(y as usize).copied()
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
            dirty_flushes: g.dirty_flushes,
            transferred_bytes: g.transferred_bytes,
            saved_bytes: g.saved_bytes,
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
        g.page_ios
            .get(byte_off / PAGE_SIZE)?
            .read_u32(byte_off % PAGE_SIZE)
            .ok()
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
                if vbl_seq != 0
                    && g.last_sync_vbl_seq != 0
                    && vbl_seq.saturating_sub(g.last_sync_vbl_seq) < stride
                {
                    g.throttled_vblanks += 1;
                    return;
                }
            }
        }
        if self
            .sync_busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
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
            if self
                .sync_busy
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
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
        let (prev_sid, prev_dims, prev_stride, mut page_ios, mut row_hashes, boot_cleaned) = {
            let mut g = self.inner.lock();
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
            let mut g = self.inner.lock();
            g.surface_id = sid;
            g.dims = (eff_w, eff_h);
            g.stride_bytes = surf_stride;
            g.page_ios = page_ios;
            g.row_hashes = row_hashes;
            g.boot_cleaned_up = true;
            g.active_cooldown = GOP_MIRROR_ACTIVE_COOLDOWN_SYNCS;
            g.full_syncs += 1;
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
                let mut g = self.inner.lock();
                g.page_ios = page_ios;
                g.row_hashes = row_hashes;
                return Err(e);
            }
        };

        if rects.is_empty() {
            let mut g = self.inner.lock();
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
            let mut g = self.inner.lock();
            g.page_ios = page_ios;
            g.row_hashes = row_hashes;
            return Err(e);
        }

        let full_frame_bytes = (eff_w as u64) * (eff_h as u64) * 4;
        let dirty_bytes: u64 = rects
            .iter()
            .map(|&(_, _, rw, rh)| (rw as u64) * (rh as u64) * 4)
            .sum();
        let mut g = self.inner.lock();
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

#[inline]
fn mark_dirty_page_bit(page_bits: &mut [u64; 64], byte_off: usize) {
    let p = byte_off / PAGE_SIZE;
    if p < 4096 {
        page_bits[p / 64] |= 1u64 << (p % 64);
    }
}

#[allow(clippy::too_many_arguments)]
fn diff_or_copy_scanlines(
    gop_vram: &IoMem,
    page_ios: &[IoMem],
    row_hashes: &mut [u64],
    width: u32,
    height: u32,
    gop_pps: u32,
    surf_stride: u32,
    format: PixelFormat,
    force_write: bool,
) -> Result<(Vec<(u32, u32, u32, u32)>, u64), KernReturn> {
    let gop_bpr = (gop_pps as usize) * 4;
    let surf_bpr = surf_stride as usize;
    let words_per_row = (width as usize) / 2;
    let row_word_bytes = words_per_row * 8;
    let mut builder = TileSpanBoundingBoxBuilder::new(width, height);
    let mut dirty_page_bits = [0u64; 64];
    let can_fast_scanline = !force_write && (gop_bpr & 7) == 0 && (surf_bpr & 7) == 0;

    for y in 0..(height as usize) {
        let src_row_off = y * gop_bpr;
        let dst_row_off = y * surf_bpr;
        if can_fast_scanline && src_row_off + row_word_bytes <= gop_vram.len() {
            let mut digest = gop_vram
                .diff_copy_and_hash_scanline_u64(src_row_off, page_ios, dst_row_off, width, format)
                .map_err(|_| KernReturn::Failure)?;
            if (width & 1) != 0 {
                sync_odd_tail_pixel(
                    gop_vram,
                    page_ios,
                    src_row_off,
                    dst_row_off,
                    width,
                    format,
                    false,
                    &mut digest.row_hash,
                    &mut digest.tile_dirty_mask,
                    &mut digest.tile_min_x,
                    &mut digest.tile_max_x,
                )?;
            }
            row_hashes[y] = digest.row_hash;
            if digest.tile_dirty_mask != 0 {
                for t in 0..DIRTY_TILES_PER_ROW {
                    if (digest.tile_dirty_mask & (1u32 << t)) != 0 {
                        mark_dirty_page_bit(
                            &mut dirty_page_bits,
                            dst_row_off + (digest.tile_min_x[t] as usize) * 4,
                        );
                        mark_dirty_page_bit(
                            &mut dirty_page_bits,
                            dst_row_off + (digest.tile_max_x[t] as usize) * 4,
                        );
                    }
                }
                builder.push_scanline_digest(y as u32, &digest);
            }
            continue;
        }

        // Unaligned GOP pitch or `force_write` full pitched copy fallback
        let mut r_hash = SCANLINE_FNV1A64_OFFSET_BASIS;
        let mut mask = 0u32;
        let mut t_min = [u16::MAX; DIRTY_TILES_PER_ROW];
        let mut t_max = [0u16; DIRTY_TILES_PER_ROW];
        for w_idx in 0..words_per_row {
            let (s_off, d_off) = (src_row_off + w_idx * 8, dst_row_off + w_idx * 8);
            if s_off + 8 > gop_vram.len() {
                break;
            }
            let raw = if (s_off & 7) == 0 {
                gop_vram.read_u64(s_off).map_err(|_| KernReturn::Failure)?
            } else {
                let lo = gop_vram.read_u32(s_off).map_err(|_| KernReturn::Failure)? as u64;
                let hi = gop_vram
                    .read_u32(s_off + 4)
                    .map_err(|_| KernReturn::Failure)? as u64;
                (hi << 32) | lo
            };
            let cur = transform_gop_u64_to_bgrx(raw, format);
            r_hash = fnv1a64_mix_u64(r_hash, cur);
            let dst_page = page_ios.get(d_off / PAGE_SIZE).ok_or(KernReturn::Failure)?;
            let prev = dst_page
                .read_u64(d_off % PAGE_SIZE)
                .map_err(|_| KernReturn::Failure)?;
            if force_write || cur != prev {
                dst_page
                    .write_u64(d_off % PAGE_SIZE, cur)
                    .map_err(|_| KernReturn::Failure)?;
                let px0 = (w_idx * 2).min((u16::MAX - 1) as usize) as u16;
                let px1 = px0 + 1;
                let t = ((px0 as usize) / 64).min(DIRTY_TILES_PER_ROW - 1);
                mask |= 1u32 << t;
                t_min[t] = t_min[t].min(px0);
                t_max[t] = t_max[t].max(px1);
                mark_dirty_page_bit(&mut dirty_page_bits, d_off);
            }
        }
        if (width & 1) != 0 {
            sync_odd_tail_pixel(
                gop_vram,
                page_ios,
                src_row_off,
                dst_row_off,
                width,
                format,
                force_write,
                &mut r_hash,
                &mut mask,
                &mut t_min,
                &mut t_max,
            )?;
        }
        row_hashes[y] = r_hash;
        if mask != 0 {
            builder.push_row(y as u32, mask, &t_min, &t_max);
        }
    }

    let dp: u64 = dirty_page_bits.iter().map(|w| w.count_ones() as u64).sum();
    Ok((builder.finish(GOP_MIRROR_MAX_DAMAGE_RECTS), dp))
}

#[allow(clippy::too_many_arguments)]
fn sync_odd_tail_pixel(
    gop_vram: &IoMem,
    page_ios: &[IoMem],
    src_row_off: usize,
    dst_row_off: usize,
    width: u32,
    format: PixelFormat,
    force_write: bool,
    row_hash: &mut u64,
    mask: &mut u32,
    t_min: &mut [u16; DIRTY_TILES_PER_ROW],
    t_max: &mut [u16; DIRTY_TILES_PER_ROW],
) -> Result<(), KernReturn> {
    let tail_px = (width - 1) as usize;
    let s_off = src_row_off + tail_px * 4;
    let d_off = dst_row_off + tail_px * 4;
    if s_off + 4 > gop_vram.len() {
        return Ok(());
    }
    let raw = gop_vram.read_u32(s_off).map_err(|_| KernReturn::Failure)? as u64;
    let cur = transform_gop_u64_to_bgrx(raw, format) as u32;
    *row_hash = fnv1a64_mix_u64(*row_hash, cur as u64);
    let dst_page = page_ios.get(d_off / PAGE_SIZE).ok_or(KernReturn::Failure)?;
    let prev = dst_page
        .read_u32(d_off % PAGE_SIZE)
        .map_err(|_| KernReturn::Failure)?;
    if force_write || cur != prev {
        dst_page
            .write_u32(d_off % PAGE_SIZE, cur)
            .map_err(|_| KernReturn::Failure)?;
        let px = tail_px.min(u16::MAX as usize) as u16;
        let t = (tail_px / 64).min(DIRTY_TILES_PER_ROW - 1);
        *mask |= 1u32 << t;
        t_min[t] = t_min[t].min(px);
        t_max[t] = t_max[t].max(px);
    }
    Ok(())
}
