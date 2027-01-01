//! Dual-Head `AppleGOPFramebuffer@0` -> secondary GPU (`VirtIO-GPU`) live VBlank scanout mirror hook
//! (`GopScanoutMirror`) and Write-Back VRAM software-cursor scanline save-under/blit helpers.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use drv_iographics::{
    publish_framebuffer_tree, FramebufferBackend, IoDisplayWranglerService,
    PublishedFramebufferTree,
};
use rio_kit::IoRegistry;
use rxnu_hal::boot_proto::{FramebufferInfo, PixelFormat};
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

use crate::iographics_bridge::GopFramebufferBackend;

/// Live VBlank scanout mirror hook notified by `GopFramebufferBackend::on_vblank_tick` once
/// `WindowServer` has mapped `K_IOFB_VRAM_MEMORY` / `K_IOFB_SYSTEM_APERTURE`.
pub trait GopScanoutMirror: Send + Sync + 'static {
    fn on_gop_vblank(
        &self,
        gop_vram: &IoMem,
        fb_info: FramebufferInfo,
        dims_and_pps: (u32, u32, u32),
        vbl_seq: u64,
        cursor_dirty_seq: u64,
    );
}

impl<F> GopScanoutMirror for F
where
    F: Fn(&IoMem, FramebufferInfo, (u32, u32, u32), u64, u64) + Send + Sync + 'static,
{
    fn on_gop_vblank(
        &self,
        gop_vram: &IoMem,
        fb_info: FramebufferInfo,
        dims_and_pps: (u32, u32, u32),
        vbl_seq: u64,
        cursor_dirty_seq: u64,
    ) {
        (self)(gop_vram, fb_info, dims_and_pps, vbl_seq, cursor_dirty_seq);
    }
}

#[derive(Clone, Copy)]
pub(crate) struct SavedCursorPixel {
    pub(crate) byte_off: usize,
    pub(crate) under_u32: u32,
    pub(crate) drawn_u32: u32,
    pub(crate) src_bgra: [u8; 4],
}

#[inline]
pub(crate) fn blend_cursor_pixel(
    format: PixelFormat,
    under_u32: u32,
    src_bgra: [u8; 4],
) -> Option<u32> {
    let a = src_bgra[3];
    if a == 0 {
        return None;
    }
    if a == 0xFF {
        let opaque = match format {
            PixelFormat::Rgbx8888 => [src_bgra[2], src_bgra[1], src_bgra[0], 0xFF],
            PixelFormat::Bgrx8888 | PixelFormat::None => {
                [src_bgra[0], src_bgra[1], src_bgra[2], 0xFF]
            }
        };
        return Some(u32::from_le_bytes(opaque));
    }
    let inv_a = (255u32).saturating_sub(a as u32);
    let blend_ch = |src_c: u8, dst_c: u8| -> u8 {
        ((src_c as u32) + (((dst_c as u32) * inv_a + 127) / 255)).min(255) as u8
    };
    let dst = under_u32.to_le_bytes();
    let out = match format {
        PixelFormat::Rgbx8888 => [
            blend_ch(src_bgra[2], dst[0]),
            blend_ch(src_bgra[1], dst[1]),
            blend_ch(src_bgra[0], dst[2]),
            0xFF,
        ],
        PixelFormat::Bgrx8888 | PixelFormat::None => [
            blend_ch(src_bgra[0], dst[0]),
            blend_ch(src_bgra[1], dst[1]),
            blend_ch(src_bgra[2], dst[2]),
            0xFF,
        ],
    };
    Some(u32::from_le_bytes(out))
}

#[inline]
pub(crate) fn flush_dirty_runs(
    guard: &IoMem,
    base_off: usize,
    row_buf: &[u32; 64],
    mut dirty_mask: u64,
    mut on_written: impl FnMut(usize, usize),
) -> bool {
    let mut wrote_any = false;
    while dirty_mask != 0 {
        let run_start = dirty_mask.trailing_zeros() as usize;
        let run_len = (dirty_mask >> run_start).trailing_ones() as usize;
        if guard
            .write_u32_slice(
                base_off + run_start * 4,
                &row_buf[run_start..run_start + run_len],
            )
            .is_ok()
        {
            wrote_any = true;
            on_written(run_start, run_len);
        }
        dirty_mask = if run_start + run_len >= 64 {
            0
        } else {
            dirty_mask & !(((1u64 << run_len) - 1) << run_start)
        };
    }
    wrote_any
}

#[inline]
pub(crate) fn next_saved_span_end(
    saved: &[SavedCursorPixel],
    start: usize,
    base_off: usize,
    cap: usize,
) -> usize {
    let mut j = start + 1;
    while j < saved.len() {
        let off = saved[j].byte_off;
        if off < base_off || off - base_off >= 64 * 4 || off + 4 > cap {
            break;
        }
        j += 1;
    }
    j
}

/// Bulk scanline save-under restoration via `IoMem::read_u32_slice` / `write_u32_slice`,
/// writing ONLY contiguous runs where `cur_u32 == sp.drawn_u32` so concurrent Ring-3 window
/// repaints and transparent neighbor pixels are never clobbered.
pub(crate) fn restore_saved_pixels_mmio(guard: &IoMem, saved: &[SavedCursorPixel]) -> bool {
    let cap = guard.len();
    let mut row_buf = [0u32; 64];
    let mut wrote_any = false;
    let mut i = 0usize;
    while i < saved.len() {
        let base_off = saved[i].byte_off;
        if base_off + 4 > cap {
            i += 1;
            continue;
        }
        let j = next_saved_span_end(saved, i, base_off, cap);
        let span_words = ((saved[j - 1].byte_off - base_off) / 4) + 1;
        if guard
            .read_u32_slice(base_off, &mut row_buf[..span_words])
            .is_ok()
        {
            let mut dirty_mask = 0u64;
            for sp in &saved[i..j] {
                let rel = (sp.byte_off - base_off) / 4;
                if row_buf[rel] == sp.drawn_u32 {
                    row_buf[rel] = sp.under_u32;
                    dirty_mask |= 1u64 << rel;
                }
            }
            if flush_dirty_runs(guard, base_off, &row_buf, dirty_mask, |_, _| {}) {
                wrote_any = true;
            }
        }
        i = j;
    }
    wrote_any
}

/// Bulk scanline cursor save-under + premultiplied BGRA alpha-blit via `IoMem::read_u32_slice`
/// and `write_u32_slice` (`<= 64` pixels per stack slice).
#[allow(clippy::too_many_arguments)]
pub(crate) fn blit_cursor_spans_mmio(
    guard: &IoMem,
    fmt: PixelFormat,
    eff_w: i32,
    eff_h: i32,
    stride: usize,
    origin_x: i32,
    origin_y: i32,
    opaque_pixels: &[(i16, i16, [u8; 4])],
    saved_out: &mut Vec<SavedCursorPixel>,
) -> bool {
    let cap = guard.len();
    let mut row_buf = [0u32; 64];
    let mut staged = [SavedCursorPixel {
        byte_off: 0,
        under_u32: 0,
        drawn_u32: 0,
        src_bgra: [0; 4],
    }; 64];
    let mut wrote_any = false;
    let mut i = 0usize;
    while i < opaque_pixels.len() {
        let (cx0, cy0, _) = opaque_pixels[i];
        let (sx0, sy0) = (origin_x + (cx0 as i32), origin_y + (cy0 as i32));
        if sx0 < 0 || sx0 >= eff_w || sy0 < 0 || sy0 >= eff_h {
            i += 1;
            continue;
        }
        let base_off = ((sy0 as usize) * stride + (sx0 as usize)) * 4;
        if base_off + 4 > cap {
            i += 1;
            continue;
        }
        let mut last_sx = sx0;
        let mut j = i + 1;
        while j < opaque_pixels.len() {
            let (cx, cy, _) = opaque_pixels[j];
            let sx = origin_x + (cx as i32);
            if cy != cy0 || sx < sx0 || sx >= eff_w || (sx - sx0) >= 64 {
                break;
            }
            if ((sy0 as usize) * stride + (sx as usize)) * 4 + 4 > cap {
                break;
            }
            last_sx = sx;
            j += 1;
        }
        let span_words = (last_sx - sx0 + 1) as usize;
        if guard
            .read_u32_slice(base_off, &mut row_buf[..span_words])
            .is_ok()
        {
            let mut dirty_mask = 0u64;
            for &(cx, _cy, src_bgra) in &opaque_pixels[i..j] {
                let rel = ((origin_x + (cx as i32)) - sx0) as usize;
                let under_u32 = row_buf[rel];
                if let Some(drawn_u32) = blend_cursor_pixel(fmt, under_u32, src_bgra) {
                    row_buf[rel] = drawn_u32;
                    dirty_mask |= 1u64 << rel;
                    staged[rel] = SavedCursorPixel {
                        byte_off: base_off + rel * 4,
                        under_u32,
                        drawn_u32,
                        src_bgra,
                    };
                }
            }
            if flush_dirty_runs(guard, base_off, &row_buf, dirty_mask, |rs, rl| {
                saved_out.extend_from_slice(&staged[rs..rs + rl]);
            }) {
                wrote_any = true;
            }
        }
        i = j;
    }
    wrote_any
}

impl GopFramebufferBackend {
    /// Creates a `GopFramebufferBackend` backed by a caller-supplied simulated `IoMem` aperture.
    pub fn with_simulated_vram(fb_info: FramebufferInfo, sim_vram: IoMem) -> Arc<Self> {
        Self::build(fb_info, Some(Revocable::new(sim_vram)))
    }

    /// Returns `true` once `WindowServer` has mapped `K_IOFB_VRAM_MEMORY` / `K_IOFB_SYSTEM_APERTURE`.
    #[inline]
    pub fn is_vram_mapped(&self) -> bool {
        self.vram_mapped.load(Ordering::Acquire)
    }

    /// Monotonic VBlank tick counter incremented on every `on_vblank_tick`.
    #[inline]
    pub fn vbl_tick_seq(&self) -> u64 {
        self.vbl_tick_seq.load(Ordering::Acquire)
    }

    /// Monotonic software-cursor dirty counter incremented whenever cursor save-under/blit/repair writes VRAM.
    #[inline]
    pub fn cursor_dirty_seq(&self) -> u64 {
        self.cursor_dirty_seq.load(Ordering::Acquire)
    }

    /// Attaches a live secondary scanout mirror (e.g. `VirtioGopScanoutMirror`) invoked on VBlank ticks
    /// once `is_vram_mapped()` is `true`.
    pub fn attach_scanout_mirror(&self, mirror: Arc<dyn GopScanoutMirror>) {
        *self.scanout_mirror.write() = Some(mirror);
        self.has_scanout_mirror.store(true, Ordering::Release);
    }

    /// Executes `f` with a live revocable guard to the mapped Write-Back GOP VRAM (`&IoMem`),
    /// `FramebufferInfo`, and `(effective_width, effective_height, effective_pps)`.
    pub fn with_live_vram<R>(
        &self,
        f: impl FnOnce(&IoMem, FramebufferInfo, (u32, u32, u32)) -> R,
    ) -> Option<R> {
        let rev = self.vram_mmio.as_ref()?;
        let guard = rev.try_access()?;
        Some(f(&guard, self.info, self.effective_dimensions()))
    }

    pub(crate) fn notify_scanout_mirror_on_vblank(&self) {
        let vbl_seq = self.vbl_tick_seq.fetch_add(1, Ordering::AcqRel) + 1;
        if !self.is_vram_mapped() || !self.has_scanout_mirror.load(Ordering::Acquire) {
            return;
        }
        let mirror_opt = self.scanout_mirror.read().clone();
        if let Some(mirror) = mirror_opt {
            let cur_seq = self.cursor_dirty_seq.load(Ordering::Acquire);
            let _ = self.with_live_vram(|gop_vram, fb_info, dims_and_pps| {
                mirror.on_gop_vblank(gop_vram, fb_info, dims_and_pps, vbl_seq, cur_seq);
            });
        }
    }
}

/// Publishes the full UEFI GOP display tree (`AppleGOPFramebuffer@0` -> `display0` -> `AppleDisplay`)
/// and returns both `(PublishedFramebufferTree, Arc<GopFramebufferBackend>)` for dual-head mirror wiring.
pub fn register_gop_iographics_framebuffer_with_backend(
    registry: &Arc<IoRegistry>,
    fb_info: FramebufferInfo,
    wrangler: Option<&Arc<IoDisplayWranglerService>>,
) -> Result<(PublishedFramebufferTree, Arc<GopFramebufferBackend>), KernReturn> {
    let backend = GopFramebufferBackend::new(fb_info);
    let fb_dyn: Arc<dyn FramebufferBackend> = backend.clone();
    let tree = publish_framebuffer_tree(registry, registry.root(), fb_dyn, 0, wrangler);
    Ok((tree, backend))
}

/// Publishes the full macOS UEFI GOP display tree:
/// `AppleGOPFramebuffer@0` (`IOFramebuffer`) -> `display0` (`IODisplayConnect`) -> `AppleDisplay`
/// under `registry.root()`, attaching to `wrangler` when provided.
pub fn register_gop_iographics_framebuffer(
    registry: &Arc<IoRegistry>,
    fb_info: FramebufferInfo,
    wrangler: Option<&Arc<IoDisplayWranglerService>>,
) -> Result<PublishedFramebufferTree, KernReturn> {
    register_gop_iographics_framebuffer_with_backend(registry, fb_info, wrangler)
        .map(|(tree, _)| tree)
}
