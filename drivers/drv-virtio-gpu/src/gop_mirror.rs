#![forbid(unsafe_code)]

//! Phase LVII..LVIII (`M281a..M286a`) — Dual-Head `AppleGOPFramebuffer@0` -> `VirtIO-GPU` Live
//! `1280x800` `B8G8R8X8_UNORM` Dirty-Tile Bounding-Box Scanout Mirror (`VirtioGopScanoutMirror`).

#[path = "gop_mirror_scanline.rs"]
mod gop_mirror_scanline;

#[path = "gop_mirror_p65.rs"]
mod gop_mirror_p65;
use gop_mirror_scanline::diff_or_copy_scanlines;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::boot_proto::FramebufferInfo;
use rxnu_hal::io::{IoMem, SCANLINE_FNV1A64_OFFSET_BASIS};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::KernReturn;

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

}
