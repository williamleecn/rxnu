#![forbid(unsafe_code)]

//! macOS 15.2 `IOGraphicsFamily` (`AppleVirtIOFramebuffer` -> `display0` -> `AppleDisplay`)
//! and `IOAcceleratorFamily2` (`RXNUVirtIOAccelerator`) bridge for `drv-virtio-gpu`.

#[path = "iographics_bridge_p63.rs"]
mod iographics_bridge_p63;
#[path = "iographics_fb_ops.rs"]
mod iographics_fb_ops;
pub use self::iographics_bridge_p63::*;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};

use drv_iographics::{
    publish_framebuffer_tree, DisplayModeDesc, IoDisplayWranglerService, PublishedFramebufferTree,
    K_IO_DISPLAY_MODE_ALWAYS_SHOW_FLAG, K_IO_DISPLAY_MODE_DEFAULT_FLAG,
    K_IO_DISPLAY_MODE_NATIVE_FLAG, K_IO_DISPLAY_MODE_SAFE_FLAG,
    K_IO_DISPLAY_MODE_VALID_FLAG, K_IO_DISPLAY_MODE_VALID_FOR_HIRES_FLAG,
};
use rio_kit::{IoRegistry, RegistryEntry};
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::IrqRwLock;

pub use crate::dirty_rect::{
    diff_vram_words_dirty_rect, diff_vram_words_dirty_rects, DirtyBandAccumulator,
};
use crate::{
    IoSurfaceRootService, VirtioGpuController, IOSURFACE_PIXEL_FORMAT_BGRA, VIRTIO_FB_DEFAULT_BPP,
    VIRTIO_FB_DEFAULT_REFRESH_HZ,
};

#[inline]
pub(super) fn pack_dims(w: u32, h: u32) -> u64 {
    ((w as u64) << 32) | (h as u64)
}

#[inline]
pub(super) fn unpack_dims(packed: u64) -> (u32, u32) {
    ((packed >> 32) as u32, packed as u32)
}

/// Immutable snapshot of cursor state tracked by `VirtioFramebufferBackend`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtioCursorSnapshot {
    pub x: i32,
    pub y: i32,
    pub visible: bool,
    pub hot_x: i16,
    pub hot_y: i16,
    pub frame: u32,
    pub image_len: usize,
    pub image_updates: u64,
    pub state_updates: u64,
}

struct ShadowVramState {
    surface_id: u32,
    page_ios: Vec<IoMem>,
    words: Vec<[u64; 512]>,
}

struct VirtioFbInner {
    scanout_surface_id: u32,
    scanout_dims: (u32, u32),
    current_mode_id: i32,
    modes: Vec<DisplayModeDesc>,
    cursor_x: i32,
    cursor_y: i32,
    cursor_visible: bool,
    cursor_width: u32,
    cursor_height: u32,
    cursor_hot_x: i16,
    cursor_hot_y: i16,
    cursor_frame: u32,
    cursor_image: Vec<u8>,
    cursor_image_updates: u64,
    cursor_state_updates: u64,
    shadow_vram: Option<ShadowVramState>,
    last_dirty_rect: Option<(u32, u32, u32, u32)>,
}

/// Concrete `drv_iographics::FramebufferBackend` for VirtIO-GPU 2D (`1af4:1050`).
pub struct VirtioFramebufferBackend {
    iosurface_svc: IoSurfaceRootService,
    gpu: Option<Arc<VirtioGpuController>>,
    software_compositor_only: bool,
    software_vram_mapped: AtomicBool,
    software_vram_flushes: AtomicU64,
    vbl_tick_seq: AtomicU64,
    consecutive_clean_ticks: AtomicU32,
    last_seen_activity_seq: AtomicU64,
    vbl_flush_busy: AtomicBool,
    /// Lock-free mirror of `inner.scanout_surface_id` (`0` when unbound).
    scanout_sid_mirror: AtomicU32,
    /// Lock-free packed `(width << 32) | height` mirror of `inner.scanout_dims`.
    scanout_dims_mirror: AtomicU64,
    /// Lock-free mirror of `inner.current_mode_id`.
    current_mode_mirror: AtomicI32,
    /// Lock-free counter of `present_damage` and VBL software VRAM flushes.
    damage_presents_mirror: AtomicU64,
    inner: IrqRwLock<VirtioFbInner>,
}

impl VirtioFramebufferBackend {
    /// Builds a `VirtioFramebufferBackend` backed by `iosurface_svc` and an optional live GPU,
    /// immediately binding the full-resolution `scanout_surface_id` (`1280x800`) to scanout `0`.
    pub fn new(
        iosurface_svc: IoSurfaceRootService,
        gpu: Option<Arc<VirtioGpuController>>,
    ) -> Arc<Self> {
        Self::new_with_mode(iosurface_svc, gpu, false)
    }

    /// Builds a primary 2D VirtIO-GPU framebuffer backend that omits `IOAccelTypes` so macOS
    /// `WindowServer` / `SkyLight` routes directly onto zero-trap WB `kIOFBVRAMMemory` + hardware
    /// `cursorq` without attempting to load an external Metal plugin bundle.
    pub fn new_primary_2d(
        iosurface_svc: IoSurfaceRootService,
        gpu: Option<Arc<VirtioGpuController>>,
    ) -> Arc<Self> {
        Self::new_with_mode(iosurface_svc, gpu, true)
    }

    fn new_with_mode(
        iosurface_svc: IoSurfaceRootService,
        gpu: Option<Arc<VirtioGpuController>>,
        software_compositor_only: bool,
    ) -> Arc<Self> {
        if let Some(ref ctrl) = gpu {
            iosurface_svc.bind_virtio_gpu(Arc::clone(ctrl));
        }

        let (_, parsed) = iosurface_svc.edid_info();
        let img_w_mm = (parsed.width_cm as u16).saturating_mul(10);
        let img_h_mm = (parsed.height_cm as u16).saturating_mul(10);

        let (active_w, active_h) = iosurface_svc.active_display_mode();
        let active_w = active_w.max(640);
        let active_h = active_h.max(400);
        let primary_vram_budget: usize = {
            let active_stride = (active_w.saturating_mul(4) + 63) & !63u32;
            let active_bytes = (active_stride as usize).saturating_mul(active_h as usize);
            // Default 16 MiB reusable VRAM budget covers up to 2560x1600@32bpp Retina 2x;
            // automatically expands up to 32 MiB when booted at 2880x1800 or 4K.
            active_bytes
                .max(2560 * 1600 * 4)
                .min(32 * 1024 * 1024)
        };
        let mut modes: Vec<DisplayModeDesc> = if software_compositor_only {
            let mut curated: Vec<(u32, u32, u32)> = Vec::new();
            let push_unique = |list: &mut Vec<(u32, u32, u32)>, w: u32, h: u32, hz: u32| {
                let stride = (w.saturating_mul(4) + 63) & !63u32;
                let need = (stride as usize).saturating_mul(h as usize);
                if need == 0 || need > primary_vram_budget {
                    return;
                }
                if !list.iter().any(|&(ew, eh, _)| ew == w && eh == h) {
                    list.push((w, h, hz.max(30)));
                }
            };
            push_unique(&mut curated, active_w, active_h, VIRTIO_FB_DEFAULT_REFRESH_HZ);
            for m in &parsed.modes {
                if m.width >= 1024 && m.height >= 720 {
                    push_unique(&mut curated, m.width, m.height, m.refresh_hz);
                }
            }
            curated.sort_by_key(|&(w, h, _)| (w, h));
            curated
                .into_iter()
                .enumerate()
                .map(|(idx, (w, h, hz))| {
                    let is_default = w == active_w && h == active_h;
                    let mut desc = DisplayModeDesc::simple_32bpp((idx as i32) + 1, w, h, hz);
                    desc.bits_per_pixel = VIRTIO_FB_DEFAULT_BPP;
                    desc.bytes_per_row = (w.saturating_mul(4) + 63) & !63u32;
                    desc.flags = K_IO_DISPLAY_MODE_VALID_FLAG
                        | K_IO_DISPLAY_MODE_SAFE_FLAG
                        | K_IO_DISPLAY_MODE_ALWAYS_SHOW_FLAG
                        | K_IO_DISPLAY_MODE_VALID_FOR_HIRES_FLAG
                        | if is_default {
                            K_IO_DISPLAY_MODE_DEFAULT_FLAG | K_IO_DISPLAY_MODE_NATIVE_FLAG
                        } else {
                            0
                        };
                    if img_w_mm > 0 {
                        desc.image_width_mm = img_w_mm;
                    }
                    if img_h_mm > 0 {
                        desc.image_height_mm = img_h_mm;
                    }
                    desc
                })
                .collect()
        } else {
            parsed
                .modes
                .iter()
                .enumerate()
                .map(|(idx, m)| {
                    let mut desc = DisplayModeDesc::simple_32bpp(
                        (idx as i32) + 1,
                        m.width,
                        m.height,
                        m.refresh_hz.max(30),
                    );
                    desc.bits_per_pixel = VIRTIO_FB_DEFAULT_BPP;
                    desc.bytes_per_row = (m.width.saturating_mul(4) + 63) & !63u32;
                    desc.flags = K_IO_DISPLAY_MODE_VALID_FLAG
                        | K_IO_DISPLAY_MODE_SAFE_FLAG
                        | if m.preferred {
                            K_IO_DISPLAY_MODE_DEFAULT_FLAG
                        } else {
                            0
                        };
                    if img_w_mm > 0 {
                        desc.image_width_mm = img_w_mm;
                    }
                    if img_h_mm > 0 {
                        desc.image_height_mm = img_h_mm;
                    }
                    desc
                })
                .collect()
        };

        if modes.is_empty() {
            modes = vec![DisplayModeDesc::simple_32bpp(
                1,
                1280,
                800,
                VIRTIO_FB_DEFAULT_REFRESH_HZ,
            )];
        }

        let initial_mode = modes
            .iter()
            .find(|m| m.width == active_w && m.height == active_h)
            .or_else(|| {
                modes
                    .iter()
                    .find(|m| (m.flags & K_IO_DISPLAY_MODE_DEFAULT_FLAG) != 0)
            })
            .or_else(|| modes.first())
            .copied()
            .unwrap();

        let max_mode_bytes = modes
            .iter()
            .map(|m| (m.bytes_per_row as usize).saturating_mul(m.height as usize))
            .max()
            .unwrap_or(0);

        let scanout_surface_id = if software_compositor_only {
            iosurface_svc
                .create_reconfigurable_scanout_surface(
                    initial_mode.width,
                    initial_mode.height,
                    max_mode_bytes,
                )
                .map(|(id, _, _, _)| id)
                .unwrap_or(0)
        } else {
            iosurface_svc
                .create_surface(
                    initial_mode.width,
                    initial_mode.height,
                    4,
                    IOSURFACE_PIXEL_FORMAT_BGRA,
                )
                .map(|(id, _, _, _)| id)
                .unwrap_or(0)
        };

        if gpu.is_some() && scanout_surface_id != 0 {
            if software_compositor_only {
                let _ = iosurface_svc.render_boot_splash_on_surface(scanout_surface_id, 60, true);
            } else {
                let _ = iosurface_svc.present_surface_to_scanout(scanout_surface_id);
            }
        }

        Arc::new(Self {
            iosurface_svc,
            gpu,
            software_compositor_only,
            software_vram_mapped: AtomicBool::new(false),
            software_vram_flushes: AtomicU64::new(0),
            vbl_tick_seq: AtomicU64::new(0),
            consecutive_clean_ticks: AtomicU32::new(0),
            last_seen_activity_seq: AtomicU64::new(0),
            vbl_flush_busy: AtomicBool::new(false),
            scanout_sid_mirror: AtomicU32::new(scanout_surface_id),
            scanout_dims_mirror: AtomicU64::new(pack_dims(initial_mode.width, initial_mode.height)),
            current_mode_mirror: AtomicI32::new(initial_mode.mode_id),
            damage_presents_mirror: AtomicU64::new(0),
            inner: IrqRwLock::new(VirtioFbInner {
                scanout_surface_id,
                scanout_dims: (initial_mode.width, initial_mode.height),
                current_mode_id: initial_mode.mode_id,
                modes,
                cursor_x: 0,
                cursor_y: 0,
                cursor_visible: true,
                cursor_width: 0,
                cursor_height: 0,
                cursor_hot_x: 0,
                cursor_hot_y: 0,
                cursor_frame: 0,
                cursor_image: Vec::new(),
                cursor_image_updates: 0,
                cursor_state_updates: 0,
                shadow_vram: None,
                last_dirty_rect: None,
            }),
        })
    }

    pub fn scanout_surface_id(&self) -> u32 {
        self.scanout_sid_mirror.load(Ordering::Acquire)
    }

    pub fn cursor_snapshot(&self) -> VirtioCursorSnapshot {
        let g = self.inner.read();
        VirtioCursorSnapshot {
            x: g.cursor_x,
            y: g.cursor_y,
            visible: g.cursor_visible,
            hot_x: g.cursor_hot_x,
            hot_y: g.cursor_hot_y,
            frame: g.cursor_frame,
            image_len: g.cursor_image.len(),
            image_updates: g.cursor_image_updates,
            state_updates: g.cursor_state_updates,
        }
    }

    pub fn damage_present_count(&self) -> u64 {
        self.damage_presents_mirror.load(Ordering::Acquire)
    }

    pub fn is_software_vram_mapped(&self) -> bool {
        self.software_vram_mapped.load(Ordering::Acquire)
    }

    pub fn mark_software_vram_mapped(&self) {
        self.software_vram_mapped.store(true, Ordering::Release);
    }

    pub fn software_vram_flush_count(&self) -> u64 {
        self.software_vram_flushes.load(Ordering::Acquire)
    }

    pub fn last_dirty_rect(&self) -> Option<(u32, u32, u32, u32)> {
        if self.scanout_sid_mirror.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.inner.read().last_dirty_rect
    }

    pub fn iosurface_service(&self) -> &IoSurfaceRootService {
        &self.iosurface_svc
    }
}

/// Publishes a standalone primary `AppleVirtIOFramebuffer@<fb_index>` -> `display0` ->
/// `AppleDisplay` tree for VirtIO-GPU 2D primary display mode (omitting stub
/// `RXNUVirtIOAccelerator` / `IOAccelTypes` so `WindowServer` renders cleanly onto WB scanout
/// RAM with real VirtIO-GPU hardware cursor + dirty-rect VBL flush).
pub fn register_virtio_framebuffer_primary(
    registry: &Arc<IoRegistry>,
    parent: &Arc<RegistryEntry>,
    iosurface_svc: IoSurfaceRootService,
    gpu: Option<Arc<VirtioGpuController>>,
    fb_index: u32,
    wrangler: Option<&Arc<IoDisplayWranglerService>>,
) -> PublishedFramebufferTree {
    if let Some(ref ctrl) = gpu {
        iosurface_svc.bind_virtio_gpu(Arc::clone(ctrl));
    }
    let fb_backend = VirtioFramebufferBackend::new_primary_2d(iosurface_svc, gpu);
    publish_framebuffer_tree(registry, parent, fb_backend, fb_index, wrangler)
}
