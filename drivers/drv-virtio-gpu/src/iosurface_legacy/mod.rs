#![forbid(unsafe_code)]

//! VirtIO-GPU `IoSurfaceRootService` & `IoSurfaceRootUserClient` scanout surface manager.

#[path = "surface_mode_p64.rs"]
mod surface_mode_p64;
mod user_client;
pub use user_client::{
    register_iosurface_root, register_iosurface_root_with_service, IoSurfaceRootUserClient,
};

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::io::IoMem;
use rxnu_hal::mm::{PhysFrame, PAGE_SIZE};
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;

use crate::hw::VirtioGpuController;

/// Number of cache-line-aligned shards backing the `IOSurface` registry.
pub const IOSURFACE_SHARDS: usize = 16;

/// SplitMix64 hash mapping `surface_id` to one of [`IOSURFACE_SHARDS`].
#[inline]
pub const fn iosurface_shard_index(surface_id: u32) -> usize {
    let mut z = (surface_id as u64).wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    (z as usize) & (IOSURFACE_SHARDS - 1)
}

#[inline]
pub(super) const fn pack_display_mode(width: u32, height: u32) -> u64 {
    ((width as u64) << 32) | (height as u64)
}

#[inline]
pub(super) const fn unpack_display_mode(packed: u64) -> (u32, u32) {
    ((packed >> 32) as u32, packed as u32)
}

#[repr(align(64))]
pub(super) struct IoSurfaceShard {
    pub(super) map: IrqRwLock<BTreeMap<u32, Arc<IoSurfaceEntry>>>,
}

impl IoSurfaceShard {
    const fn new() -> Self {
        Self {
            map: IrqRwLock::new(BTreeMap::new()),
        }
    }
}

pub(super) struct IoSurfaceEntry {
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) stride: u32,
    pub(super) pixel_format: u32,
    pub(super) alloc_bytes: usize,
    pub(super) seed: AtomicU32,
    pub(super) phys_addrs: Vec<u64>,
    pub(super) has_live_frames: bool,
    pub(super) _owned_frames: Arc<Vec<PhysFrame>>,
}

pub(super) struct IoSurfaceRootInner {
    next_id: AtomicU32,
    pub(super) primary_scanout_id: AtomicU32,
    pub(super) shards: [IoSurfaceShard; IOSURFACE_SHARDS],
    pub(super) surface_count: AtomicUsize,
    pub(super) has_bound_gpu: AtomicBool,
    pub(super) bound_gpu: IrqRwLock<Option<Arc<VirtioGpuController>>>,
    pub(super) active_mode: AtomicU64,
    mode_switches: AtomicU64,
    pub(super) mode_surface_pair: IrqRwLock<Option<(u32, u32)>>,
}

impl IoSurfaceRootInner {
    #[inline]
    pub(super) fn shard(&self, surface_id: u32) -> &IoSurfaceShard {
        &self.shards[iosurface_shard_index(surface_id)]
    }

    #[inline]
    pub(super) fn get_surface(&self, surface_id: u32) -> Option<Arc<IoSurfaceEntry>> {
        self.shard(surface_id).map.read().get(&surface_id).cloned()
    }

    #[inline]
    pub(super) fn insert_surface(&self, surface_id: u32, entry: Arc<IoSurfaceEntry>) {
        if self
            .shard(surface_id)
            .map
            .write()
            .insert(surface_id, entry)
            .is_none()
        {
            self.surface_count.fetch_add(1, Ordering::AcqRel);
        }
    }

    #[inline]
    pub(super) fn remove_surface(&self, surface_id: u32) -> Option<Arc<IoSurfaceEntry>> {
        let removed = self.shard(surface_id).map.write().remove(&surface_id);
        if removed.is_some() {
            self.surface_count.fetch_sub(1, Ordering::AcqRel);
        }
        removed
    }

    #[inline]
    pub(super) fn bound_gpu_clone(&self) -> Option<Arc<VirtioGpuController>> {
        if !self.has_bound_gpu.load(Ordering::Acquire) {
            return None;
        }
        self.bound_gpu.read().clone()
    }
}

/// VirtIO-GPU scanout & zero-copy `IOSurface` buffer manager.
#[derive(Clone)]
pub struct IoSurfaceRootService {
    pub(super) inner: Arc<IoSurfaceRootInner>,
}

impl Default for IoSurfaceRootService {
    fn default() -> Self {
        Self::new()
    }
}

impl IoSurfaceRootService {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(IoSurfaceRootInner {
                next_id: AtomicU32::new(1),
                primary_scanout_id: AtomicU32::new(0),
                shards: [const { IoSurfaceShard::new() }; IOSURFACE_SHARDS],
                surface_count: AtomicUsize::new(0),
                has_bound_gpu: AtomicBool::new(false),
                bound_gpu: IrqRwLock::new(None),
                active_mode: AtomicU64::new(pack_display_mode(1280, 800)),
                mode_switches: AtomicU64::new(0),
                mode_surface_pair: IrqRwLock::new(None),
            }),
        }
    }

    /// Returns the alignment (in bytes) of each `IOSurface` registry shard.
    pub const fn shard_alignment() -> usize {
        core::mem::align_of::<IoSurfaceShard>()
    }

    /// Returns the lock-free count of currently live `IOSurface` entries across all shards.
    pub fn active_surface_count(&self) -> usize {
        self.inner.surface_count.load(Ordering::Acquire)
    }

    /// Returns the per-shard entry counts by taking shared read locks across each shard.
    pub fn shard_counts(&self) -> [usize; IOSURFACE_SHARDS] {
        let mut counts = [0usize; IOSURFACE_SHARDS];
        for (idx, shard) in self.inner.shards.iter().enumerate() {
            counts[idx] = shard.map.read().len();
        }
        counts
    }

    /// Releases a surface by ID if present, updating the atomic surface counter.
    pub fn release_surface(&self, surface_id: u32) -> bool {
        self.inner.remove_surface(surface_id).is_some()
    }

    pub fn primary_scanout_surface_id(&self) -> u32 {
        self.inner.primary_scanout_id.load(Ordering::Acquire)
    }

    pub fn bind_virtio_gpu(&self, gpu: Arc<VirtioGpuController>) {
        *self.inner.bound_gpu.write() = Some(gpu);
        self.inner.has_bound_gpu.store(true, Ordering::Release);
    }

    pub fn surface_phys_frames(&self, surface_id: u32) -> Option<(Vec<u64>, usize)> {
        self.inner
            .shard(surface_id)
            .map
            .read()
            .get(&surface_id)
            .map(|ent| (ent.phys_addrs.clone(), ent.alloc_bytes))
    }

    /// Returns `(phys_addrs, width, height, stride_bytes, has_live_frames)` for `surface_id`.
    pub fn surface_backing_info(
        &self,
        surface_id: u32,
    ) -> Option<(Vec<u64>, u32, u32, u32, bool)> {
        self.inner
            .shard(surface_id)
            .map
            .read()
            .get(&surface_id)
            .map(|ent| {
                (
                    ent.phys_addrs.clone(),
                    ent.width,
                    ent.height,
                    ent.stride,
                    ent.has_live_frames,
                )
            })
    }

    pub fn fill_surface_solid_bgra(&self, surface_id: u32, bgra_pixel: u32) -> Result<(), KernReturn> {
        let ent = self
            .inner
            .get_surface(surface_id)
            .ok_or(KernReturn::IoNotFound)?;
        if !ent.has_live_frames {
            return Ok(());
        }
        let px64 = ((bgra_pixel as u64) << 32) | (bgra_pixel as u64);
        for &pa in &ent.phys_addrs {
            let io = IoMem::from_phys_range(pa, PAGE_SIZE).map_err(|_| KernReturn::Failure)?;
            for off in (0..PAGE_SIZE).step_by(8) {
                io.write_u64(off, px64).map_err(|_| KernReturn::Failure)?;
            }
        }
        Ok(())
    }

    /// Paints a clipped BGRA damage rectangle `(rx, ry, rw, rh)` into `surface_id`.
    pub fn fill_surface_rect_bgra(
        &self,
        surface_id: u32,
        rx: u32,
        ry: u32,
        rw: u32,
        rh: u32,
        bgra_pixel: u32,
    ) -> Result<(), KernReturn> {
        let ent = self
            .inner
            .get_surface(surface_id)
            .ok_or(KernReturn::IoNotFound)?;
        if rx >= ent.width || ry >= ent.height || rw == 0 || rh == 0 {
            return Err(KernReturn::IoBadArgument);
        }
        if !ent.has_live_frames {
            return Ok(());
        }
        let x_end = rx.saturating_add(rw).min(ent.width);
        let y_end = ry.saturating_add(rh).min(ent.height);
        let mut cached_page: Option<(usize, IoMem)> = None;
        for y in ry..y_end {
            for x in rx..x_end {
                let byte_off = (y as usize) * (ent.stride as usize) + (x as usize) * 4;
                let page_idx = byte_off / PAGE_SIZE;
                let in_page = byte_off % PAGE_SIZE;
                if cached_page.as_ref().map(|(idx, _)| *idx) != Some(page_idx) {
                    if let Some(&pa) = ent.phys_addrs.get(page_idx) {
                        let io = IoMem::from_phys_range(pa, PAGE_SIZE)
                            .map_err(|_| KernReturn::Failure)?;
                        cached_page = Some((page_idx, io));
                    } else {
                        cached_page = None;
                    }
                }
                if let Some((_, ref io)) = cached_page {
                    io.write_u32(in_page, bgra_pixel)
                        .map_err(|_| KernReturn::Failure)?;
                }
            }
        }
        Ok(())
    }

    /// Renders the centered anti-aliased Apple boot logo and rounded progress bar directly
    /// onto `surface_id`'s Write-Back RAM pages and flushes it to VirtIO-GPU scanout `0`.
    pub fn render_boot_splash_on_surface(
        &self,
        surface_id: u32,
        progress_pct: u8,
        clear_screen: bool,
    ) -> Result<(), KernReturn> {
        let ent = self
            .inner
            .get_surface(surface_id)
            .ok_or(KernReturn::IoNotFound)?;
        if !ent.has_live_frames || ent.width == 0 || ent.height == 0 {
            return Ok(());
        }
        let active_bytes = (ent.stride as usize).saturating_mul(ent.height as usize);
        let active_pages = active_bytes
            .div_ceil(PAGE_SIZE)
            .min(ent.phys_addrs.len());
        if clear_screen {
            for &pa in &ent.phys_addrs[..active_pages] {
                let io = IoMem::from_phys_range(pa, PAGE_SIZE).map_err(|_| KernReturn::Failure)?;
                for off in (0..PAGE_SIZE).step_by(8) {
                    io.write_u64(off, 0).map_err(|_| KernReturn::Failure)?;
                }
            }
        }
        let fb_info = rxnu_hal::boot_proto::FramebufferInfo {
            phys_addr: ent.phys_addrs.first().copied().unwrap_or(0),
            size_bytes: active_bytes as u64,
            width: ent.width,
            height: ent.height,
            pixels_per_scanline: ent.stride / 4,
            format: rxnu_hal::boot_proto::PixelFormat::Bgrx8888,
        };
        let stride_bytes = ent.stride as usize;
        let mut cached_page: Option<(usize, IoMem)> = None;
        let mut put = |x: usize, y: usize, px: u32| {
            let byte_off = y * stride_bytes + x * 4;
            let page_idx = byte_off / PAGE_SIZE;
            let in_page = byte_off % PAGE_SIZE;
            if cached_page.as_ref().map(|(idx, _)| *idx) != Some(page_idx) {
                if let Some(&pa) = ent.phys_addrs.get(page_idx) {
                    if let Ok(io) = IoMem::from_phys_range(pa, PAGE_SIZE) {
                        cached_page = Some((page_idx, io));
                    } else {
                        cached_page = None;
                    }
                } else {
                    cached_page = None;
                }
            }
            if let Some((_, ref io)) = cached_page {
                let _ = io.write_u32(in_page, px);
            }
        };
        rxnu_hal::boot_proto::draw_boot_logo(&fb_info, &mut put);
        rxnu_hal::boot_proto::draw_boot_progress_bar(&fb_info, progress_pct, &mut put);
        if self.inner.has_bound_gpu.load(Ordering::Acquire) {
            let _ = self.present_surface_to_scanout(surface_id)?;
        }
        Ok(())
    }

    pub fn present_surface_to_scanout(&self, surface_id: u32) -> Result<u64, KernReturn> {
        let ent = self
            .inner
            .get_surface(surface_id)
            .ok_or(KernReturn::IoNotFound)?;
        let gpu = self
            .inner
            .bound_gpu_clone()
            .ok_or(KernReturn::NotSupported)?;
        gpu.present_iosurface_zero_copy(
            surface_id,
            ent.width,
            ent.height,
            ent.stride,
            &ent.phys_addrs,
        )
    }

    /// Double-buffered damage-rect present: transfers only `(rx, ry, rw, rh)` to the host 2D resource.
    pub fn present_surface_damage_rect(
        &self,
        surface_id: u32,
        rx: u32,
        ry: u32,
        rw: u32,
        rh: u32,
    ) -> Result<(u64, u64), KernReturn> {
        let ent = self
            .inner
            .get_surface(surface_id)
            .ok_or(KernReturn::IoNotFound)?;
        let gpu = self
            .inner
            .bound_gpu_clone()
            .ok_or(KernReturn::NotSupported)?;
        gpu.present_iosurface_damage_rect(
            surface_id,
            ent.width,
            ent.height,
            ent.stride,
            &ent.phys_addrs,
            rx,
            ry,
            rw,
            rh,
        )
    }

    /// Presents one or more disjoint damage rectangles for `surface_id` under a single GPU lock.
    pub fn present_surface_damage_rects(
        &self,
        surface_id: u32,
        rects: &[(u32, u32, u32, u32)],
    ) -> Result<(u64, u64), KernReturn> {
        let ent = self
            .inner
            .get_surface(surface_id)
            .ok_or(KernReturn::IoNotFound)?;
        let gpu = self
            .inner
            .bound_gpu_clone()
            .ok_or(KernReturn::NotSupported)?;
        gpu.present_iosurface_damage_rects(
            surface_id,
            ent.width,
            ent.height,
            ent.stride,
            &ent.phys_addrs,
            rects,
        )
    }

    /// Uploads the 64x64 BGRA hardware arrow cursor resource and activates it on `cursorq` (`queue #1`).
    pub fn install_hardware_cursor(
        &self,
        x: u32,
        y: u32,
        hot_x: u32,
        hot_y: u32,
    ) -> Result<u64, KernReturn> {
        let gpu = self
            .inner
            .bound_gpu_clone()
            .ok_or(KernReturn::NotSupported)?;
        gpu.install_default_cursor(x, y, hot_x, hot_y)
    }

    /// Uploads a real `width x height` `B8G8R8A8` cursor bitmap to the VirtIO-GPU `64x64` hardware
    /// cursor resource and activates it on `cursorq` (`queue #1`).
    #[allow(clippy::too_many_arguments)]
    pub fn install_hardware_cursor_bgra(
        &self,
        width: u32,
        height: u32,
        bgra_pixels: &[u8],
        x: u32,
        y: u32,
        hot_x: u32,
        hot_y: u32,
    ) -> Result<u64, KernReturn> {
        let gpu = self
            .inner
            .bound_gpu_clone()
            .ok_or(KernReturn::NotSupported)?;
        gpu.install_cursor_bgra(width, height, bgra_pixels, x, y, hot_x, hot_y)
    }

    /// Hides the active VirtIO-GPU hardware cursor on `cursorq` (`resource_id = 0`).
    pub fn hide_hardware_cursor(&self) -> Result<u64, KernReturn> {
        let gpu = self
            .inner
            .bound_gpu_clone()
            .ok_or(KernReturn::NotSupported)?;
        gpu.hide_cursor()
    }

    /// Moves the active 64x64 hardware cursor via `VIRTIO_GPU_CMD_MOVE_CURSOR` on `cursorq` (`queue #1`).
    pub fn move_hardware_cursor(&self, x: u32, y: u32) -> Result<u64, KernReturn> {
        let gpu = self
            .inner
            .bound_gpu_clone()
            .ok_or(KernReturn::NotSupported)?;
        gpu.move_cursor(x, y)
    }
}
