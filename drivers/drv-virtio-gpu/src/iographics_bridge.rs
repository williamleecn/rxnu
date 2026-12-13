//! macOS 15.2 `IOGraphicsFamily` (`AppleVirtIOFramebuffer` -> `display0` -> `AppleDisplay`)
//! and `IOAcceleratorFamily2` (`RXNUVirtIOAccelerator`) bridge for `drv-virtio-gpu`.

use alloc::collections::BTreeMap;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use drv_iographics::{
    global_shared_iosurface_registry, publish_framebuffer_tree, AccelCommandSubmission,
    AccelDeviceCaps, AccelDisplayPipeFlip, AccelResourceDesc, AccelResourceKind,
    AcceleratorBackend, DisplayModeDesc, FramebufferBackend, IoAcceleratorService,
    IoDisplayWranglerService, PublishedFramebufferTree, SharedPageBuffer, K_IOACCEL_GPU_VA_BASE,
    K_IOACCEL_MAX_SHMEM_BYTES, K_IO_DISPLAY_MODE_DEFAULT_FLAG, K_IO_DISPLAY_MODE_SAFE_FLAG,
    K_IO_DISPLAY_MODE_VALID_FLAG,
};
use rio_kit::{IoRegistry, RegistryEntry, ServiceInstance};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

use crate::{
    IoSurfaceRootService, VirtioGpuController, IOSURFACE_PIXEL_FORMAT_BGRA,
    VIRTIO_ACCEL_DRIVER_CLASS_NAME, VIRTIO_ACCEL_GPU_VA_STRIDE, VIRTIO_ACCEL_IOGL_BUNDLE_NAME,
    VIRTIO_ACCEL_MAX_BUFFER_LENGTH, VIRTIO_ACCEL_METAL_PLUGIN_CLASS_NAME,
    VIRTIO_ACCEL_METAL_PLUGIN_NAME, VIRTIO_ACCEL_MODEL_NAME, VIRTIO_ACCEL_RENDERER_ID,
    VIRTIO_ACCEL_TYPES, VIRTIO_ACCEL_VRAM_TOTAL_MB, VIRTIO_FB_DEFAULT_BPP,
    VIRTIO_FB_DEFAULT_REFRESH_HZ, VIRTIO_FB_DRIVER_CLASS_NAME, VIRTIO_GPU_CURSOR_HEIGHT,
    VIRTIO_GPU_CURSOR_WIDTH, VIRTIO_GPU_DEVICE_ID, VIRTIO_GPU_VENDOR_ID,
};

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

struct VirtioFbInner {
    scanout_surface_id: u32,
    scanout_dims: (u32, u32),
    current_mode_id: i32,
    modes: Vec<DisplayModeDesc>,
    cursor_x: i32,
    cursor_y: i32,
    cursor_visible: bool,
    cursor_hot_x: i16,
    cursor_hot_y: i16,
    cursor_frame: u32,
    cursor_image: Vec<u8>,
    cursor_image_updates: u64,
    cursor_state_updates: u64,
    damage_presents: u64,
}

/// Concrete `drv_iographics::FramebufferBackend` for VirtIO-GPU 2D (`1af4:1050`).
pub struct VirtioFramebufferBackend {
    iosurface_svc: IoSurfaceRootService,
    gpu: Option<Arc<VirtioGpuController>>,
    software_vram_mapped: AtomicBool,
    software_vram_flushes: AtomicU64,
    inner: IrqSpinLock<VirtioFbInner>,
}

impl VirtioFramebufferBackend {
    /// Builds a `VirtioFramebufferBackend` backed by `iosurface_svc` and an optional live GPU,
    /// immediately binding the full-resolution `scanout_surface_id` (`1280x800`) to scanout `0`.
    pub fn new(
        iosurface_svc: IoSurfaceRootService,
        gpu: Option<Arc<VirtioGpuController>>,
    ) -> Arc<Self> {
        if let Some(ref ctrl) = gpu {
            iosurface_svc.bind_virtio_gpu(Arc::clone(ctrl));
        }

        let (_, parsed) = iosurface_svc.edid_info();
        let img_w_mm = (parsed.width_cm as u16).saturating_mul(10);
        let img_h_mm = (parsed.height_cm as u16).saturating_mul(10);

        let mut modes: Vec<DisplayModeDesc> = parsed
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
            .collect();

        if modes.is_empty() {
            modes = vec![DisplayModeDesc::simple_32bpp(
                1,
                1280,
                800,
                VIRTIO_FB_DEFAULT_REFRESH_HZ,
            )];
        }

        let (active_w, active_h) = iosurface_svc.active_display_mode();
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

        let scanout_surface_id = iosurface_svc
            .create_surface(
                initial_mode.width,
                initial_mode.height,
                4,
                IOSURFACE_PIXEL_FORMAT_BGRA,
            )
            .map(|(id, _, _, _)| id)
            .unwrap_or(0);

        if gpu.is_some() && scanout_surface_id != 0 {
            let _ = iosurface_svc.present_surface_to_scanout(scanout_surface_id);
        }

        Arc::new(Self {
            iosurface_svc,
            gpu,
            software_vram_mapped: AtomicBool::new(false),
            software_vram_flushes: AtomicU64::new(0),
            inner: IrqSpinLock::new(VirtioFbInner {
                scanout_surface_id,
                scanout_dims: (initial_mode.width, initial_mode.height),
                current_mode_id: initial_mode.mode_id,
                modes,
                cursor_x: 0,
                cursor_y: 0,
                cursor_visible: true,
                cursor_hot_x: 0,
                cursor_hot_y: 0,
                cursor_frame: 0,
                cursor_image: Vec::new(),
                cursor_image_updates: 0,
                cursor_state_updates: 0,
                damage_presents: 0,
            }),
        })
    }

    pub fn scanout_surface_id(&self) -> u32 {
        self.inner.lock().scanout_surface_id
    }

    pub fn cursor_snapshot(&self) -> VirtioCursorSnapshot {
        let g = self.inner.lock();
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
        self.inner.lock().damage_presents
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

    /// Flushes the mapped software VRAM surface (`kIOFBVRAMMemory` / `kIOFBSystemAperture`)
    /// to VirtIO-GPU scanout `0` via `TRANSFER_TO_HOST_2D` + `RESOURCE_FLUSH` whenever software
    /// VRAM has been mapped into Ring 3 (`WindowServer`).
    pub fn flush_software_vram_to_scanout(&self) -> Result<bool, KernReturn> {
        if !self.software_vram_mapped.load(Ordering::Acquire) {
            return Ok(false);
        }
        let (scanout_sid, (w, h)) = {
            let mut g = self.inner.lock();
            if g.scanout_surface_id == 0 || g.scanout_dims.0 == 0 || g.scanout_dims.1 == 0 {
                return Ok(false);
            }
            g.damage_presents = g.damage_presents.saturating_add(1);
            (g.scanout_surface_id, g.scanout_dims)
        };
        self.software_vram_flushes.fetch_add(1, Ordering::AcqRel);
        if self.gpu.is_some() {
            let _ = self
                .iosurface_svc
                .present_surface_damage_rect(scanout_sid, 0, 0, w, h)?;
        }
        Ok(true)
    }

    pub fn iosurface_service(&self) -> &IoSurfaceRootService {
        &self.iosurface_svc
    }
}

impl FramebufferBackend for VirtioFramebufferBackend {
    fn driver_class_name(&self) -> &'static str {
        VIRTIO_FB_DRIVER_CLASS_NAME
    }

    fn display_modes(&self) -> Vec<DisplayModeDesc> {
        self.inner.lock().modes.clone()
    }

    fn current_mode(&self) -> (i32, i32) {
        (self.inner.lock().current_mode_id, 0)
    }

    fn set_display_mode(&self, mode_id: i32, depth: i32) -> Result<DisplayModeDesc, KernReturn> {
        if depth != 0 {
            return Err(KernReturn::IoBadArgument);
        }
        let target = {
            let g = self.inner.lock();
            let resolved_id = if mode_id == 0 {
                g.current_mode_id
            } else {
                mode_id
            };
            g.modes
                .iter()
                .find(|m| m.mode_id == resolved_id)
                .copied()
                .ok_or(KernReturn::IoBadArgument)?
        };

        let _ = self
            .iosurface_svc
            .switch_display_mode(target.width, target.height)?;

        let need_new_surface = {
            let g = self.inner.lock();
            g.scanout_surface_id == 0 || g.scanout_dims != (target.width, target.height)
        };
        let next_sid = if need_new_surface {
            let (id, _, _, _) = self.iosurface_svc.create_surface(
                target.width,
                target.height,
                4,
                IOSURFACE_PIXEL_FORMAT_BGRA,
            )?;
            if self.gpu.is_some() && id != 0 {
                let _ = self.iosurface_svc.present_surface_to_scanout(id);
            }
            Some(id)
        } else {
            None
        };

        let mut g = self.inner.lock();
        g.current_mode_id = target.mode_id;
        if let Some(sid) = next_sid {
            g.scanout_surface_id = sid;
            g.scanout_dims = (target.width, target.height);
        }
        let max_x = target.width.saturating_sub(1) as i32;
        let max_y = target.height.saturating_sub(1) as i32;
        g.cursor_x = g.cursor_x.clamp(0, max_x);
        g.cursor_y = g.cursor_y.clamp(0, max_y);
        Ok(target)
    }

    fn vram_phys_frames(&self) -> Vec<u64> {
        self.software_vram_mapped.store(true, Ordering::Release);
        let sid = self.inner.lock().scanout_surface_id;
        self.iosurface_svc
            .surface_phys_frames(sid)
            .map(|(frames, _)| frames)
            .unwrap_or_default()
    }

    fn vram_size_bytes(&self) -> u64 {
        let sid = self.inner.lock().scanout_surface_id;
        self.iosurface_svc
            .surface_phys_frames(sid)
            .map(|(_, bytes)| bytes as u64)
            .unwrap_or(0)
    }

    fn edid_bytes(&self) -> Option<Vec<u8>> {
        Some(self.iosurface_svc.edid_info().0)
    }

    fn supports_hw_cursor(&self) -> bool {
        true
    }

    fn max_cursor_size(&self) -> (u32, u32) {
        (VIRTIO_GPU_CURSOR_WIDTH, VIRTIO_GPU_CURSOR_HEIGHT)
    }

    fn set_cursor_image(
        &self,
        frame: u32,
        _width: u32,
        _height: u32,
        hot_x: i16,
        hot_y: i16,
        rgba_pixels: &[u8],
    ) -> Result<(), KernReturn> {
        let (cx, cy) = {
            let mut g = self.inner.lock();
            g.cursor_frame = frame;
            g.cursor_hot_x = hot_x;
            g.cursor_hot_y = hot_y;
            g.cursor_image = rgba_pixels.to_vec();
            g.cursor_image_updates = g.cursor_image_updates.saturating_add(1);
            let max_x = g.scanout_dims.0.saturating_sub(1) as i32;
            let max_y = g.scanout_dims.1.saturating_sub(1) as i32;
            (
                g.cursor_x.clamp(0, max_x) as u32,
                g.cursor_y.clamp(0, max_y) as u32,
            )
        };
        if self.gpu.is_some() {
            let hx = hot_x.max(0) as u32;
            let hy = hot_y.max(0) as u32;
            let _ = self.iosurface_svc.install_hardware_cursor(cx, cy, hx, hy)?;
        }
        Ok(())
    }

    fn set_cursor_state(
        &self,
        x: i32,
        y: i32,
        visible: bool,
        frame: u32,
    ) -> Result<(), KernReturn> {
        let (cx, cy, hx, hy) = {
            let mut g = self.inner.lock();
            let max_x = g.scanout_dims.0.saturating_sub(1) as i32;
            let max_y = g.scanout_dims.1.saturating_sub(1) as i32;
            let clamped_x = x.clamp(0, max_x);
            let clamped_y = y.clamp(0, max_y);
            g.cursor_x = clamped_x;
            g.cursor_y = clamped_y;
            g.cursor_visible = visible;
            g.cursor_frame = frame;
            g.cursor_state_updates = g.cursor_state_updates.saturating_add(1);
            (
                clamped_x as u32,
                clamped_y as u32,
                g.cursor_hot_x.max(0) as u32,
                g.cursor_hot_y.max(0) as u32,
            )
        };
        if self.gpu.is_some() {
            match self.iosurface_svc.move_hardware_cursor(cx, cy) {
                Ok(_) => {}
                Err(KernReturn::InvalidArgument) => {
                    let _ = self.iosurface_svc.install_hardware_cursor(cx, cy, hx, hy)?;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    fn present_damage(&self, x: u32, y: u32, w: u32, h: u32) -> Result<(), KernReturn> {
        let scanout_sid = {
            let mut g = self.inner.lock();
            g.damage_presents = g.damage_presents.saturating_add(1);
            g.scanout_surface_id
        };
        if self.gpu.is_some() && scanout_sid != 0 && w > 0 && h > 0 {
            let _ = self
                .iosurface_svc
                .present_surface_damage_rect(scanout_sid, x, y, w, h)?;
        }
        Ok(())
    }

    fn on_vblank_tick(&self) {
        let _ = self.flush_software_vram_to_scanout();
    }

    fn extra_properties(&self, out: &mut PropMap) {
        let g = self.inner.lock();
        out.insert("RXNU_VirtIO_GPU_Bound", OsValue::Bool(self.gpu.is_some()));
        out.insert("ScanoutSurfaceID", OsValue::u32(g.scanout_surface_id));
        out.insert("ActiveDisplayWidth", OsValue::u32(g.scanout_dims.0));
        out.insert("ActiveDisplayHeight", OsValue::u32(g.scanout_dims.1));
    }
}

#[derive(Default)]
struct VirtioAccelState {
    buffers: BTreeMap<u32, SharedPageBuffer>,
    submissions: u64,
    last_flipped_surface: u32,
}

/// Concrete `drv_iographics::AcceleratorBackend` (`RXNUVirtIOAccelerator`) for VirtIO-GPU 2D.
pub struct VirtioAcceleratorBackend {
    iosurface_svc: IoSurfaceRootService,
    gpu: Option<Arc<VirtioGpuController>>,
    accel_index: u32,
    fence_seq: AtomicU64,
    software_flips: AtomicU64,
    state: IrqSpinLock<VirtioAccelState>,
}

impl VirtioAcceleratorBackend {
    pub fn new(
        iosurface_svc: IoSurfaceRootService,
        gpu: Option<Arc<VirtioGpuController>>,
        accel_index: u32,
    ) -> Arc<Self> {
        Arc::new(Self {
            iosurface_svc,
            gpu,
            accel_index,
            fence_seq: AtomicU64::new(1),
            software_flips: AtomicU64::new(0),
            state: IrqSpinLock::new(VirtioAccelState::default()),
        })
    }

    pub fn submitted_command_count(&self) -> u64 {
        self.state.lock().submissions
    }

    pub fn last_flipped_surface(&self) -> u32 {
        self.state.lock().last_flipped_surface
    }

    pub fn software_flip_count(&self) -> u64 {
        self.software_flips.load(Ordering::Acquire)
    }
}

impl AcceleratorBackend for VirtioAcceleratorBackend {
    fn caps(&self) -> AccelDeviceCaps {
        AccelDeviceCaps {
            driver_class_name: VIRTIO_ACCEL_DRIVER_CLASS_NAME,
            model_name: VIRTIO_ACCEL_MODEL_NAME.to_string(),
            metal_plugin_name: VIRTIO_ACCEL_METAL_PLUGIN_NAME.to_string(),
            metal_plugin_class_name: VIRTIO_ACCEL_METAL_PLUGIN_CLASS_NAME.to_string(),
            iogl_bundle_name: VIRTIO_ACCEL_IOGL_BUNDLE_NAME.to_string(),
            accel_types: VIRTIO_ACCEL_TYPES.to_string(),
            accel_index: self.accel_index,
            renderer_id: VIRTIO_ACCEL_RENDERER_ID,
            vram_total_mb: VIRTIO_ACCEL_VRAM_TOTAL_MB,
            vendor_id: VIRTIO_GPU_VENDOR_ID,
            device_id: VIRTIO_GPU_DEVICE_ID,
            max_buffer_length: VIRTIO_ACCEL_MAX_BUFFER_LENGTH,
            supports_metal: false,
        }
    }

    fn alloc_resource(
        &self,
        resource_id: u32,
        kind: AccelResourceKind,
        size_bytes: u64,
        width: u32,
        height: u32,
        bytes_per_row: u32,
        pixel_format: u32,
    ) -> Result<AccelResourceDesc, KernReturn> {
        let gpu_va =
            K_IOACCEL_GPU_VA_BASE.saturating_add((resource_id as u64) * VIRTIO_ACCEL_GPU_VA_STRIDE);

        match kind {
            AccelResourceKind::IoSurface(sid) => {
                let (phys_frames, alloc_bytes) = global_shared_iosurface_registry()
                    .and_then(|reg| reg.get_surface(sid))
                    .map(|surf| (surf.phys_frames(), surf.spec.alloc_size))
                    .or_else(|| self.iosurface_svc.surface_phys_frames(sid))
                    .ok_or(KernReturn::IoNotFound)?;
                Ok(AccelResourceDesc {
                    resource_id,
                    kind,
                    size_bytes: alloc_bytes as u64,
                    width,
                    height,
                    bytes_per_row,
                    pixel_format,
                    iosurface_id: Some(sid),
                    gpu_va,
                    phys_frames,
                })
            }
            AccelResourceKind::Buffer
            | AccelResourceKind::Texture
            | AccelResourceKind::Other(_) => {
                let clamped = size_bytes.clamp(PAGE_SIZE as u64, K_IOACCEL_MAX_SHMEM_BYTES as u64);
                let pages = (clamped as usize).div_ceil(PAGE_SIZE).max(1);
                let buf = SharedPageBuffer::new(pages);
                let phys_frames = buf.phys_frames();
                let actual_size = buf.len() as u64;
                self.state.lock().buffers.insert(resource_id, buf);
                Ok(AccelResourceDesc {
                    resource_id,
                    kind,
                    size_bytes: actual_size,
                    width,
                    height,
                    bytes_per_row,
                    pixel_format,
                    iosurface_id: None,
                    gpu_va,
                    phys_frames,
                })
            }
        }
    }

    fn free_resource(&self, resource_id: u32) -> Result<(), KernReturn> {
        self.state.lock().buffers.remove(&resource_id);
        Ok(())
    }

    fn submit_command_buffer(&self, _sub: &AccelCommandSubmission) -> Result<u64, KernReturn> {
        let fence = self.fence_seq.fetch_add(1, Ordering::AcqRel);
        let mut st = self.state.lock();
        st.submissions = st.submissions.saturating_add(1);
        Ok(fence)
    }

    fn display_pipe_flip(&self, flip: &AccelDisplayPipeFlip) -> Result<u64, KernReturn> {
        self.state.lock().last_flipped_surface = flip.surface_id;
        if let Some(ref gpu) = self.gpu {
            if let Some(surf) = global_shared_iosurface_registry()
                .and_then(|reg| reg.get_surface(flip.surface_id))
            {
                return gpu.present_iosurface_zero_copy(
                    flip.surface_id,
                    surf.spec.width,
                    surf.spec.height,
                    surf.spec.bytes_per_row,
                    &surf.phys_frames(),
                );
            }
            self.iosurface_svc.present_surface_to_scanout(flip.surface_id)
        } else {
            Ok(self.software_flips.fetch_add(1, Ordering::AcqRel) + 1)
        }
    }
}

/// Published `IORegistry` handles for the complete VirtIO-GPU `IOGraphicsFamily` +
/// `IOAcceleratorFamily2` stack.
pub struct PublishedVirtioGraphics {
    pub fb_tree: PublishedFramebufferTree,
    pub accel_service: Arc<IoAcceleratorService>,
    pub accel_entry: Arc<RegistryEntry>,
}

/// Publishes `AppleVirtIOFramebuffer@<fb_index>` -> `display0` -> `AppleDisplay` AND
/// `RXNUVirtIOAccelerator` (`IOGraphicsAccelerator2`) under `parent`.
pub fn register_virtio_iographics_stack(
    registry: &Arc<IoRegistry>,
    parent: &Arc<RegistryEntry>,
    iosurface_svc: IoSurfaceRootService,
    gpu: Option<Arc<VirtioGpuController>>,
    fb_index: u32,
    wrangler: Option<&Arc<IoDisplayWranglerService>>,
) -> PublishedVirtioGraphics {
    if let Some(ref ctrl) = gpu {
        iosurface_svc.bind_virtio_gpu(Arc::clone(ctrl));
    }
    let fb_backend = VirtioFramebufferBackend::new(iosurface_svc.clone(), gpu.clone());
    let fb_tree = publish_framebuffer_tree(registry, parent, fb_backend, fb_index, wrangler);

    let accel_backend = VirtioAcceleratorBackend::new(iosurface_svc, gpu, fb_index);
    let accel_service = IoAcceleratorService::new(accel_backend);
    let accel_entry = parent.publish_named_child(
        VIRTIO_ACCEL_DRIVER_CLASS_NAME,
        "com.apple.iokit.IOAcceleratorFamily2",
        Arc::clone(&accel_service) as Arc<dyn ServiceInstance>,
    );
    accel_service.bind_entry(&accel_entry);

    PublishedVirtioGraphics {
        fb_tree,
        accel_service,
        accel_entry,
    }
}
