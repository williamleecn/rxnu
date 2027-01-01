#![forbid(unsafe_code)]

//! `VirtioAcceleratorBackend` (`RXNUVirtIOAccelerator`), `PublishedVirtioGraphics`,
//! and `register_virtio_iographics_stack` for `drv-virtio-gpu`.

use alloc::collections::BTreeMap;
use alloc::string::ToString;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use drv_iographics::{
    global_shared_iosurface_registry, publish_framebuffer_tree, AccelCommandSubmission,
    AccelDeviceCaps, AccelDisplayPipeFlip, AccelResourceDesc, AccelResourceKind,
    AcceleratorBackend, IoAcceleratorService, IoDisplayWranglerService, PublishedFramebufferTree,
    SharedPageBuffer, K_IOACCEL_GPU_VA_BASE, K_IOACCEL_MAX_SHMEM_BYTES,
};
use rio_kit::{IoRegistry, RegistryEntry, ServiceInstance};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;

use super::VirtioFramebufferBackend;
use crate::{
    IoSurfaceRootService, VirtioGpuController, VIRTIO_ACCEL_DRIVER_CLASS_NAME,
    VIRTIO_ACCEL_GPU_VA_STRIDE, VIRTIO_ACCEL_IOGL_BUNDLE_NAME, VIRTIO_ACCEL_MAX_BUFFER_LENGTH,
    VIRTIO_ACCEL_METAL_PLUGIN_CLASS_NAME, VIRTIO_ACCEL_METAL_PLUGIN_NAME, VIRTIO_ACCEL_MODEL_NAME,
    VIRTIO_ACCEL_RENDERER_ID, VIRTIO_ACCEL_TYPES, VIRTIO_ACCEL_VRAM_TOTAL_MB,
    VIRTIO_GPU_DEVICE_ID, VIRTIO_GPU_VENDOR_ID,
};

#[derive(Default)]
struct VirtioAccelState {
    buffers: BTreeMap<u32, SharedPageBuffer>,
}

/// Concrete `drv_iographics::AcceleratorBackend` (`RXNUVirtIOAccelerator`) for VirtIO-GPU 2D.
pub struct VirtioAcceleratorBackend {
    iosurface_svc: IoSurfaceRootService,
    gpu: Option<Arc<VirtioGpuController>>,
    accel_index: u32,
    fence_seq: AtomicU64,
    software_flips: AtomicU64,
    /// Lock-free counter of submitted command buffers.
    submissions: AtomicU64,
    /// Lock-free mirror of the most recently flipped IOSurface ID (`0` if none).
    last_flipped_surface: AtomicU32,
    state: IrqRwLock<VirtioAccelState>,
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
            submissions: AtomicU64::new(0),
            last_flipped_surface: AtomicU32::new(0),
            state: IrqRwLock::new(VirtioAccelState::default()),
        })
    }

    pub fn submitted_command_count(&self) -> u64 {
        self.submissions.load(Ordering::Acquire)
    }

    pub fn last_flipped_surface(&self) -> u32 {
        self.last_flipped_surface.load(Ordering::Acquire)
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
                self.state.write().buffers.insert(resource_id, buf);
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
        self.state.write().buffers.remove(&resource_id);
        Ok(())
    }

    fn submit_command_buffer(&self, _sub: &AccelCommandSubmission) -> Result<u64, KernReturn> {
        let fence = self.fence_seq.fetch_add(1, Ordering::AcqRel);
        self.submissions.fetch_add(1, Ordering::AcqRel);
        Ok(fence)
    }

    fn display_pipe_flip(&self, flip: &AccelDisplayPipeFlip) -> Result<u64, KernReturn> {
        self.last_flipped_surface
            .store(flip.surface_id, Ordering::Release);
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
            self.iosurface_svc
                .present_surface_to_scanout(flip.surface_id)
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
