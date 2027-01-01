//! macOS 15.2 `IOAcceleratorFamily2` (`IOGraphicsAccelerator2`) service and `AcceleratorBackend` trait.

use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use rio_kit::{RegistryEntry, ServiceInstance, TaskCredentials, UserClient};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

pub use crate::accel_clients::{
    IoAccelCommandQueueClient, IoAccelContextClient, IoAccelDeviceClient, IoAccelDisplayPipeClient,
    IoAccelSharedUserClient, IoAccelSurfaceClient,
};
use crate::accel_clients::{SharedClientState, SurfaceState};
use crate::consts::*;
use crate::iosurface_shared_backing::{
    global_shared_iosurface_registry, IoSurfaceSharedRegistry,
};

/// Static capabilities & registry metadata of a GPU `AcceleratorBackend`.
#[derive(Debug, Clone)]
pub struct AccelDeviceCaps {
    pub driver_class_name: &'static str,
    pub model_name: String,
    pub metal_plugin_name: String,
    pub metal_plugin_class_name: String,
    pub iogl_bundle_name: String,
    pub accel_types: String,
    pub accel_index: u32,
    pub renderer_id: u32,
    pub vram_total_mb: u32,
    pub vendor_id: u16,
    pub device_id: u16,
    pub max_buffer_length: u64,
    pub supports_metal: bool,
}

/// Kind of GPU memory resource allocated via `IGAccelSharedUserClient::new_resource`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccelResourceKind {
    Buffer,
    Texture,
    IoSurface(u32),
    Other(u32),
}

/// Descriptor returned by `AcceleratorBackend::alloc_resource`.
#[derive(Debug, Clone)]
pub struct AccelResourceDesc {
    pub resource_id: u32,
    pub kind: AccelResourceKind,
    pub size_bytes: u64,
    pub width: u32,
    pub height: u32,
    pub bytes_per_row: u32,
    pub pixel_format: u32,
    pub iosurface_id: Option<u32>,
    pub gpu_va: u64,
    pub phys_frames: Vec<u64>,
}

/// Command buffer submission descriptor passed to `AcceleratorBackend::submit_command_buffer`.
#[derive(Debug, Clone)]
pub struct AccelCommandSubmission {
    pub queue_id: u32,
    pub shmem_id: u32,
    pub cmd_offset: u32,
    pub cmd_size: u32,
    pub fence_value: u64,
    pub payload: Vec<u8>,
}

/// Atomic display pipe flip transaction passed to `AcceleratorBackend::display_pipe_flip`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccelDisplayPipeFlip {
    pub pipe_index: u32,
    pub surface_id: u32,
    pub swap_interval: u32,
    pub options: u32,
}

/// Hardware abstraction trait for GPU command execution, resource binding, and display pipe flips.
pub trait AcceleratorBackend: Send + Sync + 'static {
    fn caps(&self) -> AccelDeviceCaps;

    fn driver_class_name(&self) -> &'static str {
        self.caps().driver_class_name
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
        let aligned = (size_bytes.max(PAGE_SIZE as u64) + (PAGE_SIZE as u64 - 1))
            & !(PAGE_SIZE as u64 - 1);
        let gpu_va = K_IOACCEL_GPU_VA_BASE + (resource_id as u64) * 0x0010_0000;
        let iosurface_id = match kind {
            AccelResourceKind::IoSurface(sid) => Some(sid),
            _ => None,
        };
        Ok(AccelResourceDesc {
            resource_id,
            kind,
            size_bytes: aligned,
            width,
            height,
            bytes_per_row,
            pixel_format,
            iosurface_id,
            gpu_va,
            phys_frames: Vec::new(),
        })
    }

    fn free_resource(&self, _resource_id: u32) -> Result<(), KernReturn> {
        Ok(())
    }

    fn submit_command_buffer(&self, _sub: &AccelCommandSubmission) -> Result<u64, KernReturn> {
        Ok(1)
    }

    fn display_pipe_flip(&self, _flip: &AccelDisplayPipeFlip) -> Result<u64, KernReturn> {
        Ok(1)
    }

    fn extra_properties(&self, _out: &mut PropMap) {}
}

pub(crate) struct AccelCore {
    pub(crate) backend: Arc<dyn AcceleratorBackend>,
    pub(crate) has_iosurface_registry: AtomicBool,
    pub(crate) iosurface_registry: IrqRwLock<Option<Arc<IoSurfaceSharedRegistry>>>,
    pub(crate) self_entry: IrqRwLock<Weak<RegistryEntry>>,
    pub(crate) next_queue_id: AtomicU32,
    pub(crate) next_resource_id: AtomicU32,
    pub(crate) next_shmem_id: AtomicU32,
    pub(crate) next_event_id: AtomicU32,
    pub(crate) next_fence: AtomicU64,
    pub(crate) linked_pairs: IrqRwLock<Vec<(String, String)>>,
}

impl AccelCore {
    pub(crate) fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.self_entry.read().upgrade()
    }

    pub(crate) fn shared_iosurface_registry(&self) -> Option<Arc<IoSurfaceSharedRegistry>> {
        if self.has_iosurface_registry.load(Ordering::Acquire) {
            if let Some(reg) = self.iosurface_registry.read().clone() {
                return Some(reg);
            }
        }
        global_shared_iosurface_registry()
    }
}

/// Core macOS 15.2 `IOGraphicsAccelerator2` / `IOAccelerator` service.
pub struct IoAcceleratorService {
    core: Arc<AccelCore>,
}

impl IoAcceleratorService {
    pub fn new(backend: Arc<dyn AcceleratorBackend>) -> Arc<Self> {
        Arc::new(Self {
            core: Arc::new(AccelCore {
                backend,
                has_iosurface_registry: AtomicBool::new(false),
                iosurface_registry: IrqRwLock::new(None),
                self_entry: IrqRwLock::new(Weak::new()),
                next_queue_id: AtomicU32::new(1),
                next_resource_id: AtomicU32::new(1),
                next_shmem_id: AtomicU32::new(1),
                next_event_id: AtomicU32::new(1),
                next_fence: AtomicU64::new(1),
                linked_pairs: IrqRwLock::new(Vec::new()),
            }),
        })
    }

    pub fn new_with_iosurface_registry(
        backend: Arc<dyn AcceleratorBackend>,
        iosurface_registry: Arc<IoSurfaceSharedRegistry>,
    ) -> Arc<Self> {
        let svc = Self::new(backend);
        svc.bind_iosurface_registry(iosurface_registry);
        svc
    }

    pub fn bind_iosurface_registry(&self, registry: Arc<IoSurfaceSharedRegistry>) {
        *self.core.iosurface_registry.write() = Some(registry);
        self.core
            .has_iosurface_registry
            .store(true, Ordering::Release);
    }

    #[inline]
    pub fn has_iosurface_registry(&self) -> bool {
        self.core.has_iosurface_registry.load(Ordering::Acquire)
    }

    pub fn bind_entry(&self, entry: &Arc<RegistryEntry>) {
        *self.core.self_entry.write() = Arc::downgrade(entry);
    }

    pub fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.core.service_entry()
    }

    pub fn linked_client_pairs(&self) -> Vec<(String, String)> {
        self.core.linked_pairs.read().clone()
    }
}

impl ServiceInstance for IoAcceleratorService {
    fn class_name(&self) -> &'static str {
        self.core.backend.driver_class_name()
    }

    fn superclasses(&self) -> &'static [&'static str] {
        &["IOGraphicsAccelerator2", "IOAccelerator", "IOService"]
    }

    fn export_properties(&self, out: &mut PropMap) {
        let caps = self.core.backend.caps();
        let entry_id = self
            .core
            .service_entry()
            .map(|e| e.entry_id())
            .unwrap_or(0);
        out.insert("IOAccelRevision", OsValue::u32(K_IOACCEL_REVISION));
        out.insert("IOAccelIndex", OsValue::u32(caps.accel_index));
        out.insert("IOAccelTypes", OsValue::string(&caps.accel_types));
        out.insert("MetalPluginName", OsValue::string(&caps.metal_plugin_name));
        out.insert(
            "MetalPluginClassName",
            OsValue::string(&caps.metal_plugin_class_name),
        );
        out.insert("IOGLBundleName", OsValue::string(&caps.iogl_bundle_name));
        out.insert("IOVARendererID", OsValue::u32(caps.renderer_id));
        out.insert("VRAM,totalMB", OsValue::u32(caps.vram_total_mb));
        out.insert("model", OsValue::string(&caps.model_name));
        out.insert(
            "vendor-id",
            OsValue::Data((caps.vendor_id as u32).to_le_bytes().to_vec()),
        );
        out.insert(
            "device-id",
            OsValue::Data((caps.device_id as u32).to_le_bytes().to_vec()),
        );
        out.insert("IOAccelRegistryID", OsValue::u64(entry_id));
        self.core.backend.extra_properties(out);
    }

    fn set_properties(&self, _creds: &TaskCredentials, _props: &OsValue) -> Result<(), KernReturn> {
        Ok(())
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        match connect_type {
            K_IOACCEL_CONNECT_SURFACE => Ok(Arc::new(IoAccelSurfaceClient {
                core: Arc::clone(&self.core),
                state: IrqSpinLock::new(SurfaceState::default()),
            })),
            K_IOACCEL_CONNECT_GL_CONTEXT => Ok(Arc::new(IoAccelContextClient {
                core: Arc::clone(&self.core),
                class_name: "IGAccelGLContext",
                queue_id: self.core.next_queue_id.fetch_add(1, Ordering::Relaxed),
                submissions: AtomicU64::new(0),
            })),
            K_IOACCEL_CONNECT_2D_CONTEXT => Ok(Arc::new(IoAccelContextClient {
                core: Arc::clone(&self.core),
                class_name: "IGAccel2DContext",
                queue_id: self.core.next_queue_id.fetch_add(1, Ordering::Relaxed),
                submissions: AtomicU64::new(0),
            })),
            K_IOACCEL_CONNECT_CL_CONTEXT => Ok(Arc::new(IoAccelContextClient {
                core: Arc::clone(&self.core),
                class_name: "IGAccelCLContext",
                queue_id: self.core.next_queue_id.fetch_add(1, Ordering::Relaxed),
                submissions: AtomicU64::new(0),
            })),
            K_IOACCEL_CONNECT_DISPLAY_PIPE => Ok(Arc::new(IoAccelDisplayPipeClient {
                core: Arc::clone(&self.core),
                vbl_enabled: AtomicBool::new(false),
                flips: AtomicU64::new(0),
            })),
            K_IOACCEL_CONNECT_DEVICE => Ok(Arc::new(IoAccelDeviceClient {
                core: Arc::clone(&self.core),
            })),
            K_IOACCEL_CONNECT_SHARED => Ok(Arc::new(IoAccelSharedUserClient {
                core: Arc::clone(&self.core),
                state: IrqSpinLock::new(SharedClientState::default()),
            })),
            K_IOACCEL_CONNECT_COMMAND_QUEUE => Ok(Arc::new(IoAccelCommandQueueClient {
                core: Arc::clone(&self.core),
                queue_id: self.core.next_queue_id.fetch_add(1, Ordering::Relaxed),
                priority: AtomicU32::new(1),
                background: AtomicBool::new(false),
                has_notify_port: AtomicBool::new(false),
                notify_port: IrqRwLock::new(None),
                linked_shared: IrqRwLock::new(None),
                last_fence: AtomicU64::new(0),
            })),
            _ => Err(KernReturn::IoBadArgument),
        }
    }
}
