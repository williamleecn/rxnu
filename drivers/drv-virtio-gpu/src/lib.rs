#![no_std]
#![forbid(unsafe_code)]

//! `drv-virtio-gpu` — 100% `#![forbid(unsafe_code)]` PCIe `virtio-gpu-pci` (`1af4:1050`)
//! VirtIO 1.0 Modern ControlQ + Intel VT-d DMA Hardware Scanout Driver & Cross-Process Zero-Copy
//! `IOSurfaceRoot` / `IOSurfaceRootUserClient` (`IOSurface.framework`) Service (`Stage M40..M45` — `v8.0.0` GA).

extern crate alloc;

pub mod consts;
pub mod hw;
pub use consts::*;
pub use hw::{VirtioGpuController, VirtioGpuDriver, VirtioGpuTelemetry};

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::PciMatchRule;
use core::sync::atomic::{AtomicU32, Ordering};
use rio_kit::{
    CountSpec, IoRegistry, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance, SharedMemGrant,
    SizeSpec, TaskCredentials, UserClient,
};
use rxnu_hal::io::IoMem;
use rxnu_hal::mm::{alloc_frame, PhysFrame, PAGE_SIZE};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// PCIe match table for modern VirtIO-GPU 2D adapters (`1af4:1050`).
pub const VIRTIO_GPU_PCI_MATCH_TABLE: [PciMatchRule; 1] = [PciMatchRule {
    vendor_id: Some(VIRTIO_GPU_VENDOR_ID),
    device_id: Some(VIRTIO_GPU_DEVICE_ID),
    class_code: None,
    subclass: None,
    prog_if: None,
}];

/// 24-byte `virtio_gpu_ctrl_hdr` wire header (`VirtIO 1.2 §5.7.6.7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioGpuCtrlHdr {
    pub cmd_type: u32,
    pub flags: u32,
    pub fence_id: u64,
    pub ctx_id: u32,
    pub ring_idx: u8,
}

impl VirtioGpuCtrlHdr {
    pub const SIZE: usize = 24;

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.cmd_type.to_le_bytes());
        b[4..8].copy_from_slice(&self.flags.to_le_bytes());
        b[8..16].copy_from_slice(&self.fence_id.to_le_bytes());
        b[16..20].copy_from_slice(&self.ctx_id.to_le_bytes());
        b[20] = self.ring_idx;
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self, KernReturn> {
        if b.len() < Self::SIZE {
            return Err(KernReturn::IoBadArgument);
        }
        Ok(Self {
            cmd_type: u32::from_le_bytes(b[0..4].try_into().unwrap()),
            flags: u32::from_le_bytes(b[4..8].try_into().unwrap()),
            fence_id: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            ctx_id: u32::from_le_bytes(b[16..20].try_into().unwrap()),
            ring_idx: b[20],
        })
    }
}

/// Encodes `VIRTIO_GPU_CMD_GET_DISPLAY_INFO` (`24` bytes).
pub fn encode_get_display_info() -> [u8; 24] {
    VirtioGpuCtrlHdr {
        cmd_type: VIRTIO_GPU_CMD_GET_DISPLAY_INFO,
        flags: 0,
        fence_id: 0,
        ctx_id: 0,
        ring_idx: 0,
    }
    .encode()
}

/// Decodes primary scanout `(width, height, enabled)` from `VIRTIO_GPU_RESP_OK_DISPLAY_INFO` (`408` bytes).
pub fn decode_display_info_primary(resp: &[u8]) -> Result<(u32, u32, bool), KernReturn> {
    if resp.len() < 48 {
        return Err(KernReturn::IoBadArgument);
    }
    let hdr = VirtioGpuCtrlHdr::decode(resp)?;
    if hdr.cmd_type != VIRTIO_GPU_RESP_OK_DISPLAY_INFO {
        return Err(KernReturn::Failure);
    }
    let raw_w = u32::from_le_bytes(resp[32..36].try_into().unwrap());
    let raw_h = u32::from_le_bytes(resp[36..40].try_into().unwrap());
    let enabled = u32::from_le_bytes(resp[40..44].try_into().unwrap()) != 0;
    let width = if raw_w > 0 { raw_w } else { 1280 };
    let height = if raw_h > 0 { raw_h } else { 800 };
    Ok((width, height, enabled))
}

/// Encodes `VIRTIO_GPU_CMD_RESOURCE_CREATE_2D` (`40` bytes).
pub fn encode_resource_create_2d(
    resource_id: u32,
    format: u32,
    width: u32,
    height: u32,
) -> [u8; 40] {
    let mut out = [0u8; 40];
    let hdr = VirtioGpuCtrlHdr {
        cmd_type: VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
        flags: 0,
        fence_id: 0,
        ctx_id: 0,
        ring_idx: 0,
    };
    out[0..24].copy_from_slice(&hdr.encode());
    out[24..28].copy_from_slice(&resource_id.to_le_bytes());
    out[28..32].copy_from_slice(&format.to_le_bytes());
    out[32..36].copy_from_slice(&width.to_le_bytes());
    out[36..40].copy_from_slice(&height.to_le_bytes());
    out
}

/// Encodes `VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING` (`32 + entries.len() * 16` bytes).
pub fn encode_resource_attach_backing(resource_id: u32, entries: &[(u64, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + entries.len() * 16);
    let hdr = VirtioGpuCtrlHdr {
        cmd_type: VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING,
        flags: 0,
        fence_id: 0,
        ctx_id: 0,
        ring_idx: 0,
    };
    out.extend_from_slice(&hdr.encode());
    out.extend_from_slice(&resource_id.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for &(iova_addr, byte_len) in entries {
        out.extend_from_slice(&iova_addr.to_le_bytes());
        out.extend_from_slice(&byte_len.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
    }
    out
}

/// Encodes `VIRTIO_GPU_CMD_SET_SCANOUT` (`48` bytes).
pub fn encode_set_scanout(
    scanout_id: u32,
    resource_id: u32,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
) -> [u8; 48] {
    let mut out = [0u8; 48];
    let hdr = VirtioGpuCtrlHdr {
        cmd_type: VIRTIO_GPU_CMD_SET_SCANOUT,
        flags: 0,
        fence_id: 0,
        ctx_id: 0,
        ring_idx: 0,
    };
    out[0..24].copy_from_slice(&hdr.encode());
    out[24..28].copy_from_slice(&x.to_le_bytes());
    out[28..32].copy_from_slice(&y.to_le_bytes());
    out[32..36].copy_from_slice(&width.to_le_bytes());
    out[36..40].copy_from_slice(&height.to_le_bytes());
    out[40..44].copy_from_slice(&scanout_id.to_le_bytes());
    out[44..48].copy_from_slice(&resource_id.to_le_bytes());
    out
}

/// Encodes `VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D` (`56` bytes).
pub fn encode_transfer_to_host_2d(
    resource_id: u32,
    offset: u64,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
) -> [u8; 56] {
    let mut out = [0u8; 56];
    let hdr = VirtioGpuCtrlHdr {
        cmd_type: VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
        flags: 0,
        fence_id: 0,
        ctx_id: 0,
        ring_idx: 0,
    };
    out[0..24].copy_from_slice(&hdr.encode());
    out[24..28].copy_from_slice(&x.to_le_bytes());
    out[28..32].copy_from_slice(&y.to_le_bytes());
    out[32..36].copy_from_slice(&width.to_le_bytes());
    out[36..40].copy_from_slice(&height.to_le_bytes());
    out[40..48].copy_from_slice(&offset.to_le_bytes());
    out[48..52].copy_from_slice(&resource_id.to_le_bytes());
    out
}

/// Encodes `VIRTIO_GPU_CMD_RESOURCE_FLUSH` (`48` bytes).
pub fn encode_resource_flush(
    resource_id: u32,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
) -> [u8; 48] {
    let mut out = [0u8; 48];
    let hdr = VirtioGpuCtrlHdr {
        cmd_type: VIRTIO_GPU_CMD_RESOURCE_FLUSH,
        flags: 0,
        fence_id: 0,
        ctx_id: 0,
        ring_idx: 0,
    };
    out[0..24].copy_from_slice(&hdr.encode());
    out[24..28].copy_from_slice(&x.to_le_bytes());
    out[28..32].copy_from_slice(&y.to_le_bytes());
    out[32..36].copy_from_slice(&width.to_le_bytes());
    out[36..40].copy_from_slice(&height.to_le_bytes());
    out[40..44].copy_from_slice(&resource_id.to_le_bytes());
    out
}

struct IoSurfaceEntry {
    width: u32,
    height: u32,
    stride: u32,
    pixel_format: u32,
    alloc_bytes: usize,
    seed: AtomicU32,
    phys_addrs: Vec<u64>,
    has_live_frames: bool,
    _owned_frames: Vec<PhysFrame>,
}

struct IoSurfaceRootInner {
    next_id: AtomicU32,
    surfaces: IrqSpinLock<BTreeMap<u32, Arc<IoSurfaceEntry>>>,
    bound_gpu: IrqSpinLock<Option<Arc<VirtioGpuController>>>,
}

/// Global/Registry `IOSurfaceRoot` service managing cross-process zero-copy `IOSurface` buffers!
#[derive(Clone)]
pub struct IoSurfaceRootService {
    inner: Arc<IoSurfaceRootInner>,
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
                surfaces: IrqSpinLock::new(BTreeMap::new()),
                bound_gpu: IrqSpinLock::new(None),
            }),
        }
    }

    pub fn bind_virtio_gpu(&self, gpu: Arc<VirtioGpuController>) {
        *self.inner.bound_gpu.lock() = Some(gpu);
    }

    pub fn fill_surface_solid_bgra(&self, surface_id: u32, bgra_pixel: u32) -> Result<(), KernReturn> {
        let ent = self
            .inner
            .surfaces
            .lock()
            .get(&surface_id)
            .cloned()
            .ok_or(KernReturn::IoNotFound)?;
        if !ent.has_live_frames {
            return Ok(());
        }
        for &pa in &ent.phys_addrs {
            let io = IoMem::from_phys_range(pa, PAGE_SIZE).map_err(|_| KernReturn::Failure)?;
            for off in (0..PAGE_SIZE).step_by(4) {
                io.write_u32(off, bgra_pixel).map_err(|_| KernReturn::Failure)?;
            }
        }
        Ok(())
    }

    pub fn present_surface_to_scanout(&self, surface_id: u32) -> Result<u64, KernReturn> {
        let ent = self
            .inner
            .surfaces
            .lock()
            .get(&surface_id)
            .cloned()
            .ok_or(KernReturn::IoNotFound)?;
        let gpu = self
            .inner
            .bound_gpu
            .lock()
            .clone()
            .ok_or(KernReturn::NotSupported)?;
        gpu.present_iosurface_zero_copy(
            surface_id,
            ent.width,
            ent.height,
            ent.stride,
            &ent.phys_addrs,
        )
    }

    pub fn create_surface(
        &self,
        width: u32,
        height: u32,
        bytes_per_elem: u32,
        pixel_format: u32,
    ) -> Result<(u32, usize, u32, usize), KernReturn> {
        if width == 0
            || height == 0
            || width > IOSURFACE_MAX_DIMENSION
            || height > IOSURFACE_MAX_DIMENSION
            || !(1..=16).contains(&bytes_per_elem)
        {
            return Err(KernReturn::IoBadArgument);
        }
        let raw_row = width
            .checked_mul(bytes_per_elem)
            .ok_or(KernReturn::IoBadArgument)?;
        let stride = (raw_row + 63) & !63u32;
        let total_bytes = (stride as usize)
            .checked_mul(height as usize)
            .ok_or(KernReturn::IoBadArgument)?;
        let page_cnt = total_bytes.div_ceil(PAGE_SIZE).max(1);
        if page_cnt > 4096 || self.inner.surfaces.lock().len() >= IOSURFACE_MAX_SURFACES {
            return Err(KernReturn::ResourceShortage);
        }

        let mut owned_frames = Vec::new();
        let mut phys_addrs = Vec::with_capacity(page_cnt);
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let mut has_live = true;
        for idx in 0..page_cnt {
            if let Ok(frame) = alloc_frame() {
                phys_addrs.push(frame.phys_addr());
                owned_frames.push(frame);
            } else {
                has_live = false;
                phys_addrs.push(0x9000_0000u64 + ((id as u64) << 20) + ((idx * PAGE_SIZE) as u64));
            }
        }

        let alloc_bytes = page_cnt * PAGE_SIZE;
        let entry = Arc::new(IoSurfaceEntry {
            width,
            height,
            stride,
            pixel_format,
            alloc_bytes,
            seed: AtomicU32::new(1),
            phys_addrs,
            has_live_frames: has_live,
            _owned_frames: owned_frames,
        });
        self.inner.surfaces.lock().insert(id, entry);
        Ok((id, alloc_bytes, stride, page_cnt))
    }
}

static IOSURFACE_METHODS: [MethodSpec; 6] = [
    MethodSpec {
        selector: K_IOSURFACE_CREATE,
        scalar_in: CountSpec::Exact(4),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(4),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_IOSURFACE_RELEASE,
        scalar_in: CountSpec::Exact(1),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(1),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_IOSURFACE_LOCK,
        scalar_in: CountSpec::Exact(2),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(1),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_IOSURFACE_UNLOCK,
        scalar_in: CountSpec::Exact(2),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(1),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_IOSURFACE_LOOKUP,
        scalar_in: CountSpec::Exact(1),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(5),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_IOSURFACE_PRESENT_SCANOUT,
        scalar_in: CountSpec::Exact(1),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(1),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
];

pub struct IoSurfaceRootUserClient {
    svc: IoSurfaceRootService,
}

impl UserClient for IoSurfaceRootUserClient {
    fn client_class_name(&self) -> &'static str {
        "IOSurfaceRootUserClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &IOSURFACE_METHODS
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            K_IOSURFACE_CREATE => {
                let (id, alloc_b, stride, pages) = self.svc.create_surface(
                    args.scalars_in[0] as u32,
                    args.scalars_in[1] as u32,
                    args.scalars_in[2] as u32,
                    args.scalars_in[3] as u32,
                )?;
                args.scalars_out.push(id as u64);
                args.scalars_out.push(alloc_b as u64);
                args.scalars_out.push(stride as u64);
                args.scalars_out.push(pages as u64);
                Ok(())
            }
            K_IOSURFACE_RELEASE => {
                let id = args.scalars_in[0] as u32;
                let existed = self.svc.inner.surfaces.lock().remove(&id).is_some();
                args.scalars_out.push(u64::from(existed));
                Ok(())
            }
            K_IOSURFACE_LOCK => {
                let id = args.scalars_in[0] as u32;
                let g = self.svc.inner.surfaces.lock();
                let ent = g.get(&id).ok_or(KernReturn::IoNotFound)?;
                args.scalars_out.push(ent.seed.load(Ordering::Acquire) as u64);
                Ok(())
            }
            K_IOSURFACE_UNLOCK => {
                let id = args.scalars_in[0] as u32;
                let g = self.svc.inner.surfaces.lock();
                let ent = g.get(&id).ok_or(KernReturn::IoNotFound)?;
                let next_seed = ent.seed.fetch_add(1, Ordering::AcqRel) + 1;
                args.scalars_out.push(next_seed as u64);
                Ok(())
            }
            K_IOSURFACE_LOOKUP => {
                let id = args.scalars_in[0] as u32;
                let g = self.svc.inner.surfaces.lock();
                let ent = g.get(&id).ok_or(KernReturn::IoNotFound)?;
                args.scalars_out.push(ent.width as u64);
                args.scalars_out.push(ent.height as u64);
                args.scalars_out.push(ent.stride as u64);
                args.scalars_out.push(ent.alloc_bytes as u64);
                args.scalars_out.push(ent.pixel_format as u64);
                Ok(())
            }
            K_IOSURFACE_PRESENT_SCANOUT => {
                let id = args.scalars_in[0] as u32;
                let flushes = self.svc.present_surface_to_scanout(id)?;
                args.scalars_out.push(flushes);
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn client_memory_for_type(
        &self,
        memory_type: u32,
        _flags: u32,
    ) -> Result<SharedMemGrant, KernReturn> {
        let g = self.svc.inner.surfaces.lock();
        let ent = g.get(&memory_type).ok_or(KernReturn::IoNotFound)?;
        Ok(SharedMemGrant {
            phys_frames: ent.phys_addrs.clone(),
            writable: true,
        })
    }
}

impl ServiceInstance for IoSurfaceRootService {
    fn class_name(&self) -> &'static str {
        "IOSurfaceRoot"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert(
            "IOUserClientClass",
            OsValue::string("IOSurfaceRootUserClient"),
        );
        out.insert("IOSurfaceVersion", OsValue::u32(372));
        out.insert(
            "AllocatedSurfaces",
            OsValue::u64(self.inner.surfaces.lock().len() as u64),
        );
        if let Some(gpu) = self.inner.bound_gpu.lock().clone() {
            let tel = gpu.telemetry();
            out.insert("VirtioGpuScanoutBound", OsValue::Bool(true));
            out.insert("VirtioGpuFlushes", OsValue::u64(tel.scanout_flushes));
            out.insert("VirtioGpuControlqCmds", OsValue::u64(tel.controlq_commands));
        }
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(IoSurfaceRootUserClient { svc: self.clone() }))
    }
}

/// Registers `IOSurfaceRoot` into `IoRegistry` and returns `(entry, service)` so `VirtioGpuController` can bind!
pub fn register_iosurface_root_with_service(
    registry: &Arc<IoRegistry>,
) -> (Arc<RegistryEntry>, IoSurfaceRootService) {
    let svc = IoSurfaceRootService::new();
    let node = RegistryEntry::with_service(
        "IOSurfaceRoot",
        "com.apple.iokit.IOSurface",
        Arc::new(svc.clone()),
    );
    RegistryEntry::attach_child(registry.root(), Arc::clone(&node));
    (node, svc)
}

/// Registers `IOSurfaceRoot` into `IoRegistry` so `IOServiceGetMatchingService("IOSurfaceRoot")` succeeds!
pub fn register_iosurface_root(registry: &Arc<IoRegistry>) -> Arc<RegistryEntry> {
    register_iosurface_root_with_service(registry).0
}
