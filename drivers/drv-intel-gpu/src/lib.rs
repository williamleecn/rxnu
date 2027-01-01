#![no_std]
#![forbid(unsafe_code)]

//! `drv-intel-gpu` — 100% `#![forbid(unsafe_code)]` Experimental Intel Gen9.5 (KBL/CFL/CML)
//! and Gen12 (TGL/ADL-P/RPL-P) Graphics Driver for RXNU.
//!
//! Provides real hardware register programming for PCI Stolen Memory (`MGGC`/`BGSM`/`BDSM`),
//! Forcewake domains, PAT, 64-bit GGTT (enforcing Gen12/ADL-P `LM = 0`), Display Engine
//! (Pipes, Transcoders, ADL-P DPT bypass & arbiter workarounds, Primary Plane, Hardware Cursor,
//! VBlank/Flip IRQ demux), and a lightweight experimental `RCS0`/`BCS0` Execlist + MI/PIPE_CONTROL
//! command engine wired into `drv-iographics` (`IOFramebuffer` & `IOGraphicsAccelerator2`).

extern crate alloc;

pub mod cmd_engine;
pub mod consts;
pub mod display;
pub mod mmio;

pub use cmd_engine::*;
pub use consts::*;
pub use display::*;
pub use mmio::*;

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;

use core::sync::atomic::{AtomicUsize, Ordering};

use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use drv_iographics::{
    publish_framebuffer_tree, AcceleratorBackend, FramebufferBackend, IoAcceleratorService,
    IoDisplayWranglerService, PublishedFramebufferTree, SharedPageBuffer,
};
use rio_kit::{Driver, IoRegistry, RegistryEntry, ServiceInstance};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

// ============================================================================
// AppleIntelFramebufferController Service & Published IORegistry Tree
// ============================================================================

/// macOS `AppleIntelFramebufferController` parent service published under `IOPCIDevice`.
pub struct IntelFramebufferControllerService {
    platform: IntelPlatformInfo,
    vram_total_mb: u32,
}

impl IntelFramebufferControllerService {
    pub fn new(platform: IntelPlatformInfo, vram_total_mb: u32) -> Arc<Self> {
        Arc::new(Self {
            platform,
            vram_total_mb,
        })
    }

    #[inline]
    pub const fn platform(&self) -> IntelPlatformInfo {
        self.platform
    }

    #[inline]
    pub const fn vram_total_mb(&self) -> u32 {
        self.vram_total_mb
    }
}

impl ServiceInstance for IntelFramebufferControllerService {
    fn class_name(&self) -> &'static str {
        "AppleIntelFramebufferController"
    }

    fn superclasses(&self) -> &'static [&'static str] {
        &["IOService"]
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert(
            "AAPL,ig-platform-id",
            OsValue::Data(self.platform.ig_platform_id.to_le_bytes().to_vec()),
        );
        out.insert("model", OsValue::string(self.platform.model_name));
        out.insert("VRAM,totalMB", OsValue::u32(self.vram_total_mb));
        out.insert("RXNU_Intel_Gen", OsValue::string(self.platform.gen.name()));
        out.insert("RXNU_Intel_Experimental", OsValue::Bool(true));
    }
}

/// Complete IORegistry hierarchy published by `IntelGpuController::publish_to_registry`.
pub struct PublishedIntelGpu {
    pub controller_service: Arc<IntelFramebufferControllerService>,
    pub controller_entry: Arc<RegistryEntry>,
    pub framebuffer_tree: PublishedFramebufferTree,
    pub accel_service: Arc<IoAcceleratorService>,
    pub accel_entry: Arc<RegistryEntry>,
}

// ============================================================================
// IntelGpuController
// ============================================================================

/// Top-level experimental Intel Gen9.5 / Gen12 GPU controller uniting PCI stolen discovery,
/// BAR0 MMIO, GGTT, Display Engine, Pipe 0 `AppleIntelFramebuffer`, and `IntelAccelerator`.
pub struct IntelGpuController {
    bdf: PciBdf,
    platform: IntelPlatformInfo,
    stolen: StolenMemoryInfo,
    vram_total_mb: u32,
    mmio: Arc<dyn IntelMmioBus>,
    ggtt: Arc<GgttManager>,
    display: Arc<IntelDisplayEngine>,
    cmd_engine: Arc<IntelCommandEngine>,
    pipe0_backend: Arc<IntelPipeBackend>,
    _fallback_scanout: Option<SharedPageBuffer>,
}

impl IntelGpuController {
    /// Initializes an experimental Intel GPU controller from a `PciDevice` and any `IntelMmioBus`
    /// (`HardwareMmioBus` for bare metal or `SimulatedMmioBus` for host verification).
    pub fn from_mmio_and_pci(
        pci: &PciDevice,
        mmio: Arc<dyn IntelMmioBus>,
    ) -> Result<Arc<Self>, KernReturn> {
        if pci.vendor_id != INTEL_VENDOR_ID {
            return Err(KernReturn::IoUnsupported);
        }
        let platform =
            classify_intel_device_id(pci.device_id).ok_or(KernReturn::IoUnsupported)?;
        pci.enable_bus_master_and_mem()
            .map_err(|_| KernReturn::Failure)?;

        let stolen = discover_stolen_memory(pci, platform.gen)?;
        let stolen_mb = (stolen.stolen_size_bytes / (1024 * 1024)) as u32;
        let vram_total_mb = stolen_mb.max(INTEL_DEFAULT_VRAM_MB);

        // Initialize PAT cacheability registers before mapping GGTT entries.
        init_pat_registers(mmio.as_ref(), platform.gen)?;

        let ggtt = GgttManager::new(platform.gen, Arc::clone(&mmio), stolen.ggtt_size_bytes);
        let display = IntelDisplayEngine::new(platform, Arc::clone(&mmio))?;

        // Prepare initial primary scanout + cursor backing physical frames and map into GGTT.
        let (vram_frames, cursor_frames, fallback_scanout) = if stolen.stolen_base != 0 {
            let primary_pages = 16usize;
            let cursor_pages = 16usize; // 64x64x4 = 16 KiB
            let base = stolen.stolen_base & !0xFFFu64;
            let mut vram = Vec::with_capacity(primary_pages);
            for i in 0..primary_pages {
                vram.push(base + (i as u64) * (PAGE_SIZE as u64));
            }
            let cur_off = if stolen.stolen_size_bytes >= 2 * 1024 * 1024 {
                0x0010_0000u64
            } else {
                (primary_pages as u64) * (PAGE_SIZE as u64)
            };
            let mut cur = Vec::with_capacity(cursor_pages);
            for i in 0..cursor_pages {
                cur.push(base + cur_off + (i as u64) * (PAGE_SIZE as u64));
            }
            (vram, cur, None)
        } else {
            let buf = SharedPageBuffer::new(8);
            let all = buf.phys_frames();
            (all[0..4].to_vec(), all[4..8].to_vec(), Some(buf))
        };

        let primary_ggtt = ggtt.map_pages(&vram_frames, 0)?.ggtt_addr;
        let cursor_ggtt = ggtt.map_pages(&cursor_frames, 0)?.ggtt_addr;
        display.set_default_primary_ggtt(0, primary_ggtt);

        let vram_size_bytes = stolen.stolen_size_bytes.max(16 * 1024 * 1024);
        let slot_name = format!(
            "Internal@{},{},{}",
            pci.bdf.bus, pci.bdf.device, pci.bdf.function
        );
        let pipe0_backend = IntelPipeBackend::new(
            Arc::clone(&display),
            0,
            true,
            slot_name,
            vram_frames,
            vram_size_bytes,
            primary_ggtt,
            cursor_ggtt,
        );

        let cmd_engine = IntelCommandEngine::new(
            platform,
            Arc::clone(&mmio),
            Arc::clone(&ggtt),
            Arc::clone(&display),
            vram_total_mb,
        )?;

        Ok(Arc::new(Self {
            bdf: pci.bdf,
            platform,
            stolen,
            vram_total_mb,
            mmio,
            ggtt,
            display,
            cmd_engine,
            pipe0_backend,
            _fallback_scanout: fallback_scanout,
        }))
    }

    #[inline]
    pub const fn bdf(&self) -> PciBdf {
        self.bdf
    }

    #[inline]
    pub const fn platform(&self) -> IntelPlatformInfo {
        self.platform
    }

    #[inline]
    pub const fn stolen_memory(&self) -> StolenMemoryInfo {
        self.stolen
    }

    #[inline]
    pub const fn vram_total_mb(&self) -> u32 {
        self.vram_total_mb
    }

    #[inline]
    pub fn mmio(&self) -> &Arc<dyn IntelMmioBus> {
        &self.mmio
    }

    #[inline]
    pub fn ggtt(&self) -> &Arc<GgttManager> {
        &self.ggtt
    }

    #[inline]
    pub fn display(&self) -> &Arc<IntelDisplayEngine> {
        &self.display
    }

    #[inline]
    pub fn command_engine(&self) -> &Arc<IntelCommandEngine> {
        &self.cmd_engine
    }

    #[inline]
    pub fn pipe0_backend(&self) -> &Arc<IntelPipeBackend> {
        &self.pipe0_backend
    }

    /// Creates a fresh `AppleIntelFramebufferController` `ServiceInstance` for this GPU.
    pub fn controller_service(&self) -> Arc<IntelFramebufferControllerService> {
        IntelFramebufferControllerService::new(self.platform, self.vram_total_mb)
    }

    /// Publishes the full macOS Intel graphics IORegistry hierarchy under `parent`:
    /// - `parent` -> `AppleIntelFramebufferController` -> `AppleIntelFramebuffer@0` (`IOFramebuffer`)
    ///   -> `display0` (`IODisplayConnect`) -> `AppleDisplay`
    /// - `parent` -> `IntelAccelerator` (`IOGraphicsAccelerator2`)
    pub fn publish_to_registry(
        &self,
        registry: &Arc<IoRegistry>,
        parent: &Arc<RegistryEntry>,
        wrangler: Option<&Arc<IoDisplayWranglerService>>,
    ) -> PublishedIntelGpu {
        let controller_service = self.controller_service();
        let controller_entry = parent.publish_named_child(
            "AppleIntelFramebufferController",
            "com.apple.driver.AppleIntelGraphics",
            Arc::clone(&controller_service) as Arc<dyn ServiceInstance>,
        );

        let framebuffer_tree = publish_framebuffer_tree(
            registry,
            &controller_entry,
            Arc::clone(&self.pipe0_backend) as Arc<dyn FramebufferBackend>,
            0,
            wrangler,
        );

        let accel_service =
            IoAcceleratorService::new(Arc::clone(&self.cmd_engine) as Arc<dyn AcceleratorBackend>);
        let accel_entry = parent.publish_named_child(
            "IntelAccelerator",
            "com.apple.driver.AppleIntelGraphics",
            Arc::clone(&accel_service) as Arc<dyn ServiceInstance>,
        );
        accel_service.bind_entry(&accel_entry);

        PublishedIntelGpu {
            controller_service,
            controller_entry,
            framebuffer_tree,
            accel_service,
            accel_entry,
        }
    }
}

// ============================================================================
// PCIe Driver Implementation (`Driver<PciBus>`)
// ============================================================================

/// Experimental Intel Gen9.5 & Gen12 `Driver<PciBus>` binding supported `0x8086` class `0x03` GPUs.
pub struct IntelGpuDriver {
    mmio_override: Option<Arc<dyn IntelMmioBus>>,
    bound_count: AtomicUsize,
    bound_controllers: IrqRwLock<Vec<Arc<IntelGpuController>>>,
}

impl IntelGpuDriver {
    /// Creates a bare-metal `IntelGpuDriver` that maps real PCI BAR0 (`GTTMMADR`) during `probe`.
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            mmio_override: None,
            bound_count: AtomicUsize::new(0),
            bound_controllers: IrqRwLock::new(Vec::new()),
        })
    }

    /// Creates an `IntelGpuDriver` using a caller-provided `IntelMmioBus` (for simulated PCI tests).
    pub fn with_mmio(mmio: Arc<dyn IntelMmioBus>) -> Arc<Self> {
        Arc::new(Self {
            mmio_override: Some(mmio),
            bound_count: AtomicUsize::new(0),
            bound_controllers: IrqRwLock::new(Vec::new()),
        })
    }

    /// Lock-free count of successfully probed `IntelGpuController` instances.
    #[inline]
    pub fn bound_count(&self) -> usize {
        self.bound_count.load(Ordering::Acquire)
    }

    /// Returns all successfully probed `IntelGpuController` instances (0 locks when unbound).
    pub fn controllers(&self) -> Vec<Arc<IntelGpuController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return Vec::new();
        }
        self.bound_controllers.read().clone()
    }
}

impl Driver<PciBus> for IntelGpuDriver {
    fn driver_name(&self) -> &'static str {
        "AppleIntelFramebufferController"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.IntelGpuExperimental"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &INTEL_GPU_PCI_MATCH_TABLE
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        if dev.vendor_id != INTEL_VENDOR_ID || classify_intel_device_id(dev.device_id).is_none() {
            return Err(KernReturn::IoUnsupported);
        }

        let mmio: Arc<dyn IntelMmioBus> = match &self.mmio_override {
            Some(m) => Arc::clone(m),
            None => Arc::new(HardwareMmioBus::from_bar0(dev.as_ref())?),
        };

        let ctrl = IntelGpuController::from_mmio_and_pci(dev.as_ref(), mmio)?;
        let svc = ctrl.controller_service();
        let mut guard = self.bound_controllers.write();
        guard.push(ctrl);
        self.bound_count.store(guard.len(), Ordering::Release);
        Ok(svc)
    }
}
