//! macOS `IOGraphicsFamily` core bootstrap (UEFI GOP primary framebuffer,
//! `IODisplayWrangler`, canonical singleton `IOHIDSystem`) and lightweight experimental
//! Intel Gen9.5 (KBL/CFL) / Gen12 (TGL/ADL-P) iGPU probing.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_gop_fb::{register_gop_iographics_framebuffer_with_backend, GopFramebufferBackend};
use drv_intel_gpu::{IntelGpuController, IntelGpuDriver};
use drv_iographics::{
    publish_hid_system, IoDisplayWranglerService, IoGBounds, IoHidSystemService,
    PublishedFramebufferTree,
};
use rio_kit::{BusManager, IoRegistry, ServiceInstance};
use rxnu_hal::boot_proto::FramebufferInfo;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_INTEL_GPU_STATE: AtomicBool = AtomicBool::new(false);
static PROD_INTEL_GPU_STATE: IrqRwLock<Option<Arc<IntelGpuController>>> = IrqRwLock::new(None);

/// Shared `IOGraphics` core handles initialized once during production boot before PCI drivers.
pub(crate) struct GraphicsCoreHandles {
    pub(crate) wrangler: Arc<IoDisplayWranglerService>,
    pub(crate) hid_system: Arc<IoHidSystemService>,
    pub(crate) gop_tree: Option<PublishedFramebufferTree>,
    pub(crate) gop_backend: Option<Arc<GopFramebufferBackend>>,
    pub(crate) gop_dims: Option<(u32, u32)>,
}

/// Initializes the guaranteed macOS `IOGraphics` baseline:
/// 1. `IODisplayWrangler` singleton under `IORegistry` root;
/// 2. Canonical singleton `IOHIDSystem` (`EvGlobals` shared event ring) published FIRST so
///    `IOServiceGetMatchingService("IOHIDSystem")` always resolves to it;
/// 3. Full-VRAM UEFI GOP `AppleGOPFramebuffer@0` (`IOFramebuffer`) -> `display0`
///    (`IODisplayConnect`) -> `AppleDisplay` (EDID + `IODisplayParameters`).
pub(crate) fn init_iographics_core_and_gop(
    registry: &Arc<IoRegistry>,
    fb_info: FramebufferInfo,
) -> GraphicsCoreHandles {
    let wrangler = IoDisplayWranglerService::new();
    let _wrangler_entry = registry.root().publish_named_child(
        "IODisplayWrangler",
        "com.apple.iokit.IOGraphicsFamily",
        Arc::clone(&wrangler) as Arc<dyn ServiceInstance>,
    );

    let (hid_system, _hid_entry) = publish_hid_system(registry);
    if fb_info.width > 0 && fb_info.height > 0 {
        hid_system.set_cursor_bounds(IoGBounds {
            minx: 0,
            maxx: fb_info.width.min(i16::MAX as u32) as i16,
            miny: 0,
            maxy: fb_info.height.min(i16::MAX as u32) as i16,
        });
    }

    let (gop_tree, gop_backend) = if fb_info.is_present() {
        match register_gop_iographics_framebuffer_with_backend(registry, fb_info, Some(&wrangler)) {
            Ok((tree, backend)) => {
                let stride_bytes = fb_info.pixels_per_scanline.max(fb_info.width) * 4;
                let vram_bytes = (stride_bytes as u64) * (fb_info.height as u64);
                kprintln!(
                    "[pid 0: kernel_task] IOGraphics GOP online: AppleGOPFramebuffer@0 {}x{}x32bpp VRAM={} KiB phys=0x{:x} (IODisplayWrangler + AppleDisplay + IOHIDSystem ready)",
                    fb_info.width,
                    fb_info.height,
                    vram_bytes / 1024,
                    fb_info.phys_addr
                );
                (Some(tree), Some(backend))
            }
            Err(err) => {
                kprintln!(
                    "[pid 0: kernel_task] IOGraphics GOP registration skipped ({:?}); IODisplayWrangler + IOHIDSystem ready",
                    err
                );
                (None, None)
            }
        }
    } else {
        kprintln!(
            "[pid 0: kernel_task] UEFI GOP deferred/absent; VirtIO-GPU 2D primary ready (IODisplayWrangler + IOHIDSystem ready)"
        );
        (None, None)
    };

    let gop_dims = if gop_tree.is_some() && fb_info.width > 0 && fb_info.height > 0 {
        Some((fb_info.width, fb_info.height))
    } else {
        None
    };
    GraphicsCoreHandles {
        wrangler,
        hid_system,
        gop_tree,
        gop_backend,
        gop_dims,
    }
}

/// Experimental Intel Gen9.5 (KBL/CFL/CML) & Gen12 (TGL/ADL-P/RPL-P) iGPU probe.
///
/// Non-intrusive by design: leaves UEFI GOP active as primary framebuffer (`AppleGOPFramebuffer@0`)
/// and only attaches `AppleIntelFramebufferController` -> `AppleIntelFramebuffer@0` +
/// `IntelAccelerator` when a supported Intel `0x8086` class `0x03` iGPU is physically present.
pub(crate) fn init_experimental_intel_gpu_subsystem(
    registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    wrangler: &Arc<IoDisplayWranglerService>,
) {
    let intel_drv = IntelGpuDriver::new();
    if pci_mgr.register_driver(intel_drv.clone()) == 0 {
        return;
    }
    if let Some(ctrl) = intel_drv.controllers().into_iter().next() {
        let plat = ctrl.platform();
        let stolen = ctrl.stolen_memory();
        let _published = ctrl.publish_to_registry(registry, registry.root(), Some(wrangler));
        kprintln!(
            "[pid 0: kernel_task] Intel iGPU [experimental] 8086:{:04x} ({}, {:?}) online: ig-platform-id=0x{:08x} stolen={} MiB (base=0x{:x}) GGTT={} MiB -> AppleIntelFramebufferController + IntelAccelerator",
            plat.device_id,
            plat.model_name,
            plat.gen,
            plat.ig_platform_id,
            stolen.stolen_size_bytes / (1024 * 1024),
            stolen.stolen_base,
            stolen.ggtt_size_bytes / (1024 * 1024)
        );
        {
            let mut g = PROD_INTEL_GPU_STATE.write();
            *g = Some(ctrl);
            HAS_PROD_INTEL_GPU_STATE.store(true, Ordering::Release);
        }
    }
}
