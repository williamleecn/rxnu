//! Stage M49..M286a (`v8.4.0 -> v57.0.0`) — Production PCIe `virtio-gpu-pci` (`controlq` + `cursorq`
//! Hardware Cursor, Double-Buffered Dirty-Tile `IOSurface` Swapchain, & Dual-Head `AppleGOPFramebuffer@0`
//! -> `VirtIO-GPU` Live `1280x800` `B8G8R8X8_UNORM` Scanout Mirror), Multi-Device PCIe
//! `virtio-input-pci` (`virtio-keyboard-pci` & `virtio-tablet-pci` -> `IOHIDSystem`), & PCIe
//! `virtio-rng-pci` (`1af4:1044` -> `AppleVirtIORNG` Hardware TRNG under Intel VT-d Domain `12`) Bootstrap.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::PciBus;
use drv_gop_fb::GopFramebufferBackend;
use drv_hid_input::{HidEventQueue, VirtioHidDriver};
use drv_iographics::{IoGBounds, IoHidSystemService};
use drv_virtio_gpu::iographics_bridge::register_virtio_framebuffer_primary;
use drv_virtio_gpu::{
    IoSurfaceRootService, VirtioGopScanoutMirror, VirtioGpuController, VirtioGpuDriver,
};
use drv_virtio_rng::{VirtioRngDevice, VirtioRngDriver, VIRTIO_RNG_CHUNK_BYTES};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::vfs::display_ctl::register_hw_display_edid_hooks;
use rxnu_bsd::vfs::{register_hw_hid_and_display_hooks, register_hw_rng_hooks, RamFs};
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_HID_STATE: AtomicBool = AtomicBool::new(false);
static PROD_HID_STATE: IrqRwLock<Option<(Arc<VirtioHidDriver>, Arc<HidEventQueue>)>> =
    IrqRwLock::new(None);
static HAS_PROD_HID_QUEUE_STATE: AtomicBool = AtomicBool::new(false);
static PROD_HID_QUEUE_STATE: IrqRwLock<Option<Arc<HidEventQueue>>> = IrqRwLock::new(None);
static HAS_PROD_HID_SYSTEM_STATE: AtomicBool = AtomicBool::new(false);
static PROD_HID_SYSTEM_STATE: IrqRwLock<Option<Arc<IoHidSystemService>>> = IrqRwLock::new(None);
static HAS_PROD_GPU_STATE: AtomicBool = AtomicBool::new(false);
static PROD_GPU_STATE: IrqRwLock<Option<Arc<VirtioGpuController>>> = IrqRwLock::new(None);
static HAS_PROD_IOSURFACE_STATE: AtomicBool = AtomicBool::new(false);
static PROD_IOSURFACE_STATE: IrqRwLock<Option<IoSurfaceRootService>> = IrqRwLock::new(None);
static HAS_PROD_GOP_MIRROR_STATE: AtomicBool = AtomicBool::new(false);
static PROD_GOP_MIRROR_STATE: IrqRwLock<
    Option<(Arc<GopFramebufferBackend>, Arc<VirtioGopScanoutMirror>)>,
> = IrqRwLock::new(None);
static HAS_PROD_RNG_STATE: AtomicBool = AtomicBool::new(false);
static PROD_RNG_STATE: IrqRwLock<Option<Arc<VirtioRngDevice>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_hid_state() -> Option<(Arc<VirtioHidDriver>, Arc<HidEventQueue>)> {
    if !HAS_PROD_HID_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_HID_STATE.read().clone()
}

#[inline]
fn get_prod_hid_queue_state() -> Option<Arc<HidEventQueue>> {
    if !HAS_PROD_HID_QUEUE_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_HID_QUEUE_STATE.read().clone()
}

#[inline]
fn get_prod_hid_system_state() -> Option<Arc<IoHidSystemService>> {
    if !HAS_PROD_HID_SYSTEM_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_HID_SYSTEM_STATE.read().clone()
}

#[inline]
fn get_prod_gpu_state() -> Option<Arc<VirtioGpuController>> {
    if !HAS_PROD_GPU_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_GPU_STATE.read().clone()
}

#[inline]
fn get_prod_iosurface_state() -> Option<IoSurfaceRootService> {
    if !HAS_PROD_IOSURFACE_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_IOSURFACE_STATE.read().clone()
}

#[inline]
fn get_prod_gop_mirror_state() -> Option<(Arc<GopFramebufferBackend>, Arc<VirtioGopScanoutMirror>)> {
    if !HAS_PROD_GOP_MIRROR_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_GOP_MIRROR_STATE.read().clone()
}

#[inline]
fn get_prod_rng_state() -> Option<Arc<VirtioRngDevice>> {
    if !HAS_PROD_RNG_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_RNG_STATE.read().clone()
}

fn prod_display_bounds_changed_hook(width: u32, height: u32) {
    if width == 0 || height == 0 {
        return;
    }
    if let Some(q) = get_prod_hid_queue_state() {
        q.set_screen_bounds_only(width, height);
    }
    if let Some(hid_sys) = get_prod_hid_system_state() {
        hid_sys.set_cursor_bounds(IoGBounds {
            minx: 0,
            maxx: width.min(i16::MAX as u32) as i16,
            miny: 0,
            maxy: height.min(i16::MAX as u32) as i16,
        });
    }
}

fn prod_hid_queue_bounds_changed_hook(width: u32, height: u32) {
    if width == 0 || height == 0 {
        return;
    }
    if let Some(q) = get_prod_hid_queue_state() {
        q.set_screen_bounds_only(width, height);
    }
}

/// Updates the centered Apple boot logo progress bar on the primary VirtIO-GPU 2D scanout
/// surface once `AppleVirtIOFramebuffer@0` has taken ownership of scanout `0`.
pub(crate) fn update_primary_virtio_boot_splash(progress_pct: u8) -> bool {
    if let Some(svc) = get_prod_iosurface_state() {
        let sid = svc.primary_scanout_surface_id();
        if sid != 0 {
            return svc
                .render_boot_splash_on_surface(sid, progress_pct, false)
                .is_ok();
        }
    }
    false
}

fn prod_hw_hid_poll_hook() {
    if let Some((drv, _)) = get_prod_hid_state() {
        let _ = drv.poll_all_devices();
    }
}

fn prod_hw_hid_summary_hook() -> String {
    let Some((drv, q)) = get_prod_hid_state() else {
        return String::from("devices=0 events=0 pointer=0,0");
    };
    let devs = drv.devices();
    let mut kbd = 0usize;
    let mut tab = 0usize;
    for d in &devs {
        if d.supports_ev_abs() {
            tab += 1;
        } else {
            kbd += 1;
        }
    }
    let (px, py) = q.pointer_position();
    format!(
        "devices={} keyboards={} tablets={} events={} pointer={},{}",
        devs.len(),
        kbd,
        tab,
        q.total_events_pushed(),
        px,
        py
    )
}

fn prod_hw_gpu_summary_hook() -> String {
    if let Some((gop_fb, mirror)) = get_prod_gop_mirror_state() {
        if gop_fb.is_vram_mapped() {
            let _ = gop_fb.with_live_vram(|gop_vram, fb_info, dims_and_pps| {
                mirror.sync_now(gop_vram, fb_info, dims_and_pps, false)
            });
        }
    }
    let Some(gpu) = get_prod_gpu_state() else {
        return String::from(
            "scanouts=0 double_buffered=0 flips=0 damage_flushes=0 dirty_flushes=0 saved_bytes=0 cursorq_cmds=0",
        );
    };
    let t = gpu.telemetry();
    format!(
        "{}x{} scanouts={} double_buffered={} flips={} damage_flushes={} dirty_flushes={} saved_bytes={} flushes={} controlq_cmds={} cursorq_cmds={} cursor={},{}",
        t.display_width,
        t.display_height,
        t.num_scanouts,
        u8::from(t.double_buffered),
        t.page_flips,
        t.damage_rect_flushes,
        t.dirty_flushes,
        t.saved_bytes,
        t.scanout_flushes,
        t.controlq_commands,
        t.cursorq_commands,
        t.cursor_x,
        t.cursor_y
    )
}

fn prod_hw_display_edid_hook() -> Vec<u8> {
    if let Some(svc) = get_prod_iosurface_state() {
        return svc.edid_info().0;
    }
    Vec::new()
}

fn prod_hw_display_modes_hook() -> Vec<(u32, u32)> {
    if let Some(svc) = get_prod_iosurface_state() {
        return svc
            .edid_info()
            .1
            .modes
            .into_iter()
            .map(|m| (m.width, m.height))
            .collect();
    }
    Vec::new()
}

fn prod_hw_display_switch_hook(width: u32, height: u32) -> Result<(u32, u32, u64, u64), Errno> {
    let svc = get_prod_iosurface_state().ok_or(Errno::Enodev)?;
    let res = svc
        .switch_display_mode(width, height)
        .map_err(|_| Errno::Einval)?;
    drv_iographics::notify_display_bounds_changed(res.0, res.1);
    Ok(res)
}

fn prod_hw_display_edid_summary_hook() -> String {
    let Some(svc) = get_prod_iosurface_state() else {
        return String::from("edid_ok=0");
    };
    let (raw, parsed) = svc.edid_info();
    let (aw, ah) = svc.active_display_mode();
    let sw = get_prod_gpu_state()
        .map(|g| g.mode_switches())
        .unwrap_or(0);
    let mon = parsed.monitor_name.replace(' ', "_");
    format!(
        "edid_ok={} version={}.{} mfg={} monitor={} bytes={} preferred={}x{} active={}x{} modes={} mode_switches={}",
        u8::from(parsed.checksum_valid),
        parsed.version,
        parsed.revision,
        parsed.manufacturer_str(),
        mon,
        raw.len(),
        parsed.preferred_width,
        parsed.preferred_height,
        aw,
        ah,
        parsed.modes.len(),
        sw
    )
}

fn prod_hw_rng_reseed_hook() {
    if let Some(rng) = get_prod_rng_state() {
        let _ = rng.harvest_and_reseed_csprng(VIRTIO_RNG_CHUNK_BYTES);
    }
}

fn prod_hw_rng_summary_hook() -> String {
    let Some(rng) = get_prod_rng_state() else {
        let (reseeds, bytes) = rxnu_hal::csprng::external_hw_entropy_stats();
        return format!(
            "online=0 vtd_domain=0 requests=0 entropy_bytes={} csprng_reseeds={}",
            bytes, reseeds
        );
    };
    let t = rng.telemetry();
    format!(
        "online=1 vtd_domain={} iova_active={} requests={} entropy_bytes={} csprng_reseeds={}",
        t.vtd_domain_id,
        u8::from(t.vtd_iova_active),
        t.requests_completed,
        t.entropy_bytes_harvested,
        t.csprng_reseeds
    )
}

pub(crate) fn init_virtio_gpu_and_hid_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
    iosurface_svc: &IoSurfaceRootService,
    gfx: &crate::intel_gpu_boot::GraphicsCoreHandles,
) {
    root_vfs
        .default_hid
        .attach_hid_system(Arc::clone(&gfx.hid_system));
    *PROD_HID_QUEUE_STATE.write() = Some(Arc::clone(&root_vfs.default_hid));
    HAS_PROD_HID_QUEUE_STATE.store(true, Ordering::Release);
    *PROD_HID_SYSTEM_STATE.write() = Some(Arc::clone(&gfx.hid_system));
    HAS_PROD_HID_SYSTEM_STATE.store(true, Ordering::Release);
    drv_iographics::register_display_bounds_change_hook(Some(prod_display_bounds_changed_hook));
    drv_iographics::register_hid_queue_bounds_change_hook(Some(prod_hid_queue_bounds_changed_hook));
    if let Some((gw, gh)) = gfx.gop_dims {
        root_vfs.default_hid.configure_screen_bounds(gw, gh);
    }
    drv_iographics::register_hid_port_wake_hook(rxnu_bsd::sched::ap_preempt::wake_hid_mach_port);

    let gpu_drv = VirtioGpuDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(gpu_drv.clone()) > 0 {
        if let Some(gpu) = gpu_drv.controller() {
            iosurface_svc.bind_virtio_gpu(Arc::clone(&gpu));
            // Only run the 64x64 dual-head scanout self-test when UEFI GOP owns the primary head;
            // in VirtIO-GPU primary mode (`gop_tree.is_none()`), preserve a clean UEFI->VirtIO
            // Apple boot logo transition with zero cyan test-box flash.
            if gfx.gop_tree.is_some() {
                if let (Ok((front_id, _, _, _)), Ok((back_id, _, _, _))) = (
                    iosurface_svc.create_surface(
                        64,
                        64,
                        4,
                        drv_virtio_gpu::IOSURFACE_PIXEL_FORMAT_BGRA,
                    ),
                    iosurface_svc.create_surface(
                        64,
                        64,
                        4,
                        drv_virtio_gpu::IOSURFACE_PIXEL_FORMAT_BGRA,
                    ),
                ) {
                    let _ = iosurface_svc.fill_surface_solid_bgra(front_id, 0xFF00_D4AA);
                    let _ = iosurface_svc.present_surface_to_scanout(front_id);

                    let _ = iosurface_svc.fill_surface_solid_bgra(back_id, 0xFF14_2038);
                    let _ =
                        iosurface_svc.fill_surface_rect_bgra(back_id, 16, 16, 32, 32, 0xFF40_E0D0);
                    let _ = iosurface_svc.present_surface_damage_rect(back_id, 16, 16, 32, 32);

                    let _ = iosurface_svc.install_hardware_cursor(640, 400, 1, 1);
                    let _ = iosurface_svc.move_hardware_cursor(720, 460);
                }
            }

            let tel = gpu.telemetry();
            if gfx.gop_dims.is_none() {
                root_vfs
                    .default_hid
                    .configure_screen_bounds(tel.display_width, tel.display_height);
            }
            *PROD_GPU_STATE.write() = Some(Arc::clone(&gpu));
            HAS_PROD_GPU_STATE.store(true, Ordering::Release);
            *PROD_IOSURFACE_STATE.write() = Some(iosurface_svc.clone());
            HAS_PROD_IOSURFACE_STATE.store(true, Ordering::Release);
            register_hw_display_edid_hooks(
                Some(prod_hw_display_edid_hook),
                Some(prod_hw_display_modes_hook),
                Some(prod_hw_display_switch_hook),
                Some(prod_hw_display_edid_summary_hook),
            );

            if gfx.gop_tree.is_none() {
                gfx.hid_system.set_cursor_bounds(IoGBounds {
                    minx: 0,
                    maxx: tel.display_width.min(i16::MAX as u32) as i16,
                    miny: 0,
                    maxy: tel.display_height.min(i16::MAX as u32) as i16,
                });
                let gpu_pci_parent = registry
                    .root()
                    .children()
                    .into_iter()
                    .find(|c| c.name() == "PCI0")
                    .and_then(|pci0| {
                        pci0.children()
                            .into_iter()
                            .find(|c| c.name().starts_with("pci1af4,1050@"))
                    });
                // Attach `AppleVirtIOFramebuffer@0` under `AppleVirtIOGPUDriver` (not directly
                // under `pci1af4,1050@1,0`) so `SPDisplaysReporter` walks up 1 level to
                // `AppleVirtIOGPUDriver` (avoiding duplicate PCI GPU cards) and finds
                // `AppleVirtIOFramebuffer@0` as its sole child matching `CGDisplayIOServicePort`.
                let fb_parent = gpu_pci_parent
                    .as_ref()
                    .and_then(|pci| {
                        pci.children()
                            .into_iter()
                            .find(|c| c.name() == "AppleVirtIOGPUDriver")
                    })
                    .or_else(|| gpu_pci_parent.clone())
                    .unwrap_or_else(|| Arc::clone(registry.root()));
                let virtio_fb = register_virtio_framebuffer_primary(
                    registry,
                    &fb_parent,
                    iosurface_svc.clone(),
                    Some(Arc::clone(&gpu)),
                    0,
                    Some(&gfx.wrangler),
                );
                let vram_bytes = virtio_fb.fb_service.backend().vram_size_bytes();
                let vram_kib = vram_bytes / 1024;
                if let Some(ref pci_node) = gpu_pci_parent {
                    let vram_mb = (vram_bytes / (1024 * 1024)).max(16) as u32;
                    let vram_total = (vram_mb as u64) * 1024 * 1024;
                    pci_node.set_property(
                        "model",
                        rxnu_osserialize::OsValue::Data(b"RXNU VirtIO-GPU 2D\0".to_vec()),
                    );
                    pci_node.set_property(
                        "VRAM,totalMB",
                        rxnu_osserialize::OsValue::u32(vram_mb),
                    );
                    pci_node.set_property(
                        "VRAM,totalsize",
                        rxnu_osserialize::OsValue::Data((vram_total as u32).to_le_bytes().to_vec()),
                    );
                }
                let mode_cnt = virtio_fb.fb_service.backend().display_modes().len();
                kprintln!(
                    "[pid 0: kernel_task] IOGraphics VirtIO-GPU 2D primary online: AppleVirtIOFramebuffer@0 {}x{}x32bpp VRAM={} KiB modes={} (seamless splash + multi-res HiDPI + adaptive dirty-rect VBL)",
                    tel.display_width,
                    tel.display_height,
                    vram_kib,
                    mode_cnt
                );
            } else if let Some(ref gop_fb) = gfx.gop_backend {
                // Keep the VirtIO-GPU scanout mirror available for explicit `/dev/gpu` on-demand
                // `sync_now()` queries, without scanning all 4 MiB of Bochs VGA BAR0 on every
                // 20 Hz VBlank tick when `AppleGOPFramebuffer@0` is the active display head.
                let mirror =
                    VirtioGopScanoutMirror::new(iosurface_svc.clone(), Some(Arc::clone(&gpu)));
                *PROD_GOP_MIRROR_STATE.write() = Some((Arc::clone(gop_fb), mirror));
                HAS_PROD_GOP_MIRROR_STATE.store(true, Ordering::Release);
                let (mw, mh, _) = gop_fb.effective_dimensions();
                kprintln!(
                    "[pid 0: kernel_task] Dual-Head GOP->VirtIO-GPU on-demand mirror registered: AppleGOPFramebuffer@0 ({}x{}) primary (zero-VBlank-overhead mode)",
                    mw,
                    mh
                );
            }
            let parsed_edid = gpu.parsed_edid();
            let tel = gpu.telemetry();
            let fsts = vtd.fault_status().unwrap_or(0);
            kprintln!(
                "[pid 0: kernel_task] VirtIO-GPU 2D 1af4:1050 online: {}x{} scanouts={}, double_buf={} flips={} dmg_flushes={} flushes={} ctrl_cmds={} cursorq_cmds={} cursor=({},{}) VT-d FSTS=0x{:x}",
                tel.display_width,
                tel.display_height,
                tel.num_scanouts,
                tel.double_buffered,
                tel.page_flips,
                tel.damage_rect_flushes,
                tel.scanout_flushes,
                tel.controlq_commands,
                tel.cursorq_commands,
                tel.cursor_x,
                tel.cursor_y,
                fsts
            );
            kprintln!(
                "[pid 0: kernel_task] VirtIO-GPU EDID {}.{} online: mfg={} monitor='{}' bytes={} preferred={}x{} modes={}",
                parsed_edid.version,
                parsed_edid.revision,
                parsed_edid.manufacturer_str(),
                parsed_edid.monitor_name,
                gpu.edid_blob().len(),
                parsed_edid.preferred_width,
                parsed_edid.preferred_height,
                parsed_edid.modes.len()
            );
        }
    }

    let hid_drv = VirtioHidDriver::new(Arc::clone(vtd), Arc::clone(&root_vfs.default_hid));
    let bound_hid = pci_mgr.register_driver(hid_drv.clone());
    if bound_hid > 0 {
        let _ = hid_drv.poll_all_devices();
        let (mut has_mouse, mut has_kbd) = (false, false);
        for d in hid_drv.devices() {
            if d.supports_ev_abs() {
                has_mouse = true;
                rxnu_bsd::nvram::set_kernel_nvram_data("lca_has_mouse", b"1");
            } else {
                has_kbd = true;
                rxnu_bsd::nvram::set_kernel_nvram_data("lca_has_keyboard", b"1");
            }
            kprintln!(
                "[pid 0: kernel_task] VirtIO-Input 1af4:1052 bound: '{}' ({}, DID={}, IOVA=0x{:x}, EV_ABS={})",
                d.device_name(),
                d.kind().as_str(),
                d.vtd_domain_id(),
                d.vtd_iova_base(),
                d.supports_ev_abs()
            );
        }
        if has_mouse && has_kbd {
            rxnu_bsd::nvram::set_kernel_nvram_data("lca_ignore_combo", b"1");
        }
    }
    *PROD_HID_STATE.write() = Some((hid_drv, Arc::clone(&root_vfs.default_hid)));
    HAS_PROD_HID_STATE.store(true, Ordering::Release);
    register_hw_hid_and_display_hooks(
        Some(prod_hw_hid_poll_hook),
        Some(prod_hw_hid_summary_hook),
        Some(prod_hw_gpu_summary_hook),
    );

    let rng_drv = VirtioRngDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(rng_drv.clone()) > 0 {
        if let Some(rng_dev) = rng_drv.controller() {
            let _ = rng_dev.harvest_and_reseed_csprng(VIRTIO_RNG_CHUNK_BYTES);
            let tel = rng_dev.telemetry();
            let fsts = vtd.fault_status().unwrap_or(0);
            kprintln!(
                "[pid 0: kernel_task] VirtIO-RNG 1af4:1044 online: DID={} IOVA=0x{:x} requests={} entropy_bytes={} reseeds={} VT-d FSTS=0x{:x}",
                tel.vtd_domain_id,
                tel.vtd_iova_base,
                tel.requests_completed,
                tel.entropy_bytes_harvested,
                tel.csprng_reseeds,
                fsts
            );
            *PROD_RNG_STATE.write() = Some(rng_dev);
            HAS_PROD_RNG_STATE.store(true, Ordering::Release);
        }
    }
    register_hw_rng_hooks(Some(prod_hw_rng_reseed_hook), Some(prod_hw_rng_summary_hook));
}
