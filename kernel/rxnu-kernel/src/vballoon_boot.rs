//! Stage M84 (`v15.4.0`) — Production PCIe VirtIO 1.0 Modern Dynamic Memory Balloon (`virtio-balloon-pci`
//! `1af4:1045` / `1af4:1002`) Bootstrap under Intel VT-d IOMMU (`Domain 17`, `IOVA 0x3A00_0000`),
//! `AppleVirtIOBalloon` `IORegistry` Attachment, `/dev/vballoon0` Provisioning, and Hardware Bridge Hooks.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_virtio_balloon::{VirtioBalloonController, VirtioBalloonDriver, VIRTIO_BALLOON_IOVA_BASE};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::vballoon::register_hw_vballoon_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_VBALLOON_STATE: AtomicBool = AtomicBool::new(false);
static PROD_VBALLOON_STATE: IrqRwLock<Option<Arc<VirtioBalloonController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_vballoon_state() -> Option<Arc<VirtioBalloonController>> {
    if !HAS_PROD_VBALLOON_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_VBALLOON_STATE.read().clone()
}

fn prod_hw_vballoon_inflate(pfns: &[u32]) -> bool {
    let Some(ctrl) = get_prod_vballoon_state() else {
        return false;
    };
    ctrl.inflate_pfns(pfns).is_ok()
}

fn prod_hw_vballoon_deflate(pfns: &[u32]) -> bool {
    let Some(ctrl) = get_prod_vballoon_state() else {
        return false;
    };
    ctrl.deflate_pfns(pfns).is_ok()
}

fn prod_hw_vballoon_set_actual(actual_pages: u32) -> bool {
    let Some(ctrl) = get_prod_vballoon_state() else {
        return false;
    };
    ctrl.write_actual_pages(actual_pages).is_ok()
}

pub(crate) fn init_virtio_balloon_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let vballoon_drv = VirtioBalloonDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(vballoon_drv.clone()) > 0 {
        if let Some(ctrl) = vballoon_drv.controller() {
            let snap = ctrl.telemetry_snapshot();
            {
                let mut g = PROD_VBALLOON_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_VBALLOON_STATE.store(true, Ordering::Release);
            }
            register_hw_vballoon_hooks(
                Some(prod_hw_vballoon_inflate),
                Some(prod_hw_vballoon_deflate),
                Some(prod_hw_vballoon_set_actual),
            );
            root_vfs.vballoon.set_hw_attached(true);
            let fsts = vtd.fault_status().unwrap_or(0);
            kprintln!(
                "[pid 0: kernel_task] VirtIO-Balloon 1af4:1045 online: DID=17 IOVA=0x{:x} target={} actual={} oom_deflate={} VT-d FSTS=0x{:x}",
                VIRTIO_BALLOON_IOVA_BASE,
                snap.target_pages,
                snap.actual_pages,
                u8::from(snap.deflate_on_oom),
                fsts
            );
        }
    }
}
