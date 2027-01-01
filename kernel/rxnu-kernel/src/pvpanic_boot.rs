#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M104 (`v19.4.0`) — Production PCIe QEMU `pvpanic-pci` (`-device pvpanic-pci,id=pvpanic0`,
//! PCI `1b36:0011`) Bootstrap under Intel VT-d IOMMU (`Domain 21`, `IOVA 0x3E00_0000`),
//! `AppleQemuPvPanic` `IORegistry` Attachment, `/dev/pvpanic0` (`root_vfs.phase21.pvpanic`)
//! Provisioning, and Non-Fatal `PVPANIC_CRASH_LOADED (0x02)` Hardware Bridge Hook.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pvpanic_pci::{
    PvPanicPciController, PvPanicPciDriver, PVPANIC_DMA_IOVA_BASE, VTD_PVPANIC_DOMAIN_ID,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pvpanic::{
    register_pvpanic_hw_hook, PVPANIC_HW_CMD_ARM_CRASH_LOADED, PVPANIC_HW_CMD_GET_CAPS,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_PVPANIC_STATE: AtomicBool = AtomicBool::new(false);
static PROD_PVPANIC_STATE: IrqRwLock<Option<Arc<PvPanicPciController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_pvpanic_state() -> Option<Arc<PvPanicPciController>> {
    if !HAS_PROD_PVPANIC_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_PVPANIC_STATE.read().clone()
}

fn prod_pvpanic_hw_hook(cmd: u32, _arg: u32) -> Option<u32> {
    let ctrl = get_prod_pvpanic_state()?;
    match cmd {
        PVPANIC_HW_CMD_ARM_CRASH_LOADED => ctrl.arm_crash_loaded().ok().map(|v| v as u32),
        PVPANIC_HW_CMD_GET_CAPS => Some(ctrl.host_caps() as u32),
        _ => None,
    }
}

#[allow(dead_code)]
pub(crate) fn init_pvpanic_pci_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PvPanicPciDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let caps = ctrl.host_caps();
            {
                let mut g = PROD_PVPANIC_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_PVPANIC_STATE.store(true, Ordering::Release);
            }
            register_pvpanic_hw_hook(Some(prod_pvpanic_hw_hook));
            root_vfs
                .phase21
                .pvpanic
                .attach_pci_presence(true, caps, VTD_PVPANIC_DOMAIN_ID);
            kprintln!(
                "[pid 0: kernel_task] QEMU-PvPanic-PCI 1b36:0011 online: DID={} IOVA=0x{:x} caps=0x{:x} VT-d FSTS=0x{:x}",
                VTD_PVPANIC_DOMAIN_ID,
                PVPANIC_DMA_IOVA_BASE,
                caps,
                fsts
            );
        }
    }
}
