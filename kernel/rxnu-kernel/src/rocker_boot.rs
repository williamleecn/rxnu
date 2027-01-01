#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M164 (`v31.4.0`) — Production PCIe Red Hat / QEMU `Rocker` Hardware OF-DPA Multi-Port
//! 10GbE OpenFlow Switch Controller (`-device rocker,id=rocker0,name=sw0,switch_id=0x52584e5500000033`,
//! PCI `1b36:0006`, Class `0x0280`, BAR0 `8 KiB` 32-Bit MMIO Registers + `32B` `RockerDescWire` /
//! `8B` `RockerTlvHdrWire` 64-Bit `CMD`/`EVENT`/`TX`/`RX` Bus-Master DMA Rings) Bootstrap under
//! Intel VT-d IOMMU (`Domain 33`, `IOVA 0x4A00_0000`), `AppleRockerOfDpaSwitch` `IORegistry`
//! Attachment, `/dev/rocker0` (`root_vfs.phase33.pci_rocker`) Provisioning, and Hardware Switch
//! Info + OF-DPA Flow Probe Hooks.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pci_rocker::{
    PciRockerController, PciRockerDriver, ROCKER_DMA_IOVA_BASE, VTD_ROCKER_DOMAIN_ID,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pci_rocker::register_pci_rocker_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_ROCKER_STATE: AtomicBool = AtomicBool::new(false);
static PROD_ROCKER_STATE: IrqRwLock<Option<Arc<PciRockerController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_rocker_state() -> Option<Arc<PciRockerController>> {
    if !HAS_PROD_ROCKER_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_ROCKER_STATE.read().clone()
}

fn prod_rocker_info() -> Option<(u32, u64, u32)> {
    let ctrl = get_prod_rocker_state()?;
    Some((
        ctrl.bogus_magic(),
        ctrl.switch_id(),
        ctrl.phys_port_count(),
    ))
}

fn prod_rocker_probe(cmd_type: u16) -> Option<u32> {
    let ctrl = get_prod_rocker_state()?;
    ctrl.stage_ofdpa_flow_probe(cmd_type).ok()
}

#[allow(dead_code)]
pub(crate) fn init_pci_rocker_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PciRockerDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let magic = ctrl.bogus_magic();
            let switch_id = ctrl.switch_id();
            let ports = ctrl.phys_port_count();
            {
                let mut g = PROD_ROCKER_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_ROCKER_STATE.store(true, Ordering::Release);
            }
            register_pci_rocker_hw_hooks(Some(prod_rocker_info), Some(prod_rocker_probe));
            root_vfs.phase33.pci_rocker.attach_pci_presence(
                true,
                magic,
                switch_id,
                ports,
                VTD_ROCKER_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] QEMU-Rocker-OFDPA-PCI 1b36:0006 online: DID={} IOVA=0x{:x} ports={} magic=0x{:08x} switch_id=0x{:016x} VT-d FSTS=0x{:x}",
                VTD_ROCKER_DOMAIN_ID,
                ROCKER_DMA_IOVA_BASE,
                ports,
                magic,
                switch_id,
                fsts
            );
        }
    }
}
