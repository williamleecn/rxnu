#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M169 (`v32.4.0`) — Production Secondary PCIe `Bus 1` (`00:1e.0` `pcie-root-port`
//! `1b36:000c` -> `01:00.0`) VMware `PVSCSI` Paravirtual Multi-Ring SCSI Controller
//! (`-device pvscsi,id=pvscsi0,bus=rp1`, PCI `15ad:07c0`, Class `0x0100`, BAR0 `32 KiB` 32-Bit
//! MMIO Registers + 64-Bit PPN `PVSCSIRingsState` / `128B` Request / `32B` Completion Bus-Master
//! DMA Rings) Bootstrap under Intel VT-d IOMMU (`Domain 34`, `IOVA 0x4B00_0000`),
//! `AppleVMwarePVSCSI` `IORegistry` Attachment, `/dev/pvscsi0` (`root_vfs.phase34.pci_pvscsi`)
//! Provisioning, and Hardware Info + SPC-3 `INQUIRY` DMA Probe Hooks.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pci_pvscsi::{
    PciPvscsiController, PciPvscsiDriver, PVSCSI_DMA_IOVA_BASE, VTD_PVSCSI_DOMAIN_ID,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pci_pvscsi::register_pci_pvscsi_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_PVSCSI_STATE: AtomicBool = AtomicBool::new(false);
static PROD_PVSCSI_STATE: IrqRwLock<Option<Arc<PciPvscsiController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_pvscsi_state() -> Option<Arc<PciPvscsiController>> {
    if !HAS_PROD_PVSCSI_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_PVSCSI_STATE.read().clone()
}

fn prod_pvscsi_info() -> Option<(u8, u32, u32, u64)> {
    let ctrl = get_prod_pvscsi_state()?;
    Some(ctrl.controller_info())
}

fn prod_pvscsi_probe(cdb_opcode: u8, target_id: u8, alloc_len: u32) -> Option<(u32, u32)> {
    let ctrl = get_prod_pvscsi_state()?;
    ctrl.probe_inquiry_dma(cdb_opcode, target_id, alloc_len).ok()
}

#[allow(dead_code)]
pub(crate) fn init_pci_pvscsi_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PciPvscsiDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let bdf = ctrl.bdf();
            let req_slots = ctrl.req_ring_slots();
            let cmp_slots = ctrl.cmp_ring_slots();
            let iova = ctrl.dma_iova_base();
            {
                let mut g = PROD_PVSCSI_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_PVSCSI_STATE.store(true, Ordering::Release);
            }
            register_pci_pvscsi_hw_hooks(Some(prod_pvscsi_info), Some(prod_pvscsi_probe));
            root_vfs.phase34.pci_pvscsi.attach_pci_presence(
                true,
                bdf.bus,
                req_slots,
                cmp_slots,
                iova,
                VTD_PVSCSI_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] VMware-PVSCSI-PCI 15ad:07c0 online: DID={} BDF={:02x}:{:02x}.{:x} IOVA=0x{:x} req_slots={} cmp_slots={} VT-d FSTS=0x{:x}",
                VTD_PVSCSI_DOMAIN_ID,
                bdf.bus,
                bdf.device,
                bdf.function,
                PVSCSI_DMA_IOVA_BASE,
                req_slots,
                cmp_slots,
                fsts
            );
        }
    }
}
