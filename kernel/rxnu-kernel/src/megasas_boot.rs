#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M154 (`v29.4.0`) — Production PCIe LSI Logic / Broadcom `MegaRAID SAS 2108` Enterprise RAID/SAS
//! HBA Controller (`-device megasas-gen2,id=megasas0`, PCI `1000:0079`, Class `0x0104`, BAR1 `16 KiB`
//! 64-Bit MMIO MFI Gen2 Doorbell/Scratchpad + `64B` `MFI_CMD_DCMD` & `16B` `MfiSge64Wire` Bus-Master
//! DMA) Bootstrap under Intel VT-d IOMMU (`Domain 31`, `IOVA 0x4800_0000`), `AppleLsiMegaSAS`
//! `IORegistry` Attachment, `/dev/megasas0` (`root_vfs.phase31.pci_megasas`) Provisioning, and Hardware
//! MFI Gen2 Info + DCMD Probe Hooks.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pci_megasas::{
    PciMegasasController, PciMegasasDriver, MEGASAS_DMA_IOVA_BASE, VTD_MEGASAS_DOMAIN_ID,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pci_megasas::{register_pci_megasas_hw_hooks, MFI_STAT_OK};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_MEGASAS_STATE: AtomicBool = AtomicBool::new(false);
static PROD_MEGASAS_STATE: IrqRwLock<Option<Arc<PciMegasasController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_megasas_state() -> Option<Arc<PciMegasasController>> {
    if !HAS_PROD_MEGASAS_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_MEGASAS_STATE.read().clone()
}

fn prod_megasas_info() -> Option<(u32, u16, u8)> {
    let ctrl = get_prod_megasas_state()?;
    Some((ctrl.fw_state_raw(), ctrl.max_fw_cmds(), ctrl.max_sge()))
}

fn prod_megasas_dcmd(opcode: u32) -> Option<u32> {
    let ctrl = get_prod_megasas_state()?;
    ctrl.submit_dcmd_probe(opcode).ok().map(|_| MFI_STAT_OK)
}

#[allow(dead_code)]
pub(crate) fn init_pci_megasas_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PciMegasasDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let fw_state = ctrl.fw_state_raw();
            let max_cmds = ctrl.max_fw_cmds();
            let max_sge = ctrl.max_sge();
            {
                let mut g = PROD_MEGASAS_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_MEGASAS_STATE.store(true, Ordering::Release);
            }
            register_pci_megasas_hw_hooks(Some(prod_megasas_info), Some(prod_megasas_dcmd));
            root_vfs.phase31.pci_megasas.attach_pci_presence(
                true,
                fw_state,
                max_cmds,
                max_sge,
                VTD_MEGASAS_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] LSI-MegaSAS-2108-PCI 1000:0079 online: DID={} IOVA=0x{:x} fw_state=0x{:08x} max_cmds={} max_sge={} VT-d FSTS=0x{:x}",
                VTD_MEGASAS_DOMAIN_ID,
                MEGASAS_DMA_IOVA_BASE,
                fw_state,
                max_cmds,
                max_sge,
                fsts
            );
        }
    }
}
