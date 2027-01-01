#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M159 (`v30.4.0`) — Production PCIe LSI / Symbios Logic `53C895A` Ultra2 Wide SCSI I/O
//! Processor (`-device lsi53c895a,id=lsi0`, PCI `1000:0012`, Class `0x0100`, BAR1 `1 KiB` 32-Bit
//! MMIO Operating Registers + BAR2 `8 KiB` 32-Bit MMIO RISC SCRIPTS SRAM + `8B` `LsiScriptsInsnWire`
//! Bus-Master DMA) Bootstrap under Intel VT-d IOMMU (`Domain 32`, `IOVA 0x4900_0000`),
//! `AppleLsi53c895aSCSI` `IORegistry` Attachment, `/dev/lsi0` (`root_vfs.phase32.pci_lsi53c895a`)
//! Provisioning, and Hardware SCRIPTS Info + SCSI Inquiry Probe Hooks.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pci_lsi53c895a::{
    PciLsi53c895aController, PciLsi53c895aDriver, LSI53C_DMA_IOVA_BASE, VTD_LSI53C_DOMAIN_ID,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pci_lsi53c895a::register_pci_lsi53c895a_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_LSI53C_STATE: AtomicBool = AtomicBool::new(false);
static PROD_LSI53C_STATE: IrqRwLock<Option<Arc<PciLsi53c895aController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_lsi53c_state() -> Option<Arc<PciLsi53c895aController>> {
    if !HAS_PROD_LSI53C_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_LSI53C_STATE.read().clone()
}

fn prod_lsi53c_info() -> Option<(u8, u32, u32)> {
    let ctrl = get_prod_lsi53c_state()?;
    Some((
        ctrl.initiator_id(),
        ctrl.scratcha_signature(),
        ctrl.scripts_ram_bytes(),
    ))
}

fn prod_lsi53c_scripts(opcode: u8) -> Option<u32> {
    let ctrl = get_prod_lsi53c_state()?;
    ctrl.stage_scripts_probe(opcode).ok()
}

#[allow(dead_code)]
pub(crate) fn init_pci_lsi53c895a_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PciLsi53c895aDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let initiator = ctrl.initiator_id();
            let scratcha = ctrl.scratcha_signature();
            let sram_bytes = ctrl.scripts_ram_bytes();
            {
                let mut g = PROD_LSI53C_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_LSI53C_STATE.store(true, Ordering::Release);
            }
            register_pci_lsi53c895a_hw_hooks(Some(prod_lsi53c_info), Some(prod_lsi53c_scripts));
            root_vfs.phase32.pci_lsi53c895a.attach_pci_presence(
                true,
                initiator,
                scratcha,
                sram_bytes,
                VTD_LSI53C_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] LSI-53C895A-SCSI-PCI 1000:0012 online: DID={} IOVA=0x{:x} initiator={} scratcha=0x{:08x} sram={}B VT-d FSTS=0x{:x}",
                VTD_LSI53C_DOMAIN_ID,
                LSI53C_DMA_IOVA_BASE,
                initiator,
                scratcha,
                sram_bytes,
                fsts
            );
        }
    }
}
