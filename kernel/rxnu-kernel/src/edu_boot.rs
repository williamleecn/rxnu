#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M119 (`v22.4.0`) — Production PCIe QEMU `edu`
//! (`-device edu,id=edu0,dma_mask=0xffffffffffffffff`, PCI `1234:11e8`) Bootstrap under Intel VT-d
//! IOMMU (`Domain 24`, `IOVA 0x4100_0000`), `AppleQemuEduAccelerator` `IORegistry` Attachment,
//! `/dev/edu0` (`root_vfs.phase24.pci_edu`) Provisioning, and Hardware Liveness + Factorial +
//! Bus-Master 4 KiB SRAM DMA Bridge Hooks.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pci_edu::{PciEduController, PciEduDriver, EDU_DMA_IOVA_BASE, VTD_EDU_DOMAIN_ID};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pci_edu::register_pci_edu_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_EDU_STATE: AtomicBool = AtomicBool::new(false);
static PROD_EDU_STATE: IrqRwLock<Option<Arc<PciEduController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_edu_state() -> Option<Arc<PciEduController>> {
    if !HAS_PROD_EDU_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_EDU_STATE.read().clone()
}

fn prod_edu_liveness(input: u32) -> Option<u32> {
    let ctrl = get_prod_edu_state()?;
    ctrl.check_liveness(input).ok()
}

fn prod_edu_factorial(n: u32) -> Option<u32> {
    let ctrl = get_prod_edu_state()?;
    ctrl.compute_factorial(n).ok()
}

fn prod_edu_dma_read(offset: usize, dst: &mut [u8]) -> Option<usize> {
    let ctrl = get_prod_edu_state()?;
    ctrl.dma_read_sram(offset, dst).ok()
}

fn prod_edu_dma_write(offset: usize, src: &[u8]) -> Option<usize> {
    let ctrl = get_prod_edu_state()?;
    ctrl.dma_write_sram(offset, src).ok()
}

#[allow(dead_code)]
pub(crate) fn init_pci_edu_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PciEduDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let hw_ident = ctrl.hw_ident();
            let liveness_ok = ctrl.is_liveness_ok();
            {
                let mut g = PROD_EDU_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_EDU_STATE.store(true, Ordering::Release);
            }
            register_pci_edu_hw_hooks(
                Some(prod_edu_liveness),
                Some(prod_edu_factorial),
                Some(prod_edu_dma_read),
                Some(prod_edu_dma_write),
            );
            root_vfs.phase24.pci_edu.attach_pci_presence(
                true,
                hw_ident,
                VTD_EDU_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] QEMU-EDU-PCI 1234:11e8 online: DID={} IOVA=0x{:x} ident=0x{:x} liveness={} VT-d FSTS=0x{:x}",
                VTD_EDU_DOMAIN_ID,
                EDU_DMA_IOVA_BASE,
                hw_ident,
                liveness_ok as u8,
                fsts
            );
        }
    }
}
