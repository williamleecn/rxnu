#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M109 (`v20.4.0`) — Production PCIe QEMU `ivshmem-plain`
//! (`-object memory-backend-ram,size=1M,id=ivshm0 -device ivshmem-plain,id=ivshmem0,memdev=ivshm0`,
//! PCI `1af4:1110`) Bootstrap under Intel VT-d IOMMU (`Domain 22`, `IOVA 0x3F00_0000`),
//! `AppleQemuIvshmem` `IORegistry` Attachment, `/dev/ivshmem0` (`root_vfs.phase22.ivshmem`)
//! Provisioning, and BAR0 Doorbell + BAR2 Shared RAM Hardware Bridge Hooks.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_ivshmem_pci::{
    IvshmemPciController, IvshmemPciDriver, IVSHMEM_DMA_IOVA_BASE, VTD_IVSHMEM_DOMAIN_ID,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::ivshmem::register_ivshmem_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_IVSHMEM_STATE: AtomicBool = AtomicBool::new(false);
static PROD_IVSHMEM_STATE: IrqRwLock<Option<Arc<IvshmemPciController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_ivshmem_state() -> Option<Arc<IvshmemPciController>> {
    if !HAS_PROD_IVSHMEM_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_IVSHMEM_STATE.read().clone()
}

fn prod_ivshmem_doorbell(peer_id: u16, vector: u16) -> bool {
    let Some(ctrl) = get_prod_ivshmem_state() else {
        return false;
    };
    ctrl.ring_doorbell(peer_id, vector).is_ok()
}

fn prod_ivshmem_read_shm(offset: usize, dst: &mut [u8]) -> Option<usize> {
    let ctrl = get_prod_ivshmem_state()?;
    ctrl.read_shm_at(offset, dst).ok()
}

fn prod_ivshmem_write_shm(offset: usize, src: &[u8]) -> Option<usize> {
    let ctrl = get_prod_ivshmem_state()?;
    ctrl.write_shm_at(offset, src).ok()
}

#[allow(dead_code)]
pub(crate) fn init_ivshmem_pci_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = IvshmemPciDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let ivpos = ctrl.ivposition();
            let shm_bytes = ctrl.shm_size_bytes();
            {
                let mut g = PROD_IVSHMEM_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_IVSHMEM_STATE.store(true, Ordering::Release);
            }
            register_ivshmem_hw_hooks(
                Some(prod_ivshmem_doorbell),
                Some(prod_ivshmem_read_shm),
                Some(prod_ivshmem_write_shm),
            );
            root_vfs.phase22.ivshmem.attach_pci_presence(
                true,
                ivpos,
                shm_bytes,
                VTD_IVSHMEM_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] QEMU-Ivshmem-PCI 1af4:1110 online: DID={} IOVA=0x{:x} ivpos={} shm={}B VT-d FSTS=0x{:x}",
                VTD_IVSHMEM_DOMAIN_ID,
                IVSHMEM_DMA_IOVA_BASE,
                ivpos,
                shm_bytes,
                fsts
            );
        }
    }
}
