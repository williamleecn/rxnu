#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M194 (`v37.4.0`) — Production Secondary PCIe `Bus 6` (`00:1e.5` `pcie-root-port` `rp6`
//! `1b36:000c` -> `06:00.0`, 6-root-port 7-bus topology) LSI Logic `SAS1068` Fusion-MPT 8-Port
//! SAS HBA Controller (`-device mptsas1068,id=mptsas0,sas_address=0x52584e5500000039,bus=rp6,romfile=`,
//! PCI `1000:0054`, pure MMIO `BAR1` `16 KiB` MPI Doorbell / Request-Reply Post FIFO + `BAR2`
//! `64 KiB` Diag + `SGESimple64` Bus-Master DMA) Bootstrap under Intel VT-d IOMMU (`Domain 39`,
//! `IOVA 0x5000_0000`), `AppleLSIFusionMPTController` `IORegistry` Attachment, and `/dev/mptsas0`
//! (`root_vfs.phase39.pci_mptsas`) Provisioning.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pci_mptsas::{
    MPTSAS_DMA_IOVA_BASE, PciMptsasController, PciMptsasDriver, VTD_MPTSAS_DOMAIN_ID,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pci_mptsas::register_pci_mptsas_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_MPTSAS_STATE: AtomicBool = AtomicBool::new(false);
static PROD_MPTSAS_STATE: IrqRwLock<Option<Arc<PciMptsasController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_mptsas_state() -> Option<Arc<PciMptsasController>> {
    if !HAS_PROD_MPTSAS_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_MPTSAS_STATE.read().clone()
}

fn prod_mptsas_info() -> Option<(u8, u64, u64, u64, u64)> {
    let ctrl = get_prod_mptsas_state()?;
    let (pci_bus, sas_address, bar1_len_bytes, target0_blocks, iova) = ctrl.controller_info();
    Some((
        pci_bus,
        sas_address,
        bar1_len_bytes as u64,
        target0_blocks as u64,
        iova,
    ))
}

fn prod_mptsas_dma_probe(op: u32, target_id: u32, probe_tag: u64) -> Option<(u32, u32, u64)> {
    let ctrl = get_prod_mptsas_state()?;
    ctrl.submit_dma_probe(op, target_id, probe_tag).ok()
}

#[allow(dead_code)]
pub(crate) fn init_pci_mptsas_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PciMptsasDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let bdf = ctrl.bdf();
            let (pci_bus, sas_address, bar1_len_bytes, target0_blocks, iova) = ctrl.controller_info();
            let effective_bus = if bdf.bus != 0 { bdf.bus } else { pci_bus };
            {
                let mut g = PROD_MPTSAS_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_MPTSAS_STATE.store(true, Ordering::Release);
            }
            register_pci_mptsas_hw_hooks(
                Some(prod_mptsas_info),
                Some(prod_mptsas_dma_probe),
            );
            root_vfs.phase39.pci_mptsas.attach_pci_presence(
                true,
                effective_bus,
                sas_address,
                bar1_len_bytes as u64,
                target0_blocks as u64,
                iova,
                VTD_MPTSAS_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] LSI-MPTSAS-1068-PCI 1000:0054 online: DID={} BDF={:02x}:{:02x}.{:x} IOVA=0x{:x} sas_addr=0x{:016x} bar1={}B blocks={} VT-d FSTS=0x{:x}",
                VTD_MPTSAS_DOMAIN_ID,
                bdf.bus,
                bdf.device,
                bdf.function,
                MPTSAS_DMA_IOVA_BASE,
                sas_address,
                bar1_len_bytes,
                target0_blocks,
                fsts
            );
        }
    }
}
