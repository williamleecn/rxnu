#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M174 (`v33.4.0`) — Production Secondary PCIe `Bus 2` (`00:1e.1` `pcie-root-port` `rp2`
//! `1b36:000c` -> `02:00.0`) Intel CXL 2.0 Type-3 Compute Express Link Memory Expander & Primary
//! Mailbox / HDM / DOE Controller (`-device cxl-type3,id=cxl0,...,bus=rp2,romfile=`, PCI `8086:0d93`,
//! Class `0x050210`, `BAR0` `64 KiB` HDM + `BAR2` `4 KiB` Primary Mailbox/LSA + `BAR4` `4 KiB` MSI-X)
//! Bootstrap under Intel VT-d IOMMU (`Domain 35`, `IOVA 0x4C00_0000`),
//! `AppleIntelCxlType3Controller` `IORegistry` Attachment, `/dev/cxl0`
//! (`root_vfs.phase35.pci_cxl_type3`) Provisioning, and Hardware Info + Mailbox Probe Hooks.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pci_cxl_type3::{
    PciCxlType3Controller, PciCxlType3Driver, CXL_TYPE3_DMA_IOVA_BASE, VTD_CXL_TYPE3_DOMAIN_ID,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pci_cxl_type3::register_pci_cxl_type3_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_CXL_TYPE3_STATE: AtomicBool = AtomicBool::new(false);
static PROD_CXL_TYPE3_STATE: IrqRwLock<Option<Arc<PciCxlType3Controller>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_cxl_type3_state() -> Option<Arc<PciCxlType3Controller>> {
    if !HAS_PROD_CXL_TYPE3_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_CXL_TYPE3_STATE.read().clone()
}

fn prod_cxl_type3_info() -> Option<(u8, u32, u32, u64, u64)> {
    let ctrl = get_prod_cxl_type3_state()?;
    Some(ctrl.controller_info())
}

fn prod_cxl_type3_probe(opcode: u16, payload_in_len: u16) -> Option<(u32, u32, u64)> {
    let ctrl = get_prod_cxl_type3_state()?;
    ctrl.probe_mailbox_command(opcode, payload_in_len).ok()
}

#[allow(dead_code)]
pub(crate) fn init_pci_cxl_type3_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PciCxlType3Driver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let bdf = ctrl.bdf();
            let (pci_bus, total_mem_mb, lsa_size_kb, serial_number, iova) = ctrl.controller_info();
            let effective_bus = if bdf.bus != 0 { bdf.bus } else { pci_bus };
            {
                let mut g = PROD_CXL_TYPE3_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_CXL_TYPE3_STATE.store(true, Ordering::Release);
            }
            register_pci_cxl_type3_hw_hooks(Some(prod_cxl_type3_info), Some(prod_cxl_type3_probe));
            root_vfs.phase35.pci_cxl_type3.attach_pci_presence(
                true,
                effective_bus,
                total_mem_mb,
                lsa_size_kb,
                serial_number,
                iova,
                VTD_CXL_TYPE3_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] Intel-CXL-Type3-PCI 8086:0d93 online: DID={} BDF={:02x}:{:02x}.{:x} IOVA=0x{:x} mem_mb={} lsa_kb={} sn=0x{:016x} VT-d FSTS=0x{:x}",
                VTD_CXL_TYPE3_DOMAIN_ID,
                bdf.bus,
                bdf.device,
                bdf.function,
                CXL_TYPE3_DMA_IOVA_BASE,
                total_mem_mb,
                lsa_size_kb,
                serial_number,
                fsts
            );
        }
    }
}
