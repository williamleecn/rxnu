#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M124 (`v23.4.0`) — Production PCIe Apple Inc. KeyLargo / Intrepid USB 1.1 OHCI Host
//! Controller (`-device pci-ohci,id=ohci0 -device usb-kbd,bus=ohci0.0,id=ohcikbd0`, PCI `106b:003f`)
//! Bootstrap under Intel VT-d IOMMU (`Domain 25`, `IOVA 0x4200_0000`), `AppleUSBOHCI` `IORegistry`
//! Attachment, `/dev/ohci0` (`root_vfs.phase25.pci_ohci`) Provisioning, and Hardware HCCA Frame +
//! Root Hub Port Status + USB 1.1 Device Descriptor Control Transfer Bridge Hooks.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pci_ohci::{PciOhciController, PciOhciDriver, OHCI_DMA_IOVA_BASE, VTD_OHCI_DOMAIN_ID};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pci_ohci::register_pci_ohci_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_OHCI_STATE: AtomicBool = AtomicBool::new(false);
static PROD_OHCI_STATE: IrqRwLock<Option<Arc<PciOhciController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_ohci_state() -> Option<Arc<PciOhciController>> {
    if !HAS_PROD_OHCI_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_OHCI_STATE.read().clone()
}

fn prod_ohci_frame_num() -> Option<u16> {
    let ctrl = get_prod_ohci_state()?;
    ctrl.sample_frame_number().ok()
}

fn prod_ohci_port_status(port_idx: u8) -> Option<u32> {
    let ctrl = get_prod_ohci_state()?;
    ctrl.read_port_status(port_idx).ok()
}

fn prod_ohci_get_dev_desc(port_idx: u8) -> Option<[u8; 18]> {
    let ctrl = get_prod_ohci_state()?;
    ctrl.run_control_get_device_desc(port_idx).ok()
}

#[allow(dead_code)]
pub(crate) fn init_pci_ohci_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PciOhciDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let rev = ctrl.revision();
            let ports = ctrl.num_ports();
            let connected = ctrl.connected_ports_mask();
            {
                let mut g = PROD_OHCI_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_OHCI_STATE.store(true, Ordering::Release);
            }
            register_pci_ohci_hw_hooks(
                Some(prod_ohci_frame_num),
                Some(prod_ohci_port_status),
                Some(prod_ohci_get_dev_desc),
            );
            root_vfs.phase25.pci_ohci.attach_pci_presence(
                true,
                rev,
                ports,
                connected,
                VTD_OHCI_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] Apple-USB-OHCI-PCI 106b:003f online: DID={} IOVA=0x{:x} rev=0x{:02x} ports={} connected=0x{:x} VT-d FSTS=0x{:x}",
                VTD_OHCI_DOMAIN_ID,
                OHCI_DMA_IOVA_BASE,
                rev,
                ports,
                connected,
                fsts
            );
        }
    }
}
