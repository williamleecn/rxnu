#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M129 (`v24.4.0`) — Production PCIe Intel Corporation 82801I (ICH9 Family) USB 2.0 EHCI
//! High-Speed (`480 Mb/s`) Host Controller (`-device ich9-usb-ehci1,id=ehci0 -device usb-tablet,bus=ehci0.0,id=ehcitab0`,
//! PCI `8086:293a`) Bootstrap under Intel VT-d IOMMU (`Domain 26`, `IOVA 0x4300_0000`),
//! `AppleUSBEHCI` `IORegistry` Attachment, `/dev/ehci0` (`root_vfs.phase26.pci_ehci`) Provisioning,
//! and Hardware Microframe + Root Hub Port Status + USB 2.0 Async QH/qTD Descriptor Bridge Hooks.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pci_ehci::{PciEhciController, PciEhciDriver, EHCI_DMA_IOVA_BASE, VTD_EHCI_DOMAIN_ID};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pci_ehci::register_pci_ehci_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_EHCI_STATE: AtomicBool = AtomicBool::new(false);
static PROD_EHCI_STATE: IrqRwLock<Option<Arc<PciEhciController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_ehci_state() -> Option<Arc<PciEhciController>> {
    if !HAS_PROD_EHCI_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_EHCI_STATE.read().clone()
}

fn prod_ehci_uframe() -> Option<u16> {
    let ctrl = get_prod_ehci_state()?;
    ctrl.sample_microframe_index().ok()
}

fn prod_ehci_port_status(port_idx: u8) -> Option<u32> {
    let ctrl = get_prod_ehci_state()?;
    ctrl.read_port_status(port_idx).ok()
}

fn prod_ehci_get_dev_desc(port_idx: u8) -> Option<[u8; 18]> {
    let ctrl = get_prod_ehci_state()?;
    ctrl.run_async_get_device_desc(port_idx).ok()
}

#[allow(dead_code)]
pub(crate) fn init_pci_ehci_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PciEhciDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let hci_ver = ctrl.hci_version();
            let ports = ctrl.num_ports();
            let connected = ctrl.connected_ports_mask();
            {
                let mut g = PROD_EHCI_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_EHCI_STATE.store(true, Ordering::Release);
            }
            register_pci_ehci_hw_hooks(
                Some(prod_ehci_uframe),
                Some(prod_ehci_port_status),
                Some(prod_ehci_get_dev_desc),
            );
            root_vfs.phase26.pci_ehci.attach_pci_presence(
                true,
                hci_ver,
                ports,
                connected,
                VTD_EHCI_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] Intel-ICH9-EHCI-PCI 8086:293a online: DID={} IOVA=0x{:x} hci=0x{:04x} ports={} connected=0x{:x} VT-d FSTS=0x{:x}",
                VTD_EHCI_DOMAIN_ID,
                EHCI_DMA_IOVA_BASE,
                hci_ver,
                ports,
                connected,
                fsts
            );
        }
    }
}
