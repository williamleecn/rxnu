#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M149 (`v28.4.0`) — Production PCIe Intel ICH9 Secondary High-Speed (`480 Mb/s`) USB 2.0 EHCI
//! Host Controller (`-device ich9-usb-ehci2,id=ehci1 -device usb-mouse,bus=ehci1.0,port=1,id=ehcimouse1`
//! `-device usb-kbd,bus=ehci1.0,port=2,id=ehcikbd1`, PCI `8086:293c`, BAR0 `4 KiB` MMIO + `1024`-Entry
//! `PERIODICLISTBASE` Interrupt `QH/qTD` & Isochronous `iTD` Bus-Master DMA) Bootstrap under Intel VT-d
//! IOMMU (`Domain 30`, `IOVA 0x4700_0000`), `AppleUSBEHCIPCI2` `IORegistry` Attachment, `/dev/ehci1`
//! (`root_vfs.phase30.pci_ehci2`) Provisioning, and Hardware Root Hub + Periodic Schedule Poll Hooks.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pci_ehci2::{
    PciEhci2Controller, PciEhci2Driver, EHCI2_DMA_IOVA_BASE, VTD_EHCI2_DOMAIN_ID,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pci_ehci2::register_pci_ehci2_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use rxnu_hal::sync::IrqSpinLock;

static PROD_EHCI2_STATE: IrqSpinLock<Option<Arc<PciEhci2Controller>>> = IrqSpinLock::new(None);

fn prod_ehci2_ports() -> Option<(u16, u8, u32)> {
    let ctrl = PROD_EHCI2_STATE.lock().clone()?;
    Some((
        ctrl.hci_version(),
        ctrl.num_ports(),
        ctrl.connected_port_mask(),
    ))
}

fn prod_ehci2_poll_periodic() -> Option<u32> {
    let ctrl = PROD_EHCI2_STATE.lock().clone()?;
    ctrl.poll_periodic_schedule().ok()
}

#[allow(dead_code)]
pub(crate) fn init_pci_ehci2_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PciEhci2Driver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let hci_ver = ctrl.hci_version();
            let ports = ctrl.num_ports();
            let connected = ctrl.connected_port_mask();
            *PROD_EHCI2_STATE.lock() = Some(Arc::clone(&ctrl));
            register_pci_ehci2_hw_hooks(Some(prod_ehci2_ports), Some(prod_ehci2_poll_periodic));
            root_vfs.phase30.pci_ehci2.attach_pci_presence(
                true,
                hci_ver,
                ports,
                connected,
                VTD_EHCI2_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] Intel-ICH9-EHCI2-PCI 8086:293c online: DID={} IOVA=0x{:x} hci=0x{:04x} ports={} connected=0x{:x} VT-d FSTS=0x{:x}",
                VTD_EHCI2_DOMAIN_ID,
                EHCI2_DMA_IOVA_BASE,
                hci_ver,
                ports,
                connected,
                fsts
            );
        }
    }
}
