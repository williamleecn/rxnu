#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M139 (`v26.4.0`) — Production PCIe Realtek `RTL8139C+` Fast Ethernet Controller
//! (`-netdev user,id=rtl0,net=10.0.6.0/24 -device rtl8139,id=rtl8139_0,netdev=rtl0,mac=52:54:00:10:ec:39`,
//! PCI `10ec:8139`, BAR1 `256B` MMIO + 4-Slot Rotating / `C+` Ring Bus-Master DMA) Bootstrap under
//! Intel VT-d IOMMU (`Domain 28`, `IOVA 0x4500_0000`), `AppleRTL8139Ethernet` `IORegistry` Attachment,
//! `/dev/rtl8139_0` (`root_vfs.phase28.pci_rtl8139`) Provisioning, and Hardware MAC + Link + TX Hooks.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pci_rtl8139::{
    PciRtl8139Controller, PciRtl8139Driver, RTL8139_DMA_IOVA_BASE, VTD_RTL8139_DOMAIN_ID,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pci_rtl8139::register_pci_rtl8139_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_RTL8139_STATE: AtomicBool = AtomicBool::new(false);
static PROD_RTL8139_STATE: IrqRwLock<Option<Arc<PciRtl8139Controller>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_rtl8139_state() -> Option<Arc<PciRtl8139Controller>> {
    if !HAS_PROD_RTL8139_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_RTL8139_STATE.read().clone()
}

fn prod_rtl8139_mac() -> Option<[u8; 6]> {
    let ctrl = get_prod_rtl8139_state()?;
    Some(ctrl.mac_address())
}

fn prod_rtl8139_link_speed() -> Option<(bool, u32)> {
    let ctrl = get_prod_rtl8139_state()?;
    Some((ctrl.is_link_up(), ctrl.link_speed_mbps()))
}

fn prod_rtl8139_tx_probe(frame: &[u8]) -> Option<usize> {
    let ctrl = get_prod_rtl8139_state()?;
    ctrl.transmit_probe_frame(frame).ok()
}

#[allow(dead_code)]
pub(crate) fn init_pci_rtl8139_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PciRtl8139Driver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let hw_rev = ctrl.hw_revision();
            let mac = ctrl.mac_address();
            let link_up = ctrl.is_link_up();
            let speed_mbps = ctrl.link_speed_mbps();
            {
                let mut g = PROD_RTL8139_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_RTL8139_STATE.store(true, Ordering::Release);
            }
            register_pci_rtl8139_hw_hooks(
                Some(prod_rtl8139_mac),
                Some(prod_rtl8139_link_speed),
                Some(prod_rtl8139_tx_probe),
            );
            root_vfs.phase28.pci_rtl8139.attach_pci_presence(
                true,
                hw_rev,
                mac,
                link_up,
                speed_mbps,
                VTD_RTL8139_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] Realtek-RTL8139-PCI 10ec:8139 online: DID={} IOVA=0x{:x} speed={}Mbps rev=0x{:02x} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} VT-d FSTS=0x{:x}",
                VTD_RTL8139_DOMAIN_ID,
                RTL8139_DMA_IOVA_BASE,
                speed_mbps,
                hw_rev,
                mac[0],
                mac[1],
                mac[2],
                mac[3],
                mac[4],
                mac[5],
                fsts
            );
        }
    }
}
