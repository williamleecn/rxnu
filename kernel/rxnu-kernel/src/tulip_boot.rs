#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M144 (`v27.4.0`) — Production PCIe DECchip `21143` (`tulip`) Fast Ethernet Controller
//! (`-netdev user,id=tulip_net0,net=10.0.7.0/24 -device tulip,id=tulip0,netdev=tulip_net0,mac=52:54:00:10:11:19`,
//! PCI `1011:0019`, BAR1 `128B` `CSR0..CSR15` MMIO + `192B` Setup Frame & 16-Byte Dual-Ring Bus-Master DMA)
//! Bootstrap under Intel VT-d IOMMU (`Domain 29`, `IOVA 0x4600_0000`), `AppleTulipEthernet` `IORegistry`
//! Attachment, `/dev/tulip0` (`root_vfs.phase29.pci_tulip`) Provisioning, and Hardware MAC + Link + TX Hooks.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pci_tulip::{
    PciTulipController, PciTulipDriver, TULIP_DMA_IOVA_BASE, VTD_TULIP_DOMAIN_ID,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pci_tulip::register_pci_tulip_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_TULIP_STATE: AtomicBool = AtomicBool::new(false);
static PROD_TULIP_STATE: IrqRwLock<Option<Arc<PciTulipController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_tulip_state() -> Option<Arc<PciTulipController>> {
    if !HAS_PROD_TULIP_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_TULIP_STATE.read().clone()
}

fn prod_tulip_mac() -> Option<[u8; 6]> {
    let ctrl = get_prod_tulip_state()?;
    Some(ctrl.mac_address())
}

fn prod_tulip_link_speed() -> Option<(bool, u32)> {
    let ctrl = get_prod_tulip_state()?;
    Some((ctrl.is_link_up(), ctrl.link_speed_mbps()))
}

fn prod_tulip_tx_probe(frame: &[u8]) -> Option<usize> {
    let ctrl = get_prod_tulip_state()?;
    ctrl.transmit_probe_frame(frame).ok()
}

#[allow(dead_code)]
pub(crate) fn init_pci_tulip_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PciTulipDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let csr5_status = ctrl.csr5_status();
            let mac = ctrl.mac_address();
            let link_up = ctrl.is_link_up();
            let speed_mbps = ctrl.link_speed_mbps();
            {
                let mut g = PROD_TULIP_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_TULIP_STATE.store(true, Ordering::Release);
            }
            register_pci_tulip_hw_hooks(
                Some(prod_tulip_mac),
                Some(prod_tulip_link_speed),
                Some(prod_tulip_tx_probe),
            );
            root_vfs.phase29.pci_tulip.attach_pci_presence(
                true,
                csr5_status,
                mac,
                link_up,
                speed_mbps,
                VTD_TULIP_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] DEC-Tulip-21143-PCI 1011:0019 online: DID={} IOVA=0x{:x} speed={}Mbps csr5=0x{:08x} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} VT-d FSTS=0x{:x}",
                VTD_TULIP_DOMAIN_ID,
                TULIP_DMA_IOVA_BASE,
                speed_mbps,
                csr5_status,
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
