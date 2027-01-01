#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M134 (`v25.4.0`) — Production PCIe VMware `vmxnet3` `10GbE` Paravirtual Ethernet Controller
//! (`-netdev user,id=net3,net=10.0.5.0/24 -device vmxnet3,id=vmxnet0,netdev=net3,mac=52:54:00:15:ad:07`,
//! PCI `15ad:07b0`, BAR0 `PT` + BAR1 `VD` MMIO) Bootstrap under Intel VT-d IOMMU (`Domain 27`,
//! `IOVA 0x4400_0000`), `AppleVMXNET3Ethernet` `IORegistry` Attachment, `/dev/vmxnet0`
//! (`root_vfs.phase27.pci_vmxnet3`) Provisioning, and Hardware MAC + `10GbE` Link + TX Ring Doorbell Hooks.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pci_vmxnet3::{
    PciVmxnet3Controller, PciVmxnet3Driver, VMXNET3_DMA_IOVA_BASE, VTD_VMXNET3_DOMAIN_ID,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pci_vmxnet3::register_pci_vmxnet3_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_VMXNET3_STATE: AtomicBool = AtomicBool::new(false);
static PROD_VMXNET3_STATE: IrqRwLock<Option<Arc<PciVmxnet3Controller>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_vmxnet3_state() -> Option<Arc<PciVmxnet3Controller>> {
    if !HAS_PROD_VMXNET3_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_VMXNET3_STATE.read().clone()
}

fn prod_vmxnet3_mac() -> Option<[u8; 6]> {
    let ctrl = get_prod_vmxnet3_state()?;
    Some(ctrl.mac_address())
}

fn prod_vmxnet3_link_speed() -> Option<(bool, u32)> {
    let ctrl = get_prod_vmxnet3_state()?;
    Some((ctrl.is_link_up(), ctrl.link_speed_mbps()))
}

fn prod_vmxnet3_tx_probe(frame: &[u8]) -> Option<usize> {
    let ctrl = get_prod_vmxnet3_state()?;
    ctrl.transmit_probe_frame(frame).ok()
}

#[allow(dead_code)]
pub(crate) fn init_pci_vmxnet3_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PciVmxnet3Driver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let ver_mask = ctrl.ver_mask();
            let mac = ctrl.mac_address();
            let link_up = ctrl.is_link_up();
            let speed_mbps = ctrl.link_speed_mbps();
            {
                let mut g = PROD_VMXNET3_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_VMXNET3_STATE.store(true, Ordering::Release);
            }
            register_pci_vmxnet3_hw_hooks(
                Some(prod_vmxnet3_mac),
                Some(prod_vmxnet3_link_speed),
                Some(prod_vmxnet3_tx_probe),
            );
            root_vfs.phase27.pci_vmxnet3.attach_pci_presence(
                true,
                ver_mask,
                mac,
                link_up,
                speed_mbps,
                VTD_VMXNET3_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] VMware-VMXNET3-PCI 15ad:07b0 online: DID={} IOVA=0x{:x} speed={}Mbps mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} VT-d FSTS=0x{:x}",
                VTD_VMXNET3_DOMAIN_ID,
                VMXNET3_DMA_IOVA_BASE,
                speed_mbps,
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
