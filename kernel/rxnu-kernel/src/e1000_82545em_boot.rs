#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M199 (`v38.4.0`) — Production Secondary PCIe `Bus 7` (`00:1e.6` `pcie-root-port` `rp7`
//! `1b36:000c` -> `07:00.0`, 7-root-port 8-bus `Bus 0..=7` full ECAM topology) Intel `82545EM`
//! Copper Gigabit Ethernet Controller (`-netdev user,id=gbe82545_net0,net=10.0.9.0/24 -device e1000-82545em,id=gbe82545_0,netdev=gbe82545_net0,mac=52:54:00:80:86:0f,bus=rp7,romfile=`,
//! PCI `8086:100f`, pure MMIO `BAR0` `128 KiB` CSR + `EERD` `93C46` EEPROM + `MDIC` Marvell `88E1011`
//! PHY + 64-bit `RDBA/TDBA` Context/Data Ring Bus-Master DMA) Bootstrap under Intel VT-d IOMMU
//! (`Domain 40`, `IOVA 0x5100_0000`), `AppleIntel8254XEthernet` (`en6`) `IORegistry` Attachment,
//! and `/dev/em0` (`root_vfs.phase40.pci_e1000_82545em`) Provisioning.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pci_e1000_82545em::{
    EM82545_DMA_IOVA_BASE, PciE100082545emController, PciE100082545emDriver, VTD_E1000_82545EM_DOMAIN_ID,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pci_e1000_82545em::register_pci_e1000_82545em_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_EM82545_STATE: AtomicBool = AtomicBool::new(false);
static PROD_EM82545_STATE: IrqRwLock<Option<Arc<PciE100082545emController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_em82545_state() -> Option<Arc<PciE100082545emController>> {
    if !HAS_PROD_EM82545_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_EM82545_STATE.read().clone()
}

fn prod_em82545_info() -> Option<(u8, [u8; 6], u32, u64, u64)> {
    let ctrl = get_prod_em82545_state()?;
    Some(ctrl.controller_info())
}

fn prod_em82545_dma_probe(op: u32, payload_len: u32, probe_cookie: u64) -> Option<(u32, u32, u64)> {
    let ctrl = get_prod_em82545_state()?;
    ctrl.submit_dma_probe(op, payload_len, probe_cookie).ok()
}

#[allow(dead_code)]
pub(crate) fn init_pci_e1000_82545em_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PciE100082545emDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let bdf = ctrl.bdf();
            let (pci_bus, mac, speed_mbps, bar0_len_bytes, iova) = ctrl.controller_info();
            let effective_bus = if bdf.bus != 0 { bdf.bus } else { pci_bus };
            {
                let mut g = PROD_EM82545_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_EM82545_STATE.store(true, Ordering::Release);
            }
            register_pci_e1000_82545em_hw_hooks(
                Some(prod_em82545_info),
                Some(prod_em82545_dma_probe),
            );
            root_vfs.phase40.pci_e1000_82545em.attach_pci_presence(
                true,
                effective_bus,
                mac,
                speed_mbps as _,
                bar0_len_bytes as _,
                iova as _,
                VTD_E1000_82545EM_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] Intel-82545EM-GbE-PCI 8086:100f online: DID={} BDF={:02x}:{:02x}.{:x} IOVA=0x{:x} speed={}Mbps mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} VT-d FSTS=0x{:x}",
                VTD_E1000_82545EM_DOMAIN_ID,
                bdf.bus,
                bdf.device,
                bdf.function,
                EM82545_DMA_IOVA_BASE,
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
