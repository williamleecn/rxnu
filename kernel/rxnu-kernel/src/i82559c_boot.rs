#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M189 (`v36.4.0`) — Production Secondary PCIe `Bus 5` (`00:1e.4` `pcie-root-port` `rp5`
//! `1b36:000c` -> `05:00.0`, 5-root-port 6-bus topology) Intel `82559C` PRO/100+ Fast Ethernet
//! Controller (`-netdev user,id=fxp_net0,net=10.0.8.0/24 -device i82559c,id=fxp0,netdev=fxp_net0,mac=52:54:00:80:86:29,bus=rp5,romfile=`,
//! PCI `8086:1229`, pure MMIO `BAR0` `4 KiB` CSR + `BAR2` `128 KiB` Flash + `PORT_SELFTEST` /
//! `CU` `CBL` / `RU` `RFA` Bus-Master DMA) Bootstrap under Intel VT-d IOMMU (`Domain 38`,
//! `IOVA 0x4F00_0000`), `AppleIntel8255xEthernet` (`en5`) `IORegistry` Attachment, and
//! `/dev/fxp0` (`root_vfs.phase38.pci_i82559c`) Provisioning.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pci_i82559c::{
    I82559C_DMA_IOVA_BASE, PciI82559cController, PciI82559cDriver, VTD_I82559C_DOMAIN_ID,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pci_i82559c::register_pci_i82559c_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_I82559C_STATE: AtomicBool = AtomicBool::new(false);
static PROD_I82559C_STATE: IrqRwLock<Option<Arc<PciI82559cController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_i82559c_state() -> Option<Arc<PciI82559cController>> {
    if !HAS_PROD_I82559C_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_I82559C_STATE.read().clone()
}

fn prod_i82559c_info() -> Option<(u8, [u8; 6], u16, u64, u64)> {
    let ctrl = get_prod_i82559c_state()?;
    Some(ctrl.controller_info())
}

fn prod_i82559c_dma_probe(op: u32, payload_len: u32, probe_cookie: u64) -> Option<(u32, u32, u64)> {
    let ctrl = get_prod_i82559c_state()?;
    ctrl.submit_dma_probe(op, payload_len, probe_cookie).ok()
}

#[allow(dead_code)]
pub(crate) fn init_pci_i82559c_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PciI82559cDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let bdf = ctrl.bdf();
            let (pci_bus, mac, speed_mbps, bar0_len_bytes, iova) = ctrl.controller_info();
            let effective_bus = if bdf.bus != 0 { bdf.bus } else { pci_bus };
            {
                let mut g = PROD_I82559C_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_I82559C_STATE.store(true, Ordering::Release);
            }
            register_pci_i82559c_hw_hooks(
                Some(prod_i82559c_info),
                Some(prod_i82559c_dma_probe),
            );
            root_vfs.phase38.pci_i82559c.attach_pci_presence(
                true,
                effective_bus,
                mac,
                speed_mbps,
                bar0_len_bytes,
                iova,
                VTD_I82559C_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] Intel-82559C-PCI 8086:1229 online: DID={} BDF={:02x}:{:02x}.{:x} IOVA=0x{:x} speed={}Mbps mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} VT-d FSTS=0x{:x}",
                VTD_I82559C_DOMAIN_ID,
                bdf.bus,
                bdf.device,
                bdf.function,
                I82559C_DMA_IOVA_BASE,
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
