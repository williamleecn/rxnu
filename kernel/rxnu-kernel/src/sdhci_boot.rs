#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M114 (`v21.4.0`) — Production PCIe QEMU `sdhci-pci`
//! (`-drive id=sd_mmc0,if=none,format=raw,file=... -device sdhci-pci,id=sdhci0 -device sd-card,drive=sd_mmc0`,
//! PCI `1b36:0007`) Bootstrap under Intel VT-d IOMMU (`Domain 23`, `IOVA 0x4000_0000`),
//! `AppleQemuSdhci` `IORegistry` Attachment, `/dev/mmcblk0` (`root_vfs.phase23.sdhci_mmc`)
//! Provisioning, and `CMD17`/`CMD24` 512-Byte Sector Hardware Bridge Hooks.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_sdhci_pci::{
    SdhciPciController, SdhciPciDriver, SDHCI_DMA_IOVA_BASE, VTD_SDHCI_DOMAIN_ID,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::sdhci_mmc::register_sdhci_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use rxnu_hal::sync::IrqSpinLock;

const SDHCI_DEFAULT_QEMU_SECTORS: u64 = 32_768; // 16 MiB (`32,768` x `512B`)

static PROD_SDHCI_STATE: IrqSpinLock<Option<Arc<SdhciPciController>>> = IrqSpinLock::new(None);

fn prod_sdhci_read_sector(lba: u32, dst: &mut [u8; 512]) -> bool {
    let Some(ctrl) = PROD_SDHCI_STATE.lock().clone() else {
        return false;
    };
    ctrl.read_sector_512(lba, dst).is_ok()
}

fn prod_sdhci_write_sector(lba: u32, src: &[u8; 512]) -> bool {
    let Some(ctrl) = PROD_SDHCI_STATE.lock().clone() else {
        return false;
    };
    ctrl.write_sector_512(lba, src).is_ok()
}

#[allow(dead_code)]
pub(crate) fn init_sdhci_pci_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = SdhciPciDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let spec_ver = ctrl.spec_version();
            let caps = ctrl.capabilities();
            let card_ready = ctrl.is_card_ready();
            *PROD_SDHCI_STATE.lock() = Some(Arc::clone(&ctrl));
            if card_ready {
                register_sdhci_hw_hooks(
                    Some(prod_sdhci_read_sector),
                    Some(prod_sdhci_write_sector),
                );
            }
            root_vfs.phase23.sdhci_mmc.attach_pci_presence(
                true,
                spec_ver,
                caps,
                SDHCI_DEFAULT_QEMU_SECTORS,
                VTD_SDHCI_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] QEMU-SDHCI-PCI 1b36:0007 online: DID={} IOVA=0x{:x} spec=v{} card_ready={} caps=0x{:x} VT-d FSTS=0x{:x}",
                VTD_SDHCI_DOMAIN_ID,
                SDHCI_DMA_IOVA_BASE,
                spec_ver,
                card_ready as u8,
                caps,
                fsts
            );
        }
    }
}
