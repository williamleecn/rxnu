#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M184 (`v35.4.0`) — Production Secondary PCIe `Bus 4` (`00:1e.3` `pcie-root-port` `rp4`
//! `1b36:000c` -> `04:00.0`, completing the full 4-root-port `Bus 1..4` cluster) OASIS VirtIO 1.2
//! Byte-Addressable Persistent Memory Window & Async Flush Queue Controller
//! (`-device virtio-pmem-pci,id=vpmem0_pci,memdev=vpmem0,...,bus=rp4,romfile=`, PCI `1af4:105b`,
//! pure single `BAR4` `16 KiB` 64-bit MMIO + `64 MiB` `0x1_0400_0000` byte-addressable physical
//! memory region + `req_vq` Virtqueue `0` `FLUSH` Bus-Master DMA) Bootstrap under Intel VT-d IOMMU
//! (`Domain 37`, `IOVA 0x4E00_0000`), `AppleVirtIOPmemController` `IORegistry` Attachment,
//! `/dev/vpmem0` (`root_vfs.phase37.pci_virtio_pmem`) Provisioning, and Hardware Info + Flush Hooks.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pci_virtio_pmem::{
    PciVirtioPmemController, PciVirtioPmemDriver, VIRTIO_PMEM_DMA_IOVA_BASE,
    VTD_VIRTIO_PMEM_DOMAIN_ID,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pci_virtio_pmem::register_pci_virtio_pmem_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_VIRTIO_PMEM_STATE: AtomicBool = AtomicBool::new(false);
static PROD_VIRTIO_PMEM_STATE: IrqRwLock<Option<Arc<PciVirtioPmemController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_virtio_pmem_state() -> Option<Arc<PciVirtioPmemController>> {
    if !HAS_PROD_VIRTIO_PMEM_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_VIRTIO_PMEM_STATE.read().clone()
}

fn prod_virtio_pmem_info() -> Option<(u8, u64, u64, u64)> {
    let ctrl = get_prod_virtio_pmem_state()?;
    Some(ctrl.controller_info())
}

fn prod_virtio_pmem_flush_probe(
    op: u32,
    window_offset_4k: u32,
    write_pattern: u64,
) -> Option<(u32, u32, u64)> {
    let ctrl = get_prod_virtio_pmem_state()?;
    ctrl.submit_flush_probe(op, window_offset_4k, write_pattern).ok()
}

#[allow(dead_code)]
pub(crate) fn init_pci_virtio_pmem_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PciVirtioPmemDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let bdf = ctrl.bdf();
            let (pci_bus, region_base_pa, region_size_bytes, iova) = ctrl.controller_info();
            let effective_bus = if bdf.bus != 0 { bdf.bus } else { pci_bus };
            let flushes_completed = ctrl.flushes_completed();
            {
                let mut g = PROD_VIRTIO_PMEM_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_VIRTIO_PMEM_STATE.store(true, Ordering::Release);
            }
            register_pci_virtio_pmem_hw_hooks(
                Some(prod_virtio_pmem_info),
                Some(prod_virtio_pmem_flush_probe),
            );
            root_vfs.phase37.pci_virtio_pmem.attach_pci_presence(
                true,
                effective_bus,
                region_base_pa,
                region_size_bytes,
                iova,
                VTD_VIRTIO_PMEM_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] VirtIO-Pmem-PCI 1af4:105b online: DID={} BDF={:02x}:{:02x}.{:x} IOVA=0x{:x} region_pa=0x{:x} region_mb={} flushes={} VT-d FSTS=0x{:x}",
                VTD_VIRTIO_PMEM_DOMAIN_ID,
                bdf.bus,
                bdf.device,
                bdf.function,
                VIRTIO_PMEM_DMA_IOVA_BASE,
                region_base_pa,
                region_size_bytes >> 20,
                flushes_completed,
                fsts
            );
        }
    }
}
