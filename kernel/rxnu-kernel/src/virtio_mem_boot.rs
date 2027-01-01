#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M179 (`v34.4.0`) — Production Secondary PCIe `Bus 3` (`00:1e.2` `pcie-root-port` `rp3`
//! `1b36:000c` -> `03:00.0`) OASIS VirtIO 1.2 Dynamic Sub-Block NUMA Memory Hotplug Controller
//! (`-device virtio-mem-pci,id=vmem0_pci,...,bus=rp3,romfile=`, PCI `1af4:1058`, pure single
//! `BAR4` `16 KiB` 64-bit MMIO + `guest-request` Virtqueue `0` Bus-Master DMA) Bootstrap under
//! Intel VT-d IOMMU (`Domain 36`, `IOVA 0x4D00_0000`), `AppleVirtIOMemController` `IORegistry`
//! Attachment, `/dev/vmem0` (`root_vfs.phase36.pci_virtio_mem`) Provisioning, and Hardware Info +
//! Sub-Block `PLUG / UNPLUG / STATE` Virtqueue Probe Hooks.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pci_virtio_mem::{
    PciVirtioMemController, PciVirtioMemDriver, VIRTIO_MEM_DMA_IOVA_BASE, VTD_VIRTIO_MEM_DOMAIN_ID,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pci_virtio_mem::register_pci_virtio_mem_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_VIRTIO_MEM_STATE: AtomicBool = AtomicBool::new(false);
static PROD_VIRTIO_MEM_STATE: IrqRwLock<Option<Arc<PciVirtioMemController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_virtio_mem_state() -> Option<Arc<PciVirtioMemController>> {
    if !HAS_PROD_VIRTIO_MEM_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_VIRTIO_MEM_STATE.read().clone()
}

fn prod_virtio_mem_info() -> Option<(u8, u64, u64, u32, u32, u64)> {
    let ctrl = get_prod_virtio_mem_state()?;
    Some(ctrl.controller_info())
}

fn prod_virtio_mem_probe(
    req_type: u16,
    nb_blocks: u16,
    block_offset_idx: u32,
) -> Option<(u32, u32, u64, u64)> {
    let ctrl = get_prod_virtio_mem_state()?;
    ctrl.submit_plug_request(req_type, nb_blocks, block_offset_idx).ok()
}

#[allow(dead_code)]
pub(crate) fn init_pci_virtio_mem_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PciVirtioMemDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let bdf = ctrl.bdf();
            let (
                pci_bus,
                region_base_pa,
                region_size_bytes,
                block_size_bytes,
                plugged_mb,
                iova,
            ) = ctrl.controller_info();
            let effective_bus = if bdf.bus != 0 { bdf.bus } else { pci_bus };
            let requested_mb = ctrl.requested_mb();
            {
                let mut g = PROD_VIRTIO_MEM_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_VIRTIO_MEM_STATE.store(true, Ordering::Release);
            }
            register_pci_virtio_mem_hw_hooks(
                Some(prod_virtio_mem_info),
                Some(prod_virtio_mem_probe),
            );
            root_vfs.phase36.pci_virtio_mem.attach_pci_presence(
                true,
                effective_bus,
                region_base_pa,
                region_size_bytes,
                block_size_bytes,
                plugged_mb,
                iova,
                VTD_VIRTIO_MEM_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] VirtIO-Mem-PCI 1af4:1058 online: DID={} BDF={:02x}:{:02x}.{:x} IOVA=0x{:x} region_pa=0x{:x} region_mb={} block_kb={} req_mb={} VT-d FSTS=0x{:x}",
                VTD_VIRTIO_MEM_DOMAIN_ID,
                bdf.bus,
                bdf.device,
                bdf.function,
                VIRTIO_MEM_DMA_IOVA_BASE,
                region_base_pa,
                region_size_bytes >> 20,
                block_size_bytes >> 10,
                requested_mb,
                fsts
            );
        }
    }
}
