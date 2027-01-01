#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M204 (`v39.4.0`, Phase XLI) — Production Secondary PCIe `Bus 8` (`00:1e.7`
//! `pcie-root-port` `rp8` `1b36:000c` -> `08:00.0`, completing the full 8-function root-port
//! cluster `00:1e.0..00:1e.7`) OASIS VirtIO 1.2 Shared `9P2000.L` IPC Tag RPC Transport Controller
//! (`-device virtio-9p-pci,id=v9p0_pci,fsdev=v9p0_fsdev,mount_tag=rxnu_ipc_tag00,bus=rp8,disable-legacy=on,iommu_platform=on,ats=on,romfile=`,
//! PCI `1af4:1049`, pure Modern `BAR4` `16 KiB` 64-bit MMIO + `BAR1` `4 KiB` MSI-X + Split
//! Virtqueue `0` `9P2000.L` `Tversion` / `Tattach+Tclunk` Bus-Master DMA) Bootstrap under Intel
//! VT-d IOMMU (`Domain 41`, `IOVA 0x5200_0000`), `AppleVirtIO9PTransport` `IORegistry` Attachment,
//! and `/dev/v9p0` (`root_vfs.phase41.pci_virtio_9p`) Provisioning.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_pci_virtio_9p::{
    VIRTIO_9P_DMA_IOVA_BASE, PciVirtio9pController, PciVirtio9pDriver, VTD_VIRTIO_9P_DOMAIN_ID,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::pci_virtio_9p::register_pci_virtio_9p_hw_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_VIRTIO_9P_STATE: AtomicBool = AtomicBool::new(false);
static PROD_VIRTIO_9P_STATE: IrqRwLock<Option<Arc<PciVirtio9pController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_virtio_9p_state() -> Option<Arc<PciVirtio9pController>> {
    if !HAS_PROD_VIRTIO_9P_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_VIRTIO_9P_STATE.read().clone()
}

fn prod_virtio_9p_info() -> Option<(u8, [u8; 16], u8, u32, u64, u64)> {
    let ctrl = get_prod_virtio_9p_state()?;
    Some(ctrl.controller_info())
}

fn prod_virtio_9p_rpc_probe(
    op: u32,
    requested_msize: u32,
    probe_cookie: u64,
) -> Option<(u32, u32, u64)> {
    let ctrl = get_prod_virtio_9p_state()?;
    ctrl.submit_rpc_probe(op, requested_msize, probe_cookie).ok()
}

#[allow(dead_code)]
pub(crate) fn init_pci_virtio_9p_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let drv = PciVirtio9pDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(drv.clone()) > 0 {
        if let Some(ctrl) = drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            let bdf = ctrl.bdf();
            let (pci_bus, mount_tag, mount_tag_len, negotiated_msize, bar4_len_bytes, iova) =
                ctrl.controller_info();
            let effective_bus = if bdf.bus != 0 { bdf.bus } else { pci_bus };
            {
                let mut g = PROD_VIRTIO_9P_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_VIRTIO_9P_STATE.store(true, Ordering::Release);
            }
            register_pci_virtio_9p_hw_hooks(
                Some(prod_virtio_9p_info),
                Some(prod_virtio_9p_rpc_probe),
            );
            root_vfs.phase41.pci_virtio_9p.attach_pci_presence(
                true,
                effective_bus,
                mount_tag,
                mount_tag_len,
                negotiated_msize,
                bar4_len_bytes,
                iova,
                VTD_VIRTIO_9P_DOMAIN_ID,
            );
            kprintln!(
                "[pid 0: kernel_task] VirtIO-9P-IPC-PCI 1af4:1049 online: DID={} BDF={:02x}:{:02x}.{:x} IOVA=0x{:x} tag=rxnu_ipc_tag00 msize={} VT-d FSTS=0x{:x}",
                VTD_VIRTIO_9P_DOMAIN_ID,
                bdf.bus,
                bdf.device,
                bdf.function,
                VIRTIO_9P_DMA_IOVA_BASE,
                negotiated_msize,
                fsts
            );
        }
    }
}
