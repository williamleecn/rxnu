//! Stage M74 (`v13.4.0`) — Production PCIe VirtIO 1.0 Modern Socket (`virtio-vsock-pci` `1af4:1053`)
//! Bootstrap under Intel VT-d IOMMU (`Domain 15`, `IOVA 0x3800_0000`), `AppleVirtIOVsock` `IORegistry`
//! Attachment, `/dev/vsock` Provisioning, and `AF_VSOCK` Hardware Bridge Hook Registration.

use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::PciBus;
use drv_virtio_vsock::{
    VirtioVsockController, VirtioVsockDriver, VIRTIO_VSOCK_DEFAULT_GUEST_CID,
    VIRTIO_VSOCK_IOVA_BASE,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vsock::register_hw_vsock_hooks;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_VSOCK_STATE: AtomicBool = AtomicBool::new(false);
static PROD_VSOCK_STATE: IrqRwLock<Option<Arc<VirtioVsockController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_vsock_state() -> Option<Arc<VirtioVsockController>> {
    if !HAS_PROD_VSOCK_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_VSOCK_STATE.read().clone()
}

fn prod_hw_vsock_tx(raw_packet: &[u8]) -> bool {
    let Some(ctrl) = get_prod_vsock_state() else {
        return false;
    };
    ctrl.transmit_raw_packet(raw_packet).is_ok()
}

fn prod_hw_vsock_rx() -> Option<Vec<u8>> {
    let ctrl = get_prod_vsock_state()?;
    ctrl.poll_receive_raw_packet()
}

fn prod_hw_vsock_cid() -> u64 {
    get_prod_vsock_state().as_ref()
        .map(|c| c.guest_cid())
        .unwrap_or(VIRTIO_VSOCK_DEFAULT_GUEST_CID)
}

pub(crate) fn init_virtio_vsock_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let vsock_drv = VirtioVsockDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(vsock_drv.clone()) > 0 {
        if let Some(ctrl) = vsock_drv.controller() {
            let cid = ctrl.guest_cid();
            {
                let mut g = PROD_VSOCK_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_VSOCK_STATE.store(true, Ordering::Release);
            }
            register_hw_vsock_hooks(
                Some(prod_hw_vsock_tx),
                Some(prod_hw_vsock_rx),
                Some(prod_hw_vsock_cid),
            );
            root_vfs.vsock.set_guest_cid(cid as u32);
            let fsts = vtd.fault_status().unwrap_or(0);
            kprintln!(
                "[pid 0: kernel_task] VirtIO-Vsock 1af4:1053 online: DID=15 IOVA=0x{:x} guest_cid={} VT-d FSTS=0x{:x}",
                VIRTIO_VSOCK_IOVA_BASE,
                cid,
                fsts
            );
            return;
        }
    }
    root_vfs
        .vsock
        .set_guest_cid(VIRTIO_VSOCK_DEFAULT_GUEST_CID as u32);
}
