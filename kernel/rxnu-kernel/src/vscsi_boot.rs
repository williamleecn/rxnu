#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M89 (`v16.4.0`) — Production PCIe VirtIO 1.0 Modern SCSI Host Bus Adapter (`virtio-scsi-pci`
//! `1af4:1048` / `1af4:1004`) Bootstrap under Intel VT-d IOMMU (`Domain 18`, `IOVA 0x3B00_0000`),
//! `AppleVirtIOSCSI` `IORegistry` Attachment, `/dev/vscsi0` Provisioning, and Hardware Bridge Hook.

use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::PciBus;
use drv_virtio_scsi::{VirtioScsiController, VirtioScsiDriver, VIRTIO_SCSI_IOVA_BASE};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vscsi::register_hw_vscsi_hook;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_VSCSI_STATE: AtomicBool = AtomicBool::new(false);
static PROD_VSCSI_STATE: IrqRwLock<Option<Arc<VirtioScsiController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_vscsi_state() -> Option<Arc<VirtioScsiController>> {
    if !HAS_PROD_VSCSI_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_VSCSI_STATE.read().clone()
}

fn prod_hw_vscsi_exec(
    target: u8,
    lun: u16,
    cdb: &[u8],
    data_out: &[u8],
    max_data_in: usize,
) -> Option<(u8, u8, [u8; 16], Vec<u8>)> {
    let ctrl = get_prod_vscsi_state()?;
    let (resp, data_in) = ctrl
        .execute_cdb(target, lun, cdb, data_out, max_data_in)
        .ok()?;
    let mut sense_prefix = [0u8; 16];
    sense_prefix.copy_from_slice(&resp.sense[..16]);
    Some((resp.status, resp.response, sense_prefix, data_in))
}

pub(crate) fn init_virtio_scsi_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let vscsi_drv = VirtioScsiDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(vscsi_drv.clone()) > 0 {
        if let Some(ctrl) = vscsi_drv.controller() {
            let (max_target, max_lun) = ctrl.max_target_lun();
            {
                let mut g = PROD_VSCSI_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_VSCSI_STATE.store(true, Ordering::Release);
            }
            register_hw_vscsi_hook(Some(prod_hw_vscsi_exec));
            root_vfs
                .vscsi
                .set_hw_attached(true, max_target, max_lun.min(255) as u16);
            let fsts = vtd.fault_status().unwrap_or(0);
            kprintln!(
                "[pid 0: kernel_task] VirtIO-SCSI 1af4:1048 online: DID=18 IOVA=0x{:x} targets={} luns={} VT-d FSTS=0x{:x}",
                VIRTIO_SCSI_IOVA_BASE,
                max_target,
                max_lun,
                fsts
            );
        }
    }
}
