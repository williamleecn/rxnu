//! Stage M56 (`v10.1.0`) — Production PCIe Modern VirtIO-Blk (`virtio-blk-pci` `1af4:1042`)
//! Bootstrap under Intel VT-d IOMMU (`Domain 14`, `IOVA 0x3700_0000`), Live On-Disk GPT Partition
//! Slicing, `AppleVirtIOBlockStorage` -> `IOStorageFamily` (`disk2` / `disk2s1`) `IORegistry`
//! Attachment, `/dev/disk2*` + `/dev/rdisk2*` Device Node Provisioning, and `kern.virtio_blk_summary`.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_virtio_blk::{VirtioBlkDevice, VirtioBlkDriver};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::nvram::{import_persisted_nvram_image, register_nvram_persist_hook};
use rxnu_bsd::nvram_consts::{RXNV_DISK_BYTES, RXNV_DISK_LBA, RXNV_MAGIC};
use rxnu_bsd::vfs::{
    disk_dev::register_virtio_blk_iostorage_hierarchy, register_hw_vblk_summary_hook, RamFs,
};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;
use rxnu_storage::{parse_gpt_from_device, BlockDevice, PartitionSlice};

static HAS_PROD_VBLK_STATE: AtomicBool = AtomicBool::new(false);
static PROD_VBLK_STATE: IrqRwLock<Option<Arc<VirtioBlkDevice>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_vblk_state() -> Option<Arc<VirtioBlkDevice>> {
    if !HAS_PROD_VBLK_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_VBLK_STATE.read().clone()
}

fn prod_nvram_vblk_persist_hook(block: &[u8]) -> bool {
    if block.len() != RXNV_DISK_BYTES {
        return false;
    }
    let opt = get_prod_vblk_state();
    let Some(ctrl) = opt else {
        return false;
    };
    if ctrl.total_sectors() < RXNV_DISK_LBA + 16 {
        return false;
    }
    ctrl.write_sectors(RXNV_DISK_LBA, block).is_ok() && ctrl.flush().is_ok()
}

fn prod_hw_vblk_summary_hook() -> String {
    let opt = get_prod_vblk_state();
    let Some(ctrl) = opt else {
        return String::from("online=0 vtd_domain=0");
    };
    let t = ctrl.telemetry();
    format!(
        "online=1 vtd_domain={} iova_active={} serial={} sectors={} blk_size={} flush_ok={} reads={} writes={} flushes={} sectors_read={} sectors_written={}",
        t.vtd_domain_id,
        u8::from(t.vtd_iova_active),
        t.serial_id,
        t.capacity_sectors,
        t.logical_block_size,
        u8::from(t.flush_supported),
        t.read_ops,
        t.write_ops,
        t.flush_ops,
        t.sectors_read,
        t.sectors_written
    )
}

pub(crate) fn init_virtio_blk_storage_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let vblk_drv = VirtioBlkDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(vblk_drv.clone()) > 0 {
        if let Some(ctrl) = vblk_drv.controller() {
            let raw_blk: Arc<dyn BlockDevice> = ctrl.clone();
            let (part_dev, part_lbas) = match parse_gpt_from_device(raw_blk.as_ref()) {
                Ok(gpt) => {
                    if let Some(p0) = gpt.partitions.first() {
                        if let Ok(slice) =
                            PartitionSlice::new(Arc::clone(&raw_blk), p0.first_lba, p0.last_lba)
                        {
                            let lbas = slice.total_sectors();
                            let dev: Arc<dyn BlockDevice> = slice;
                            (dev, lbas)
                        } else {
                            let lbas = raw_blk.total_sectors();
                            (raw_blk, lbas)
                        }
                    } else {
                        let lbas = raw_blk.total_sectors();
                        (raw_blk, lbas)
                    }
                }
                Err(_) => {
                    let lbas = raw_blk.total_sectors();
                    (raw_blk, lbas)
                }
            };

            let t = ctrl.telemetry();
            register_virtio_blk_iostorage_hierarchy(registry, part_lbas * 512, &t.serial_id);
            root_vfs.provision_virtio_blk_disk2_devices(part_dev, part_lbas);

            let fsts = vtd.fault_status().unwrap_or(0);
            let mib = (t.capacity_sectors * 512) / (1024 * 1024);
            kprintln!(
                "[pid 0: kernel_task] VirtIO-Blk 1af4:1042 online: DID={} IOVA=0x{:x} serial={} sectors={} ({} MiB) disk2/disk2s1 part_lbas={} VT-d FSTS=0x{:x}",
                t.vtd_domain_id,
                t.vtd_iova_base,
                t.serial_id,
                t.capacity_sectors,
                mib,
                part_lbas,
                fsts
            );
            if t.capacity_sectors >= RXNV_DISK_LBA + 16 {
                let mut nv_buf = alloc::vec![0u8; RXNV_DISK_BYTES];
                if ctrl.read_sectors(RXNV_DISK_LBA, &mut nv_buf).is_ok()
                    && nv_buf[0..4] == RXNV_MAGIC
                {
                    let _ = import_persisted_nvram_image(&nv_buf);
                }
            }
            {
                let mut g = PROD_VBLK_STATE.write();
                *g = Some(ctrl);
                HAS_PROD_VBLK_STATE.store(true, Ordering::Release);
            }
            register_nvram_persist_hook(Some(prod_nvram_vblk_persist_hook));
        }
    }
    register_hw_vblk_summary_hook(Some(prod_hw_vblk_summary_hook));
}
