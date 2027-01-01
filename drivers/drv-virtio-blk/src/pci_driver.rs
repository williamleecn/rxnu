//! PCIe `Driver<PciBus>` probe & Intel VT-d DMA ring initialization for `virtio-blk-pci` (`1af4:1042` / `1af4:1001`).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{
    PciBus, PciDevice, PciMatchRule, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
use rxnu_mach::KernReturn;

use crate::consts::*;
use crate::{BouncePage, VirtioBlkDevice, VirtioBlkHw, VIRTIO_BLK_PCI_MATCH_RULES};

pub struct VirtioBlkDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    controller: IrqRwLock<Option<Arc<VirtioBlkDevice>>>,
}

impl VirtioBlkDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_count: AtomicUsize::new(0),
            controller: IrqRwLock::new(None),
        })
    }

    pub fn bound_count(&self) -> usize {
        self.bound_count.load(Ordering::Acquire)
    }

    pub fn controller(&self) -> Option<Arc<VirtioBlkDevice>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.controller.read().clone()
    }
}

impl Driver<PciBus> for VirtioBlkDriver {
    fn driver_name(&self) -> &'static str {
        "AppleVirtIOBlockDriver"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.VirtioBlockStorage"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &VIRTIO_BLK_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        dev.enable_bus_master_and_mem()
            .map_err(|_| KernReturn::Failure)?;

        let common_cap = dev
            .find_virtio_pci_cap(VIRTIO_PCI_CAP_COMMON_CFG)
            .map_err(|_| KernReturn::Failure)?
            .ok_or(KernReturn::NotSupported)?;
        let notify_cap = dev
            .find_virtio_pci_cap(VIRTIO_PCI_CAP_NOTIFY_CFG)
            .map_err(|_| KernReturn::Failure)?
            .ok_or(KernReturn::NotSupported)?;
        let device_cap = dev
            .find_virtio_pci_cap(VIRTIO_PCI_CAP_DEVICE_CFG)
            .map_err(|_| KernReturn::Failure)?
            .ok_or(KernReturn::NotSupported)?;

        let common_bar_mmio = dev
            .map_bar_mmio(common_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;
        let notify_bar_mmio = dev
            .map_bar_mmio(notify_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;
        let device_bar_mmio = dev
            .map_bar_mmio(device_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;
        let c_off = common_cap.offset as usize;
        let d_off = device_cap.offset as usize;

        let ring_dma = DmaCoherent::<[u8; VIRTIO_BLK_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let ctrl_dma = DmaCoherent::<[u8; VIRTIO_BLK_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let ring_io = IoMem::from_phys_range(ring_dma.iova(), VIRTIO_BLK_PAGE_BYTES)
            .map_err(|_| KernReturn::Failure)?;
        let ctrl_io = IoMem::from_phys_range(ctrl_dma.iova(), VIRTIO_BLK_PAGE_BYTES)
            .map_err(|_| KernReturn::Failure)?;

        let domain = self
            .vtd
            .create_domain(VIRTIO_BLK_VTD_DOMAIN_ID)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(VIRTIO_BLK_IOVA_BASE, ring_dma.iova(), true, true)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(VIRTIO_BLK_IOVA_BASE + 0x1000, ctrl_dma.iova(), true, true)
            .map_err(|_| KernReturn::Failure)?;

        let mut raw_bounce: Vec<(DmaCoherent<[u8; VIRTIO_BLK_PAGE_BYTES]>, IoMem, u64)> =
            Vec::with_capacity(VIRTIO_BLK_BOUNCE_PAGES);
        for idx in 0..VIRTIO_BLK_BOUNCE_PAGES {
            let dma = DmaCoherent::<[u8; VIRTIO_BLK_PAGE_BYTES]>::alloc_zeroed()
                .map_err(|_| KernReturn::NoSpace)?;
            let io = IoMem::from_phys_range(dma.iova(), VIRTIO_BLK_PAGE_BYTES)
                .map_err(|_| KernReturn::Failure)?;
            let page_iova = VIRTIO_BLK_IOVA_BASE + 0x2000 + ((idx as u64) * 0x1000);
            domain
                .map_iova_4k(page_iova, dma.iova(), true, true)
                .map_err(|_| KernReturn::Failure)?;
            raw_bounce.push((dma, io, page_iova));
        }

        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        let (
            notify_bytes,
            use_vtd_iova,
            q_sz,
            capacity_sectors,
            logical_block_size,
            max_seg_count,
            read_only,
            flush_supported,
        ) = {
            let mmio = common_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            let dmmio = device_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER)
                .map_err(|_| KernReturn::Failure)?;

            mmio.write_u32(c_off, 0).map_err(|_| KernReturn::Failure)?;
            let feat_lo = mmio
                .read_u32(c_off + 0x04)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off, 1).map_err(|_| KernReturn::Failure)?;
            let feat_hi = mmio
                .read_u32(c_off + 0x04)
                .map_err(|_| KernReturn::Failure)?;

            let ro = (feat_lo & VIRTIO_BLK_F_RO) != 0;
            let neg_lo = feat_lo
                & (VIRTIO_BLK_F_SIZE_MAX
                    | VIRTIO_BLK_F_SEG_MAX
                    | VIRTIO_BLK_F_RO
                    | VIRTIO_BLK_F_BLK_SIZE
                    | VIRTIO_BLK_F_FLUSH);
            let neg_hi = feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);
            let iova_active =
                !self.vtd.is_passthrough() && (neg_hi & VIRTIO_F_ACCESS_PLATFORM_HI) != 0;

            mmio.write_u32(c_off + 0x08, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x0C, neg_lo)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x08, 1)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x0C, neg_hi)
                .map_err(|_| KernReturn::Failure)?;

            let status_feat =
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK;
            mmio.write_u8(c_off + 0x14, status_feat)
                .map_err(|_| KernReturn::Failure)?;
            if (mmio.read_u8(c_off + 0x14).map_err(|_| KernReturn::Failure)?
                & VIRTIO_STATUS_FEATURES_OK)
                == 0
            {
                return Err(KernReturn::NotSupported);
            }

            let cap_lo = dmmio
                .read_u32(d_off + VIRTIO_BLK_CFG_CAPACITY_LO_OFF)
                .map_err(|_| KernReturn::Failure)? as u64;
            let cap_hi = dmmio
                .read_u32(d_off + VIRTIO_BLK_CFG_CAPACITY_HI_OFF)
                .map_err(|_| KernReturn::Failure)? as u64;
            let cap_secs = cap_lo | (cap_hi << 32);
            let blk_sz = if (neg_lo & VIRTIO_BLK_F_BLK_SIZE) != 0
                && (device_cap.length as usize) >= VIRTIO_BLK_CFG_BLK_SIZE_OFF + 4
            {
                dmmio
                    .read_u32(d_off + VIRTIO_BLK_CFG_BLK_SIZE_OFF)
                    .unwrap_or(512)
                    .max(512)
            } else {
                512
            };
            let seg_max = if (neg_lo & VIRTIO_BLK_F_SEG_MAX) != 0
                && (device_cap.length as usize) >= VIRTIO_BLK_CFG_SEG_MAX_OFF + 4
            {
                dmmio
                    .read_u32(d_off + VIRTIO_BLK_CFG_SEG_MAX_OFF)
                    .unwrap_or(VIRTIO_BLK_BOUNCE_PAGES as u32)
                    .max(1)
            } else {
                VIRTIO_BLK_BOUNCE_PAGES as u32
            };

            mmio.write_u16(c_off + 0x16, 0)
                .map_err(|_| KernReturn::Failure)?;
            let max_q = mmio
                .read_u16(c_off + 0x18)
                .map_err(|_| KernReturn::Failure)?;
            if max_q < 4 {
                return Err(KernReturn::NotSupported);
            }
            let neg_q = max_q.min(VIRTIO_BLK_QUEUE_SIZE);
            mmio.write_u16(c_off + 0x18, neg_q)
                .map_err(|_| KernReturn::Failure)?;
            let noff = mmio
                .read_u16(c_off + 0x1E)
                .map_err(|_| KernReturn::Failure)?;

            let ring_addr = if iova_active {
                VIRTIO_BLK_IOVA_BASE
            } else {
                ring_dma.iova()
            };
            mmio.write_u64(c_off + 0x20, ring_addr)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x28, ring_addr + 0x400)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x30, ring_addr + 0x800)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + 0x1C, 1)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, status_feat | VIRTIO_STATUS_DRIVER_OK)
                .map_err(|_| KernReturn::Failure)?;

            let n_bytes = (notify_cap.offset as usize)
                + (noff as usize) * (notify_cap.notify_off_multiplier as usize);
            (
                n_bytes,
                iova_active,
                neg_q,
                cap_secs,
                blk_sz,
                seg_max,
                ro,
                (neg_lo & VIRTIO_BLK_F_FLUSH) != 0,
            )
        };

        let ctrl_dev_addr = if use_vtd_iova {
            VIRTIO_BLK_IOVA_BASE + 0x1000
        } else {
            ctrl_dma.iova()
        };
        let bounce_pages: Vec<BouncePage> = raw_bounce
            .into_iter()
            .map(|(dma, io, page_iova)| {
                let dev_addr = if use_vtd_iova { page_iova } else { dma.iova() };
                BouncePage {
                    _dma: dma,
                    io,
                    dev_addr,
                }
            })
            .collect();

        let blk_dev = Arc::new(VirtioBlkDevice {
            bdf: dev.bdf,
            vtd_domain_id: VIRTIO_BLK_VTD_DOMAIN_ID,
            vtd_iova_base: VIRTIO_BLK_IOVA_BASE,
            use_vtd_iova,
            capacity_sectors,
            logical_block_size,
            max_seg_count,
            read_only,
            flush_supported,
            serial_id: IrqSpinLock::new(String::from("VIRTIO-BLK")),
            read_ops: AtomicU64::new(0),
            write_ops: AtomicU64::new(0),
            flush_ops: AtomicU64::new(0),
            sectors_read: AtomicU64::new(0),
            sectors_written: AtomicU64::new(0),
            hw: IrqSpinLock::new(VirtioBlkHw {
                notify_bar_mmio,
                notify_off_bytes: notify_bytes,
                _ring_dma: ring_dma,
                ring_io,
                _ctrl_dma: ctrl_dma,
                ctrl_io,
                ctrl_dev_addr,
                bounce_pages,
                _vtd_domain: domain,
                queue_size: q_sz,
                last_used_idx: 0,
                avail_idx: 0,
            }),
        });
        let _ = blk_dev.query_device_serial_id();
        *self.controller.write() = Some(Arc::clone(&blk_dev));
        self.bound_count.store(1, Ordering::Release);
        Ok(blk_dev)
    }
}
