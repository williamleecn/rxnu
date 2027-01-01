//! PCIe `Driver<PciBus>` probe & Intel VT-d DMA ring initialization for `virtio-net-pci` (`1af4:1041` / `1af4:1000`).

use alloc::sync::Arc;
use bus_pcie::{
    PciBus, PciDevice, PciMatchRule, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use core::sync::atomic::{AtomicUsize, Ordering};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock, SeqLock};
use rxnu_mach::KernReturn;

use crate::consts::*;
use crate::{NetDmaPage, VirtioNetController, VirtioNetHwState};

pub struct VirtioNetDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_nic: IrqRwLock<Option<Arc<VirtioNetController>>>,
}

impl VirtioNetDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_count: AtomicUsize::new(0),
            bound_nic: IrqRwLock::new(None),
        })
    }

    pub fn bound_count(&self) -> usize {
        self.bound_count.load(Ordering::Acquire)
    }

    pub fn controller(&self) -> Option<Arc<VirtioNetController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_nic.read().clone()
    }
}

static VIRTIO_NET_RULES: [PciMatchRule; 2] = [
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_NET_MODERN_DEV_ID),
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_NET_TRANS_DEV_ID),
];

impl Driver<PciBus> for VirtioNetDriver {
    fn driver_name(&self) -> &'static str {
        "AppleVirtIONetDriver"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.VirtioNet"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &VIRTIO_NET_RULES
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
        let dev_cap = dev
            .find_virtio_pci_cap(VIRTIO_PCI_CAP_DEVICE_CFG)
            .map_err(|_| KernReturn::Failure)?
            .ok_or(KernReturn::NotSupported)?;

        let common_bar_mmio = dev
            .map_bar_mmio(common_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;
        let notify_bar_mmio = dev
            .map_bar_mmio(notify_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;
        let dev_bar_mmio = dev
            .map_bar_mmio(dev_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;
        let c_off = common_cap.offset as usize;
        let d_off = dev_cap.offset as usize;

        let rx_ring_dma = DmaCoherent::<[u8; VIRTIO_NET_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let tx_ring_dma = DmaCoherent::<[u8; VIRTIO_NET_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let rx_p0_dma = DmaCoherent::<[u8; VIRTIO_NET_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let rx_p1_dma = DmaCoherent::<[u8; VIRTIO_NET_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let tx_p0_dma = DmaCoherent::<[u8; VIRTIO_NET_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let tx_p1_dma = DmaCoherent::<[u8; VIRTIO_NET_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;

        let rx_ring_io = IoMem::from_phys_range(rx_ring_dma.iova(), VIRTIO_NET_PAGE_BYTES)
            .map_err(|_| KernReturn::Failure)?;
        let tx_ring_io = IoMem::from_phys_range(tx_ring_dma.iova(), VIRTIO_NET_PAGE_BYTES)
            .map_err(|_| KernReturn::Failure)?;
        let rx_p0_io = IoMem::from_phys_range(rx_p0_dma.iova(), VIRTIO_NET_PAGE_BYTES)
            .map_err(|_| KernReturn::Failure)?;
        let rx_p1_io = IoMem::from_phys_range(rx_p1_dma.iova(), VIRTIO_NET_PAGE_BYTES)
            .map_err(|_| KernReturn::Failure)?;
        let tx_p0_io = IoMem::from_phys_range(tx_p0_dma.iova(), VIRTIO_NET_PAGE_BYTES)
            .map_err(|_| KernReturn::Failure)?;
        let tx_p1_io = IoMem::from_phys_range(tx_p1_dma.iova(), VIRTIO_NET_PAGE_BYTES)
            .map_err(|_| KernReturn::Failure)?;

        let domain = self
            .vtd
            .create_domain(VIRTIO_NET_VTD_DOMAIN_ID)
            .map_err(|_| KernReturn::Failure)?;
        for (off, pa, r, w) in [
            (0x0000u64, rx_ring_dma.iova(), true, true),
            (0x1000u64, tx_ring_dma.iova(), true, true),
            (0x2000u64, rx_p0_dma.iova(), false, true),
            (0x3000u64, rx_p1_dma.iova(), false, true),
            (0x4000u64, tx_p0_dma.iova(), true, false),
            (0x5000u64, tx_p1_dma.iova(), true, false),
        ] {
            domain
                .map_iova_4k(VIRTIO_NET_IOVA_BASE + off, pa, r, w)
                .map_err(|_| KernReturn::Failure)?;
        }
        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        let (snap_init, rx_notify_off, tx_notify_off, rx_p0_addr, rx_p1_addr, tx_p0_addr, tx_p1_addr) = {
            let mmio = common_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            let dmmio = dev_bar_mmio.try_access().ok_or(KernReturn::Failure)?;

            mmio.write_u8(c_off + COMMON_CFG_STATUS, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_ACKNOWLEDGE)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(
                c_off + COMMON_CFG_STATUS,
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
            )
            .map_err(|_| KernReturn::Failure)?;

            mmio.write_u32(c_off + COMMON_CFG_DFSELECT, 0)
                .map_err(|_| KernReturn::Failure)?;
            let feat_lo = mmio
                .read_u32(c_off + COMMON_CFG_DF)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + COMMON_CFG_DFSELECT, 1)
                .map_err(|_| KernReturn::Failure)?;
            let feat_hi = mmio
                .read_u32(c_off + COMMON_CFG_DF)
                .map_err(|_| KernReturn::Failure)?;

            let neg_lo = feat_lo & (VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS | VIRTIO_NET_F_MTU);
            let neg_hi = feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);
            let iova_active =
                !self.vtd.is_passthrough() && (neg_hi & VIRTIO_F_ACCESS_PLATFORM_HI) != 0;

            mmio.write_u32(c_off + COMMON_CFG_GFSELECT, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + COMMON_CFG_GF, neg_lo)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + COMMON_CFG_GFSELECT, 1)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + COMMON_CFG_GF, neg_hi)
                .map_err(|_| KernReturn::Failure)?;

            let st_feat =
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK;
            mmio.write_u8(c_off + COMMON_CFG_STATUS, st_feat)
                .map_err(|_| KernReturn::Failure)?;
            if (mmio
                .read_u8(c_off + COMMON_CFG_STATUS)
                .map_err(|_| KernReturn::Failure)?
                & VIRTIO_STATUS_FEATURES_OK)
                == 0
            {
                return Err(KernReturn::Failure);
            }

            let mut mac = [0u8; 6];
            for (i, slot) in mac.iter_mut().enumerate() {
                *slot = dmmio
                    .read_u8(d_off + VIRTIO_NET_CFG_MAC_OFF + i)
                    .map_err(|_| KernReturn::Failure)?;
            }
            let link_up = if (neg_lo & VIRTIO_NET_F_STATUS) != 0
                && (dev_cap.length as usize) >= VIRTIO_NET_CFG_STATUS_OFF + 2
            {
                (dmmio
                    .read_u16(d_off + VIRTIO_NET_CFG_STATUS_OFF)
                    .unwrap_or(VIRTIO_NET_S_LINK_UP)
                    & VIRTIO_NET_S_LINK_UP)
                    != 0
            } else {
                true
            };
            let max_vq_pairs = if (feat_lo & VIRTIO_NET_F_MQ) != 0
                && (dev_cap.length as usize) >= VIRTIO_NET_CFG_MAX_VQ_PAIRS_OFF + 2
            {
                dmmio
                    .read_u16(d_off + VIRTIO_NET_CFG_MAX_VQ_PAIRS_OFF)
                    .unwrap_or(1)
                    .max(1)
            } else {
                1
            };
            let mtu = if (neg_lo & VIRTIO_NET_F_MTU) != 0
                && (dev_cap.length as usize) >= VIRTIO_NET_CFG_MTU_OFF + 2
            {
                dmmio
                    .read_u16(d_off + VIRTIO_NET_CFG_MTU_OFF)
                    .unwrap_or(VIRTIO_NET_DEFAULT_MTU)
                    .max(576)
            } else {
                VIRTIO_NET_DEFAULT_MTU
            };

            let rx_ring_addr = if iova_active {
                VIRTIO_NET_IOVA_BASE
            } else {
                rx_ring_dma.iova()
            };
            let tx_ring_addr = if iova_active {
                VIRTIO_NET_IOVA_BASE + 0x1000
            } else {
                tx_ring_dma.iova()
            };
            let rx_p0_addr = if iova_active {
                VIRTIO_NET_IOVA_BASE + 0x2000
            } else {
                rx_p0_dma.iova()
            };
            let rx_p1_addr = if iova_active {
                VIRTIO_NET_IOVA_BASE + 0x3000
            } else {
                rx_p1_dma.iova()
            };
            let tx_p0_addr = if iova_active {
                VIRTIO_NET_IOVA_BASE + 0x4000
            } else {
                tx_p0_dma.iova()
            };
            let tx_p1_addr = if iova_active {
                VIRTIO_NET_IOVA_BASE + 0x5000
            } else {
                tx_p1_dma.iova()
            };

            // Queue 0 (`receiveq1`): pre-post all 4 RX descriptor slots (`0..4`).
            mmio.write_u16(c_off + COMMON_CFG_Q_SELECT, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + COMMON_CFG_Q_SIZE, QUEUE_SIZE)
                .map_err(|_| KernReturn::Failure)?;
            let rx_noff = mmio
                .read_u16(c_off + COMMON_CFG_Q_NOFF)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + COMMON_CFG_Q_DESCLO, rx_ring_addr)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + COMMON_CFG_Q_AVAILLO, rx_ring_addr + 0x400)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + COMMON_CFG_Q_USEDLO, rx_ring_addr + 0x800)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + COMMON_CFG_Q_ENABLE, 1)
                .map_err(|_| KernReturn::Failure)?;

            let rx_addrs = [
                rx_p0_addr,
                rx_p0_addr + (SLOT_BUF_BYTES as u64),
                rx_p1_addr,
                rx_p1_addr + (SLOT_BUF_BYTES as u64),
            ];
            for (slot, &buf_addr) in rx_addrs.iter().enumerate() {
                let d = slot * 16;
                rx_ring_io
                    .write_u64(d, buf_addr)
                    .map_err(|_| KernReturn::Failure)?;
                rx_ring_io
                    .write_u32(d + 8, SLOT_BUF_BYTES as u32)
                    .map_err(|_| KernReturn::Failure)?;
                rx_ring_io
                    .write_u16(d + 12, VRING_DESC_F_WRITE)
                    .map_err(|_| KernReturn::Failure)?;
                rx_ring_io
                    .write_u16(d + 14, 0)
                    .map_err(|_| KernReturn::Failure)?;
                rx_ring_io
                    .write_u16(VRING_AVAIL_RING_OFF + slot * 2, slot as u16)
                    .map_err(|_| KernReturn::Failure)?;
            }
            rx_ring_io
                .write_u16(VRING_AVAIL_IDX_OFF, RX_RING_SLOTS as u16)
                .map_err(|_| KernReturn::Failure)?;

            // Queue 1 (`transmitq1`): 4-slot pipelined TX ring (`0..4`).
            mmio.write_u16(c_off + COMMON_CFG_Q_SELECT, 1)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + COMMON_CFG_Q_SIZE, QUEUE_SIZE)
                .map_err(|_| KernReturn::Failure)?;
            let tx_noff = mmio
                .read_u16(c_off + COMMON_CFG_Q_NOFF)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + COMMON_CFG_Q_DESCLO, tx_ring_addr)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + COMMON_CFG_Q_AVAILLO, tx_ring_addr + 0x400)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + COMMON_CFG_Q_USEDLO, tx_ring_addr + 0x800)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + COMMON_CFG_Q_ENABLE, 1)
                .map_err(|_| KernReturn::Failure)?;

            mmio.write_u8(c_off + COMMON_CFG_STATUS, st_feat | VIRTIO_STATUS_DRIVER_OK)
                .map_err(|_| KernReturn::Failure)?;

            // Notify `receiveq1` once `DRIVER_OK` is set so the device sees all 4 pre-posted RX buffers.
            if let Some(nmmio) = notify_bar_mmio.try_access() {
                let rx_nbytes = (notify_cap.offset as usize)
                    + (rx_noff as usize) * (notify_cap.notify_off_multiplier as usize);
                let _ = nmmio.write_u16(rx_nbytes, 0);
            }

            let mut snap = VirtioNetTelemetrySnapshot::zeroed();
            snap.vtd_iova_active = iova_active;
            snap.link_up = link_up;
            snap.mrg_rxbuf_offered = (feat_lo & VIRTIO_NET_F_MRG_RXBUF) != 0;
            snap.mq_offered = (feat_lo & VIRTIO_NET_F_MQ) != 0;
            snap.mtu = mtu;
            snap.max_vq_pairs = max_vq_pairs;
            snap.mac = mac;

            (
                snap,
                rx_noff,
                tx_noff,
                rx_p0_addr,
                rx_p1_addr,
                tx_p0_addr,
                tx_p1_addr,
            )
        };

        let mac = snap_init.mac;
        let ctrl = Arc::new(VirtioNetController {
            pci_dev: Arc::clone(dev),
            common_cfg_off: c_off,
            bdf: dev.bdf,
            mac,
            telemetry_seqlock: SeqLock::new(snap_init),
            state: IrqSpinLock::new(VirtioNetHwState {
                common_bar_mmio,
                notify_bar_mmio,
                notify_base_off: notify_cap.offset as usize,
                notify_mult: notify_cap.notify_off_multiplier as usize,
                rx_notify_off,
                tx_notify_off,
                _rx_ring_dma: rx_ring_dma,
                rx_ring_io,
                _tx_ring_dma: tx_ring_dma,
                tx_ring_io,
                rx_pages: [
                    NetDmaPage {
                        _dma: rx_p0_dma,
                        io: rx_p0_io,
                        dev_addr: rx_p0_addr,
                    },
                    NetDmaPage {
                        _dma: rx_p1_dma,
                        io: rx_p1_io,
                        dev_addr: rx_p1_addr,
                    },
                ],
                tx_pages: [
                    NetDmaPage {
                        _dma: tx_p0_dma,
                        io: tx_p0_io,
                        dev_addr: tx_p0_addr,
                    },
                    NetDmaPage {
                        _dma: tx_p1_dma,
                        io: tx_p1_io,
                        dev_addr: tx_p1_addr,
                    },
                ],
                _vtd_domain: domain,
                rx_last_used_idx: 0,
                rx_avail_idx: RX_RING_SLOTS as u16,
                tx_avail_idx: 0,
                tx_last_used_idx: 0,
                snap: snap_init,
            }),
        });
        *self.bound_nic.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
