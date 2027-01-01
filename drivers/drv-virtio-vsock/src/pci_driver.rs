//! PCIe `Driver<PciBus>` probe and split-virtqueue initialization for `drv-virtio-vsock`.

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
use crate::{
    read_device_guest_cid, write_split_desc, VirtioVsockController, VirtioVsockHwState,
    VsockDmaPage,
};

type RawDmaPage = (DmaCoherent<[u8; VIRTIO_VSOCK_PAGE_BYTES]>, IoMem);

fn alloc_dma_page_io() -> Result<RawDmaPage, KernReturn> {
    let dma = DmaCoherent::<[u8; VIRTIO_VSOCK_PAGE_BYTES]>::alloc_zeroed()
        .map_err(|_| KernReturn::NoSpace)?;
    let io = IoMem::from_phys_range(dma.iova(), VIRTIO_VSOCK_PAGE_BYTES)
        .map_err(|_| KernReturn::Failure)?;
    Ok((dma, io))
}

fn enable_split_virtqueue(
    mmio: &IoMem,
    c_off: usize,
    q_idx: u16,
    ring_addr: u64,
) -> Result<u16, KernReturn> {
    mmio.write_u16(c_off + COMMON_CFG_Q_SELECT, q_idx)
        .map_err(|_| KernReturn::Failure)?;
    mmio.write_u16(c_off + COMMON_CFG_Q_SIZE, QUEUE_SIZE)
        .map_err(|_| KernReturn::Failure)?;
    let noff = mmio
        .read_u16(c_off + COMMON_CFG_Q_NOFF)
        .map_err(|_| KernReturn::Failure)?;
    mmio.write_u64(c_off + COMMON_CFG_Q_DESCLO, ring_addr)
        .map_err(|_| KernReturn::Failure)?;
    mmio.write_u64(c_off + COMMON_CFG_Q_AVAILLO, ring_addr + 0x400)
        .map_err(|_| KernReturn::Failure)?;
    mmio.write_u64(c_off + COMMON_CFG_Q_USEDLO, ring_addr + 0x800)
        .map_err(|_| KernReturn::Failure)?;
    mmio.write_u16(c_off + COMMON_CFG_Q_ENABLE, 1)
        .map_err(|_| KernReturn::Failure)?;
    Ok(noff)
}

pub struct VirtioVsockDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_vsock: IrqRwLock<Option<Arc<VirtioVsockController>>>,
}

impl VirtioVsockDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_count: AtomicUsize::new(0),
            bound_vsock: IrqRwLock::new(None),
        })
    }

    pub fn bound_count(&self) -> usize {
        self.bound_count.load(Ordering::Acquire)
    }

    pub fn controller(&self) -> Option<Arc<VirtioVsockController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_vsock.read().clone()
    }
}

static VIRTIO_VSOCK_RULES: [PciMatchRule; 2] = [
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_VSOCK_MODERN_DEV_ID),
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_VSOCK_TRANS_DEV_ID),
];

impl Driver<PciBus> for VirtioVsockDriver {
    fn driver_name(&self) -> &'static str {
        "AppleVirtIOVsockDriver"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.VirtioVsock"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &VIRTIO_VSOCK_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        dev.enable_bus_master_and_mem().map_err(|_| KernReturn::Failure)?;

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
        let d_len = dev_cap.length as usize;

        let (rx_ring_dma, rx_ring_io) = alloc_dma_page_io()?;
        let (tx_ring_dma, tx_ring_io) = alloc_dma_page_io()?;
        let (event_ring_dma, event_ring_io) = alloc_dma_page_io()?;
        let (rx_p0_dma, rx_p0_io) = alloc_dma_page_io()?;
        let (rx_p1_dma, rx_p1_io) = alloc_dma_page_io()?;
        let (tx_p0_dma, tx_p0_io) = alloc_dma_page_io()?;
        let (tx_p1_dma, tx_p1_io) = alloc_dma_page_io()?;
        let (event_buf_dma, event_buf_io) = alloc_dma_page_io()?;

        let domain = self
            .vtd
            .create_domain(VIRTIO_VSOCK_VTD_DOMAIN_ID)
            .map_err(|_| KernReturn::Failure)?;
        for (off, pa, r, w) in [
            (0x0000u64, rx_ring_dma.iova(), true, true),
            (0x1000u64, tx_ring_dma.iova(), true, true),
            (0x2000u64, event_ring_dma.iova(), true, true),
            (0x3000u64, rx_p0_dma.iova(), false, true),
            (0x4000u64, rx_p1_dma.iova(), false, true),
            (0x5000u64, tx_p0_dma.iova(), true, false),
            (0x6000u64, tx_p1_dma.iova(), true, false),
            (0x7000u64, event_buf_dma.iova(), false, true),
        ] {
            domain
                .map_iova_4k(VIRTIO_VSOCK_IOVA_BASE + off, pa, r, w)
                .map_err(|_| KernReturn::Failure)?;
        }
        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        let (
            snap_init,
            rx_notify_off,
            tx_notify_off,
            event_notify_off,
            rx_p0_addr,
            rx_p1_addr,
            tx_p0_addr,
            tx_p1_addr,
            event_buf_addr,
        ) = {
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
            let feat_lo = mmio.read_u32(c_off + COMMON_CFG_DF).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + COMMON_CFG_DFSELECT, 1)
                .map_err(|_| KernReturn::Failure)?;
            let feat_hi = mmio.read_u32(c_off + COMMON_CFG_DF).map_err(|_| KernReturn::Failure)?;

            let neg_lo = feat_lo & (VIRTIO_VSOCK_F_STREAM | VIRTIO_VSOCK_F_SEQPACKET);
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
            if (mmio.read_u8(c_off + COMMON_CFG_STATUS).map_err(|_| KernReturn::Failure)?
                & VIRTIO_STATUS_FEATURES_OK)
                == 0
            {
                return Err(KernReturn::Failure);
            }

            let guest_cid = read_device_guest_cid(&dmmio, d_off, d_len);
            let dev_addr = |off: u64, pa: u64| {
                if iova_active {
                    VIRTIO_VSOCK_IOVA_BASE + off
                } else {
                    pa
                }
            };
            let rx_ring_addr = dev_addr(0x0000, rx_ring_dma.iova());
            let tx_ring_addr = dev_addr(0x1000, tx_ring_dma.iova());
            let event_ring_addr = dev_addr(0x2000, event_ring_dma.iova());
            let rx_p0_addr = dev_addr(0x3000, rx_p0_dma.iova());
            let rx_p1_addr = dev_addr(0x4000, rx_p1_dma.iova());
            let tx_p0_addr = dev_addr(0x5000, tx_p0_dma.iova());
            let tx_p1_addr = dev_addr(0x6000, tx_p1_dma.iova());
            let event_buf_addr = dev_addr(0x7000, event_buf_dma.iova());

            let rx_noff = enable_split_virtqueue(&mmio, c_off, VSOCK_VQ_RX, rx_ring_addr)?;
            let rx_addrs = [
                rx_p0_addr,
                rx_p0_addr + (SLOT_BUF_BYTES as u64),
                rx_p1_addr,
                rx_p1_addr + (SLOT_BUF_BYTES as u64),
            ];
            for (slot, &buf_addr) in rx_addrs.iter().enumerate() {
                write_split_desc(
                    &rx_ring_io,
                    slot,
                    buf_addr,
                    SLOT_BUF_BYTES as u32,
                    VRING_DESC_F_WRITE,
                )?;
                rx_ring_io
                    .write_u16(VRING_AVAIL_RING_OFF + slot * 2, slot as u16)
                    .map_err(|_| KernReturn::Failure)?;
            }
            rx_ring_io
                .write_u16(VRING_AVAIL_IDX_OFF, RX_SLOTS as u16)
                .map_err(|_| KernReturn::Failure)?;

            let tx_noff = enable_split_virtqueue(&mmio, c_off, VSOCK_VQ_TX, tx_ring_addr)?;
            let event_noff = enable_split_virtqueue(&mmio, c_off, VSOCK_VQ_EVENT, event_ring_addr)?;
            for slot in 0..EVENT_SLOTS {
                let buf_addr = event_buf_addr + ((slot * EVENT_SLOT_STRIDE) as u64);
                write_split_desc(
                    &event_ring_io,
                    slot,
                    buf_addr,
                    VIRTIO_VSOCK_EVENT_LEN as u32,
                    VRING_DESC_F_WRITE,
                )?;
                event_ring_io
                    .write_u16(VRING_AVAIL_RING_OFF + slot * 2, slot as u16)
                    .map_err(|_| KernReturn::Failure)?;
            }
            event_ring_io
                .write_u16(VRING_AVAIL_IDX_OFF, EVENT_SLOTS as u16)
                .map_err(|_| KernReturn::Failure)?;

            mmio.write_u8(c_off + COMMON_CFG_STATUS, st_feat | VIRTIO_STATUS_DRIVER_OK)
                .map_err(|_| KernReturn::Failure)?;

            if let Some(nmmio) = notify_bar_mmio.try_access() {
                let mult = notify_cap.notify_off_multiplier as usize;
                let base = notify_cap.offset as usize;
                let _ = nmmio.write_u16(base + (rx_noff as usize) * mult, VSOCK_VQ_RX);
                let _ = nmmio.write_u16(base + (event_noff as usize) * mult, VSOCK_VQ_EVENT);
            }

            let mut snap = VirtioVsockTelemetrySnapshot::zeroed();
            snap.vtd_iova_active = iova_active;
            snap.seqpacket_offered = (feat_lo & VIRTIO_VSOCK_F_SEQPACKET) != 0;
            snap.guest_cid = guest_cid;

            (
                snap,
                rx_noff,
                tx_noff,
                event_noff,
                rx_p0_addr,
                rx_p1_addr,
                tx_p0_addr,
                tx_p1_addr,
                event_buf_addr,
            )
        };

        let ctrl = Arc::new(VirtioVsockController {
            pci_dev: Arc::clone(dev),
            common_cfg_off: c_off,
            bdf: dev.bdf,
            telemetry_seqlock: SeqLock::new(snap_init),
            state: IrqSpinLock::new(VirtioVsockHwState {
                common_bar_mmio,
                notify_bar_mmio,
                dev_bar_mmio,
                dev_cfg_off: d_off,
                dev_cfg_len: d_len,
                notify_base_off: notify_cap.offset as usize,
                notify_mult: notify_cap.notify_off_multiplier as usize,
                rx_notify_off,
                tx_notify_off,
                event_notify_off,
                _rx_ring_dma: rx_ring_dma,
                rx_ring_io,
                _tx_ring_dma: tx_ring_dma,
                tx_ring_io,
                _event_ring_dma: event_ring_dma,
                event_ring_io,
                rx_pages: [
                    VsockDmaPage {
                        _dma: rx_p0_dma,
                        io: rx_p0_io,
                        dev_addr: rx_p0_addr,
                    },
                    VsockDmaPage {
                        _dma: rx_p1_dma,
                        io: rx_p1_io,
                        dev_addr: rx_p1_addr,
                    },
                ],
                tx_pages: [
                    VsockDmaPage {
                        _dma: tx_p0_dma,
                        io: tx_p0_io,
                        dev_addr: tx_p0_addr,
                    },
                    VsockDmaPage {
                        _dma: tx_p1_dma,
                        io: tx_p1_io,
                        dev_addr: tx_p1_addr,
                    },
                ],
                event_page: VsockDmaPage {
                    _dma: event_buf_dma,
                    io: event_buf_io,
                    dev_addr: event_buf_addr,
                },
                _vtd_domain: domain,
                rx_last_used_idx: 0,
                rx_avail_idx: RX_SLOTS as u16,
                tx_avail_idx: 0,
                tx_last_used_idx: 0,
                event_last_used_idx: 0,
                event_avail_idx: EVENT_SLOTS as u16,
                snap: snap_init,
            }),
        });
        *self.bound_vsock.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
