#![no_std]
#![forbid(unsafe_code)]

//! `drv-virtio-net` — 100% `#![forbid(unsafe_code)]` PCIe VirtIO 1.0 Modern Network Driver
//! (`1af4:1041` / `1af4:1000`) operating over `Revocable<IoMem>` MMIO and non-identity
//! Intel VT-d IOMMU `IOVA` (`0xD000_0000`) `DmaCoherent` virtqueues!

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{
    PciBdf, PciBus, PciDevice, PciMatchRule, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_NET_MODERN_DEV_ID: u16 = 0x1041;
pub const VIRTIO_NET_TRANS_DEV_ID: u16 = 0x1000;

pub const VIRTIO_NET_VTD_DOMAIN_ID: u16 = 1;
pub const VIRTIO_NET_IOVA_BASE: u64 = 0x0000_0000_D000_0000;

const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
const VIRTIO_STATUS_DRIVER: u8 = 2;
const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
const VIRTIO_STATUS_FEATURES_OK: u8 = 8;

const VIRTIO_NET_F_MAC: u32 = 1 << 5;
const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0;
const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1;

const VRING_DESC_F_WRITE: u16 = 2;
const VIRTIO_NET_HDR_V1_LEN: usize = 12;
const QUEUE_SIZE: u16 = 8;

struct VirtioNetHwState {
    bar_mmio: Revocable<IoMem>,
    notify_base_off: usize,
    notify_mult: usize,
    rx_notify_off: u16,
    tx_notify_off: u16,
    _rx_ring_dma: DmaCoherent<[u8; 4096]>,
    rx_ring_io: IoMem,
    _tx_ring_dma: DmaCoherent<[u8; 4096]>,
    tx_ring_io: IoMem,
    _rx_buf_dma: DmaCoherent<[u8; 4096]>,
    rx_buf_io: IoMem,
    _tx_buf_dma: DmaCoherent<[u8; 4096]>,
    tx_buf_io: IoMem,
    _vtd_domain: VtdDomain,
    rx_last_used_idx: u16,
    rx_avail_idx: u16,
    tx_avail_idx: u16,
    tx_last_used_idx: u16,
    tx_packets: u64,
    rx_packets: u64,
}

pub struct VirtioNetController {
    pci_dev: Arc<PciDevice>,
    common_cfg_off: usize,
    bdf: PciBdf,
    mac: [u8; 6],
    state: IrqSpinLock<VirtioNetHwState>,
}

impl VirtioNetController {
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    pub fn mac_address(&self) -> [u8; 6] {
        self.mac
    }

    /// Programs PCIe MSI-X Entry 0 -> `(apic_id, vector)` and binds VirtIO `rxq` (`0`) & `txq` (`1`) `queue_msix_vector = 0`!
    pub fn enable_msix_interrupt_vector(&self, apic_id: u8, vector: u8) -> Result<(usize, u8), KernReturn> {
        let (cap_off, bir) = self
            .pci_dev
            .enable_msix_entry(0, apic_id, vector)
            .map_err(|_| KernReturn::Failure)?;
        let st = self.state.lock();
        let mmio = st.bar_mmio.try_access().ok_or(KernReturn::Failure)?;
        let c_off = self.common_cfg_off;
        for q in [0u16, 1u16] {
            mmio.write_u16(c_off + 0x16, q).map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + 0x1A, 0).map_err(|_| KernReturn::Failure)?;
            let readback = mmio.read_u16(c_off + 0x1A).map_err(|_| KernReturn::Failure)?;
            if readback == 0xFFFF {
                return Err(KernReturn::Failure);
            }
        }
        Ok((cap_off, bir))
    }

    pub fn counters(&self) -> (u64, u64) {
        let g = self.state.lock();
        (g.tx_packets, g.rx_packets)
    }

    pub fn transmit_ethernet_frame(&self, eth_frame: &[u8]) -> Result<(), KernReturn> {
        if eth_frame.is_empty() || VIRTIO_NET_HDR_V1_LEN + eth_frame.len() > 2048 {
            return Err(KernReturn::InvalidArgument);
        }
        let mut st = self.state.lock();
        let total_len = VIRTIO_NET_HDR_V1_LEN + eth_frame.len();

        for i in 0..VIRTIO_NET_HDR_V1_LEN {
            st.tx_buf_io.write_u8(i, 0).map_err(|_| KernReturn::Failure)?;
        }
        for (i, &b) in eth_frame.iter().enumerate() {
            st.tx_buf_io
                .write_u8(VIRTIO_NET_HDR_V1_LEN + i, b)
                .map_err(|_| KernReturn::Failure)?;
        }

        let tx_buf_iova = VIRTIO_NET_IOVA_BASE + 0x3000;
        st.tx_ring_io
            .write_u64(0, tx_buf_iova)
            .map_err(|_| KernReturn::Failure)?;
        st.tx_ring_io
            .write_u32(8, total_len as u32)
            .map_err(|_| KernReturn::Failure)?;
        st.tx_ring_io
            .write_u16(12, 0)
            .map_err(|_| KernReturn::Failure)?;
        st.tx_ring_io
            .write_u16(14, 0)
            .map_err(|_| KernReturn::Failure)?;

        let ring_slot = (st.tx_avail_idx % QUEUE_SIZE) as usize;
        st.tx_ring_io
            .write_u16(0x404 + ring_slot * 2, 0)
            .map_err(|_| KernReturn::Failure)?;
        st.tx_avail_idx = st.tx_avail_idx.wrapping_add(1);
        let new_avail = st.tx_avail_idx;
        st.tx_ring_io
            .write_u16(0x402, new_avail)
            .map_err(|_| KernReturn::Failure)?;

        let notify_off = st.notify_base_off + (st.tx_notify_off as usize) * st.notify_mult;
        {
            let mmio = st.bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u16(notify_off, 1)
                .map_err(|_| KernReturn::Failure)?;
        }

        for _ in 0..200_000 {
            let used_idx = st
                .tx_ring_io
                .read_u16(0x802)
                .map_err(|_| KernReturn::Failure)?;
            if used_idx != st.tx_last_used_idx {
                st.tx_last_used_idx = used_idx;
                st.tx_packets += 1;
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(KernReturn::Failure)
    }

    pub fn poll_receive_ethernet_frame(&self) -> Option<Vec<u8>> {
        let mut st = self.state.lock();
        let used_idx = st.rx_ring_io.read_u16(0x802).ok()?;
        if used_idx == st.rx_last_used_idx {
            return None;
        }
        let used_slot = (st.rx_last_used_idx % QUEUE_SIZE) as usize;
        let desc_id = st.rx_ring_io.read_u32(0x804 + used_slot * 8).ok()? as usize;
        let total_written = st.rx_ring_io.read_u32(0x808 + used_slot * 8).ok()? as usize;
        st.rx_last_used_idx = st.rx_last_used_idx.wrapping_add(1);

        let slot_off = (desc_id % 2) * 2048;
        let mut frame = Vec::new();
        if total_written > VIRTIO_NET_HDR_V1_LEN && total_written <= 2048 {
            let eth_len = total_written - VIRTIO_NET_HDR_V1_LEN;
            frame.reserve(eth_len);
            for i in 0..eth_len {
                frame.push(
                    st.rx_buf_io
                        .read_u8(slot_off + VIRTIO_NET_HDR_V1_LEN + i)
                        .unwrap_or(0),
                );
            }
            st.rx_packets += 1;
        }

        let repost_slot = (st.rx_avail_idx % QUEUE_SIZE) as usize;
        let _ = st
            .rx_ring_io
            .write_u16(0x404 + repost_slot * 2, desc_id as u16);
        st.rx_avail_idx = st.rx_avail_idx.wrapping_add(1);
        let new_avail = st.rx_avail_idx;
        let _ = st.rx_ring_io.write_u16(0x402, new_avail);
        let notify_off = st.notify_base_off + (st.rx_notify_off as usize) * st.notify_mult;
        if let Some(mmio) = st.bar_mmio.try_access() {
            let _ = mmio.write_u16(notify_off, 0);
        }

        if frame.is_empty() {
            None
        } else {
            Some(frame)
        }
    }
}

impl ServiceInstance for VirtioNetController {
    fn class_name(&self) -> &'static str {
        "AppleVirtIONetController"
    }

    fn export_properties(&self, out: &mut PropMap) {
        let (tx, rx) = self.counters();
        out.insert("IOMACAddress", OsValue::Data(self.mac.to_vec()));
        out.insert("VtdDomainId", OsValue::u64(VIRTIO_NET_VTD_DOMAIN_ID as u64));
        out.insert("VtdIovaBase", OsValue::u64(VIRTIO_NET_IOVA_BASE));
        out.insert("TxPackets", OsValue::u64(tx));
        out.insert("RxPackets", OsValue::u64(rx));
    }
}

pub struct VirtioNetDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_nic: IrqSpinLock<Option<Arc<VirtioNetController>>>,
}

impl VirtioNetDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_nic: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<VirtioNetController>> {
        self.bound_nic.lock().clone()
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

        let bar_mmio = dev
            .map_bar_mmio(common_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;
        let c_off = common_cap.offset as usize;
        let d_off = dev_cap.offset as usize;

        let rx_ring_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let tx_ring_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let rx_buf_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let tx_buf_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;

        let rx_ring_io =
            IoMem::from_phys_range(rx_ring_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
        let tx_ring_io =
            IoMem::from_phys_range(tx_ring_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
        let rx_buf_io =
            IoMem::from_phys_range(rx_buf_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
        let tx_buf_io =
            IoMem::from_phys_range(tx_buf_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;

        let domain = self
            .vtd
            .create_domain(VIRTIO_NET_VTD_DOMAIN_ID)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(VIRTIO_NET_IOVA_BASE, rx_ring_dma.iova(), true, true)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(VIRTIO_NET_IOVA_BASE + 0x1000, tx_ring_dma.iova(), true, true)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(VIRTIO_NET_IOVA_BASE + 0x2000, rx_buf_dma.iova(), false, true)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(VIRTIO_NET_IOVA_BASE + 0x3000, tx_buf_dma.iova(), true, false)
            .map_err(|_| KernReturn::Failure)?;
        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        let (mac, rx_notify_off, tx_notify_off) = {
            let mmio = bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, 0).map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, VIRTIO_STATUS_ACKNOWLEDGE)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(
                c_off + 0x14,
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
            )
            .map_err(|_| KernReturn::Failure)?;

            mmio.write_u32(c_off, 0).map_err(|_| KernReturn::Failure)?;
            let feat_lo = mmio.read_u32(c_off + 0x04).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off, 1).map_err(|_| KernReturn::Failure)?;
            let feat_hi = mmio.read_u32(c_off + 0x04).map_err(|_| KernReturn::Failure)?;

            mmio.write_u32(c_off + 0x08, 0).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x0C, feat_lo & VIRTIO_NET_F_MAC)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x08, 1).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(
                c_off + 0x0C,
                feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI),
            )
            .map_err(|_| KernReturn::Failure)?;

            let st_feat =
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK;
            mmio.write_u8(c_off + 0x14, st_feat)
                .map_err(|_| KernReturn::Failure)?;
            if (mmio.read_u8(c_off + 0x14).map_err(|_| KernReturn::Failure)?
                & VIRTIO_STATUS_FEATURES_OK)
                == 0
            {
                return Err(KernReturn::Failure);
            }

            let mut mac = [0u8; 6];
            for (i, slot) in mac.iter_mut().enumerate() {
                *slot = mmio.read_u8(d_off + i).map_err(|_| KernReturn::Failure)?;
            }

            mmio.write_u16(c_off + 0x16, 0).map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + 0x18, QUEUE_SIZE)
                .map_err(|_| KernReturn::Failure)?;
            let rx_noff = mmio.read_u16(c_off + 0x1E).map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x20, VIRTIO_NET_IOVA_BASE)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x28, VIRTIO_NET_IOVA_BASE + 0x400)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x30, VIRTIO_NET_IOVA_BASE + 0x800)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + 0x1C, 1).map_err(|_| KernReturn::Failure)?;

            for slot in 0..2usize {
                let d = slot * 16;
                rx_ring_io
                    .write_u64(d, VIRTIO_NET_IOVA_BASE + 0x2000 + (slot as u64) * 2048)
                    .map_err(|_| KernReturn::Failure)?;
                rx_ring_io.write_u32(d + 8, 2048).map_err(|_| KernReturn::Failure)?;
                rx_ring_io
                    .write_u16(d + 12, VRING_DESC_F_WRITE)
                    .map_err(|_| KernReturn::Failure)?;
                rx_ring_io.write_u16(d + 14, 0).map_err(|_| KernReturn::Failure)?;
                rx_ring_io
                    .write_u16(0x404 + slot * 2, slot as u16)
                    .map_err(|_| KernReturn::Failure)?;
            }
            rx_ring_io.write_u16(0x402, 2).map_err(|_| KernReturn::Failure)?;

            mmio.write_u16(c_off + 0x16, 1).map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + 0x18, QUEUE_SIZE)
                .map_err(|_| KernReturn::Failure)?;
            let tx_noff = mmio.read_u16(c_off + 0x1E).map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x20, VIRTIO_NET_IOVA_BASE + 0x1000)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x28, VIRTIO_NET_IOVA_BASE + 0x1400)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x30, VIRTIO_NET_IOVA_BASE + 0x1800)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + 0x1C, 1).map_err(|_| KernReturn::Failure)?;

            mmio.write_u8(c_off + 0x14, st_feat | VIRTIO_STATUS_DRIVER_OK)
                .map_err(|_| KernReturn::Failure)?;

            (mac, rx_noff, tx_noff)
        };

        let ctrl = Arc::new(VirtioNetController {
            pci_dev: Arc::clone(dev),
            common_cfg_off: c_off,
            bdf: dev.bdf,
            mac,
            state: IrqSpinLock::new(VirtioNetHwState {
                bar_mmio,
                notify_base_off: notify_cap.offset as usize,
                notify_mult: notify_cap.notify_off_multiplier as usize,
                rx_notify_off,
                tx_notify_off,
                _rx_ring_dma: rx_ring_dma,
                rx_ring_io,
                _tx_ring_dma: tx_ring_dma,
                tx_ring_io,
                _rx_buf_dma: rx_buf_dma,
                rx_buf_io,
                _tx_buf_dma: tx_buf_dma,
                tx_buf_io,
                _vtd_domain: domain,
                rx_last_used_idx: 0,
                rx_avail_idx: 2,
                tx_avail_idx: 0,
                tx_last_used_idx: 0,
                tx_packets: 0,
                rx_packets: 0,
            }),
        });
        *self.bound_nic.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
