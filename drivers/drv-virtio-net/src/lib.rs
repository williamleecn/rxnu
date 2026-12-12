#![no_std]
#![forbid(unsafe_code)]

//! `drv-virtio-net` — 100% `#![forbid(unsafe_code)]` PCIe VirtIO 1.0 Modern Network Driver
//! (`1af4:1041` / `1af4:1000`) with Isolated Intel VT-d IOMMU (`Domain 1`, `IOVA 0xD000_0000`),
//! 4-Slot Pipelined RX/TX Split Virtqueues, `SeqLock<VirtioNetTelemetrySnapshot>` Lock-Free
//! Read Snapshots, and Darwin `AppleVirtIONetController` -> `IONetworkInterface` (`en1`) Service (`Stage M69`).

extern crate alloc;

pub mod consts;
pub use consts::*;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{
    PciBdf, PciBus, PciDevice, PciMatchRule, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use core::sync::atomic::{fence, Ordering};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// Encodes a 12-byte VirtIO 1.0 `struct virtio_net_hdr_v1`.
#[inline]
pub fn encode_virtio_net_hdr_v1(flags: u8, gso_type: u8, num_buffers: u16) -> [u8; VIRTIO_NET_HDR_V1_LEN] {
    let mut hdr = [0u8; VIRTIO_NET_HDR_V1_LEN];
    hdr[0] = flags;
    hdr[1] = gso_type;
    hdr[10..12].copy_from_slice(&num_buffers.to_le_bytes());
    hdr
}

/// Decodes `(flags, gso_type, num_buffers)` from a 12-byte `struct virtio_net_hdr_v1`.
#[inline]
pub fn decode_virtio_net_hdr_v1(raw: &[u8; VIRTIO_NET_HDR_V1_LEN]) -> (u8, u8, u16) {
    (raw[0], raw[1], u16::from_le_bytes([raw[10], raw[11]]))
}

/// Maps monotonically advancing `tx_avail_idx` onto one of `TX_RING_SLOTS` (`0..4`).
#[inline]
pub const fn select_tx_slot_index(tx_avail_idx: u16) -> usize {
    (tx_avail_idx as usize) % TX_RING_SLOTS
}

/// Formats a 6-byte IEEE 802.3 MAC address as lowercase colon-separated hex (`52:54:00:1a:f4:01`).
pub fn format_mac_colon(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Builds a 42-byte RFC 826 Ethernet + IPv4 ARP Request frame for live `en1` DMA TX/RX verification.
pub fn build_arp_probe_frame(src_mac: [u8; 6], src_ip: [u8; 4], dst_ip: [u8; 4]) -> [u8; ARP_FRAME_LEN] {
    let mut f = [0u8; ARP_FRAME_LEN];
    f[0..6].copy_from_slice(&[0xFF; 6]);
    f[6..12].copy_from_slice(&src_mac);
    f[12..14].copy_from_slice(&ETH_TYPE_ARP.to_be_bytes());
    f[14..16].copy_from_slice(&ARP_HTYPE_ETHERNET.to_be_bytes());
    f[16..18].copy_from_slice(&ARP_PTYPE_IPV4.to_be_bytes());
    f[18] = 6;
    f[19] = 4;
    f[20..22].copy_from_slice(&ARP_OPER_REQUEST.to_be_bytes());
    f[22..28].copy_from_slice(&src_mac);
    f[28..32].copy_from_slice(&src_ip);
    f[32..38].copy_from_slice(&[0u8; 6]);
    f[38..42].copy_from_slice(&dst_ip);
    f
}

struct NetDmaPage {
    _dma: DmaCoherent<[u8; VIRTIO_NET_PAGE_BYTES]>,
    io: IoMem,
    dev_addr: u64,
}

struct VirtioNetHwState {
    common_bar_mmio: Revocable<IoMem>,
    notify_bar_mmio: Revocable<IoMem>,
    notify_base_off: usize,
    notify_mult: usize,
    rx_notify_off: u16,
    tx_notify_off: u16,
    _rx_ring_dma: DmaCoherent<[u8; VIRTIO_NET_PAGE_BYTES]>,
    rx_ring_io: IoMem,
    _tx_ring_dma: DmaCoherent<[u8; VIRTIO_NET_PAGE_BYTES]>,
    tx_ring_io: IoMem,
    rx_pages: [NetDmaPage; 2],
    tx_pages: [NetDmaPage; 2],
    _vtd_domain: VtdDomain,
    rx_last_used_idx: u16,
    rx_avail_idx: u16,
    tx_avail_idx: u16,
    tx_last_used_idx: u16,
    snap: VirtioNetTelemetrySnapshot,
}

pub struct VirtioNetController {
    pci_dev: Arc<PciDevice>,
    common_cfg_off: usize,
    bdf: PciBdf,
    mac: [u8; 6],
    telemetry_seqlock: SeqLock<VirtioNetTelemetrySnapshot>,
    state: IrqSpinLock<VirtioNetHwState>,
}

impl VirtioNetController {
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    pub fn mac_address(&self) -> [u8; 6] {
        self.mac
    }

    /// Lock-free `SeqLock` snapshot of all VirtIO-Net counters & negotiated capabilities.
    #[inline]
    pub fn telemetry(&self) -> VirtioNetTelemetrySnapshot {
        self.telemetry_seqlock.read()
    }

    /// Current `SeqLock` even sequence number (`>= 2` once live frames are transmitted).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    #[inline]
    pub fn counters(&self) -> (u64, u64) {
        let t = self.telemetry_seqlock.read();
        (t.tx_packets, t.rx_packets)
    }

    /// Programs PCIe MSI-X Entry 0 -> `(apic_id, vector)` and binds VirtIO `rxq` (`0`) & `txq` (`1`).
    pub fn enable_msix_interrupt_vector(&self, apic_id: u8, vector: u8) -> Result<(usize, u8), KernReturn> {
        let (cap_off, bir) = self
            .pci_dev
            .enable_msix_entry(0, apic_id, vector)
            .map_err(|_| KernReturn::Failure)?;
        let st = self.state.lock();
        let mmio = st.common_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
        let c_off = self.common_cfg_off;
        for q in [0u16, 1u16] {
            mmio.write_u16(c_off + COMMON_CFG_Q_SELECT, q)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + COMMON_CFG_Q_MSIX, 0)
                .map_err(|_| KernReturn::Failure)?;
            let readback = mmio
                .read_u16(c_off + COMMON_CFG_Q_MSIX)
                .map_err(|_| KernReturn::Failure)?;
            if readback == 0xFFFF {
                return Err(KernReturn::Failure);
            }
        }
        Ok((cap_off, bir))
    }

    /// Transmits an Ethernet frame using rotating 4-slot TX descriptor ring indexing (`0..4`).
    pub fn transmit_ethernet_frame(&self, eth_frame: &[u8]) -> Result<(), KernReturn> {
        if eth_frame.is_empty() || VIRTIO_NET_HDR_V1_LEN + eth_frame.len() > SLOT_BUF_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let mut st = self.state.lock();
        let slot_idx = select_tx_slot_index(st.tx_avail_idx);
        let page_idx = slot_idx / 2;
        let in_page_off = (slot_idx % 2) * SLOT_BUF_BYTES;
        let total_len = VIRTIO_NET_HDR_V1_LEN + eth_frame.len();
        let hdr = encode_virtio_net_hdr_v1(0, 0, 0);

        for (i, &b) in hdr.iter().enumerate() {
            st.tx_pages[page_idx]
                .io
                .write_u8(in_page_off + i, b)
                .map_err(|_| KernReturn::Failure)?;
        }
        for (i, &b) in eth_frame.iter().enumerate() {
            st.tx_pages[page_idx]
                .io
                .write_u8(in_page_off + VIRTIO_NET_HDR_V1_LEN + i, b)
                .map_err(|_| KernReturn::Failure)?;
        }

        let tx_buf_addr = st.tx_pages[page_idx].dev_addr + (in_page_off as u64);
        let desc_off = slot_idx * 16;
        st.tx_ring_io
            .write_u64(desc_off, tx_buf_addr)
            .map_err(|_| KernReturn::Failure)?;
        st.tx_ring_io
            .write_u32(desc_off + 8, total_len as u32)
            .map_err(|_| KernReturn::Failure)?;
        st.tx_ring_io
            .write_u16(desc_off + 12, 0)
            .map_err(|_| KernReturn::Failure)?;
        st.tx_ring_io
            .write_u16(desc_off + 14, 0)
            .map_err(|_| KernReturn::Failure)?;

        let ring_slot = (st.tx_avail_idx % QUEUE_SIZE) as usize;
        st.tx_ring_io
            .write_u16(VRING_AVAIL_RING_OFF + ring_slot * 2, slot_idx as u16)
            .map_err(|_| KernReturn::Failure)?;
        fence(Ordering::SeqCst);
        st.tx_avail_idx = st.tx_avail_idx.wrapping_add(1);
        let new_avail = st.tx_avail_idx;
        st.tx_ring_io
            .write_u16(VRING_AVAIL_IDX_OFF, new_avail)
            .map_err(|_| KernReturn::Failure)?;
        fence(Ordering::SeqCst);

        let notify_off = st.notify_base_off + (st.tx_notify_off as usize) * st.notify_mult;
        {
            let mmio = st.notify_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u16(notify_off, 1)
                .map_err(|_| KernReturn::Failure)?;
        }

        for _ in 0..250_000 {
            fence(Ordering::SeqCst);
            let used_idx = st
                .tx_ring_io
                .read_u16(VRING_USED_IDX_OFF)
                .map_err(|_| KernReturn::Failure)?;
            if used_idx != st.tx_last_used_idx {
                st.tx_last_used_idx = used_idx;
                st.snap.tx_packets += 1;
                st.snap.tx_bytes += eth_frame.len() as u64;
                st.snap.tx_ring_rotations += 1;
                st.snap.last_tx_slot = slot_idx as u16;
                self.telemetry_seqlock.write(st.snap);
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(KernReturn::Failure)
    }

    /// Polls the 4-slot pre-posted RX virtqueue, copies out any received Ethernet frame, and reposts the slot.
    pub fn poll_receive_ethernet_frame(&self) -> Option<Vec<u8>> {
        let mut st = self.state.lock();
        fence(Ordering::SeqCst);
        let used_idx = st.rx_ring_io.read_u16(VRING_USED_IDX_OFF).ok()?;
        if used_idx == st.rx_last_used_idx {
            return None;
        }
        let used_slot = (st.rx_last_used_idx % QUEUE_SIZE) as usize;
        let desc_id = st
            .rx_ring_io
            .read_u32(VRING_USED_RING_OFF + used_slot * 8)
            .ok()? as usize;
        let total_written = st
            .rx_ring_io
            .read_u32(VRING_USED_RING_OFF + used_slot * 8 + 4)
            .ok()? as usize;
        st.rx_last_used_idx = st.rx_last_used_idx.wrapping_add(1);

        let rx_slot = desc_id % RX_RING_SLOTS;
        let page_idx = rx_slot / 2;
        let in_page_off = (rx_slot % 2) * SLOT_BUF_BYTES;
        let mut frame = Vec::new();
        if total_written > VIRTIO_NET_HDR_V1_LEN && total_written <= SLOT_BUF_BYTES {
            let eth_len = total_written - VIRTIO_NET_HDR_V1_LEN;
            frame.reserve(eth_len);
            for i in 0..eth_len {
                frame.push(
                    st.rx_pages[page_idx]
                        .io
                        .read_u8(in_page_off + VIRTIO_NET_HDR_V1_LEN + i)
                        .unwrap_or(0),
                );
            }
            st.snap.rx_packets += 1;
            st.snap.rx_bytes += eth_len as u64;
        }

        let repost_slot = (st.rx_avail_idx % QUEUE_SIZE) as usize;
        let _ = st
            .rx_ring_io
            .write_u16(VRING_AVAIL_RING_OFF + repost_slot * 2, rx_slot as u16);
        fence(Ordering::SeqCst);
        st.rx_avail_idx = st.rx_avail_idx.wrapping_add(1);
        let new_avail = st.rx_avail_idx;
        let _ = st.rx_ring_io.write_u16(VRING_AVAIL_IDX_OFF, new_avail);
        st.snap.rx_reposted += 1;
        self.telemetry_seqlock.write(st.snap);

        let notify_off = st.notify_base_off + (st.rx_notify_off as usize) * st.notify_mult;
        if let Some(mmio) = st.notify_bar_mmio.try_access() {
            let _ = mmio.write_u16(notify_off, 0);
        }

        if frame.is_empty() {
            None
        } else {
            Some(frame)
        }
    }

    /// Executes a 4-frame ARP probe burst across all 4 pipelined TX ring slots and drains any ARP reply.
    pub fn run_arp_ring_probe(&self, src_ip: [u8; 4], gw_ip: [u8; 4]) -> Result<usize, KernReturn> {
        let probe = build_arp_probe_frame(self.mac, src_ip, gw_ip);
        for _ in 0..TX_RING_SLOTS {
            self.transmit_ethernet_frame(&probe)?;
        }
        let mut rx_got = 0usize;
        for _ in 0..80_000 {
            if self.poll_receive_ethernet_frame().is_some() {
                rx_got += 1;
                if rx_got >= TX_RING_SLOTS {
                    break;
                }
            }
            core::hint::spin_loop();
        }
        Ok(rx_got)
    }
}

impl ServiceInstance for VirtioNetController {
    fn class_name(&self) -> &'static str {
        "AppleVirtIONetController"
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry();
        out.insert("BSD Name", OsValue::string("en1"));
        out.insert("IOInterfaceUnit", OsValue::u64(1));
        out.insert("IOMACAddress", OsValue::Data(self.mac.to_vec()));
        out.insert("IOMTU", OsValue::u64(t.mtu as u64));
        out.insert("IOLinkStatus", OsValue::Bool(t.link_up));
        out.insert("MaxVirtqueuePairs", OsValue::u64(t.max_vq_pairs as u64));
        out.insert("RxRingSlots", OsValue::u64(t.rx_slots as u64));
        out.insert("TxRingSlots", OsValue::u64(t.tx_slots as u64));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(t.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(VIRTIO_NET_IOVA_BASE));
        out.insert("TxPackets", OsValue::u64(t.tx_packets));
        out.insert("RxPackets", OsValue::u64(t.rx_packets));
        out.insert("TxBytes", OsValue::u64(t.tx_bytes));
        out.insert("RxBytes", OsValue::u64(t.rx_bytes));
    }
}

/// Child `IONetworkInterface` (`en1`) IORegistry service attached underneath `AppleVirtIONetController`.
pub struct VirtioNetInterfaceService {
    ctrl: Arc<VirtioNetController>,
}

impl VirtioNetInterfaceService {
    pub fn new(ctrl: Arc<VirtioNetController>) -> Arc<Self> {
        Arc::new(Self { ctrl })
    }
}

impl ServiceInstance for VirtioNetInterfaceService {
    fn class_name(&self) -> &'static str {
        "IONetworkInterface"
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.ctrl.telemetry();
        out.insert("BSD Name", OsValue::string("en1"));
        out.insert("IOInterfaceType", OsValue::u64(6));
        out.insert("IOInterfaceUnit", OsValue::u64(1));
        out.insert("IOPrimaryInterface", OsValue::Bool(false));
        out.insert("IOMACAddress", OsValue::Data(t.mac.to_vec()));
        out.insert("IOMTU", OsValue::u64(t.mtu as u64));
        out.insert("IOLinkActive", OsValue::Bool(t.link_up));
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
        *self.bound_nic.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
