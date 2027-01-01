#![no_std]
#![forbid(unsafe_code)]

//! `drv-virtio-net` — 100% `#![forbid(unsafe_code)]` PCIe VirtIO 1.0 Modern Network Driver
//! (`1af4:1041` / `1af4:1000`) with Isolated Intel VT-d IOMMU (`Domain 1`, `IOVA 0xD000_0000`),
//! 4-Slot Pipelined RX/TX Split Virtqueues, `SeqLock<VirtioNetTelemetrySnapshot>` Lock-Free
//! Read Snapshots, and Darwin `AppleVirtIONetController` -> `IONetworkInterface` (`en1`) Service (`Stage M69`).

extern crate alloc;

pub mod consts;
pub mod pci_driver;

pub use consts::*;
pub use pci_driver::VirtioNetDriver;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciDevice};
use core::sync::atomic::{fence, Ordering};
use rio_kit::ServiceInstance;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::smp_tlb::{
    any_tlb_shootdown_pending, current_cpu_slot, service_local_tlb_shootdown_if_pending,
};
use rxnu_hal::sync::{IrqRwLock, Revocable, SeqLock};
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

pub(crate) struct NetDmaPage {
    pub(crate) _dma: DmaCoherent<[u8; VIRTIO_NET_PAGE_BYTES]>,
    pub(crate) io: IoMem,
    pub(crate) dev_addr: u64,
}

pub(crate) struct VirtioNetHwState {
    pub(crate) common_bar_mmio: Revocable<IoMem>,
    pub(crate) notify_bar_mmio: Revocable<IoMem>,
    pub(crate) notify_base_off: usize,
    pub(crate) notify_mult: usize,
    pub(crate) rx_notify_off: u16,
    pub(crate) tx_notify_off: u16,
    pub(crate) _rx_ring_dma: DmaCoherent<[u8; VIRTIO_NET_PAGE_BYTES]>,
    pub(crate) rx_ring_io: IoMem,
    pub(crate) _tx_ring_dma: DmaCoherent<[u8; VIRTIO_NET_PAGE_BYTES]>,
    pub(crate) tx_ring_io: IoMem,
    pub(crate) rx_pages: [NetDmaPage; 2],
    pub(crate) tx_pages: [NetDmaPage; 2],
    pub(crate) _vtd_domain: VtdDomain,
    pub(crate) rx_last_used_idx: u16,
    pub(crate) rx_avail_idx: u16,
    pub(crate) tx_avail_idx: u16,
    pub(crate) tx_last_used_idx: u16,
    pub(crate) snap: VirtioNetTelemetrySnapshot,
}

pub struct VirtioNetController {
    pub(crate) pci_dev: Arc<PciDevice>,
    pub(crate) common_cfg_off: usize,
    pub(crate) bdf: PciBdf,
    pub(crate) mac: [u8; 6],
    pub(crate) telemetry_seqlock: SeqLock<VirtioNetTelemetrySnapshot>,
    pub(crate) state: IrqRwLock<VirtioNetHwState>,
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
        let st = self.state.read();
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

    fn write_bytes_to_iomem(io: &IoMem, base_off: usize, bytes: &[u8]) -> Result<(), KernReturn> {
        let mut off = 0usize;
        while off + 8 <= bytes.len() {
            let word = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
            io.write_u64(base_off + off, word)
                .map_err(|_| KernReturn::Failure)?;
            off += 8;
        }
        if off + 4 <= bytes.len() {
            let word = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
            io.write_u32(base_off + off, word)
                .map_err(|_| KernReturn::Failure)?;
            off += 4;
        }
        while off < bytes.len() {
            io.write_u8(base_off + off, bytes[off])
                .map_err(|_| KernReturn::Failure)?;
            off += 1;
        }
        Ok(())
    }

    fn read_bytes_from_iomem(io: &IoMem, base_off: usize, dst: &mut [u8]) {
        let mut off = 0usize;
        while off + 8 <= dst.len() {
            let word = io.read_u64(base_off + off).unwrap_or(0);
            dst[off..off + 8].copy_from_slice(&word.to_le_bytes());
            off += 8;
        }
        if off + 4 <= dst.len() {
            let word = io.read_u32(base_off + off).unwrap_or(0);
            dst[off..off + 4].copy_from_slice(&word.to_le_bytes());
            off += 4;
        }
        while off < dst.len() {
            dst[off] = io.read_u8(base_off + off).unwrap_or(0);
            off += 1;
        }
    }

    /// Transmits an Ethernet frame using rotating 4-slot TX descriptor ring indexing (`0..4`).
    pub fn transmit_ethernet_frame(&self, eth_frame: &[u8]) -> Result<(), KernReturn> {
        if eth_frame.is_empty() || VIRTIO_NET_HDR_V1_LEN + eth_frame.len() > SLOT_BUF_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let mut st = self.state.write();
        let slot_idx = select_tx_slot_index(st.tx_avail_idx);
        let page_idx = slot_idx / 2;
        let in_page_off = (slot_idx % 2) * SLOT_BUF_BYTES;
        let total_len = VIRTIO_NET_HDR_V1_LEN + eth_frame.len();
        let hdr = encode_virtio_net_hdr_v1(0, 0, 0);

        Self::write_bytes_to_iomem(&st.tx_pages[page_idx].io, in_page_off, &hdr)?;
        Self::write_bytes_to_iomem(
            &st.tx_pages[page_idx].io,
            in_page_off + VIRTIO_NET_HDR_V1_LEN,
            eth_frame,
        )?;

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

        for poll_iter in 0..250_000u32 {
            let used_idx = st
                .tx_ring_io
                .read_u16(VRING_USED_IDX_OFF)
                .map_err(|_| KernReturn::Failure)?;
            if used_idx != st.tx_last_used_idx {
                fence(Ordering::Acquire);
                st.tx_last_used_idx = used_idx;
                st.snap.tx_packets += 1;
                st.snap.tx_bytes += eth_frame.len() as u64;
                st.snap.tx_ring_rotations += 1;
                st.snap.last_tx_slot = slot_idx as u16;
                self.telemetry_seqlock.write(st.snap);
                return Ok(());
            }
            if (poll_iter & 63) == 0 && any_tlb_shootdown_pending() {
                let _ = service_local_tlb_shootdown_if_pending(current_cpu_slot());
            }
            core::hint::spin_loop();
        }
        Err(KernReturn::Failure)
    }

    /// Polls the 4-slot pre-posted RX virtqueue without blocking on contended TX/config locks
    /// and without issuing a full `SeqCst` fence when no RX descriptor is ready.
    pub fn poll_receive_ethernet_frame(&self) -> Option<Vec<u8>> {
        let mut st = self.state.try_write()?;
        let used_idx = st.rx_ring_io.read_u16(VRING_USED_IDX_OFF).ok()?;
        if used_idx == st.rx_last_used_idx {
            return None;
        }
        fence(Ordering::Acquire);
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
            frame.resize(eth_len, 0u8);
            Self::read_bytes_from_iomem(
                &st.rx_pages[page_idx].io,
                in_page_off + VIRTIO_NET_HDR_V1_LEN,
                &mut frame,
            );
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

    /// Non-blocking batch drain of up to `max_frames` ready RX descriptors under one `try_write()`
    /// acquisition and a single trailing `VRING_AVAIL_IDX` update + MMIO notify.
    pub fn poll_receive_ethernet_frames_batch(&self, max_frames: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if max_frames == 0 {
            return out;
        }
        let Some(mut st) = self.state.try_write() else {
            return out;
        };
        let used_idx = match st.rx_ring_io.read_u16(VRING_USED_IDX_OFF) {
            Ok(v) => v,
            Err(_) => return out,
        };
        if used_idx == st.rx_last_used_idx {
            return out;
        }
        fence(Ordering::Acquire);
        let mut reposted = 0u64;
        for _ in 0..max_frames.min(RX_RING_SLOTS) {
            if st.rx_last_used_idx == used_idx {
                break;
            }
            let used_slot = (st.rx_last_used_idx % QUEUE_SIZE) as usize;
            let Ok(desc_id) = st.rx_ring_io.read_u32(VRING_USED_RING_OFF + used_slot * 8) else {
                break;
            };
            let Ok(total_written) = st.rx_ring_io.read_u32(VRING_USED_RING_OFF + used_slot * 8 + 4) else {
                break;
            };
            st.rx_last_used_idx = st.rx_last_used_idx.wrapping_add(1);
            let rx_slot = (desc_id as usize) % RX_RING_SLOTS;
            let page_idx = rx_slot / 2;
            let in_page_off = (rx_slot % 2) * SLOT_BUF_BYTES;
            if total_written as usize > VIRTIO_NET_HDR_V1_LEN && total_written as usize <= SLOT_BUF_BYTES {
                let eth_len = (total_written as usize) - VIRTIO_NET_HDR_V1_LEN;
                let mut frame = alloc::vec![0u8; eth_len];
                Self::read_bytes_from_iomem(
                    &st.rx_pages[page_idx].io,
                    in_page_off + VIRTIO_NET_HDR_V1_LEN,
                    &mut frame,
                );
                st.snap.rx_packets += 1;
                st.snap.rx_bytes += eth_len as u64;
                out.push(frame);
            }
            let repost_slot = (st.rx_avail_idx % QUEUE_SIZE) as usize;
            let _ = st.rx_ring_io.write_u16(VRING_AVAIL_RING_OFF + repost_slot * 2, rx_slot as u16);
            st.rx_avail_idx = st.rx_avail_idx.wrapping_add(1);
            reposted += 1;
        }
        if reposted > 0 {
            fence(Ordering::SeqCst);
            let new_avail = st.rx_avail_idx;
            let _ = st.rx_ring_io.write_u16(VRING_AVAIL_IDX_OFF, new_avail);
            st.snap.rx_reposted += reposted;
            self.telemetry_seqlock.write(st.snap);
            let notify_off = st.notify_base_off + (st.rx_notify_off as usize) * st.notify_mult;
            if let Some(mmio) = st.notify_bar_mmio.try_access() {
                let _ = mmio.write_u16(notify_off, 0);
            }
        }
        out
    }

    /// Executes a 4-frame ARP probe burst across all 4 pipelined TX ring slots and drains any ARP reply.
    pub fn run_arp_ring_probe(&self, src_ip: [u8; 4], gw_ip: [u8; 4]) -> Result<usize, KernReturn> {
        let probe = build_arp_probe_frame(self.mac, src_ip, gw_ip);
        for _ in 0..TX_RING_SLOTS {
            self.transmit_ethernet_frame(&probe)?;
        }
        let mut rx_got = 0usize;
        for poll_iter in 0..80_000u32 {
            if self.poll_receive_ethernet_frame().is_some() {
                rx_got += 1;
                if rx_got >= TX_RING_SLOTS {
                    break;
                }
            }
            if (poll_iter & 63) == 0 && any_tlb_shootdown_pending() {
                let _ = service_local_tlb_shootdown_if_pending(current_cpu_slot());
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
