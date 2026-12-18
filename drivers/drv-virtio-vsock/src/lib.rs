#![no_std]
#![forbid(unsafe_code)]

//! `drv-virtio-vsock` — 100% `#![forbid(unsafe_code)]` PCIe VirtIO 1.0 Modern Socket Driver
//! (`virtio-vsock-pci`, Spec 5.10, `1af4:1053` / `1af4:1012`) with Isolated Intel VT-d IOMMU
//! (`Domain 15`, `IOVA 0x3800_0000`), `rxq`/`txq`/`eventq` Split Virtqueues, 4-Slot Rotating
//! RX/TX Bounce Buffers, `SeqLock<VirtioVsockTelemetrySnapshot>`, and `AppleVirtIOVsock` Service (`Stage M74`).

extern crate alloc;

pub mod consts;
mod pci_driver;
pub use consts::*;
pub use pci_driver::VirtioVsockDriver;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciDevice};
use core::sync::atomic::{fence, Ordering};
use rio_kit::ServiceInstance;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

pub(crate) struct VsockDmaPage {
    pub(crate) _dma: DmaCoherent<[u8; VIRTIO_VSOCK_PAGE_BYTES]>,
    pub(crate) io: IoMem,
    pub(crate) dev_addr: u64,
}

pub(crate) struct VirtioVsockHwState {
    pub(crate) common_bar_mmio: Revocable<IoMem>,
    pub(crate) notify_bar_mmio: Revocable<IoMem>,
    pub(crate) dev_bar_mmio: Revocable<IoMem>,
    pub(crate) dev_cfg_off: usize,
    pub(crate) dev_cfg_len: usize,
    pub(crate) notify_base_off: usize,
    pub(crate) notify_mult: usize,
    pub(crate) rx_notify_off: u16,
    pub(crate) tx_notify_off: u16,
    pub(crate) event_notify_off: u16,
    pub(crate) _rx_ring_dma: DmaCoherent<[u8; VIRTIO_VSOCK_PAGE_BYTES]>,
    pub(crate) rx_ring_io: IoMem,
    pub(crate) _tx_ring_dma: DmaCoherent<[u8; VIRTIO_VSOCK_PAGE_BYTES]>,
    pub(crate) tx_ring_io: IoMem,
    pub(crate) _event_ring_dma: DmaCoherent<[u8; VIRTIO_VSOCK_PAGE_BYTES]>,
    pub(crate) event_ring_io: IoMem,
    pub(crate) rx_pages: [VsockDmaPage; 2],
    pub(crate) tx_pages: [VsockDmaPage; 2],
    pub(crate) event_page: VsockDmaPage,
    pub(crate) _vtd_domain: VtdDomain,
    pub(crate) rx_last_used_idx: u16,
    pub(crate) rx_avail_idx: u16,
    pub(crate) tx_avail_idx: u16,
    pub(crate) tx_last_used_idx: u16,
    pub(crate) event_last_used_idx: u16,
    pub(crate) event_avail_idx: u16,
    pub(crate) snap: VirtioVsockTelemetrySnapshot,
}

pub(crate) fn write_split_desc(
    ring_io: &IoMem,
    slot: usize,
    buf_addr: u64,
    len: u32,
    flags: u16,
) -> Result<(), KernReturn> {
    let d = slot * 16;
    ring_io.write_u64(d, buf_addr).map_err(|_| KernReturn::Failure)?;
    ring_io.write_u32(d + 8, len).map_err(|_| KernReturn::Failure)?;
    ring_io.write_u16(d + 12, flags).map_err(|_| KernReturn::Failure)?;
    ring_io.write_u16(d + 14, 0).map_err(|_| KernReturn::Failure)
}

pub(crate) fn read_device_guest_cid(dmmio: &IoMem, d_off: usize, d_len: usize) -> u64 {
    if d_len >= VIRTIO_VSOCK_CFG_GUEST_CID_HI_OFF + 4 {
        let lo = dmmio
            .read_u32(d_off + VIRTIO_VSOCK_CFG_GUEST_CID_OFF)
            .unwrap_or(VIRTIO_VSOCK_DEFAULT_GUEST_CID as u32) as u64;
        let hi = dmmio
            .read_u32(d_off + VIRTIO_VSOCK_CFG_GUEST_CID_HI_OFF)
            .unwrap_or(0) as u64;
        let raw = lo | (hi << 32);
        if raw > (VMADDR_CID_HOST as u64) && raw != (VMADDR_CID_ANY as u64) {
            return raw;
        }
    }
    VIRTIO_VSOCK_DEFAULT_GUEST_CID
}

pub struct VirtioVsockController {
    pub(crate) pci_dev: Arc<PciDevice>,
    pub(crate) common_cfg_off: usize,
    pub(crate) bdf: PciBdf,
    pub(crate) telemetry_seqlock: SeqLock<VirtioVsockTelemetrySnapshot>,
    pub(crate) state: IrqSpinLock<VirtioVsockHwState>,
}

impl VirtioVsockController {
    #[inline]
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    #[inline]
    pub fn guest_cid(&self) -> u64 {
        self.telemetry_seqlock.read().guest_cid
    }

    /// Lock-free `SeqLock` snapshot of all VirtIO-Vsock counters, VT-d status, & `guest_cid`.
    #[inline]
    pub fn telemetry(&self) -> VirtioVsockTelemetrySnapshot {
        self.telemetry_seqlock.read()
    }

    /// Current `SeqLock` even sequence number (`>= 2` once live frames are processed).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    #[inline]
    pub fn counters(&self) -> (u64, u64) {
        let t = self.telemetry_seqlock.read();
        (t.tx_packets, t.rx_packets)
    }

    /// Programs PCIe MSI-X Entry 0 -> `(apic_id, vector)` and binds `rxq` (`0`), `txq` (`1`), and `eventq` (`2`).
    pub fn enable_msix_interrupt_vector(
        &self,
        apic_id: u8,
        vector: u8,
    ) -> Result<(usize, u8), KernReturn> {
        let (cap_off, bir) = self
            .pci_dev
            .enable_msix_entry(0, apic_id, vector)
            .map_err(|_| KernReturn::Failure)?;
        let st = self.state.lock();
        let mmio = st.common_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
        let c_off = self.common_cfg_off;
        for q in [VSOCK_VQ_RX, VSOCK_VQ_TX, VSOCK_VQ_EVENT] {
            mmio.write_u16(c_off + COMMON_CFG_Q_SELECT, q)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + COMMON_CFG_Q_MSIX, 0)
                .map_err(|_| KernReturn::Failure)?;
            if mmio
                .read_u16(c_off + COMMON_CFG_Q_MSIX)
                .map_err(|_| KernReturn::Failure)?
                == 0xFFFF
            {
                return Err(KernReturn::Failure);
            }
        }
        Ok((cap_off, bir))
    }

    /// Transmits a `(VirtioVsockHdr, payload)` frame across the rotating 4-slot TX split virtqueue (`VSOCK_VQ_TX = 1`).
    pub fn transmit_frame(&self, hdr: &VirtioVsockHdr, payload: &[u8]) -> Result<(), KernReturn> {
        if payload.len() > VIRTIO_VSOCK_MAX_SLOT_PAYLOAD || (hdr.len as usize) != payload.len() {
            return Err(KernReturn::InvalidArgument);
        }
        let mut st = self.state.lock();
        let slot_idx = select_tx_slot_index(st.tx_avail_idx);
        let page_idx = slot_idx / 2;
        let in_page_off = (slot_idx % 2) * SLOT_BUF_BYTES;
        let total_len = VIRTIO_VSOCK_HDR_LEN + payload.len();
        let hdr_bytes = hdr.encode_44b();

        for (i, &b) in hdr_bytes.iter().enumerate() {
            st.tx_pages[page_idx]
                .io
                .write_u8(in_page_off + i, b)
                .map_err(|_| KernReturn::Failure)?;
        }
        for (i, &b) in payload.iter().enumerate() {
            st.tx_pages[page_idx]
                .io
                .write_u8(in_page_off + VIRTIO_VSOCK_HDR_LEN + i, b)
                .map_err(|_| KernReturn::Failure)?;
        }

        let tx_buf_addr = st.tx_pages[page_idx].dev_addr + (in_page_off as u64);
        write_split_desc(&st.tx_ring_io, slot_idx, tx_buf_addr, total_len as u32, 0)?;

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
            mmio.write_u16(notify_off, VSOCK_VQ_TX)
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
                st.snap.tx_payload_bytes += payload.len() as u64;
                st.snap.tx_ring_rotations += 1;
                st.snap.last_tx_slot = slot_idx as u16;
                st.snap.last_tx_op = hdr.op;
                self.telemetry_seqlock.write(st.snap);
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(KernReturn::Failure)
    }

    /// Transmits a pre-encoded `[44B VirtioVsockHdr | payload]` packet via `transmit_frame`.
    pub fn transmit_raw_packet(&self, raw_packet: &[u8]) -> Result<(), KernReturn> {
        let mut hdr = VirtioVsockHdr::decode_44b(raw_packet).ok_or(KernReturn::InvalidArgument)?;
        let payload = &raw_packet[VIRTIO_VSOCK_HDR_LEN..];
        hdr.len = payload.len() as u32;
        self.transmit_frame(&hdr, payload)
    }

    /// Polls the 4-slot pre-posted RX virtqueue (`VSOCK_VQ_RX = 0`), decodes `(VirtioVsockHdr, payload)`,
    /// reposts the descriptor slot, and updates `SeqLock<VirtioVsockTelemetrySnapshot>`.
    pub fn poll_receive_frame(&self) -> Option<(VirtioVsockHdr, Vec<u8>)> {
        let _ = self.poll_event_queue();
        let mut st = self.state.lock();
        fence(Ordering::SeqCst);
        let used_idx = st.rx_ring_io.read_u16(VRING_USED_IDX_OFF).ok()?;
        if used_idx == st.rx_last_used_idx {
            return None;
        }
        let used_slot = (st.rx_last_used_idx % QUEUE_SIZE) as usize;
        let desc_id = st.rx_ring_io.read_u32(VRING_USED_RING_OFF + used_slot * 8).ok()? as usize;
        let total_written = st
            .rx_ring_io
            .read_u32(VRING_USED_RING_OFF + used_slot * 8 + 4)
            .ok()? as usize;
        st.rx_last_used_idx = st.rx_last_used_idx.wrapping_add(1);

        let rx_slot = desc_id % RX_SLOTS;
        let page_idx = rx_slot / 2;
        let in_page_off = (rx_slot % 2) * SLOT_BUF_BYTES;
        let mut decoded_frame = None;

        if (VIRTIO_VSOCK_HDR_LEN..=SLOT_BUF_BYTES).contains(&total_written) {
            let mut raw_hdr = [0u8; VIRTIO_VSOCK_HDR_LEN];
            for (i, dst) in raw_hdr.iter_mut().enumerate() {
                *dst = st.rx_pages[page_idx].io.read_u8(in_page_off + i).unwrap_or(0);
            }
            if let Some(hdr) = VirtioVsockHdr::decode_44b(&raw_hdr) {
                let payload_len = (hdr.len as usize).min(total_written - VIRTIO_VSOCK_HDR_LEN);
                let mut payload = Vec::with_capacity(payload_len);
                for i in 0..payload_len {
                    payload.push(
                        st.rx_pages[page_idx]
                            .io
                            .read_u8(in_page_off + VIRTIO_VSOCK_HDR_LEN + i)
                            .unwrap_or(0),
                    );
                }
                st.snap.rx_packets += 1;
                st.snap.rx_payload_bytes += payload_len as u64;
                st.snap.last_rx_op = hdr.op;
                decoded_frame = Some((hdr, payload));
            }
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
            let _ = mmio.write_u16(notify_off, VSOCK_VQ_RX);
        }
        decoded_frame
    }

    /// Polls `VSOCK_VQ_RX` and returns a serialized `[44B VirtioVsockHdr | payload]` packet buffer.
    pub fn poll_receive_raw_packet(&self) -> Option<Vec<u8>> {
        let (hdr, payload) = self.poll_receive_frame()?;
        let mut out = Vec::with_capacity(VIRTIO_VSOCK_HDR_LEN + payload.len());
        out.extend_from_slice(&hdr.encode_44b());
        out.extend_from_slice(&payload);
        Some(out)
    }

    /// Polls `VSOCK_VQ_EVENT` (`2`) for `virtio_vsock_event` (`VIRTIO_VSOCK_EVENT_TRANSPORT_RESET = 0`),
    /// refreshing `guest_cid` from device config on transport reset and reposting the event buffer.
    pub fn poll_event_queue(&self) -> Option<u32> {
        let mut st = self.state.lock();
        fence(Ordering::SeqCst);
        let used_idx = st.event_ring_io.read_u16(VRING_USED_IDX_OFF).ok()?;
        if used_idx == st.event_last_used_idx {
            return None;
        }
        let used_slot = (st.event_last_used_idx % QUEUE_SIZE) as usize;
        let desc_id = st
            .event_ring_io
            .read_u32(VRING_USED_RING_OFF + used_slot * 8)
            .ok()? as usize;
        let total_written = st
            .event_ring_io
            .read_u32(VRING_USED_RING_OFF + used_slot * 8 + 4)
            .ok()? as usize;
        st.event_last_used_idx = st.event_last_used_idx.wrapping_add(1);

        let ev_slot = desc_id % EVENT_SLOTS;
        let ev_off = ev_slot * EVENT_SLOT_STRIDE;
        let mut parsed_event = None;
        if total_written >= VIRTIO_VSOCK_EVENT_LEN {
            let event_id = st.event_page.io.read_u32(ev_off).unwrap_or(u32::MAX);
            if event_id == VIRTIO_VSOCK_EVENT_TRANSPORT_RESET {
                st.snap.transport_resets += 1;
                let refreshed_cid = st
                    .dev_bar_mmio
                    .try_access()
                    .map(|dmmio| read_device_guest_cid(&dmmio, st.dev_cfg_off, st.dev_cfg_len));
                if let Some(cid) = refreshed_cid {
                    st.snap.guest_cid = cid;
                }
            }
            parsed_event = Some(event_id);
        }

        let repost_slot = (st.event_avail_idx % QUEUE_SIZE) as usize;
        let _ = st
            .event_ring_io
            .write_u16(VRING_AVAIL_RING_OFF + repost_slot * 2, ev_slot as u16);
        fence(Ordering::SeqCst);
        st.event_avail_idx = st.event_avail_idx.wrapping_add(1);
        let new_avail = st.event_avail_idx;
        let _ = st.event_ring_io.write_u16(VRING_AVAIL_IDX_OFF, new_avail);
        self.telemetry_seqlock.write(st.snap);

        let notify_off = st.notify_base_off + (st.event_notify_off as usize) * st.notify_mult;
        if let Some(mmio) = st.notify_bar_mmio.try_access() {
            let _ = mmio.write_u16(notify_off, VSOCK_VQ_EVENT);
        }
        parsed_event
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry();
        format!(
            "online=1 vtd_domain={} iova_active={} guest_cid={} rx_slots={} tx_slots={} tx_pkts={} rx_pkts={} tx_bytes={} rx_bytes={} resets={} seqlock_seq={}",
            t.vtd_domain_id,
            u8::from(t.vtd_iova_active),
            t.guest_cid,
            t.rx_slots,
            t.tx_slots,
            t.tx_packets,
            t.rx_packets,
            t.tx_payload_bytes,
            t.rx_payload_bytes,
            t.transport_resets,
            self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for VirtioVsockController {
    fn class_name(&self) -> &'static str {
        "AppleVirtIOVsock"
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry();
        out.insert(
            "CFBundleIdentifier",
            OsValue::string("org.rxnu.driver.VirtioVsock"),
        );
        out.insert("GuestCID", OsValue::u64(t.guest_cid));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(t.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(VIRTIO_VSOCK_IOVA_BASE));
        out.insert("SeqpacketOffered", OsValue::Bool(t.seqpacket_offered));
        out.insert("RxRingSlots", OsValue::u64(t.rx_slots as u64));
        out.insert("TxRingSlots", OsValue::u64(t.tx_slots as u64));
        out.insert("EventRingSlots", OsValue::u64(t.event_slots as u64));
        out.insert("TxPackets", OsValue::u64(t.tx_packets));
        out.insert("RxPackets", OsValue::u64(t.rx_packets));
        out.insert("TxPayloadBytes", OsValue::u64(t.tx_payload_bytes));
        out.insert("RxPayloadBytes", OsValue::u64(t.rx_payload_bytes));
        out.insert("TransportResets", OsValue::u64(t.transport_resets));
    }
}
