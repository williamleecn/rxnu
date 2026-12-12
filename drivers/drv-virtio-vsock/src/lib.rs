#![no_std]
#![forbid(unsafe_code)]

//! `drv-virtio-vsock` — 100% `#![forbid(unsafe_code)]` PCIe VirtIO 1.0 Modern Socket Driver
//! (`virtio-vsock-pci`, Spec 5.10, `1af4:1053` / `1af4:1012`) with Isolated Intel VT-d IOMMU
//! (`Domain 15`, `IOVA 0x3800_0000`), `rxq`/`txq`/`eventq` Split Virtqueues, 4-Slot Rotating
//! RX/TX Bounce Buffers, `SeqLock<VirtioVsockTelemetrySnapshot>`, and `AppleVirtIOVsock` Service (`Stage M74`).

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

type RawDmaPage = (DmaCoherent<[u8; VIRTIO_VSOCK_PAGE_BYTES]>, IoMem);

struct VsockDmaPage {
    _dma: DmaCoherent<[u8; VIRTIO_VSOCK_PAGE_BYTES]>,
    io: IoMem,
    dev_addr: u64,
}

struct VirtioVsockHwState {
    common_bar_mmio: Revocable<IoMem>,
    notify_bar_mmio: Revocable<IoMem>,
    dev_bar_mmio: Revocable<IoMem>,
    dev_cfg_off: usize,
    dev_cfg_len: usize,
    notify_base_off: usize,
    notify_mult: usize,
    rx_notify_off: u16,
    tx_notify_off: u16,
    event_notify_off: u16,
    _rx_ring_dma: DmaCoherent<[u8; VIRTIO_VSOCK_PAGE_BYTES]>,
    rx_ring_io: IoMem,
    _tx_ring_dma: DmaCoherent<[u8; VIRTIO_VSOCK_PAGE_BYTES]>,
    tx_ring_io: IoMem,
    _event_ring_dma: DmaCoherent<[u8; VIRTIO_VSOCK_PAGE_BYTES]>,
    event_ring_io: IoMem,
    rx_pages: [VsockDmaPage; 2],
    tx_pages: [VsockDmaPage; 2],
    event_page: VsockDmaPage,
    _vtd_domain: VtdDomain,
    rx_last_used_idx: u16,
    rx_avail_idx: u16,
    tx_avail_idx: u16,
    tx_last_used_idx: u16,
    event_last_used_idx: u16,
    event_avail_idx: u16,
    snap: VirtioVsockTelemetrySnapshot,
}

fn alloc_dma_page_io() -> Result<RawDmaPage, KernReturn> {
    let dma = DmaCoherent::<[u8; VIRTIO_VSOCK_PAGE_BYTES]>::alloc_zeroed()
        .map_err(|_| KernReturn::NoSpace)?;
    let io = IoMem::from_phys_range(dma.iova(), VIRTIO_VSOCK_PAGE_BYTES)
        .map_err(|_| KernReturn::Failure)?;
    Ok((dma, io))
}

fn write_split_desc(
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

fn read_device_guest_cid(dmmio: &IoMem, d_off: usize, d_len: usize) -> u64 {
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
    pci_dev: Arc<PciDevice>,
    common_cfg_off: usize,
    bdf: PciBdf,
    telemetry_seqlock: SeqLock<VirtioVsockTelemetrySnapshot>,
    state: IrqSpinLock<VirtioVsockHwState>,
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

pub struct VirtioVsockDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_vsock: IrqSpinLock<Option<Arc<VirtioVsockController>>>,
}

impl VirtioVsockDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_vsock: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<VirtioVsockController>> {
        self.bound_vsock.lock().clone()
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
        *self.bound_vsock.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
