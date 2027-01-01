#![forbid(unsafe_code)]

//! DECchip `21143` (`tulip`) TX Frame Ring Submission, `SeqLock` Telemetry Summary,
//! `AppleTulipEthernet` `ServiceInstance`, and `PciTulipDriver` (extracted from `lib.rs`).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use bus_pcie::{PciBus, PciDevice, PciMatchRule};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::iommu::IntelVtdEngine;
use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

use crate::consts::*;
use crate::hw_p63::{kfail, TulipHwState};
use crate::{PciTulipController, TULIP_PCI_MATCH_RULES};

impl PciTulipController {
    fn audit_vtd_clean(&self, st: &mut TulipHwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 {
                return Err(KernReturn::Failure);
            }
        }
        Ok(())
    }

    /// Validates `(14..=1518).contains(&frame_bytes.len())`, stages the frame (padded to `60B`
    /// minimum wire length) + `16B` `TulipTxDescWire` (`OWN | FS | LS` + `TER` on ring wrap)
    /// into VT-d Domain `29` (`0x4600_0000`) DMA memory, rings `TULIP_CSR1_TX_POLL` (`0x08`),
    /// updates `tx_packets` & `tx_bytes` in `SeqLock`, and returns `Ok(frame_bytes.len())`.
    pub fn transmit_probe_frame(&self, frame_bytes: &[u8]) -> Result<usize, KernReturn> {
        let frame_len = frame_bytes.len();
        if !(TULIP_ETH_MIN_FRAME_BYTES..=TULIP_ETH_MAX_FRAME_BYTES).contains(&frame_len) {
            return Err(KernReturn::InvalidArgument);
        }
        let padded_len = frame_len.max(TULIP_ETH_MIN_WIRE_BYTES);

        let mut st = self.state.write();
        let slot = st.tx_slot;
        let next_slot = (slot + 1) % TULIP_TX_SLOT_COUNT;
        let buf_page_idx = TULIP_DMA_TX_BUF_PAGE0_IDX + (slot / 2);
        let buf_page_off = (slot % 2) * TULIP_TX_SLOT_STRIDE_BYTES;

        st.write_dma_page(buf_page_idx, buf_page_off, frame_bytes)?;
        if padded_len > frame_len {
            let zero_pad = [0u8; TULIP_ETH_MIN_WIRE_BYTES];
            st.write_dma_page(
                buf_page_idx,
                buf_page_off + frame_len,
                &zero_pad[..padded_len - frame_len],
            )?;
        }

        let next_ter = next_slot + 1 == TULIP_TX_SLOT_COUNT;
        let idle_next = TulipTxDescWire::new_frame(0, 0, false, false, false, next_ter);
        let next_desc_off = TULIP_TX_RING_OFFSET + next_slot * TulipTxDescWire::SIZE;
        st.write_dma_page(TULIP_DMA_RING_PAGE_IDX, next_desc_off, &idle_next.encode())?;

        let slot_bus_addr = st.page_bus_addrs[buf_page_idx] + (buf_page_off as u64);
        let slot_iova_u32 = (slot_bus_addr & 0xFFFF_FFFF) as u32;
        let is_ter = slot + 1 == TULIP_TX_SLOT_COUNT;
        let desc = TulipTxDescWire::new_frame(
            slot_iova_u32,
            padded_len as u16,
            true,
            true,
            true,
            is_ter,
        );
        st.tx_ring[slot] = desc;
        let desc_off = TULIP_TX_RING_OFFSET + slot * TulipTxDescWire::SIZE;
        st.write_dma_page(TULIP_DMA_RING_PAGE_IDX, desc_off, &desc.encode())?;

        st.bar1.write_u32(TULIP_CSR1_TX_POLL, TULIP_TX_POLL_DEMAND)?;
        st.tx_doorbells = st.tx_doorbells.saturating_add(1);
        st.tx_slot = next_slot;
        st.snap.csr5_status = st.bar1.read_u32(TULIP_CSR5_STATUS)?;

        self.audit_vtd_clean(&mut st)?;
        st.snap.tx_packets = st.snap.tx_packets.saturating_add(1);
        st.snap.tx_bytes = st.snap.tx_bytes.saturating_add(frame_len as u64);
        self.telemetry_seqlock.write(st.snap);
        Ok(frame_len)
    }

    #[inline]
    pub fn telemetry_snapshot(&self) -> TulipTelemetry {
        self.telemetry_seqlock.read()
    }
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        let m = t.mac_addr;
        format!(
            "online={} vtd_domain={} iova_active={} iova_base=0x{:x} csr5=0x{:08x} link_up={} speed_mbps={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} tx_packets={} tx_bytes={} seqlock_seq={}",
            u8::from(t.online),
            t.vtd_domain_id,
            u8::from(self.vtd_iova_active),
            t.iova_base,
            t.csr5_status,
            u8::from(t.link_up),
            t.speed_mbps,
            m[0],
            m[1],
            m[2],
            m[3],
            m[4],
            m[5],
            t.tx_packets,
            t.tx_bytes,
            self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for PciTulipController {
    fn class_name(&self) -> &'static str {
        IOREG_TULIP_CLASS
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_TULIP_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_TULIP_CLASS));
        out.insert("Transport", OsValue::string(IOREG_TULIP_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("TulipCsr5Status", OsValue::u64(t.csr5_status as u64));
        out.insert("LinkUp", OsValue::Bool(t.link_up));
        out.insert("LinkSpeedMbps", OsValue::u64(t.speed_mbps as u64));
        out.insert("IOMACAddress", OsValue::Data(t.mac_addr.to_vec()));
        out.insert("TxPackets", OsValue::u64(t.tx_packets));
        out.insert("TxBytes", OsValue::u64(t.tx_bytes));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding DECchip `21143` `tulip` (`1011:0019`).
pub struct PciTulipDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<PciTulipController>>>,
}

impl PciTulipDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_count: AtomicUsize::new(0),
            bound_ctrl: IrqRwLock::new(None),
        })
    }

    pub fn bound_count(&self) -> usize {
        self.bound_count.load(Ordering::Acquire)
    }

    pub fn controller(&self) -> Option<Arc<PciTulipController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
    }
}

impl Driver<PciBus> for PciTulipDriver {
    fn driver_name(&self) -> &'static str {
        IOREG_TULIP_DRIVER_NAME
    }
    fn bundle_id(&self) -> &'static str {
        IOREG_TULIP_BUNDLE_ID
    }
    fn match_rules(&self) -> &[PciMatchRule] {
        &TULIP_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciTulipController::probe_pci_device(dev, &self.vtd)?;
        *self.bound_ctrl.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
