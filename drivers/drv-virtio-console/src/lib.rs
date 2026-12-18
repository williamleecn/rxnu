#![no_std]
#![forbid(unsafe_code)]

//! `drv-virtio-console` — 100% `#![forbid(unsafe_code)]` PCIe VirtIO 1.0/1.2 Modern Multi-Port
//! Console Driver (`virtio-console-pci`, Spec 5.3, `1af4:1043` / `1af4:1003`) with Isolated Intel
//! VT-d IOMMU (`Domain 16`, `IOVA 0x3900_0000`), `receiveq0`/`transmitq0`/`ctrl_rx`/`ctrl_tx` Split
//! Virtqueues, 4-Slot `ConsoleTxRotator`, `SeqLock<VirtioConsoleTelemetry>`, and `AppleVirtIOConsole`
//! `IORegistry` Service (`Stage M79` — `v14.4.0`).

extern crate alloc;

pub mod consts;
mod hw;
pub use consts::*;

use crate::hw::{kfail, read_console_device_cfg, SplitVirtqueueDma, VirtioConsoleHwState};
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
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{IrqSpinLock, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

pub static VIRTIO_CONSOLE_PCI_MATCH_RULES: [PciMatchRule; 2] = [
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_CONSOLE_MODERN_DEV_ID),
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_CONSOLE_TRANSITIONAL_DEV_ID),
];

pub struct VirtioConsoleController {
    pci_dev: Arc<PciDevice>,
    common_cfg_off: usize,
    bdf: PciBdf,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<VirtioConsoleTelemetry>,
    state: IrqSpinLock<VirtioConsoleHwState>,
}

impl VirtioConsoleController {
    #[inline]
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    #[inline]
    pub fn is_vtd_iova_active(&self) -> bool {
        self.vtd_iova_active
    }

    /// Lock-free `(cols, rows)` terminal geometry read via `SeqLock<VirtioConsoleTelemetry>`.
    #[inline]
    pub fn cols_rows(&self) -> (u16, u16) {
        let t = self.telemetry_seqlock.read();
        (t.cols, t.rows)
    }

    /// Maximum multi-port console count advertised by `virtio_console_config.max_nr_ports`.
    #[inline]
    pub fn max_ports(&self) -> u32 {
        self.telemetry_seqlock.read().max_ports
    }

    /// Lock-free `SeqLock` snapshot of all VirtIO-Console counters, geometry, and VT-d domain metadata.
    #[inline]
    pub fn telemetry_snapshot(&self) -> VirtioConsoleTelemetry {
        self.telemetry_seqlock.read()
    }

    /// Current `SeqLock` even sequence counter (`>= 2` once live frames or control messages occur).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Programs PCIe MSI-X Entry 0 -> `(apic_id, vector)` and binds active console virtqueues.
    pub fn enable_msix_interrupt_vector(
        &self,
        apic_id: u8,
        vector: u8,
    ) -> Result<(usize, u8), KernReturn> {
        let (cap_off, bir) = kfail(self.pci_dev.enable_msix_entry(0, apic_id, vector))?;
        let st = self.state.lock();
        let mmio = st.common_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
        let c_off = self.common_cfg_off;
        let active_qs: &[u16] = if st.ctrl_queues_active {
            &[VQ_PORT0_RX, VQ_PORT0_TX, VQ_CTRL_RX, VQ_CTRL_TX]
        } else {
            &[VQ_PORT0_RX, VQ_PORT0_TX]
        };
        for &q in active_qs {
            kfail(mmio.write_u16(c_off + COMMON_CFG_Q_SELECT, q))?;
            kfail(mmio.write_u16(c_off + COMMON_CFG_Q_MSIX, 0))?;
            if kfail(mmio.read_u16(c_off + COMMON_CFG_Q_MSIX))? == VIRTIO_MSI_NO_VECTOR {
                return Err(KernReturn::Failure);
            }
        }
        Ok((cap_off, bir))
    }

    /// Writes an immediate byte to `virtio_console_config.emerg_wr` (`CFG_EMERG_WR_OFFSET = 8`) when supported.
    pub fn emergency_write_byte(&self, byte: u8) -> Result<(), KernReturn> {
        let st = self.state.lock();
        if !st.emerg_write_supported || st.dev_cfg_len < CFG_EMERG_WR_OFFSET + 4 {
            return Err(KernReturn::NotSupported);
        }
        let dmmio = st
            .dev_bar_mmio
            .as_ref()
            .ok_or(KernReturn::NotSupported)?
            .try_access()
            .ok_or(KernReturn::Failure)?;
        kfail(dmmio.write_u32(st.dev_cfg_off + CFG_EMERG_WR_OFFSET, byte as u32))
    }

    /// Transmits `data` across Port 0 `transmitq0` (`VQ_PORT0_TX = 1`) using the 4-slot `ConsoleTxRotator`.
    pub fn write_port0(&self, data: &[u8]) -> Result<usize, KernReturn> {
        if data.is_empty() {
            return Ok(0);
        }
        let mut st = self.state.lock();
        if st.drain_ctrl_rx() > 0 {
            self.telemetry_seqlock.write(st.snap);
        }
        if st.port0_tx.qsize == 0 {
            return Err(KernReturn::NotSupported);
        }

        for chunk in data.chunks(CONSOLE_SLOT_BYTES) {
            if let Ok(cur_used) = st.port0_tx.ring_io.read_u16(VRING_USED_IDX_OFF) {
                st.port0_tx.last_used_idx = cur_used;
            }
            if (st.port0_tx.avail_idx.wrapping_sub(st.port0_tx.last_used_idx) as usize)
                >= CONSOLE_TX_SLOTS
            {
                return Err(KernReturn::NoSpace);
            }
            let slot_idx = st.tx_rotator.next_slot(chunk.len());
            st.port0_tx.publish_tx_slot(slot_idx, CONSOLE_SLOT_BYTES, chunk)?;
            st.ring_doorbell(st.port0_tx.notify_off, VQ_PORT0_TX)?;

            for _ in 0..CONSOLE_TX_POLL_SPINS {
                fence(Ordering::SeqCst);
                let used_idx = kfail(st.port0_tx.ring_io.read_u16(VRING_USED_IDX_OFF))?;
                if used_idx != st.port0_tx.last_used_idx {
                    st.port0_tx.last_used_idx = used_idx;
                    break;
                }
                core::hint::spin_loop();
            }

            st.snap.tx_frames = st.snap.tx_frames.saturating_add(1);
            st.snap.tx_bytes = st.tx_rotator.bytes_tx;
            st.snap.tx_rotations = st.tx_rotator.rotations;
            self.telemetry_seqlock.write(st.snap);
        }
        Ok(data.len())
    }

    /// Polls `VQ_CTRL_RX` (`2`) and Port 0 `receiveq0` (`VQ_PORT0_RX = 0`), reposting any consumed RX slot.
    pub fn poll_read_port0(&self) -> Option<Vec<u8>> {
        let mut st = self.state.lock();
        if st.drain_ctrl_rx() > 0 {
            self.telemetry_seqlock.write(st.snap);
        }
        if st.port0_rx.qsize == 0 {
            return None;
        }
        fence(Ordering::SeqCst);
        let used_idx = st.port0_rx.ring_io.read_u16(VRING_USED_IDX_OFF).ok()?;
        if used_idx == st.port0_rx.last_used_idx {
            return None;
        }
        let used_slot = (st.port0_rx.last_used_idx % st.port0_rx.qsize) as usize;
        let elem_off = VRING_USED_RING_OFF + used_slot * VRING_USED_ELEM_STRIDE;
        let desc_id = st.port0_rx.ring_io.read_u32(elem_off).ok()? as usize;
        let written_len = st.port0_rx.ring_io.read_u32(elem_off + 4).ok()? as usize;
        st.port0_rx.last_used_idx = st.port0_rx.last_used_idx.wrapping_add(1);

        let rx_slot = desc_id % CONSOLE_RX_SLOTS;
        let in_page_off = rx_slot * CONSOLE_SLOT_BYTES;
        let take_len = written_len.min(CONSOLE_SLOT_BYTES);
        let mut payload = Vec::with_capacity(take_len);
        for i in 0..take_len {
            payload.push(st.port0_rx.buf_io.read_u8(in_page_off + i).unwrap_or(0));
        }

        st.port0_rx.repost_rx_slot(rx_slot);
        if !payload.is_empty() {
            st.snap.rx_frames = st.snap.rx_frames.saturating_add(1);
            st.snap.rx_bytes = st.snap.rx_bytes.saturating_add(payload.len() as u64);
        }
        self.telemetry_seqlock.write(st.snap);
        let _ = st.ring_doorbell(st.port0_rx.notify_off, VQ_PORT0_RX);

        if payload.is_empty() { None } else { Some(payload) }
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online=1 vtd_domain={} iova_active={} cols={} rows={} max_ports={} multiport={} tx_frames={} rx_frames={} tx_bytes={} rx_bytes={} ctrl_events={} tx_rotations={} seqlock_seq={}",
            t.vtd_domain_id,
            u8::from(self.vtd_iova_active),
            t.cols,
            t.rows,
            t.max_ports,
            u8::from(t.multiport),
            t.tx_frames,
            t.rx_frames,
            t.tx_bytes,
            t.rx_bytes,
            t.ctrl_events,
            t.tx_rotations,
            self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for VirtioConsoleController {
    fn class_name(&self) -> &'static str {
        "AppleVirtIOConsole"
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string("org.rxnu.driver.VirtioConsole"));
        out.insert("IOClass", OsValue::string("AppleVirtIOConsole"));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(VIRTIO_CONSOLE_IOVA_BASE));
        out.insert("Cols", OsValue::u64(t.cols as u64));
        out.insert("Rows", OsValue::u64(t.rows as u64));
        out.insert("MaxPorts", OsValue::u64(t.max_ports as u64));
        out.insert("Multiport", OsValue::Bool(t.multiport));
        out.insert("TxRingSlots", OsValue::u64(CONSOLE_TX_SLOTS as u64));
        out.insert("RxRingSlots", OsValue::u64(CONSOLE_RX_SLOTS as u64));
        out.insert("TxFrames", OsValue::u64(t.tx_frames));
        out.insert("RxFrames", OsValue::u64(t.rx_frames));
        out.insert("TxBytes", OsValue::u64(t.tx_bytes));
        out.insert("RxBytes", OsValue::u64(t.rx_bytes));
        out.insert("CtrlEvents", OsValue::u64(t.ctrl_events));
        out.insert("TxRotations", OsValue::u64(t.tx_rotations));
    }
}

pub struct VirtioConsoleDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_console: IrqSpinLock<Option<Arc<VirtioConsoleController>>>,
}

impl VirtioConsoleDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_console: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<VirtioConsoleController>> {
        self.bound_console.lock().clone()
    }
}

impl Driver<PciBus> for VirtioConsoleDriver {
    fn driver_name(&self) -> &'static str {
        "AppleVirtIOConsoleDriver"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.VirtioConsole"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &VIRTIO_CONSOLE_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        kfail(dev.enable_bus_master_and_mem())?;

        let common_cap = kfail(dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_COMMON_CFG))?
            .ok_or(KernReturn::NotSupported)?;
        let notify_cap = kfail(dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_NOTIFY_CFG))?
            .ok_or(KernReturn::NotSupported)?;
        let dev_cap_opt = kfail(dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_DEVICE_CFG))?;

        let common_bar_mmio = kfail(dev.map_bar_mmio(common_cap.bar as usize))?;
        let notify_bar_mmio = kfail(dev.map_bar_mmio(notify_cap.bar as usize))?;
        let (dev_bar_mmio, d_off, d_len) = match dev_cap_opt {
            Some(dc) => (
                Some(kfail(dev.map_bar_mmio(dc.bar as usize))?),
                dc.offset as usize,
                dc.length as usize,
            ),
            None => (None, 0, 0),
        };
        let c_off = common_cap.offset as usize;

        let mut port0_rx = SplitVirtqueueDma::alloc(IOVA_OFF_PORT0_RX_RING, IOVA_OFF_PORT0_RX_BUF)?;
        let mut port0_tx = SplitVirtqueueDma::alloc(IOVA_OFF_PORT0_TX_RING, IOVA_OFF_PORT0_TX_BUF)?;
        let mut ctrl_rx = SplitVirtqueueDma::alloc(IOVA_OFF_CTRL_RX_RING, IOVA_OFF_CTRL_RX_BUF)?;
        let mut ctrl_tx = SplitVirtqueueDma::alloc(IOVA_OFF_CTRL_TX_RING, IOVA_OFF_CTRL_TX_BUF)?;

        let domain = kfail(self.vtd.create_domain(VIRTIO_CONSOLE_VTD_DOMAIN_ID))?;
        port0_rx.map_into_vtd(&domain, true)?;
        port0_tx.map_into_vtd(&domain, false)?;
        ctrl_rx.map_into_vtd(&domain, true)?;
        ctrl_tx.map_into_vtd(&domain, false)?;
        kfail(self.vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;

        let (iova_active, emerg_write_supported, ctrl_queues_active, snap_init) = {
            let mmio = common_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            kfail(mmio.write_u8(c_off + COMMON_CFG_STATUS, 0))?;
            kfail(mmio.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_ACKNOWLEDGE))?;
            kfail(mmio.write_u8(
                c_off + COMMON_CFG_STATUS,
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
            ))?;

            kfail(mmio.write_u32(c_off + COMMON_CFG_DFSELECT, 0))?;
            let feat_lo = kfail(mmio.read_u32(c_off + COMMON_CFG_DF))?;
            kfail(mmio.write_u32(c_off + COMMON_CFG_DFSELECT, 1))?;
            let feat_hi = kfail(mmio.read_u32(c_off + COMMON_CFG_DF))?;

            let neg_lo = feat_lo
                & (VIRTIO_CONSOLE_F_SIZE | VIRTIO_CONSOLE_F_MULTIPORT | VIRTIO_CONSOLE_F_EMERG_WRITE);
            let neg_hi = feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);
            let iova_active =
                !self.vtd.is_passthrough() && (neg_hi & VIRTIO_F_ACCESS_PLATFORM_HI) != 0;

            kfail(mmio.write_u32(c_off + COMMON_CFG_GFSELECT, 0))?;
            kfail(mmio.write_u32(c_off + COMMON_CFG_GF, neg_lo))?;
            kfail(mmio.write_u32(c_off + COMMON_CFG_GFSELECT, 1))?;
            kfail(mmio.write_u32(c_off + COMMON_CFG_GF, neg_hi))?;

            let st_feat =
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK;
            kfail(mmio.write_u8(c_off + COMMON_CFG_STATUS, st_feat))?;
            if (kfail(mmio.read_u8(c_off + COMMON_CFG_STATUS))? & VIRTIO_STATUS_FEATURES_OK) == 0 {
                return Err(KernReturn::Failure);
            }

            let has_size = (neg_lo & VIRTIO_CONSOLE_F_SIZE) != 0;
            let multiport = (neg_lo & VIRTIO_CONSOLE_F_MULTIPORT) != 0;
            let emerg_wr = (neg_lo & VIRTIO_CONSOLE_F_EMERG_WRITE) != 0;
            let d_guard = dev_bar_mmio.as_ref().and_then(|r| r.try_access());
            let (cols, rows, max_ports) =
                read_console_device_cfg(d_guard.as_deref(), d_off, d_len, has_size, multiport);

            if !port0_rx.enable_on_device(&mmio, c_off, VQ_PORT0_RX, iova_active)? {
                return Err(KernReturn::NotSupported);
            }
            port0_rx.prepost_rx_slots(CONSOLE_RX_SLOTS, CONSOLE_SLOT_BYTES)?;
            if !port0_tx.enable_on_device(&mmio, c_off, VQ_PORT0_TX, iova_active)? {
                return Err(KernReturn::NotSupported);
            }

            let mut ctrl_active = false;
            if multiport
                && ctrl_rx.enable_on_device(&mmio, c_off, VQ_CTRL_RX, iova_active)?
                && ctrl_tx.enable_on_device(&mmio, c_off, VQ_CTRL_TX, iova_active)?
            {
                ctrl_rx.prepost_rx_slots(CONSOLE_CTRL_RX_SLOTS, CONSOLE_CTRL_SLOT_BYTES)?;
                ctrl_active = true;
            }

            kfail(mmio.write_u8(c_off + COMMON_CFG_STATUS, st_feat | VIRTIO_STATUS_DRIVER_OK))?;

            let mut snap = VirtioConsoleTelemetry::zeroed();
            snap.cols = cols;
            snap.rows = rows;
            snap.max_ports = max_ports;
            snap.multiport = multiport;
            (iova_active, emerg_wr, ctrl_active, snap)
        };

        let mut hw_state = VirtioConsoleHwState {
            common_bar_mmio,
            notify_bar_mmio,
            dev_bar_mmio,
            dev_cfg_off: d_off,
            dev_cfg_len: d_len,
            notify_base_off: notify_cap.offset as usize,
            notify_mult: notify_cap.notify_off_multiplier as usize,
            port0_rx,
            port0_tx,
            ctrl_rx,
            ctrl_tx,
            _vtd_domain: domain,
            emerg_write_supported,
            ctrl_queues_active,
            tx_rotator: ConsoleTxRotator::new(),
            snap: snap_init,
        };

        let _ = hw_state.ring_doorbell(hw_state.port0_rx.notify_off, VQ_PORT0_RX);
        if ctrl_queues_active {
            let _ = hw_state.ring_doorbell(hw_state.ctrl_rx.notify_off, VQ_CTRL_RX);
            let _ = hw_state.submit_ctrl_tx(VirtioConsoleControl::new(
                0,
                VIRTIO_CONSOLE_DEVICE_READY,
                1,
            ));
            let _ = hw_state.drain_ctrl_rx();
        }

        let final_snap = hw_state.snap;
        let ctrl = Arc::new(VirtioConsoleController {
            pci_dev: Arc::clone(dev),
            common_cfg_off: c_off,
            bdf: dev.bdf,
            vtd_iova_active: iova_active,
            telemetry_seqlock: SeqLock::new(final_snap),
            state: IrqSpinLock::new(hw_state),
        });
        *self.bound_console.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
