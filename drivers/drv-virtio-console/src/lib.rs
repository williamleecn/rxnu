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

mod driver_p65;
pub use self::driver_p65::VirtioConsoleDriver;
pub use consts::*;
pub mod consts_v12;
pub use consts_v12::*;

use crate::hw::{kfail, read_console_device_cfg, SplitVirtqueueDma, VirtioConsoleHwState};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{
    PciBdf, PciBus, PciDevice, PciMatchRule, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use core::sync::atomic::{fence, AtomicUsize, Ordering};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{IrqRwLock, SeqLock};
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
    state: IrqRwLock<VirtioConsoleHwState>,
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
        let st = self.state.write();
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
        let st = self.state.read();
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
        let mut st = self.state.write();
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
    fn poll_read_port0_locked(&self, st: &mut VirtioConsoleHwState) -> Option<Vec<u8>> {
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

    /// Non-blocking poll of `VQ_CTRL_RX` (`2`) and Port 0 `receiveq0` (`VQ_PORT0_RX = 0`) using `try_write`.
    pub fn try_poll_read_port0(&self) -> Option<Vec<u8>> {
        let mut st = self.state.try_write()?;
        self.poll_read_port0_locked(&mut st)
    }

    /// Polls `VQ_CTRL_RX` (`2`) and Port 0 `receiveq0` (`VQ_PORT0_RX = 0`), reposting any consumed RX slot.
    pub fn poll_read_port0(&self) -> Option<Vec<u8>> {
        let mut st = self.state.write();
        self.poll_read_port0_locked(&mut st)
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

