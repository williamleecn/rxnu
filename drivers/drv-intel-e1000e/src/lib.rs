#![forbid(unsafe_code)]
#![no_std]

//! `drv-intel-e1000e` — 100% `#![forbid(unsafe_code)]` Intel `82574L` (`8086:10d3`), `82540EM` (`8086:100e`),
//! and PCH `I217`/`I218`/`I219-LM/V` PCIe Gigabit Ethernet Driver operating over Intel VT-d IOMMU
//! (`DID=5`, `IOVA = 0xD040_0000`), PCIe MSI-X (`Vector 0x34`), and 16-entry Hardware RX/TX Descriptor Rings!

extern crate alloc;

pub mod consts;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
pub use consts::{
    is_intel_pch_lpt_i219, E1000E_82574L_DEV_ID, E1000E_IOVA_BASE, E1000E_MSIX_VECTOR,
    E1000E_VTD_DOMAIN_ID, E1000_82540EM_DEV_ID, INTEL_VENDOR_ID,
};
use consts::*;
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::smp_tlb::{any_tlb_shootdown_pending, current_cpu_slot, service_local_tlb_shootdown_if_pending};
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock, Revocable};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

struct E1000eHwState {
    bar0: Revocable<IoMem>,
    _dma_pages: Vec<DmaCoherent<[u8; 4096]>>,
    rx_ring_io: IoMem,
    tx_ring_io: IoMem,
    rx_buf_ios: Vec<IoMem>,
    tx_buf_ios: Vec<IoMem>,
    tx_buf_dma_addrs: Vec<u64>,
    _vtd_domain: VtdDomain,
    rx_cur: usize,
    tx_tail: usize,
    tx_packets: u64,
    rx_packets: u64,
}

#[inline]
fn copy_to_iomem_fast(io: &IoMem, base_off: usize, src: &[u8]) -> Result<(), KernReturn> {
    let mut i = 0usize;
    let n = src.len();
    while i + 8 <= n {
        let word = u64::from_le_bytes([
            src[i],
            src[i + 1],
            src[i + 2],
            src[i + 3],
            src[i + 4],
            src[i + 5],
            src[i + 6],
            src[i + 7],
        ]);
        io.write_u64(base_off + i, word)
            .map_err(|_| KernReturn::Failure)?;
        i += 8;
    }
    while i < n {
        io.write_u8(base_off + i, src[i])
            .map_err(|_| KernReturn::Failure)?;
        i += 1;
    }
    Ok(())
}

#[inline]
fn copy_from_iomem_fast(io: &IoMem, base_off: usize, dst: &mut [u8]) -> Option<()> {
    let mut i = 0usize;
    let n = dst.len();
    while i + 8 <= n {
        let word = io.read_u64(base_off + i).ok()?;
        dst[i..i + 8].copy_from_slice(&word.to_le_bytes());
        i += 8;
    }
    while i < n {
        dst[i] = io.read_u8(base_off + i).ok()?;
        i += 1;
    }
    Some(())
}

pub struct E1000eController {
    bdf: PciBdf,
    device_id: u16,
    mac: [u8; 6],
    link_speed_mbps: u32,
    tx_packets_atomic: AtomicU64,
    rx_packets_atomic: AtomicU64,
    state: IrqSpinLock<E1000eHwState>,
}

impl E1000eController {
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    pub fn device_id(&self) -> u16 {
        self.device_id
    }

    pub fn mac_address(&self) -> [u8; 6] {
        self.mac
    }

    pub fn link_speed_mbps(&self) -> u32 {
        self.link_speed_mbps
    }

    #[inline]
    pub fn counters(&self) -> (u64, u64) {
        (
            self.tx_packets_atomic.load(Ordering::Relaxed),
            self.rx_packets_atomic.load(Ordering::Relaxed),
        )
    }

    pub fn transmit_ethernet_frame(&self, frame: &[u8]) -> Result<(), KernReturn> {
        if frame.is_empty() || frame.len() > 2048 {
            return Err(KernReturn::InvalidArgument);
        }
        let mut st = self.state.lock();
        let slot = st.tx_tail;
        let buf_slot = slot % TX_BUF_SLOTS;
        let page_idx = buf_slot / 2;
        let page_off = (buf_slot % 2) * 2048;
        copy_to_iomem_fast(&st.tx_buf_ios[page_idx], page_off, frame)?;
        let d_off = slot * 16;
        let tx_dma = st.tx_buf_dma_addrs[buf_slot];
        st.tx_ring_io
            .write_u64(d_off, tx_dma)
            .map_err(|_| KernReturn::Failure)?;
        st.tx_ring_io
            .write_u16(d_off + 8, frame.len() as u16)
            .map_err(|_| KernReturn::Failure)?;
        st.tx_ring_io
            .write_u8(d_off + 10, 0)
            .map_err(|_| KernReturn::Failure)?;
        st.tx_ring_io
            .write_u8(d_off + 11, TX_CMD_EOP | TX_CMD_IFCS | TX_CMD_RS)
            .map_err(|_| KernReturn::Failure)?;
        st.tx_ring_io
            .write_u32(d_off + 12, 0)
            .map_err(|_| KernReturn::Failure)?;

        st.tx_tail = (slot + 1) % RING_LEN;
        {
            let mmio = st.bar0.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u32(REG_TDT, st.tx_tail as u32)
                .map_err(|_| KernReturn::Failure)?;
        }

        for poll_iter in 0..300_000u32 {
            let sta = st
                .tx_ring_io
                .read_u8(d_off + 12)
                .map_err(|_| KernReturn::Failure)?;
            if (sta & 1) != 0 {
                st.tx_packets += 1;
                self.tx_packets_atomic.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            if (poll_iter & 63) == 0 && any_tlb_shootdown_pending() {
                let _ = service_local_tlb_shootdown_if_pending(current_cpu_slot());
            }
            core::hint::spin_loop();
        }
        Err(KernReturn::Failure)
    }

    /// Pipelined batch TX: copies up to `TX_BUF_SLOTS - 1` frames into separate DMA slots and
    /// issues ONE `REG_TDT` doorbell write per batch, amortizing MMIO VMEXITs across bursts.
    pub fn transmit_ethernet_frames_batch(&self, frames: &[Vec<u8>]) -> usize {
        if frames.is_empty() {
            return 0;
        }
        let mut sent = 0usize;
        let max_batch = TX_BUF_SLOTS.saturating_sub(1).max(1);
        for chunk in frames.chunks(max_batch) {
            let mut st = self.state.lock();
            let mut last_d_off: Option<usize> = None;
            let mut queued = 0usize;
            for frame in chunk {
                if frame.is_empty() || frame.len() > 2048 {
                    continue;
                }
                let slot = st.tx_tail;
                let buf_slot = slot % TX_BUF_SLOTS;
                let page_idx = buf_slot / 2;
                let page_off = (buf_slot % 2) * 2048;
                if copy_to_iomem_fast(&st.tx_buf_ios[page_idx], page_off, frame).is_err() {
                    break;
                }
                let d_off = slot * 16;
                let tx_dma = st.tx_buf_dma_addrs[buf_slot];
                if st.tx_ring_io.write_u64(d_off, tx_dma).is_err()
                    || st.tx_ring_io.write_u16(d_off + 8, frame.len() as u16).is_err()
                    || st.tx_ring_io.write_u8(d_off + 10, 0).is_err()
                    || st.tx_ring_io.write_u8(d_off + 11, TX_CMD_EOP | TX_CMD_IFCS | TX_CMD_RS).is_err()
                    || st.tx_ring_io.write_u32(d_off + 12, 0).is_err()
                {
                    break;
                }
                st.tx_tail = (slot + 1) % RING_LEN;
                last_d_off = Some(d_off);
                queued += 1;
            }
            if let Some(d_off) = last_d_off {
                if let Some(mmio) = st.bar0.try_access() {
                    let _ = mmio.write_u32(REG_TDT, st.tx_tail as u32);
                }
                for poll_iter in 0..300_000u32 {
                    if let Ok(sta) = st.tx_ring_io.read_u8(d_off + 12) {
                        if (sta & 1) != 0 {
                            break;
                        }
                    }
                    if (poll_iter & 63) == 0 && any_tlb_shootdown_pending() {
                        let _ = service_local_tlb_shootdown_if_pending(current_cpu_slot());
                    }
                    core::hint::spin_loop();
                }
                st.tx_packets += queued as u64;
                self.tx_packets_atomic.fetch_add(queued as u64, Ordering::Relaxed);
                sent += queued;
            }
        }
        sent
    }

    pub fn poll_receive_frame(&self) -> Option<Vec<u8>> {
        let mut st = self.state.try_lock()?;
        let slot = st.rx_cur;
        let d_off = slot * 16;
        let status = st.rx_ring_io.read_u8(d_off + 12).ok()?;
        if (status & 1) == 0 {
            return None;
        }
        let pkt_len = (st.rx_ring_io.read_u16(d_off + 8).ok()? as usize).min(2048);
        let page_idx = slot / 2;
        let page_off = (slot % 2) * 2048;
        let mut out = vec![0u8; pkt_len];
        copy_from_iomem_fast(&st.rx_buf_ios[page_idx], page_off, &mut out)?;

        let _ = st.rx_ring_io.write_u8(d_off + 12, 0);
        st.rx_cur = (slot + 1) % RING_LEN;
        if let Some(mmio) = st.bar0.try_access() {
            let _ = mmio.write_u32(REG_RDT, slot as u32);
            let _ = mmio.read_u32(REG_ICR);
        }
        st.rx_packets += 1;
        self.rx_packets_atomic.fetch_add(1, Ordering::Relaxed);
        Some(out)
    }

    /// Drains up to `max_frames` ready RX descriptors under one lock acquisition using 64-bit DMA
    /// copies and a SINGLE trailing `REG_RDT` MMIO update (eliminating 2 VMEXITs per packet).
    pub fn poll_receive_frames_batch(&self, max_frames: usize) -> Vec<Vec<u8>> {
        let mut out_frames = Vec::new();
        if max_frames == 0 {
            return out_frames;
        }
        let Some(mut st) = self.state.try_lock() else {
            return out_frames;
        };
        let mut last_slot: Option<usize> = None;
        for _ in 0..max_frames.min(RING_LEN) {
            let slot = st.rx_cur;
            let d_off = slot * 16;
            let Ok(status) = st.rx_ring_io.read_u8(d_off + 12) else {
                break;
            };
            if (status & 1) == 0 {
                break;
            }
            let Ok(raw_len) = st.rx_ring_io.read_u16(d_off + 8) else {
                break;
            };
            let pkt_len = (raw_len as usize).min(2048);
            let page_idx = slot / 2;
            let page_off = (slot % 2) * 2048;
            let mut pkt = vec![0u8; pkt_len];
            if copy_from_iomem_fast(&st.rx_buf_ios[page_idx], page_off, &mut pkt).is_none() {
                break;
            }
            let _ = st.rx_ring_io.write_u8(d_off + 12, 0);
            st.rx_cur = (slot + 1) % RING_LEN;
            last_slot = Some(slot);
            st.rx_packets += 1;
            self.rx_packets_atomic.fetch_add(1, Ordering::Relaxed);
            out_frames.push(pkt);
        }
        if let Some(slot) = last_slot {
            if let Some(mmio) = st.bar0.try_access() {
                let _ = mmio.write_u32(REG_RDT, slot as u32);
                let _ = mmio.read_u32(REG_ICR);
            }
        }
        out_frames
    }
}

impl ServiceInstance for E1000eController {
    fn class_name(&self) -> &'static str {
        "Intel82574L"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IONetworkBSDName", OsValue::string("en1"));
        out.insert("LinkSpeedMbps", OsValue::u32(self.link_speed_mbps));
        out.insert("IOMACAddress", OsValue::Data(self.mac.to_vec()));
        out.insert("VtdDomainId", OsValue::u64(E1000E_VTD_DOMAIN_ID as u64));
    }
}

pub struct E1000eDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<E1000eController>>>,
}

impl E1000eDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_count: AtomicUsize::new(0),
            bound_ctrl: IrqRwLock::new(None),
        })
    }

    #[inline]
    pub fn bound_count(&self) -> usize {
        self.bound_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn controller(&self) -> Option<Arc<E1000eController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
    }
}

pub static E1000E_MATCH_RULES: [PciMatchRule; 16] = [
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, E1000E_82574L_DEV_ID),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, E1000_82540EM_DEV_ID),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, E1000E_I217_LM_DEV_ID),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, E1000E_I217_V_DEV_ID),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, E1000E_I218_LM_DEV_ID),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, E1000E_I218_V_DEV_ID),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, E1000E_I219_LM_SKL_DEV_ID),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, E1000E_I219_V_SKL_DEV_ID),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, E1000E_I219_LM_KBL_DEV_ID),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, E1000E_I219_V_KBL_DEV_ID),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, E1000E_I219_LM_CNL_DEV_ID),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, E1000E_I219_V_CNL_DEV_ID),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, E1000E_I219_LM_CML_DEV_ID),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, E1000E_I219_V_CML_DEV_ID),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, E1000E_I219_LM_ADL_DEV_ID),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, E1000E_I219_V_ADL_DEV_ID),
];

mod lib_p65;
