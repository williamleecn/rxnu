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
use rxnu_hal::sync::{IrqSpinLock, Revocable};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

struct E1000eHwState {
    bar0: Revocable<IoMem>,
    _dma_pages: Vec<DmaCoherent<[u8; 4096]>>,
    rx_ring_io: IoMem,
    tx_ring_io: IoMem,
    rx_buf_ios: Vec<IoMem>,
    tx_buf_io: IoMem,
    tx_buf_dma_addr: u64,
    _vtd_domain: VtdDomain,
    rx_cur: usize,
    tx_tail: usize,
    tx_packets: u64,
    rx_packets: u64,
}

pub struct E1000eController {
    bdf: PciBdf,
    device_id: u16,
    mac: [u8; 6],
    link_speed_mbps: u32,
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

    pub fn counters(&self) -> (u64, u64) {
        let g = self.state.lock();
        (g.tx_packets, g.rx_packets)
    }

    pub fn transmit_ethernet_frame(&self, frame: &[u8]) -> Result<(), KernReturn> {
        if frame.is_empty() || frame.len() > 2048 {
            return Err(KernReturn::InvalidArgument);
        }
        let mut st = self.state.lock();
        for (i, &b) in frame.iter().enumerate() {
            st.tx_buf_io
                .write_u8(i, b)
                .map_err(|_| KernReturn::Failure)?;
        }
        let slot = st.tx_tail;
        let d_off = slot * 16;
        let tx_dma = st.tx_buf_dma_addr;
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

        for _ in 0..300_000 {
            let sta = st
                .tx_ring_io
                .read_u8(d_off + 12)
                .map_err(|_| KernReturn::Failure)?;
            if (sta & 1) != 0 {
                st.tx_packets += 1;
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(KernReturn::Failure)
    }

    pub fn poll_receive_frame(&self) -> Option<Vec<u8>> {
        let mut st = self.state.lock();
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
        for (i, b) in out.iter_mut().enumerate() {
            *b = st.rx_buf_ios[page_idx].read_u8(page_off + i).ok()?;
        }

        let _ = st.rx_ring_io.write_u8(d_off + 12, 0);
        st.rx_cur = (slot + 1) % RING_LEN;
        if let Some(mmio) = st.bar0.try_access() {
            let _ = mmio.write_u32(REG_RDT, slot as u32);
            let _ = mmio.read_u32(REG_ICR);
        }
        st.rx_packets += 1;
        Some(out)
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
    bound_ctrl: IrqSpinLock<Option<Arc<E1000eController>>>,
}

impl E1000eDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_ctrl: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<E1000eController>> {
        self.bound_ctrl.lock().clone()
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
