#![forbid(unsafe_code)]
#![no_std]

//! `drv-intel-igc` — 100% `#![forbid(unsafe_code)]` Intel `I225-LM/V` (`0x15F2`/`0x15F3`) and
//! `I226-LM/V` (`0x125B`/`0x125C`) 2.5GbE PCIe Ethernet Driver operating over Intel VT-d IOMMU
//! (`DID=6`, `IOVA = 0xD050_0000`), PCIe MSI-X (`Vector 0x35`), and Advanced One-Buffer RX/TX Rings!

extern crate alloc;

pub mod consts;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
pub use consts::{IGC_IOVA_BASE, IGC_MSIX_VECTOR, IGC_VTD_DOMAIN_ID, INTEL_VENDOR_ID};
use consts::*;
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock, Revocable};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// Decodes link speed (`10` / `100` / `1000` / `2500` Mbps) from `IGC_STATUS`.
#[inline]
pub const fn decode_igc_link_speed_mbps(status_reg: u32) -> u32 {
    if (status_reg & IGC_STATUS_SPEED_2500) != 0 {
        2500
    } else {
        match (status_reg & IGC_STATUS_SPEED_MASK) >> 6 {
            0 => 10,
            1 => 100,
            _ => 1000,
        }
    }
}

/// Encodes a 16-byte Intel I225/I226 Advanced TX Data Descriptor (`[buf_iova, olinfo_status:cmd_type_len]`).
#[inline]
pub const fn encode_igc_adv_tx_desc(buf_iova: u64, frame_len: u16) -> (u64, u32, u32) {
    let len32 = frame_len as u32;
    let cmd_type_len = len32
        | IGC_ADVTXD_DTYP_DATA
        | IGC_ADVTXD_DCMD_DEXT
        | IGC_ADVTXD_DCMD_IFCS
        | IGC_ADVTXD_DCMD_RS
        | IGC_ADVTXD_DCMD_EOP;
    let olinfo_status = len32 << 14; // PAYLEN in bits 31:14
    (buf_iova, cmd_type_len, olinfo_status)
}

struct IgcHwState {
    bar0: Revocable<IoMem>,
    _dma_pages: Vec<DmaCoherent<[u8; 4096]>>,
    rx_ring_io: IoMem,
    tx_ring_io: IoMem,
    rx_buf_ios: Vec<IoMem>,
    tx_buf_io: IoMem,
    _vtd_domain: VtdDomain,
    rx_cur: usize,
    tx_tail: usize,
    tx_packets: u64,
    rx_packets: u64,
}

pub struct IgcController {
    bdf: PciBdf,
    device_id: u16,
    mac: [u8; 6],
    link_speed_mbps: u32,
    tx_packets_atomic: AtomicU64,
    rx_packets_atomic: AtomicU64,
    state: IrqSpinLock<IgcHwState>,
}

impl IgcController {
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
        for (i, &b) in frame.iter().enumerate() {
            st.tx_buf_io
                .write_u8(i, b)
                .map_err(|_| KernReturn::Failure)?;
        }
        let slot = st.tx_tail;
        let d_off = slot * 16;
        let (addr, cmd_type_len, olinfo_status) =
            encode_igc_adv_tx_desc(IOVA_IGC_TX_BUF_PAGE, frame.len() as u16);
        st.tx_ring_io
            .write_u64(d_off, addr)
            .map_err(|_| KernReturn::Failure)?;
        st.tx_ring_io
            .write_u32(d_off + 8, cmd_type_len)
            .map_err(|_| KernReturn::Failure)?;
        st.tx_ring_io
            .write_u32(d_off + 12, olinfo_status)
            .map_err(|_| KernReturn::Failure)?;

        st.tx_tail = (slot + 1) % IGC_RING_LEN;
        {
            let mmio = st.bar0.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u32(IGC_TDT0, st.tx_tail as u32)
                .map_err(|_| KernReturn::Failure)?;
        }

        for _ in 0..300_000 {
            let sta = st
                .tx_ring_io
                .read_u32(d_off + 12)
                .map_err(|_| KernReturn::Failure)?;
            if (sta & 1) != 0 {
                st.tx_packets += 1;
                self.tx_packets_atomic.fetch_add(1, Ordering::Relaxed);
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
        // Advanced RX Writeback: `[rss_info (64b), status_error (32b) | length (16b) | vlan (16b)]`
        let staterr = st.rx_ring_io.read_u32(d_off + 8).ok()?;
        if (staterr & 1) == 0 {
            return None;
        }
        let pkt_len = (st.rx_ring_io.read_u16(d_off + 12).ok()? as usize).min(2048);
        let page_idx = slot / 2;
        let page_off = (slot % 2) * 2048;
        let mut out = vec![0u8; pkt_len];
        for (i, b) in out.iter_mut().enumerate() {
            *b = st.rx_buf_ios[page_idx].read_u8(page_off + i).ok()?;
        }

        // Rearm Advanced RX Read Descriptor with `[pkt_addr, hdr_addr=0]`
        let buf_iova = IOVA_IGC_RX_BUFS_BASE + (slot as u64) * 2048;
        let _ = st.rx_ring_io.write_u64(d_off, buf_iova);
        let _ = st.rx_ring_io.write_u64(d_off + 8, 0);
        st.rx_cur = (slot + 1) % IGC_RING_LEN;
        if let Some(mmio) = st.bar0.try_access() {
            let _ = mmio.write_u32(IGC_RDT0, slot as u32);
            let _ = mmio.read_u32(IGC_EICR);
        }
        st.rx_packets += 1;
        self.rx_packets_atomic.fetch_add(1, Ordering::Relaxed);
        Some(out)
    }
}

impl ServiceInstance for IgcController {
    fn class_name(&self) -> &'static str {
        "AppleIntelI225Ethernet"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IONetworkBSDName", OsValue::string("en2"));
        out.insert("LinkSpeedMbps", OsValue::u32(self.link_speed_mbps));
        out.insert("IOMACAddress", OsValue::Data(self.mac.to_vec()));
        out.insert("VtdDomainId", OsValue::u64(IGC_VTD_DOMAIN_ID as u64));
    }
}

pub struct IgcDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<IgcController>>>,
}

impl IgcDriver {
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
    pub fn controller(&self) -> Option<Arc<IgcController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
    }
}

mod lib_p65;
pub use self::lib_p65::*;
