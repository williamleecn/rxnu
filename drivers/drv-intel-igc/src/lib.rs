#![no_std]
#![forbid(unsafe_code)]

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
use rxnu_hal::sync::{IrqSpinLock, Revocable};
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
    bound_ctrl: IrqSpinLock<Option<Arc<IgcController>>>,
}

impl IgcDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_ctrl: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<IgcController>> {
        self.bound_ctrl.lock().clone()
    }
}

pub static IGC_MATCH_RULES: [PciMatchRule; 7] = [
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, IGC_DEV_ID_I225_LM),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, IGC_DEV_ID_I225_V),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, IGC_DEV_ID_I225_I),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, IGC_DEV_ID_I225_K),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, IGC_DEV_ID_I226_LM),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, IGC_DEV_ID_I226_V),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, IGC_DEV_ID_I226_IT),
];

impl Driver<PciBus> for IgcDriver {
    fn driver_name(&self) -> &'static str {
        "AppleIntelI225Ethernet"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.IntelIgc"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &IGC_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        dev.enable_bus_master_and_mem()
            .map_err(|_| KernReturn::Failure)?;
        let bar0 = dev.map_bar_mmio(0).map_err(|_| KernReturn::Failure)?;

        let mut dma_pages = Vec::with_capacity(11);
        let mut ios = Vec::with_capacity(11);
        for _ in 0..11 {
            let p = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
            let io = IoMem::from_phys_range(p.iova(), 4096).map_err(|_| KernReturn::Failure)?;
            dma_pages.push(p);
            ios.push(io);
        }

        let domain = self
            .vtd
            .create_domain(IGC_VTD_DOMAIN_ID)
            .map_err(|_| KernReturn::Failure)?;
        for (idx, p) in dma_pages.iter().enumerate() {
            domain
                .map_iova_4k(IGC_IOVA_BASE + (idx as u64) * 0x1000, p.iova(), true, true)
                .map_err(|_| KernReturn::Failure)?;
        }
        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        if dev.enable_msix_entry(0, 0, IGC_MSIX_VECTOR).is_err() {
            let _ = dev.enable_msi(0, IGC_MSIX_VECTOR);
        }

        let mut ios_iter = ios.into_iter();
        let rx_ring_io = ios_iter.next().unwrap();
        let tx_ring_io = ios_iter.next().unwrap();
        let mut rx_buf_ios = Vec::with_capacity(8);
        for _ in 0..8 {
            rx_buf_ios.push(ios_iter.next().unwrap());
        }
        let tx_buf_io = ios_iter.next().unwrap();

        for slot in 0..IGC_RING_LEN {
            let d_off = slot * 16;
            let buf_iova = IOVA_IGC_RX_BUFS_BASE + (slot as u64) * 2048;
            rx_ring_io
                .write_u64(d_off, buf_iova)
                .map_err(|_| KernReturn::Failure)?;
            rx_ring_io
                .write_u64(d_off + 8, 0)
                .map_err(|_| KernReturn::Failure)?;
        }

        let (mac, link_speed_mbps) = {
            let mmio = bar0.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u32(IGC_EIMC, 0xFFFF_FFFF)
                .map_err(|_| KernReturn::Failure)?;

            let ctrl0 = mmio.read_u32(IGC_CTRL).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_CTRL, ctrl0 | IGC_CTRL_RST)
                .map_err(|_| KernReturn::Failure)?;
            for _ in 0..80_000 {
                core::hint::spin_loop();
            }
            for _ in 0..250_000 {
                if (mmio.read_u32(IGC_CTRL).map_err(|_| KernReturn::Failure)? & IGC_CTRL_RST) == 0 {
                    break;
                }
            }

            mmio.write_u32(IGC_EIMC, 0xFFFF_FFFF)
                .map_err(|_| KernReturn::Failure)?;
            let _ = mmio.read_u32(IGC_EICR);

            let ctrl1 = mmio.read_u32(IGC_CTRL).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_CTRL, ctrl1 | IGC_CTRL_SLU)
                .map_err(|_| KernReturn::Failure)?;

            let ral = mmio.read_u32(IGC_RAL0).map_err(|_| KernReturn::Failure)?;
            let rah = mmio.read_u32(IGC_RAH0).map_err(|_| KernReturn::Failure)?;
            let mac = [
                (ral & 0xFF) as u8,
                ((ral >> 8) & 0xFF) as u8,
                ((ral >> 16) & 0xFF) as u8,
                ((ral >> 24) & 0xFF) as u8,
                (rah & 0xFF) as u8,
                ((rah >> 8) & 0xFF) as u8,
            ];

            // Configure Queue 0 Advanced One-Buffer RX Ring (`0x0C000`)
            mmio.write_u32(IGC_RDBAL0, IOVA_IGC_RX_RING as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_RDBAH0, (IOVA_IGC_RX_RING >> 32) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_RDLEN0, (IGC_RING_LEN * 16) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(
                IGC_SRRCTL0,
                IGC_SRRCTL_BSIZEPKT_2K | IGC_SRRCTL_DESCTYPE_ADV_ONEBUF,
            )
            .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_RDH0, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_RXDCTL0, IGC_QUEUE_ENABLE)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_RDT0, (IGC_RING_LEN - 1) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(
                IGC_RCTL,
                IGC_RCTL_EN
                    | IGC_RCTL_SBP
                    | IGC_RCTL_UPE
                    | IGC_RCTL_MPE
                    | IGC_RCTL_BAM
                    | IGC_RCTL_SECRC,
            )
            .map_err(|_| KernReturn::Failure)?;

            // Configure Queue 0 Advanced TX Ring (`0x0E000`)
            mmio.write_u32(IGC_TDBAL0, IOVA_IGC_TX_RING as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_TDBAH0, (IOVA_IGC_TX_RING >> 32) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_TDLEN0, (IGC_RING_LEN * 16) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_TDH0, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_TDT0, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_TXDCTL0, IGC_QUEUE_ENABLE)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_TCTL, IGC_TCTL_EN | IGC_TCTL_PSP | (0x10 << 4) | (0x3F << 12))
                .map_err(|_| KernReturn::Failure)?;

            // Enable Multiple MSI-X (`GPIE`), route RXQ0/TXQ0/Misc -> MSI-X Entry 0 (`0x35`), set `DRV_LOAD`!
            mmio.write_u32(
                IGC_GPIE,
                IGC_GPIE_NSICR | IGC_GPIE_MULTIPLE_MSIX | IGC_GPIE_EIAME | IGC_GPIE_PBA,
            )
            .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_IVAR0, 0x0000_8080)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_IVAR_MISC, 0x0000_8080)
                .map_err(|_| KernReturn::Failure)?;
            let cext = mmio.read_u32(IGC_CTRL_EXT).unwrap_or(0);
            let _ = mmio.write_u32(IGC_CTRL_EXT, cext | IGC_CTRL_EXT_DRV_LOAD);
            mmio.write_u32(IGC_EIMS, 0x8000_0001)
                .map_err(|_| KernReturn::Failure)?;

            let status = mmio.read_u32(IGC_STATUS).map_err(|_| KernReturn::Failure)?;
            (mac, decode_igc_link_speed_mbps(status))
        };

        let ctrl = Arc::new(IgcController {
            bdf: dev.bdf,
            device_id: dev.device_id,
            mac,
            link_speed_mbps,
            state: IrqSpinLock::new(IgcHwState {
                bar0,
                _dma_pages: dma_pages,
                rx_ring_io,
                tx_ring_io,
                rx_buf_ios,
                tx_buf_io,
                _vtd_domain: domain,
                rx_cur: 0,
                tx_tail: 0,
                tx_packets: 0,
                rx_packets: 0,
            }),
        });
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
