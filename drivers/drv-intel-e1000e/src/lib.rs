#![no_std]
#![forbid(unsafe_code)]

//! `drv-intel-e1000e` — 100% `#![forbid(unsafe_code)]` Intel `82574L` (`8086:10d3`) / `82540EM` (`8086:100e`)
//! PCIe Gigabit Ethernet Driver operating over Intel VT-d IOMMU (`DID=5`, `IOVA = 0xD040_0000`),
//! PCIe MSI-X (`Vector 0x34`), and 16-entry Hardware RX/TX Descriptor Rings!

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

pub const INTEL_VENDOR_ID: u16 = 0x8086;
pub const E1000E_82574L_DEV_ID: u16 = 0x10D3;
pub const E1000_82540EM_DEV_ID: u16 = 0x100E;

pub const E1000E_VTD_DOMAIN_ID: u16 = 5;
pub const E1000E_IOVA_BASE: u64 = 0x0000_0000_D040_0000;
pub const E1000E_MSIX_VECTOR: u8 = 0x34;

const IOVA_RX_RING: u64 = E1000E_IOVA_BASE;
const IOVA_TX_RING: u64 = E1000E_IOVA_BASE + 0x1000;
const IOVA_RX_BUFS_BASE: u64 = E1000E_IOVA_BASE + 0x2000; // 8 pages = 16 * 2048B RX buffers
const IOVA_TX_BUF_PAGE: u64 = E1000E_IOVA_BASE + 0xA000;

const RING_LEN: usize = 16;

// Intel e1000e MMIO CSR offsets
const REG_CTRL: usize = 0x0000;
const REG_STATUS: usize = 0x0008;
const REG_CTRL_EXT: usize = 0x0018;
const REG_ICR: usize = 0x00C0;
const REG_IMS: usize = 0x00D0;
const REG_IMC: usize = 0x00D8;
const REG_IVAR: usize = 0x00E4;
const REG_RCTL: usize = 0x0100;
const REG_TCTL: usize = 0x0400;
const REG_TIPG: usize = 0x0410;
const REG_RDBAL: usize = 0x2800;
const REG_RDBAH: usize = 0x2804;
const REG_RDLEN: usize = 0x2808;
const REG_RDH: usize = 0x2810;
const REG_RDT: usize = 0x2818;
const REG_TDBAL: usize = 0x3800;
const REG_TDBAH: usize = 0x3804;
const REG_TDLEN: usize = 0x3808;
const REG_TDH: usize = 0x3810;
const REG_TDT: usize = 0x3818;
const REG_RAL0: usize = 0x5400;
const REG_RAH0: usize = 0x5404;

const CTRL_SLU: u32 = 1 << 6;
const CTRL_RST: u32 = 1 << 26;

const RCTL_EN: u32 = 1 << 1;
const RCTL_SBP: u32 = 1 << 2;
const RCTL_UPE: u32 = 1 << 3;
const RCTL_MPE: u32 = 1 << 4;
const RCTL_BAM: u32 = 1 << 15;
const RCTL_SECRC: u32 = 1 << 26;

const TCTL_EN: u32 = 1 << 1;
const TCTL_PSP: u32 = 1 << 3;

const TX_CMD_EOP: u8 = 1 << 0;
const TX_CMD_IFCS: u8 = 1 << 1;
const TX_CMD_RS: u8 = 1 << 3;

struct E1000eHwState {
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
        st.tx_ring_io
            .write_u64(d_off, IOVA_TX_BUF_PAGE)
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

        // Rearm descriptor (`Status = 0`) and advance `RDT`!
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

static E1000E_MATCH_RULES: [PciMatchRule; 2] = [
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, E1000E_82574L_DEV_ID),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, E1000_82540EM_DEV_ID),
];

impl Driver<PciBus> for E1000eDriver {
    fn driver_name(&self) -> &'static str {
        "AppleIntel82574LEthernet"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.IntelE1000e"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &E1000E_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        dev.enable_bus_master_and_mem()
            .map_err(|_| KernReturn::Failure)?;
        let bar0 = dev.map_bar_mmio(0).map_err(|_| KernReturn::Failure)?;

        // Allocate 11 4KiB DMA pages (`RX_RING`, `TX_RING`, `8 * RX_BUF`, `TX_BUF`) in VT-d Domain #5!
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
            .create_domain(E1000E_VTD_DOMAIN_ID)
            .map_err(|_| KernReturn::Failure)?;
        for (idx, p) in dma_pages.iter().enumerate() {
            domain
                .map_iova_4k(E1000E_IOVA_BASE + (idx as u64) * 0x1000, p.iova(), true, true)
                .map_err(|_| KernReturn::Failure)?;
        }
        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        if dev.enable_msix_entry(0, 0, E1000E_MSIX_VECTOR).is_err() {
            let _ = dev.enable_msi(0, E1000E_MSIX_VECTOR);
        }

        let mut ios_iter = ios.into_iter();
        let rx_ring_io = ios_iter.next().unwrap();
        let tx_ring_io = ios_iter.next().unwrap();
        let mut rx_buf_ios = Vec::with_capacity(8);
        for _ in 0..8 {
            rx_buf_ios.push(ios_iter.next().unwrap());
        }
        let tx_buf_io = ios_iter.next().unwrap();

        // Populate 16 RX Descriptors pointing to `IOVA_RX_BUFS_BASE + slot * 2048`
        for slot in 0..RING_LEN {
            let d_off = slot * 16;
            let buf_iova = IOVA_RX_BUFS_BASE + (slot as u64) * 2048;
            rx_ring_io
                .write_u64(d_off, buf_iova)
                .map_err(|_| KernReturn::Failure)?;
            rx_ring_io
                .write_u64(d_off + 8, 0)
                .map_err(|_| KernReturn::Failure)?;
        }

        let (mac, link_speed_mbps) = {
            let mmio = bar0.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u32(REG_IMC, 0xFFFF_FFFF)
                .map_err(|_| KernReturn::Failure)?;

            let ctrl0 = mmio.read_u32(REG_CTRL).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_CTRL, ctrl0 | CTRL_RST)
                .map_err(|_| KernReturn::Failure)?;
            for _ in 0..50_000 {
                core::hint::spin_loop();
            }
            for _ in 0..200_000 {
                if (mmio.read_u32(REG_CTRL).map_err(|_| KernReturn::Failure)? & CTRL_RST) == 0 {
                    break;
                }
            }

            mmio.write_u32(REG_IMC, 0xFFFF_FFFF)
                .map_err(|_| KernReturn::Failure)?;
            let _ = mmio.read_u32(REG_ICR);

            let ctrl1 = mmio.read_u32(REG_CTRL).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_CTRL, ctrl1 | CTRL_SLU)
                .map_err(|_| KernReturn::Failure)?;

            // Read station MAC address from `RAL0` / `RAH0`
            let ral = mmio.read_u32(REG_RAL0).map_err(|_| KernReturn::Failure)?;
            let rah = mmio.read_u32(REG_RAH0).map_err(|_| KernReturn::Failure)?;
            let mac = [
                (ral & 0xFF) as u8,
                ((ral >> 8) & 0xFF) as u8,
                ((ral >> 16) & 0xFF) as u8,
                ((ral >> 24) & 0xFF) as u8,
                (rah & 0xFF) as u8,
                ((rah >> 8) & 0xFF) as u8,
            ];

            // Clear Multicast Table Array (`0x5200..0x5400`)
            for moff in (0x5200..0x5400).step_by(4) {
                let _ = mmio.write_u32(moff, 0);
            }

            // Program RX Ring (`RDBAL/RDBAH/RDLEN/RDH/RDT/RCTL`)
            mmio.write_u32(REG_RDBAL, IOVA_RX_RING as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_RDBAH, (IOVA_RX_RING >> 32) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_RDLEN, (RING_LEN * 16) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_RDH, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_RDT, (RING_LEN - 1) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(
                REG_RCTL,
                RCTL_EN | RCTL_SBP | RCTL_UPE | RCTL_MPE | RCTL_BAM | RCTL_SECRC,
            )
            .map_err(|_| KernReturn::Failure)?;

            // Program TX Ring (`TDBAL/TDBAH/TDLEN/TDH/TDT/TIPG/TCTL`)
            mmio.write_u32(REG_TDBAL, IOVA_TX_RING as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_TDBAH, (IOVA_TX_RING >> 32) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_TDLEN, (RING_LEN * 16) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_TDH, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_TDT, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_TIPG, 0x0060_200A)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_TCTL, TCTL_EN | TCTL_PSP | (0x10 << 4) | (0x40 << 12))
                .map_err(|_| KernReturn::Failure)?;

            // Route 82574L MSI-X RXQ0/TXQ0/Other -> MSI-X Entry 0 (`Vector 0x34`) & unmask IMS!
            let cext = mmio.read_u32(REG_CTRL_EXT).unwrap_or(0);
            let _ = mmio.write_u32(REG_CTRL_EXT, cext | (1 << 31) | (1 << 27) | (1 << 24));
            let _ = mmio.write_u32(REG_IVAR, 0x8008_0808);
            mmio.write_u32(REG_IMS, 0x01F0_009D)
                .map_err(|_| KernReturn::Failure)?;

            let status = mmio.read_u32(REG_STATUS).map_err(|_| KernReturn::Failure)?;
            let speed_mbps = match (status >> 6) & 0x3 {
                0 => 10,
                1 => 100,
                _ => 1000,
            };
            (mac, speed_mbps)
        };

        let ctrl = Arc::new(E1000eController {
            bdf: dev.bdf,
            device_id: dev.device_id,
            mac,
            link_speed_mbps,
            state: IrqSpinLock::new(E1000eHwState {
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
