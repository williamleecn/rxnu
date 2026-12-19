#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-rtl8139` — Realtek `RTL8139C+` (`rtl8139`) PCIe Fast Ethernet Controller
//! (`10ec:8139`, Class `0x0200`, BAR1 `256B` 32-bit MMIO + `C+` 64-bit / Classic 4-Slot
//! Bus-Master DMA Rings, Intel VT-d Domain `28` `IOVA = 0x4500_0000`, Stage M139 `v26.4.0`).

extern crate alloc;

pub mod consts;
mod hw_p63;
pub use consts::*;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

use crate::hw_p63::{
    init_rtl8139_hardware, kfail, make_init_snap, Rtl8139Aperture, Rtl8139HwState,
    SimulatedRtl8139Bar1,
};

/// PCI match rule table binding Realtek `10ec:8139` (`RTL8139C+` `100Mbps` Fast Ethernet).
pub static RTL8139_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(RTL8139_PCI_VENDOR_ID, RTL8139_PCI_DEVICE_ID)];

/// Hardware controller for Realtek `RTL8139C+` Fast Ethernet (`10ec:8139`) isolated in Intel
/// VT-d Domain `28` (`IOVA = 0x4500_0000`) and published as `AppleRTL8139Ethernet`.
pub struct PciRtl8139Controller {
    _pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<Rtl8139Telemetry>,
    state: IrqSpinLock<Rtl8139HwState>,
}

impl PciRtl8139Controller {
    fn default_test_bus_addrs() -> [u64; RTL8139_DMA_NUM_PAGES] {
        [
            RTL8139_DMA_IOVA_BASE,
            RTL8139_DMA_IOVA_BASE + 0x1000,
            RTL8139_DMA_IOVA_BASE + 0x2000,
            RTL8139_DMA_IOVA_BASE + 0x3000,
        ]
    }

    fn from_test_aperture(mut bar1: Rtl8139Aperture) -> Result<Arc<Self>, KernReturn> {
        let page_bus_addrs = Self::default_test_bus_addrs();
        let (hw_rev, link_up, speed_mbps, mac, rst_poll_iters) =
            init_rtl8139_hardware(&mut bar1, &page_bus_addrs)?;
        let snap = make_init_snap(hw_rev, link_up, speed_mbps, mac);
        Ok(Arc::new(Self {
            _pci_dev: None,
            vtd: None,
            bdf: PciBdf {
                bus: 0,
                device: 0,
                function: 0,
            },
            vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(Rtl8139HwState {
                bar1,
                _dma_pages: Vec::new(),
                dma_ios: None,
                _vtd_domain: None,
                page_bus_addrs,
                cp_tx_ring: [Rtl8139CpTxDescWire::default(); RTL8139_TX_SLOT_COUNT],
                tx_slot: 0,
                rst_poll_iters,
                last_vtd_fsts: 0,
                snap,
            }),
        }))
    }

    pub fn probe_on_pci_bus(
        pci_mgr: &BusManager<PciBus>,
        vtd: Arc<IntelVtdEngine>,
    ) -> Option<Arc<Self>> {
        let drv = PciRtl8139Driver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    /// Enables PCI Memory + Bus Master on Realtek `10ec:8139`, maps `BAR1` (`256B` 32-bit MMIO,
    /// falling back to `BAR0` if `BAR1` is unmapped in synthetic tests), allocates a 16 KiB
    /// (`4`-page) `DmaCoherent` region in Intel VT-d Domain `28` (`IOVA = 0x4500_0000`), and
    /// executes the bounded non-hanging `RTL8139C+` reset, MAC, RX/TX DMA, and MII link handshake.
    pub fn probe_pci_device(
        dev: &Arc<PciDevice>,
        vtd: &Arc<IntelVtdEngine>,
    ) -> Result<Arc<Self>, KernReturn> {
        kfail(dev.enable_bus_master_and_mem())?;
        let bar1_mmio = match dev.map_bar_mmio(RTL8139_BAR1_MMIO_INDEX) {
            Ok(mmio) => mmio,
            Err(_) => kfail(dev.map_bar_mmio(RTL8139_BAR0_FALLBACK_INDEX))?,
        };
        if bar1_mmio.try_access().ok_or(KernReturn::Failure)?.len() < RTL8139_BAR1_MMIO_BYTES {
            return Err(KernReturn::NotSupported);
        }

        let mut dma_pages = Vec::with_capacity(RTL8139_DMA_NUM_PAGES);
        for _ in 0..RTL8139_DMA_NUM_PAGES {
            dma_pages.push(
                DmaCoherent::<[u8; RTL8139_DMA_PAGE_BYTES]>::alloc_zeroed()
                    .map_err(|_| KernReturn::NoSpace)?,
            );
        }
        let dma_ios = [
            kfail(IoMem::from_phys_range(
                dma_pages[0].iova(),
                RTL8139_DMA_PAGE_BYTES,
            ))?,
            kfail(IoMem::from_phys_range(
                dma_pages[1].iova(),
                RTL8139_DMA_PAGE_BYTES,
            ))?,
            kfail(IoMem::from_phys_range(
                dma_pages[2].iova(),
                RTL8139_DMA_PAGE_BYTES,
            ))?,
            kfail(IoMem::from_phys_range(
                dma_pages[3].iova(),
                RTL8139_DMA_PAGE_BYTES,
            ))?,
        ];

        let domain = kfail(vtd.create_domain(VTD_RTL8139_DOMAIN_ID))?;
        for (idx, page) in dma_pages.iter().enumerate() {
            let page_iova = RTL8139_DMA_IOVA_BASE + (idx as u64) * (RTL8139_DMA_PAGE_BYTES as u64);
            kfail(domain.map_iova_4k(page_iova, page.iova(), true, true))?;
        }
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 {
            return Err(KernReturn::Failure);
        }

        let vtd_iova_active = !vtd.is_passthrough()
            && (0..RTL8139_DMA_NUM_PAGES).all(|idx| {
                let iova = RTL8139_DMA_IOVA_BASE + (idx as u64) * (RTL8139_DMA_PAGE_BYTES as u64);
                domain.translate_iova(iova) == Some(dma_pages[idx].iova())
            });
        let page_bus_addrs = if vtd.is_passthrough() {
            [
                dma_pages[0].iova(),
                dma_pages[1].iova(),
                dma_pages[2].iova(),
                dma_pages[3].iova(),
            ]
        } else {
            Self::default_test_bus_addrs()
        };

        let mut bar1 = Rtl8139Aperture::Mmio(bar1_mmio);
        let (hw_rev, link_up, speed_mbps, mac, rst_poll_iters) =
            init_rtl8139_hardware(&mut bar1, &page_bus_addrs)?;
        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 {
            let _ = bar1.write_u8(RTL_REG_CMD, 0x00);
            return Err(KernReturn::Failure);
        }

        let snap = make_init_snap(hw_rev, link_up, speed_mbps, mac);
        Ok(Arc::new(Self {
            _pci_dev: Some(Arc::clone(dev)),
            vtd: Some(Arc::clone(vtd)),
            bdf: dev.bdf,
            vtd_iova_active,
            telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(Rtl8139HwState {
                bar1,
                _dma_pages: dma_pages,
                dma_ios: Some(dma_ios),
                _vtd_domain: Some(domain),
                page_bus_addrs,
                cp_tx_ring: [Rtl8139CpTxDescWire::default(); RTL8139_TX_SLOT_COUNT],
                tx_slot: 0,
                rst_poll_iters,
                last_vtd_fsts: post_fsts,
                snap,
            }),
        }))
    }

    pub fn from_mmio_for_test(bar1: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar1.len() < RTL8139_BAR1_MMIO_BYTES {
            return Err(KernReturn::NotSupported);
        }
        Self::from_test_aperture(Rtl8139Aperture::Mmio(Revocable::new(bar1)))
    }

    pub fn from_simulated_for_test(
        mac: [u8; 6],
        speed_mbps: u32,
    ) -> Result<Arc<Self>, KernReturn> {
        Self::from_test_aperture(Rtl8139Aperture::Simulated(Box::new(
            SimulatedRtl8139Bar1::new(mac, speed_mbps),
        )))
    }

    #[inline]
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }
    #[inline]
    pub fn is_vtd_iova_active(&self) -> bool {
        self.vtd_iova_active
    }
    #[inline]
    pub fn last_vtd_fsts(&self) -> u32 {
        self.state.lock().last_vtd_fsts
    }
    #[inline]
    pub fn reset_poll_iterations(&self) -> u32 {
        self.state.lock().rst_poll_iters
    }
    #[inline]
    pub fn active_tx_slot(&self) -> usize {
        self.state.lock().tx_slot
    }
    #[inline]
    pub fn mac_address(&self) -> [u8; 6] {
        self.telemetry_seqlock.read().mac_addr
    }
    #[inline]
    pub fn link_speed_mbps(&self) -> u32 {
        self.telemetry_seqlock.read().speed_mbps
    }
    #[inline]
    pub fn is_link_up(&self) -> bool {
        self.telemetry_seqlock.read().link_up
    }
    #[inline]
    pub fn hw_revision(&self) -> u32 {
        self.telemetry_seqlock.read().hw_rev
    }

    /// Reads back a 32-bit BAR1 MMIO register (`RBSTART`, `RCR`, `TSAD0..3`, `TSD0..3`).
    pub fn read_bar1_reg_u32(&self, offset: usize) -> Result<u32, KernReturn> {
        self.state.lock().bar1.read_u32(offset)
    }

    /// Reads back an 8-bit BAR1 MMIO register (`CMD`, `CONFIG1`).
    pub fn read_bar1_reg_u8(&self, offset: usize) -> Result<u8, KernReturn> {
        self.state.lock().bar1.read_u8(offset)
    }

    /// Reads back `TSAD0 + slot * 4` (`0x20..0x2C`) for classic TX slot `0..4`.
    pub fn read_tsad_slot(&self, slot: usize) -> Result<u32, KernReturn> {
        if slot >= RTL8139_TX_SLOT_COUNT {
            return Err(KernReturn::InvalidArgument);
        }
        self.state.lock().bar1.read_u32(RTL_REG_TSAD0 + slot * 4)
    }

    /// Reads back `TSD0 + slot * 4` (`0x10..0x1C`) for classic TX slot `0..4`.
    pub fn read_tsd_slot(&self, slot: usize) -> Result<u32, KernReturn> {
        if slot >= RTL8139_TX_SLOT_COUNT {
            return Err(KernReturn::InvalidArgument);
        }
        self.state.lock().bar1.read_u32(RTL_REG_TSD0 + slot * 4)
    }

    /// Reads back the shadow `16B` `Rtl8139CpTxDescWire` descriptor staged for TX `slot` (`0..4`).
    pub fn read_cp_tx_desc(&self, slot: usize) -> Result<Rtl8139CpTxDescWire, KernReturn> {
        if slot >= RTL8139_TX_SLOT_COUNT {
            return Err(KernReturn::InvalidArgument);
        }
        Ok(self.state.lock().cp_tx_ring[slot])
    }

    /// Copies bytes out of TX DMA slot `slot` (`0..4`, `<= 2048` bytes) for packet verification.
    pub fn read_tx_slot_bytes(&self, slot: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
        if slot >= RTL8139_TX_SLOT_COUNT || dst.len() > RTL8139_TX_SLOT_STRIDE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let page_idx = RTL8139_DMA_TX_BUF_PAGE0_IDX + (slot / 2);
        let page_off = (slot % 2) * RTL8139_TX_SLOT_STRIDE_BYTES;
        self.state.lock().read_dma_page(page_idx, page_off, dst)
    }

    fn audit_vtd_clean(&self, st: &mut Rtl8139HwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 {
                return Err(KernReturn::Failure);
            }
        }
        Ok(())
    }

    /// Validates `(14..=1518).contains(&frame_bytes.len())`, zero-pads frames `< 60` bytes to the
    /// 60-byte IEEE 802.3 minimum in rotating TX DMA slot `0..4` (`0x4500_2000 + slot * 0x800`),
    /// programs `TSAD0 + slot * 4` and `TSD0 + slot * 4` on BAR1 MMIO, and updates `SeqLock`.
    pub fn transmit_probe_frame(&self, frame_bytes: &[u8]) -> Result<usize, KernReturn> {
        let frame_len = frame_bytes.len();
        if !(RTL8139_ETH_MIN_FRAME_BYTES..=RTL8139_ETH_MAX_FRAME_BYTES).contains(&frame_len) {
            return Err(KernReturn::InvalidArgument);
        }
        let padded_len = frame_len.max(RTL8139_ETH_MIN_WIRE_BYTES);

        let mut st = self.state.lock();
        let slot = st.tx_slot;
        let page_idx = RTL8139_DMA_TX_BUF_PAGE0_IDX + (slot / 2);
        let page_off = (slot % 2) * RTL8139_TX_SLOT_STRIDE_BYTES;

        st.write_dma_page(page_idx, page_off, frame_bytes)?;
        if padded_len > frame_len {
            let zero_pad = [0u8; RTL8139_ETH_MIN_WIRE_BYTES];
            st.write_dma_page(page_idx, page_off + frame_len, &zero_pad[..padded_len - frame_len])?;
        }

        let slot_bus_addr = st.page_bus_addrs[page_idx] + (page_off as u64);
        let is_eor = slot + 1 == RTL8139_TX_SLOT_COUNT;
        st.cp_tx_ring[slot] =
            Rtl8139CpTxDescWire::new_frame(slot_bus_addr, padded_len as u16, true, is_eor, true, true);

        let slot_iova_u32 = (slot_bus_addr & 0xFFFF_FFFF) as u32;
        st.bar1.write_u32(RTL_REG_TSAD0 + slot * 4, slot_iova_u32)?;
        st.bar1.write_u32(RTL_REG_TSD0 + slot * 4, padded_len as u32)?;
        st.tx_slot = (slot + 1) % RTL8139_TX_SLOT_COUNT;

        self.audit_vtd_clean(&mut st)?;
        st.snap.tx_packets = st.snap.tx_packets.saturating_add(1);
        st.snap.tx_bytes = st.snap.tx_bytes.saturating_add(frame_len as u64);
        self.telemetry_seqlock.write(st.snap);
        Ok(frame_len)
    }

    #[inline]
    pub fn telemetry_snapshot(&self) -> Rtl8139Telemetry {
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
            "online={} vtd_domain={} iova_active={} iova_base=0x{:x} hw_rev=0x{:x} link_up={} speed_mbps={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} tx_packets={} tx_bytes={} seqlock_seq={}",
            u8::from(t.online),
            t.vtd_domain_id,
            u8::from(self.vtd_iova_active),
            t.iova_base,
            t.hw_rev,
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

impl ServiceInstance for PciRtl8139Controller {
    fn class_name(&self) -> &'static str {
        IOREG_RTL8139_CLASS
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_RTL8139_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_RTL8139_CLASS));
        out.insert("Transport", OsValue::string(IOREG_RTL8139_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("Rtl8139HwRevision", OsValue::u64(t.hw_rev as u64));
        out.insert("LinkUp", OsValue::Bool(t.link_up));
        out.insert("LinkSpeedMbps", OsValue::u64(t.speed_mbps as u64));
        out.insert("IOMACAddress", OsValue::Data(t.mac_addr.to_vec()));
        out.insert("TxPackets", OsValue::u64(t.tx_packets));
        out.insert("TxBytes", OsValue::u64(t.tx_bytes));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding Realtek `RTL8139C+` (`10ec:8139`).
pub struct PciRtl8139Driver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<PciRtl8139Controller>>>,
}

impl PciRtl8139Driver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_ctrl: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<PciRtl8139Controller>> {
        self.bound_ctrl.lock().clone()
    }
}

impl Driver<PciBus> for PciRtl8139Driver {
    fn driver_name(&self) -> &'static str {
        IOREG_RTL8139_DRIVER_NAME
    }
    fn bundle_id(&self) -> &'static str {
        IOREG_RTL8139_BUNDLE_ID
    }
    fn match_rules(&self) -> &[PciMatchRule] {
        &RTL8139_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciRtl8139Controller::probe_pci_device(dev, &self.vtd)?;
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
