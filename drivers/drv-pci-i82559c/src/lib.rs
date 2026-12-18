#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-i82559c` — Secondary PCIe `Bus 5` (`05:00.0` behind `00:1e.4` `pcie-root-port` `rp5`
//! `1b36:000c`) Intel `82559C` PRO/100+ Fast Ethernet Controller / Darwin `AppleIntel8255x`
//! (`i82559c` `8086:1229` `en5`, pure MMIO `BAR0` `4 KiB` SCB CSR + `BAR2` `128 KiB` Flash +
//! `PORT_SELFTEST` / `CU` `CBL` / `RU` `RFA` Bus-Master DMA under Intel VT-d Domain `38`,
//! `IOVA = 0x4F00_0000`, Stage M189 `v36.4.0`).

extern crate alloc;

pub mod consts;
mod hw;
pub mod sim;
pub use consts::*;
pub use sim::{
    seed_ram_backed_bar0_window, I82559cAperture, PassiveRamI82559cState, ShadowDmaPages,
    SimulatedI82559cBar0,
};

use crate::hw::{kfail, I82559cHwState};
use crate::sim::map_i82559c_bars;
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

/// Exact PCI match rule table binding ONLY Intel `82559C` PRO/100+ (`8086:1229`).
pub static I82559C_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(PCI_VENDOR_ID, I82559C_PCI_DEVICE_ID)];

/// Hardware controller for Secondary PCIe `Bus 5` (`05:00.0` behind `00:1e.4` `pcie-root-port` `rp5`)
/// Intel `82559C` PRO/100+ Fast Ethernet (`8086:1229`, `en5`) isolated in Intel VT-d Domain `38`
/// (`IOVA = 0x4F00_0000`) and published as Darwin `AppleIntel8255xEthernet`.
pub struct PciI82559cController {
    pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    bar_index: usize,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<I82559cTelemetry>,
    state: IrqSpinLock<I82559cHwState>,
}

pub type I82559cPciController = PciI82559cController;
pub type I82559cController = PciI82559cController;

impl PciI82559cController {
    #[inline]
    pub const fn default_vtd_bus_addrs() -> [u64; I82559C_DMA_PAGES] {
        [I82559C_SELFTEST_DMA_IOVA, I82559C_CBL_DMA_IOVA, I82559C_DUMP_DMA_IOVA, I82559C_RFA_TX_DMA_IOVA]
    }

    fn from_test_aperture(
        pci_bus: u8, bar0: I82559cAperture, bar0_len_bytes: u64, bar2_flash_len_bytes: u64,
        passive_ram: Option<PassiveRamI82559cState>,
    ) -> Result<Arc<Self>, KernReturn> {
        let effective_bus = if pci_bus == 0 { I82559C_SECONDARY_BUS_DEFAULT } else { pci_bus };
        let shadow = Box::new([[0u8; I82559C_DMA_PAGE_BYTES]; I82559C_DMA_PAGES]);
        let mut hw = I82559cHwState {
            bar0, _bar2_flash: None, bar0_len_bytes, bar2_flash_len_bytes,
            _dma_pages: Vec::new(), dma_ios: None, shadow_dma: Some(shadow), passive_ram,
            _vtd_domain: None, page_bus_addrs: Self::default_vtd_bus_addrs(),
            last_vtd_fsts: 0, snap: I82559cTelemetry::zeroed(),
        };
        hw.init_hardware(effective_bus)?;
        let snap = hw.snap;
        Ok(Arc::new(Self {
            pci_dev: None, vtd: None, bdf: PciBdf { bus: effective_bus, device: 0, function: 0 },
            bar_index: I82559C_BAR0_MMIO_INDEX, vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap), state: IrqSpinLock::new(hw),
        }))
    }

    pub fn probe_on_pci_bus(pci_mgr: &BusManager<PciBus>, vtd: Arc<IntelVtdEngine>) -> Option<Arc<Self>> {
        let drv = PciI82559cDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    pub fn probe_and_init_i82559c(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<Self>, KernReturn> {
        if dev.vendor_id != PCI_VENDOR_ID || dev.device_id != I82559C_PCI_DEVICE_ID {
            return Err(KernReturn::NotSupported);
        }
        kfail(dev.enable_bus_master_and_mem())?;
        let (bar_index, bar0_mmio, bar0_len_bytes, bar2_flash, bar2_flash_len_bytes) = map_i82559c_bars(dev)?;

        let mut dma_pages = Vec::with_capacity(I82559C_DMA_PAGES);
        for _ in 0..I82559C_DMA_PAGES {
            dma_pages.push(DmaCoherent::<[u8; I82559C_DMA_PAGE_BYTES]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?);
        }
        let dma_ios = [
            kfail(IoMem::from_phys_range(dma_pages[0].iova(), I82559C_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[1].iova(), I82559C_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[2].iova(), I82559C_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[3].iova(), I82559C_DMA_PAGE_BYTES))?,
        ];

        let domain = kfail(vtd.create_domain(VTD_I82559C_DOMAIN_ID))?;
        for (idx, page) in dma_pages.iter().enumerate() {
            let page_iova = I82559C_DMA_IOVA_BASE + (idx as u64) * (I82559C_DMA_PAGE_BYTES as u64);
            kfail(domain.map_iova_4k(page_iova, page.iova(), true, true))?;
        }
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 { return Err(KernReturn::Failure); }

        let vtd_iova_active = !vtd.is_passthrough() && (0..I82559C_DMA_PAGES).all(|idx| {
            domain.translate_iova(I82559C_DMA_IOVA_BASE + (idx as u64) * (I82559C_DMA_PAGE_BYTES as u64)) == Some(dma_pages[idx].iova())
        });
        let page_bus_addrs = if vtd.is_passthrough() {
            [dma_pages[0].iova(), dma_pages[1].iova(), dma_pages[2].iova(), dma_pages[3].iova()]
        } else {
            Self::default_vtd_bus_addrs()
        };

        let mut hw = I82559cHwState {
            bar0: I82559cAperture::Mmio(bar0_mmio), _bar2_flash: bar2_flash,
            bar0_len_bytes, bar2_flash_len_bytes, _dma_pages: dma_pages, dma_ios: Some(dma_ios),
            shadow_dma: None, passive_ram: None, _vtd_domain: Some(domain), page_bus_addrs,
            last_vtd_fsts: 0, snap: I82559cTelemetry::zeroed(),
        };
        hw.init_hardware(dev.bdf.bus)?;
        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 {
            let _ = hw.bar0.write_u32(SCB_PORT, PORT_SOFTWARE_RESET);
            return Err(KernReturn::Failure);
        }
        hw.last_vtd_fsts = post_fsts;
        let snap = hw.snap;
        Ok(Arc::new(Self {
            pci_dev: Some(Arc::clone(dev)), vtd: Some(Arc::clone(vtd)), bdf: dev.bdf, bar_index,
            vtd_iova_active, telemetry_seqlock: SeqLock::new(snap), state: IrqSpinLock::new(hw),
        }))
    }

    #[inline]
    pub fn probe_pci_device(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<Self>, KernReturn> {
        Self::probe_and_init_i82559c(dev, vtd)
    }

    pub fn from_mmio_for_test(bar0: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar0.len() < I82559C_BAR0_MMIO_BYTES { return Err(KernReturn::NotSupported); }
        let bar_len = bar0.len() as u64;
        if kfail(bar0.read_u32(SCB_MDI_CTRL))? == 0 { seed_ram_backed_bar0_window(&bar0)?; }
        Self::from_test_aperture(
            I82559C_SECONDARY_BUS_DEFAULT, I82559cAperture::Mmio(Revocable::new(bar0)),
            bar_len, I82559C_BAR2_FLASH_BYTES as u64, Some(PassiveRamI82559cState::new()),
        )
    }

    pub fn from_simulated_for_test(pci_bus: u8) -> Result<Arc<Self>, KernReturn> {
        Self::from_simulated_with_config_for_test(pci_bus, I82559C_DEFAULT_MAC, I82559C_SPEED_100M_MBPS)
    }

    pub fn from_simulated_with_config_for_test(pci_bus: u8, mac: [u8; 6], link_speed_mbps: u16) -> Result<Arc<Self>, KernReturn> {
        let sim = SimulatedI82559cBar0::new(mac, link_speed_mbps);
        Self::from_test_aperture(
            pci_bus, I82559cAperture::Simulated(sim),
            I82559C_BAR0_MMIO_BYTES as u64, I82559C_BAR2_FLASH_BYTES as u64, None,
        )
    }

    #[inline] pub fn pci_device(&self) -> Option<&Arc<PciDevice>> { self.pci_dev.as_ref() }
    #[inline] pub fn bdf(&self) -> PciBdf { self.bdf }
    #[inline] pub fn pci_bus(&self) -> u8 { self.telemetry_seqlock.read().pci_bus }
    #[inline] pub fn pci_bus_number(&self) -> u8 { self.pci_bus() }
    #[inline] pub fn mac_addr(&self) -> [u8; 6] { self.telemetry_seqlock.read().mac_addr }
    #[inline] pub fn mac_address(&self) -> [u8; 6] { self.mac_addr() }
    #[inline] pub fn link_speed_mbps(&self) -> u16 { self.telemetry_seqlock.read().link_speed_mbps }
    #[inline] pub fn bar0_len_bytes(&self) -> u64 { self.telemetry_seqlock.read().bar0_len_bytes }
    #[inline] pub fn bar2_flash_len_bytes(&self) -> u64 { self.telemetry_seqlock.read().bar2_flash_len_bytes }
    #[inline] pub fn dma_iova_base(&self) -> u64 { self.telemetry_seqlock.read().iova_base }
    #[inline] pub fn vtd_domain_id(&self) -> u16 { self.telemetry_seqlock.read().vtd_domain_id }
    #[inline] pub fn cu_cmds_completed(&self) -> u32 { self.telemetry_seqlock.read().cu_cmds_completed }
    #[inline] pub fn is_link_up(&self) -> bool { self.telemetry_seqlock.read().link_up }
    #[inline] pub fn selftest_signature(&self) -> u32 { self.telemetry_seqlock.read().selftest_signature }
    #[inline] pub fn selftest_status(&self) -> u32 { self.telemetry_seqlock.read().selftest_status }
    #[inline] pub fn scb_status(&self) -> u16 { self.telemetry_seqlock.read().scb_status }
    #[inline] pub fn mdi_bmsr(&self) -> u16 { self.telemetry_seqlock.read().mdi_bmsr }
    #[inline] pub fn tx_packets(&self) -> u64 { self.telemetry_seqlock.read().tx_packets }
    #[inline] pub fn tx_bytes(&self) -> u64 { self.telemetry_seqlock.read().tx_bytes }
    #[inline] pub fn mapped_bar_index(&self) -> usize { self.bar_index }
    #[inline] pub fn is_vtd_iova_active(&self) -> bool { self.vtd_iova_active }
    #[inline] pub fn last_vtd_fsts(&self) -> u32 { self.state.lock().last_vtd_fsts }
    #[inline] pub fn page_bus_addrs(&self) -> [u64; I82559C_DMA_PAGES] { self.state.lock().page_bus_addrs }
    #[inline] pub fn telemetry_snapshot(&self) -> I82559cTelemetry { self.telemetry_seqlock.read() }
    #[inline] pub fn telemetry_sequence(&self) -> u64 { self.telemetry_seqlock.sequence() }

    pub fn read_pci_cfg_u32(&self, offset: usize) -> Result<u32, KernReturn> {
        kfail(self.pci_dev.as_ref().ok_or(KernReturn::NotSupported)?.read_cfg_u32(offset))
    }

    /// Returns `(pci_bus, mac_addr, link_speed_mbps, bar0_len_bytes, dma_iova_base)`.
    #[inline]
    pub fn controller_info(&self) -> (u8, [u8; 6], u16, u64, u64) {
        let t = self.telemetry_seqlock.read();
        (t.pci_bus, t.mac_addr, t.link_speed_mbps, t.bar0_len_bytes, t.iova_base)
    }

    pub fn read_csr_u8(&self, off: usize) -> Result<u8, KernReturn> { self.state.lock().bar0.read_u8(off) }
    pub fn read_csr_u16(&self, off: usize) -> Result<u16, KernReturn> { self.state.lock().bar0.read_u16(off) }
    pub fn read_csr_u32(&self, off: usize) -> Result<u32, KernReturn> { self.state.lock().bar0.read_u32(off) }

    pub fn read_selftest_dma(&self) -> Result<SelfTestWire, KernReturn> {
        let mut raw = [0u8; SelfTestWire::SIZE];
        self.state.lock().read_dma_page(I82559C_DMA_SELFTEST_PAGE_IDX, SELFTEST_BLOCK_OFFSET, &mut raw)?;
        SelfTestWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_ia_setup_cb_dma(&self) -> Result<CmdIASetupWire, KernReturn> {
        let mut raw = [0u8; CmdIASetupWire::SIZE];
        self.state.lock().read_dma_page(I82559C_DMA_CBL_PAGE_IDX, CBL_IA_SETUP_OFFSET, &mut raw)?;
        CmdIASetupWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_configure_cb_dma(&self) -> Result<CmdConfigureWire, KernReturn> {
        let mut raw = [0u8; CmdConfigureWire::SIZE];
        self.state.lock().read_dma_page(I82559C_DMA_CBL_PAGE_IDX, CBL_CONFIGURE_OFFSET, &mut raw)?;
        CmdConfigureWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_dump_cb_dma(&self) -> Result<CmdDumpWire, KernReturn> {
        let mut raw = [0u8; CmdDumpWire::SIZE];
        self.state.lock().read_dma_page(I82559C_DMA_CBL_PAGE_IDX, CBL_DUMP_OFFSET, &mut raw)?;
        CmdDumpWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_tx_cb_dma(&self) -> Result<TxCbWire, KernReturn> {
        let mut raw = [0u8; TxCbWire::SIZE];
        self.state.lock().read_dma_page(I82559C_DMA_CBL_PAGE_IDX, CBL_TXCB_OFFSET, &mut raw)?;
        TxCbWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_rxfd_dma(&self) -> Result<RxFdWire, KernReturn> {
        let mut raw = [0u8; RxFdWire::SIZE];
        self.state.lock().read_dma_page(I82559C_DMA_RFA_TX_PAGE_IDX, RFA_RXFD_OFFSET, &mut raw)?;
        RxFdWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_dump_stats_u32(&self, byte_offset: usize) -> Result<u32, KernReturn> {
        if (byte_offset & 3) != 0 || byte_offset + 4 > I82559C_DUMP_BUFFER_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        self.state.lock().read_dma_u32(I82559C_DMA_DUMP_PAGE_IDX, byte_offset)
    }

    pub fn read_tx_payload_dma(&self, dst: &mut [u8]) -> Result<usize, KernReturn> {
        if dst.is_empty() { return Ok(0); }
        let take = dst.len().min(TX_PAYLOAD_BUF_MAX_BYTES);
        self.state.lock().read_dma_page(I82559C_DMA_RFA_TX_PAGE_IDX, TX_PAYLOAD_BUF_OFFSET, &mut dst[..take])?;
        Ok(take)
    }

    fn audit_vtd_clean(&self, st: &mut I82559cHwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 { return Err(KernReturn::Failure); }
        }
        Ok(())
    }

    /// Transmits a raw IEEE 802.3 Ethernet II frame (`14..=1518` bytes, padded to `60B` wire min).
    pub fn transmit_ethernet_frame(&self, frame_bytes: &[u8]) -> Result<usize, KernReturn> {
        let mut st = self.state.lock();
        let _wire_len = st.execute_tx_simplified(frame_bytes)?;
        self.audit_vtd_clean(&mut st)?;
        st.snap.cu_cmds_completed = st.snap.cu_cmds_completed.saturating_add(1);
        st.snap.tx_packets = st.snap.tx_packets.saturating_add(1);
        st.snap.tx_bytes = st.snap.tx_bytes.saturating_add(frame_bytes.len() as u64);
        self.telemetry_seqlock.write(st.snap);
        Ok(frame_bytes.len())
    }

    /// Runs live Intel `82559C` DMA verification under VT-d Domain `38` (`0x4F00_0000..0x4F00_4000`).
    pub fn submit_dma_probe(&self, op: u32, payload_len: u32, probe_cookie: u64) -> Result<(u32, u32, u64), KernReturn> {
        match op {
            I82559C_PROBE_OP_SELFTEST_CU => {
                if (payload_len as usize) > I82559C_DMA_PAGE_BYTES { return Err(KernReturn::InvalidArgument); }
                let mut st = self.state.lock();
                st.write_dma_page(I82559C_DMA_SELFTEST_PAGE_IDX, SELFTEST_COOKIE_SCRATCH_OFFSET, &probe_cookie.to_le_bytes())?;
                let mac = st.snap.mac_addr;
                let (selftest, cu_added) = st.execute_selftest_and_cu_setup(mac)?;
                self.audit_vtd_clean(&mut st)?;
                if selftest.results != SELFTEST_PASS_RESULTS { return Err(KernReturn::Failure); }
                let mut echo_raw = [0u8; 8];
                st.read_dma_page(I82559C_DMA_SELFTEST_PAGE_IDX, SELFTEST_COOKIE_SCRATCH_OFFSET, &mut echo_raw)?;
                let echo_cookie = u64::from_le_bytes(echo_raw);
                st.snap.selftest_signature = selftest.signature;
                st.snap.selftest_status = selftest.results;
                st.snap.scb_status = st.bar0.read_u16(SCB_STATUS)?;
                st.snap.cu_cmds_completed = st.snap.cu_cmds_completed.saturating_add(cu_added);
                st.snap.last_probe_op = op;
                st.snap.last_echo_cookie = echo_cookie;
                self.telemetry_seqlock.write(st.snap);
                Ok((selftest.results, st.snap.cu_cmds_completed, echo_cookie))
            }
            I82559C_PROBE_OP_TX_FRAME => {
                let mut frame_buf = [0u8; I82559C_ETH_MAX_FRAME_BYTES];
                let frame_len = build_i82559c_probe_frame(self.mac_addr(), payload_len as usize, probe_cookie, &mut frame_buf)
                    .ok_or(KernReturn::InvalidArgument)?;
                let mut st = self.state.lock();
                let wire_len = st.execute_tx_simplified(&frame_buf[..frame_len])?;
                self.audit_vtd_clean(&mut st)?;
                let mut readback = [0u8; I82559C_PROBE_COOKIE_OFFSET + 8];
                st.read_dma_page(I82559C_DMA_RFA_TX_PAGE_IDX, TX_PAYLOAD_BUF_OFFSET, &mut readback)?;
                let echo_cookie = extract_i82559c_probe_cookie(&readback).ok_or(KernReturn::Failure)?;
                st.snap.cu_cmds_completed = st.snap.cu_cmds_completed.saturating_add(1);
                st.snap.tx_packets = st.snap.tx_packets.saturating_add(1);
                st.snap.tx_bytes = st.snap.tx_bytes.saturating_add(wire_len as u64);
                st.snap.last_probe_op = op;
                st.snap.last_echo_cookie = echo_cookie;
                self.telemetry_seqlock.write(st.snap);
                Ok((st.snap.selftest_status, st.snap.cu_cmds_completed, echo_cookie))
            }
            _ => Err(KernReturn::InvalidArgument),
        }
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        let m = t.mac_addr;
        format!(
            "online={} ifname={} vtd_domain={} iova_active={} pci_bus={} iova_base=0x{:x} bar0_bytes={} bar2_bytes={} link_up={} speed_mbps={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} selftest=0x{:x} cu_cmds={} tx_packets={} tx_bytes={} seqlock_seq={}",
            u8::from(t.online), I82559C_IFNAME, t.vtd_domain_id, u8::from(self.vtd_iova_active),
            t.pci_bus, t.iova_base, t.bar0_len_bytes, t.bar2_flash_len_bytes, u8::from(t.link_up),
            t.link_speed_mbps, m[0], m[1], m[2], m[3], m[4], m[5], t.selftest_status,
            t.cu_cmds_completed, t.tx_packets, t.tx_bytes, self.telemetry_sequence(),
        )
    }
}

#[inline]
pub fn probe_and_init_i82559c(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<PciI82559cController>, KernReturn> {
    PciI82559cController::probe_and_init_i82559c(dev, vtd)
}

impl ServiceInstance for PciI82559cController {
    fn class_name(&self) -> &'static str { IOREG_I82559C_CLASS }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_I82559C_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_I82559C_CLASS));
        out.insert("BSD Name", OsValue::string(I82559C_IFNAME));
        out.insert("Transport", OsValue::string(IOREG_I82559C_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("PciSecondaryBus", OsValue::u64(t.pci_bus as u64));
        out.insert("Bar0LenBytes", OsValue::u64(t.bar0_len_bytes));
        out.insert("Bar2FlashLenBytes", OsValue::u64(t.bar2_flash_len_bytes));
        out.insert("LinkUp", OsValue::Bool(t.link_up));
        out.insert("LinkSpeedMbps", OsValue::u64(t.link_speed_mbps as u64));
        out.insert("IOMACAddress", OsValue::Data(t.mac_addr.to_vec()));
        out.insert("SelfTestSignature", OsValue::u64(t.selftest_signature as u64));
        out.insert("SelfTestStatus", OsValue::u64(t.selftest_status as u64));
        out.insert("ScbStatus", OsValue::u64(t.scb_status as u64));
        out.insert("MdiBmsr", OsValue::u64(t.mdi_bmsr as u64));
        out.insert("CuCmdsCompleted", OsValue::u64(t.cu_cmds_completed as u64));
        out.insert("TxPackets", OsValue::u64(t.tx_packets));
        out.insert("TxBytes", OsValue::u64(t.tx_bytes));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding Intel `82559C` PRO/100+ (`8086:1229`).
pub struct PciI82559cDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<PciI82559cController>>>,
}

pub type I82559cPciDriver = PciI82559cDriver;

impl PciI82559cDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self { vtd, bound_ctrl: IrqSpinLock::new(None) })
    }

    pub fn controller(&self) -> Option<Arc<PciI82559cController>> { self.bound_ctrl.lock().clone() }
}

impl Driver<PciBus> for PciI82559cDriver {
    fn driver_name(&self) -> &'static str { IOREG_I82559C_DRIVER_NAME }
    fn bundle_id(&self) -> &'static str { IOREG_I82559C_BUNDLE_ID }
    fn match_rules(&self) -> &[PciMatchRule] { &I82559C_PCI_MATCH_RULES }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciI82559cController::probe_and_init_i82559c(dev, &self.vtd)?;
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
