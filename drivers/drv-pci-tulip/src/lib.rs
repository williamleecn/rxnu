#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-tulip` — DECchip `21143` (`tulip`) PCIe Fast Ethernet Controller
//! (`1011:0019`, Class `0x0200`, BAR1 `128B` `CSR0..CSR15` 32-bit MMIO + `192B` Setup Filter
//! Frame & 16-Byte Dual-Ring Bus-Master DMA, Intel VT-d Domain `29` `IOVA = 0x4600_0000`,
//! Stage M144 `v27.4.0`).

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

use crate::hw_p63::{kfail, SimulatedTulipBar1, TulipAperture, TulipHwState};

/// PCI match rule table binding DECchip `21143` `1011:0019` (`100Mbps` Fast Ethernet).
pub static TULIP_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(TULIP_PCI_VENDOR_ID, TULIP_PCI_DEVICE_ID)];

/// Hardware controller for DECchip `21143` (`tulip`) Fast Ethernet (`1011:0019`) isolated in Intel
/// VT-d Domain `29` (`IOVA = 0x4600_0000`) and published as `AppleTulipEthernet`.
pub struct PciTulipController {
    _pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<TulipTelemetry>,
    state: IrqSpinLock<TulipHwState>,
}

impl PciTulipController {
    fn default_test_bus_addrs() -> [u64; TULIP_DMA_NUM_PAGES] {
        [
            TULIP_DMA_IOVA_BASE,
            TULIP_DMA_IOVA_BASE + 0x1000,
            TULIP_DMA_IOVA_BASE + 0x2000,
            TULIP_DMA_IOVA_BASE + 0x3000,
        ]
    }

    fn from_test_aperture(bar1: TulipAperture) -> Result<Arc<Self>, KernReturn> {
        let page_bus_addrs = Self::default_test_bus_addrs();
        let mut hw = TulipHwState {
            bar1,
            _dma_pages: Vec::new(),
            dma_ios: None,
            _vtd_domain: None,
            page_bus_addrs,
            tx_ring: [TulipTxDescWire::default(); TULIP_TX_SLOT_COUNT],
            rx_ring: [TulipRxDescWire::default(); TULIP_RX_SLOT_COUNT],
            tx_slot: 0,
            tx_doorbells: 0,
            last_vtd_fsts: 0,
            snap: TulipTelemetry::zeroed(),
        };
        hw.init_hardware()?;
        let snap = hw.snap;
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
            state: IrqSpinLock::new(hw),
        }))
    }

    pub fn probe_on_pci_bus(
        pci_mgr: &BusManager<PciBus>,
        vtd: Arc<IntelVtdEngine>,
    ) -> Option<Arc<Self>> {
        let drv = PciTulipDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    /// Enables PCI Memory + Bus Master on DEC `1011:0019`, maps `BAR1` (`128B` `CSR0..CSR15`
    /// 32-bit MMIO, checking `BAR0` as fallback for unit tests), allocates a 16 KiB (`4`-page)
    /// `DmaCoherent` region in Intel VT-d Domain `29` (`IOVA = 0x4600_0000`), stages the `192B`
    /// Perfect-Filter Setup Frame + RX/TX rings, enables `CSR6_ST | CSR6_SR`, and samples `CSR5`.
    pub fn probe_pci_device(
        dev: &Arc<PciDevice>,
        vtd: &Arc<IntelVtdEngine>,
    ) -> Result<Arc<Self>, KernReturn> {
        kfail(dev.enable_bus_master_and_mem())?;
        let bar1_mmio = match dev.map_bar_mmio(TULIP_BAR1_MMIO_INDEX) {
            Ok(mmio) => mmio,
            Err(_) => kfail(dev.map_bar_mmio(TULIP_BAR0_FALLBACK_INDEX))?,
        };
        if bar1_mmio.try_access().ok_or(KernReturn::Failure)?.len() < TULIP_BAR1_MMIO_BYTES {
            return Err(KernReturn::NotSupported);
        }

        let mut dma_pages = Vec::with_capacity(TULIP_DMA_NUM_PAGES);
        for _ in 0..TULIP_DMA_NUM_PAGES {
            dma_pages.push(
                DmaCoherent::<[u8; TULIP_DMA_PAGE_BYTES]>::alloc_zeroed()
                    .map_err(|_| KernReturn::NoSpace)?,
            );
        }
        let dma_ios = [
            kfail(IoMem::from_phys_range(
                dma_pages[0].iova(),
                TULIP_DMA_PAGE_BYTES,
            ))?,
            kfail(IoMem::from_phys_range(
                dma_pages[1].iova(),
                TULIP_DMA_PAGE_BYTES,
            ))?,
            kfail(IoMem::from_phys_range(
                dma_pages[2].iova(),
                TULIP_DMA_PAGE_BYTES,
            ))?,
            kfail(IoMem::from_phys_range(
                dma_pages[3].iova(),
                TULIP_DMA_PAGE_BYTES,
            ))?,
        ];

        let domain = kfail(vtd.create_domain(VTD_TULIP_DOMAIN_ID))?;
        for (idx, page) in dma_pages.iter().enumerate() {
            let page_iova = TULIP_DMA_IOVA_BASE + (idx as u64) * (TULIP_DMA_PAGE_BYTES as u64);
            kfail(domain.map_iova_4k(page_iova, page.iova(), true, true))?;
        }
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 {
            return Err(KernReturn::Failure);
        }

        let vtd_iova_active = !vtd.is_passthrough()
            && (0..TULIP_DMA_NUM_PAGES).all(|idx| {
                let iova = TULIP_DMA_IOVA_BASE + (idx as u64) * (TULIP_DMA_PAGE_BYTES as u64);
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

        let mut hw = TulipHwState {
            bar1: TulipAperture::Mmio(bar1_mmio),
            _dma_pages: dma_pages,
            dma_ios: Some(dma_ios),
            _vtd_domain: Some(domain),
            page_bus_addrs,
            tx_ring: [TulipTxDescWire::default(); TULIP_TX_SLOT_COUNT],
            rx_ring: [TulipRxDescWire::default(); TULIP_RX_SLOT_COUNT],
            tx_slot: 0,
            tx_doorbells: 0,
            last_vtd_fsts: 0,
            snap: TulipTelemetry::zeroed(),
        };
        hw.init_hardware()?;
        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 {
            let _ = hw.bar1.write_u32(TULIP_CSR6_OP_MODE, 0x0000_0000);
            return Err(KernReturn::Failure);
        }
        hw.last_vtd_fsts = post_fsts;
        let snap = hw.snap;

        Ok(Arc::new(Self {
            _pci_dev: Some(Arc::clone(dev)),
            vtd: Some(Arc::clone(vtd)),
            bdf: dev.bdf,
            vtd_iova_active,
            telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(hw),
        }))
    }

    pub fn from_mmio_for_test(bar1: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar1.len() < TULIP_BAR1_MMIO_BYTES {
            return Err(KernReturn::NotSupported);
        }
        Self::from_test_aperture(TulipAperture::Mmio(Revocable::new(bar1)))
    }

    pub fn from_simulated_for_test(
        mac: [u8; 6],
        speed_mbps: u32,
    ) -> Result<Arc<Self>, KernReturn> {
        Self::from_test_aperture(TulipAperture::Simulated(Box::new(SimulatedTulipBar1::new(
            mac, speed_mbps,
        ))))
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
    pub fn active_tx_slot(&self) -> usize {
        self.state.lock().tx_slot
    }
    #[inline]
    pub fn tx_poll_doorbells(&self) -> u64 {
        self.state.lock().tx_doorbells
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
    pub fn csr5_status(&self) -> u32 {
        self.telemetry_seqlock.read().csr5_status
    }

    /// Reads back a 32-bit BAR1 `CSR0..CSR15` MMIO register (`0x00..0x78`).
    pub fn read_csr_u32(&self, csr_offset: usize) -> Result<u32, KernReturn> {
        self.state.lock().bar1.read_u32(csr_offset)
    }

    /// Reads back the staged `16B` `TulipTxDescWire` descriptor for TX `slot` (`0..4`).
    pub fn read_tx_desc(&self, slot: usize) -> Result<TulipTxDescWire, KernReturn> {
        if slot >= TULIP_TX_SLOT_COUNT {
            return Err(KernReturn::InvalidArgument);
        }
        Ok(self.state.lock().tx_ring[slot])
    }

    /// Reads back the staged `16B` `TulipRxDescWire` descriptor for RX `slot` (`0..4`).
    pub fn read_rx_desc(&self, slot: usize) -> Result<TulipRxDescWire, KernReturn> {
        if slot >= TULIP_RX_SLOT_COUNT {
            return Err(KernReturn::InvalidArgument);
        }
        Ok(self.state.lock().rx_ring[slot])
    }

    /// Reads back the `192B` Perfect-Filter Setup Frame staged in DMA Page `0` (`+0x200`).
    pub fn read_setup_frame_bytes(&self) -> Result<[u8; TULIP_SETUP_FRAME_BYTES], KernReturn> {
        let mut out = [0u8; TULIP_SETUP_FRAME_BYTES];
        self.state.lock().read_dma_page(
            TULIP_DMA_RING_PAGE_IDX,
            TULIP_SETUP_FRAME_OFFSET,
            &mut out,
        )?;
        Ok(out)
    }

    /// Copies bytes out of TX DMA buffer slot `slot` (`0..4`, `<= 2048` bytes) for verification.
    pub fn read_tx_slot_bytes(&self, slot: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
        if slot >= TULIP_TX_SLOT_COUNT || dst.len() > TULIP_TX_SLOT_STRIDE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let page_idx = TULIP_DMA_TX_BUF_PAGE0_IDX + (slot / 2);
        let page_off = (slot % 2) * TULIP_TX_SLOT_STRIDE_BYTES;
        self.state.lock().read_dma_page(page_idx, page_off, dst)
    }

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

        let mut st = self.state.lock();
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
    bound_ctrl: IrqSpinLock<Option<Arc<PciTulipController>>>,
}

impl PciTulipDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_ctrl: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<PciTulipController>> {
        self.bound_ctrl.lock().clone()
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
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
