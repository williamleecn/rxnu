#![no_std]
#![forbid(unsafe_code)]

//! `drv-sdhci-pci` — 100% `#![forbid(unsafe_code)]` QEMU PCIe SD Host Controller (`sdhci-pci`,
//! PCI `1b36:0007`, Class `0x0805`, BAR0 `256B` SDHCI v2.00 MMIO + PIO/ADMA2 512B Sector Engine),
//! Intel VT-d IOMMU Domain `23` (`IOVA = 0x4000_0000`), Lock-Free `SeqLock<SdhciTelemetry>`, and
//! `AppleQemuSdhci` `IORegistry` Service (Stage M114 — `v21.4.0`).

extern crate alloc;

pub mod consts;
mod hw;
pub use consts::*;

use crate::hw::{
    init_controller_and_card, kfail, make_init_snap, pio_read_sector512, pio_write_sector512,
    stage_dma_adma2_and_bounce, BarAperture, SdhciHwState, SimulatedSdhciBar,
};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::IntelVtdEngine;
use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// PCI match rule table binding `SDHCI_PCI_VENDOR_ID (0x1B36)` : `SDHCI_PCI_DEVICE_ID (0x0007)`.
pub static SDHCI_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(SDHCI_PCI_VENDOR_ID, SDHCI_PCI_DEVICE_ID)];

/// Hardware controller for QEMU PCIe `sdhci-pci` (`1b36:0007`, Class `0x0805`) isolated in
/// Intel VT-d IOMMU Domain `23` (`IOVA = 0x4000_0000`).
pub struct SdhciPciController {
    _pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<SdhciTelemetry>,
    state: IrqSpinLock<SdhciHwState>,
}

impl SdhciPciController {
    fn from_test_aperture(mut bar0: BarAperture, adma_iova_lo: Option<u32>) -> Result<Arc<Self>, KernReturn> {
        let (spec_version, capabilities, card_ready, high_capacity, rca) =
            init_controller_and_card(&mut bar0, adma_iova_lo)?;
        let snap = make_init_snap(card_ready, spec_version, capabilities, rca);
        Ok(Arc::new(Self {
            _pci_dev: None, vtd: None, bdf: PciBdf { bus: 0, device: 0, function: 0 },
            vtd_iova_active: false, telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(SdhciHwState {
                bar0, _dma_page: None, dma_io: None, _vtd_domain: None,
                high_capacity, last_vtd_fsts: 0, snap,
            }),
        }))
    }

    pub fn probe_on_pci_bus(pci_mgr: &BusManager<PciBus>, vtd: Arc<IntelVtdEngine>) -> Option<Arc<Self>> {
        let drv = SdhciPciDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    pub fn probe_pci_device(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<Self>, KernReturn> {
        kfail(dev.enable_bus_master_and_mem())?;
        let bar0_mmio = kfail(dev.map_bar_mmio(SDHCI_BAR0_INDEX))?;
        if bar0_mmio.try_access().ok_or(KernReturn::Failure)?.len() < SDHCI_BAR0_MIN_BYTES {
            return Err(KernReturn::NotSupported);
        }

        let dma_page = DmaCoherent::<[u8; SDHCI_DMA_PAGE_BYTES]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let dma_io = kfail(IoMem::from_phys_range(dma_page.iova(), SDHCI_DMA_PAGE_BYTES))?;
        let domain = kfail(vtd.create_domain(VTD_SDHCI_DOMAIN_ID))?;
        kfail(domain.map_iova_4k(SDHCI_DMA_IOVA_BASE, dma_page.iova(), true, true))?;
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 { return Err(KernReturn::Failure); }
        let vtd_iova_active = !vtd.is_passthrough()
            && domain.translate_iova(SDHCI_DMA_IOVA_BASE) == Some(dma_page.iova());
        stage_dma_adma2_and_bounce(&dma_io, None)?;

        let mut bar0 = BarAperture::Mmio(bar0_mmio);
        let (spec_version, capabilities, card_ready, high_capacity, rca) =
            init_controller_and_card(&mut bar0, Some(SDHCI_DMA_IOVA_BASE as u32))?;
        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 { return Err(KernReturn::Failure); }

        let snap = make_init_snap(card_ready, spec_version, capabilities, rca);
        Ok(Arc::new(Self {
            _pci_dev: Some(Arc::clone(dev)), vtd: Some(Arc::clone(vtd)), bdf: dev.bdf,
            vtd_iova_active, telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(SdhciHwState {
                bar0, _dma_page: Some(dma_page), dma_io: Some(dma_io),
                _vtd_domain: Some(domain), high_capacity, last_vtd_fsts: post_fsts, snap,
            }),
        }))
    }

    pub fn from_mmio_for_test(bar0: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar0.len() < SDHCI_BAR0_MIN_BYTES { return Err(KernReturn::NotSupported); }
        Self::from_test_aperture(BarAperture::Mmio(Revocable::new(bar0)), None)
    }

    pub fn from_simulated_for_test(
        host_version_reg: u16,
        capabilities: u64,
        card_present: bool,
        high_capacity: bool,
    ) -> Result<Arc<Self>, KernReturn> {
        let sim = SimulatedSdhciBar::new(host_version_reg, capabilities, card_present, high_capacity);
        Self::from_test_aperture(BarAperture::Simulated(sim), Some(SDHCI_DMA_IOVA_BASE as u32))
    }

    #[inline]
    pub fn bdf(&self) -> PciBdf { self.bdf }
    #[inline]
    pub fn is_vtd_iova_active(&self) -> bool { self.vtd_iova_active }
    #[inline]
    pub fn last_vtd_fsts(&self) -> u32 { self.state.lock().last_vtd_fsts }
    #[inline]
    pub fn spec_version(&self) -> u16 { self.telemetry_seqlock.read().spec_version }
    #[inline]
    pub fn capabilities(&self) -> u64 { self.telemetry_seqlock.read().capabilities }
    #[inline]
    pub fn is_card_ready(&self) -> bool { self.telemetry_seqlock.read().card_ready }
    #[inline]
    pub fn is_high_capacity(&self) -> bool { self.state.lock().high_capacity }
    #[inline]
    pub fn rca(&self) -> u16 { self.telemetry_seqlock.read().rca }

    pub fn compute_card_arg(&self, lba: u32) -> Result<u32, KernReturn> {
        if self.state.lock().high_capacity {
            Ok(lba)
        } else {
            lba.checked_mul(SDHCI_SECTOR_SIZE as u32).ok_or(KernReturn::InvalidArgument)
        }
    }

    fn audit_vtd_clean(&self, st: &mut SdhciHwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 { return Err(KernReturn::Failure); }
        }
        Ok(())
    }

    pub fn read_sector_512(&self, lba: u32, dst: &mut [u8; 512]) -> Result<(), KernReturn> {
        let mut st = self.state.lock();
        let card_arg = st.resolve_ready_arg(lba)?;
        pio_read_sector512(&mut st.bar0, card_arg, dst)?;
        if let Some(ref dma_io) = st.dma_io { stage_dma_adma2_and_bounce(dma_io, Some(dst))?; }
        self.audit_vtd_clean(&mut st)?;
        st.snap.read_blocks = st.snap.read_blocks.saturating_add(1);
        st.snap.bytes_transferred = st.snap.bytes_transferred.saturating_add(SDHCI_SECTOR_SIZE as u64);
        self.telemetry_seqlock.write(st.snap);
        Ok(())
    }

    pub fn write_sector_512(&self, lba: u32, src: &[u8; 512]) -> Result<(), KernReturn> {
        let mut st = self.state.lock();
        let card_arg = st.resolve_ready_arg(lba)?;
        if let Some(ref dma_io) = st.dma_io { stage_dma_adma2_and_bounce(dma_io, Some(src))?; }
        pio_write_sector512(&mut st.bar0, card_arg, src)?;
        self.audit_vtd_clean(&mut st)?;
        st.snap.write_blocks = st.snap.write_blocks.saturating_add(1);
        st.snap.bytes_transferred = st.snap.bytes_transferred.saturating_add(SDHCI_SECTOR_SIZE as u64);
        self.telemetry_seqlock.write(st.snap);
        Ok(())
    }

    #[inline]
    pub fn telemetry_snapshot(&self) -> SdhciTelemetry { self.telemetry_seqlock.read() }
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 { self.telemetry_seqlock.sequence() }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online={} card_ready={} vtd_domain={} iova_active={} iova_base=0x{:x} spec=v{}.00 caps=0x{:016x} rca=0x{:04x} read_blocks={} write_blocks={} bytes={} seqlock_seq={}",
            u8::from(t.online), u8::from(t.card_ready), t.vtd_domain_id,
            u8::from(self.vtd_iova_active), t.iova_base, t.spec_version, t.capabilities,
            t.rca, t.read_blocks, t.write_blocks, t.bytes_transferred, self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for SdhciPciController {
    fn class_name(&self) -> &'static str { IOREG_SDHCI_CLASS }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_SDHCI_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_SDHCI_CLASS));
        out.insert("Transport", OsValue::string(IOREG_SDHCI_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("CardReady", OsValue::Bool(t.card_ready));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("SpecVersion", OsValue::u64(t.spec_version as u64));
        out.insert("Capabilities", OsValue::u64(t.capabilities));
        out.insert("RCA", OsValue::u64(t.rca as u64));
        out.insert("ReadBlocks", OsValue::u64(t.read_blocks));
        out.insert("WriteBlocks", OsValue::u64(t.write_blocks));
        out.insert("BytesTransferred", OsValue::u64(t.bytes_transferred));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding QEMU `sdhci-pci` (`1b36:0007`).
pub struct SdhciPciDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<SdhciPciController>>>,
}

impl SdhciPciDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_count: AtomicUsize::new(0),
            bound_ctrl: IrqRwLock::new(None),
        })
    }

    pub fn bound_count(&self) -> usize {
        self.bound_count.load(Ordering::Acquire)
    }

    pub fn controller(&self) -> Option<Arc<SdhciPciController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
    }
}

impl Driver<PciBus> for SdhciPciDriver {
    fn driver_name(&self) -> &'static str { IOREG_SDHCI_DRIVER_NAME }
    fn bundle_id(&self) -> &'static str { IOREG_SDHCI_BUNDLE_ID }
    fn match_rules(&self) -> &[PciMatchRule] { &SDHCI_PCI_MATCH_RULES }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = SdhciPciController::probe_pci_device(dev, &self.vtd)?;
        *self.bound_ctrl.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
