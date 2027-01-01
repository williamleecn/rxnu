#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-edu` — 100% `#![forbid(unsafe_code)]` QEMU PCIe `edu` Bus-Master DMA & Hardware
//! Factorial Accelerator (`-device edu,id=edu0,dma_mask=0xffffffffffffffff`, PCI `1234:11e8`,
//! BAR0 `1 MiB` MMIO, 4 KiB Internal SRAM `0x40000..0x40FFF`), Intel VT-d IOMMU Domain `24`
//! (`IOVA = 0x4100_0000`), Lock-Free `SeqLock<EduTelemetry>`, and `AppleQemuEduAccelerator`
//! `IORegistry` Service (Stage M119 — `v22.4.0`).

extern crate alloc;

pub mod consts;
mod hw;
pub use consts::*;

use crate::hw::{
    kfail, make_init_snap, pause_for_hw_poll, probe_ident_and_liveness, program_and_poll_dma,
    read_iomem_bytes, write_iomem_bytes, BarAperture, EduHwState, SimulatedEduBar,
};
use alloc::boxed::Box;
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

/// PCI match rule table binding `EDU_PCI_VENDOR_ID (0x1234)` : `EDU_PCI_DEVICE_ID (0x11E8)`.
pub static EDU_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(EDU_PCI_VENDOR_ID, EDU_PCI_DEVICE_ID)];

/// Hardware controller for QEMU PCIe `edu` (`1234:11e8`) isolated in Intel VT-d Domain `24`
/// (`IOVA = 0x4100_0000`) and published as `AppleQemuEduAccelerator`.
pub struct PciEduController {
    _pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<EduTelemetry>,
    state: IrqSpinLock<EduHwState>,
}

impl PciEduController {
    fn from_test_aperture(mut bar0: BarAperture) -> Result<Arc<Self>, KernReturn> {
        let (hw_ident, liveness_ok) = probe_ident_and_liveness(&mut bar0)?;
        let snap = make_init_snap(hw_ident, liveness_ok);
        Ok(Arc::new(Self {
            _pci_dev: None,
            vtd: None,
            bdf: PciBdf { bus: 0, device: 0, function: 0 },
            vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(EduHwState {
                bar0,
                _dma_page: None,
                dma_io: None,
                _vtd_domain: None,
                dma_bus_addr: EDU_DMA_IOVA_BASE,
                last_vtd_fsts: 0,
                snap,
            }),
        }))
    }

    pub fn probe_on_pci_bus(
        pci_mgr: &BusManager<PciBus>,
        vtd: Arc<IntelVtdEngine>,
    ) -> Option<Arc<Self>> {
        let drv = PciEduDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    /// Enables PCI Memory + Bus Master on `1234:11e8`, maps BAR0 (`1 MiB`), allocates a 4 KiB
    /// `DmaCoherent` bounce page, binds `dev.bdf` into Intel VT-d Domain `24` (`IOVA = 0x4100_0000`),
    /// verifies `vtd.fault_status() == 0`, reads `EDU_REG_IDENT`, runs the `0xA55A_0FF0` bitwise-NOT
    /// liveness probe, and initializes `SeqLock<EduTelemetry>`.
    pub fn probe_pci_device(
        dev: &Arc<PciDevice>,
        vtd: &Arc<IntelVtdEngine>,
    ) -> Result<Arc<Self>, KernReturn> {
        kfail(dev.enable_bus_master_and_mem())?;
        let bar0_mmio = kfail(dev.map_bar_mmio(EDU_BAR0_INDEX))?;
        if bar0_mmio.try_access().ok_or(KernReturn::Failure)?.len() < EDU_BAR0_MIN_BYTES {
            return Err(KernReturn::NotSupported);
        }

        let dma_page = DmaCoherent::<[u8; EDU_DMA_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let dma_phys = dma_page.iova();
        let dma_io = kfail(IoMem::from_phys_range(dma_phys, EDU_DMA_PAGE_BYTES))?;
        let domain = kfail(vtd.create_domain(VTD_EDU_DOMAIN_ID))?;
        kfail(domain.map_iova_4k(EDU_DMA_IOVA_BASE, dma_phys, true, true))?;
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 {
            return Err(KernReturn::Failure);
        }
        let vtd_iova_active =
            !vtd.is_passthrough() && domain.translate_iova(EDU_DMA_IOVA_BASE) == Some(dma_phys);
        let dma_bus_addr = if vtd.is_passthrough() { dma_phys } else { EDU_DMA_IOVA_BASE };

        let mut bar0 = BarAperture::Mmio(bar0_mmio);
        let (hw_ident, liveness_ok) = probe_ident_and_liveness(&mut bar0)?;
        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 {
            return Err(KernReturn::Failure);
        }

        let snap = make_init_snap(hw_ident, liveness_ok);
        Ok(Arc::new(Self {
            _pci_dev: Some(Arc::clone(dev)),
            vtd: Some(Arc::clone(vtd)),
            bdf: dev.bdf,
            vtd_iova_active,
            telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(EduHwState {
                bar0,
                _dma_page: Some(dma_page),
                dma_io: Some(dma_io),
                _vtd_domain: Some(domain),
                dma_bus_addr,
                last_vtd_fsts: post_fsts,
                snap,
            }),
        }))
    }

    pub fn from_mmio_for_test(bar0: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar0.len() < EDU_MMIO_REG_MIN_BYTES {
            return Err(KernReturn::NotSupported);
        }
        Self::from_test_aperture(BarAperture::Mmio(Revocable::new(bar0)))
    }

    pub fn from_simulated_for_test(
        hw_ident: u32,
        responsive: bool,
    ) -> Result<Arc<Self>, KernReturn> {
        let sim = Box::new(SimulatedEduBar::new(hw_ident, responsive));
        Self::from_test_aperture(BarAperture::Simulated(sim))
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
    pub fn hw_ident(&self) -> u32 {
        self.telemetry_seqlock.read().hw_ident
    }
    #[inline]
    pub fn is_liveness_ok(&self) -> bool {
        self.telemetry_seqlock.read().liveness_ok
    }

    fn audit_vtd_clean(&self, st: &mut EduHwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 {
                return Err(KernReturn::Failure);
            }
        }
        Ok(())
    }

    /// Writes `probe` to BAR0 `EDU_REG_LIVENESS (0x04)` and returns the inverted `u32` readback.
    pub fn check_liveness(&self, probe: u32) -> Result<u32, KernReturn> {
        let mut st = self.state.lock();
        st.bar0.write_u32(EDU_REG_LIVENESS, probe)?;
        st.bar0.read_u32(EDU_REG_LIVENESS)
    }

    /// Computes `n!` (`n <= 12`) via BAR0 `EDU_REG_FACTORIAL (0x08)`, polling `EDU_REG_STATUS (0x20)`
    /// bit `0` (`EDU_STATUS_COMPUTING`) for up to `4096` bounded iterations and updating `SeqLock`.
    pub fn compute_factorial(&self, n: u32) -> Result<u32, KernReturn> {
        if n > EDU_FACTORIAL_MAX_N {
            return Err(KernReturn::InvalidArgument);
        }
        let use_hw_delay = self.vtd.is_some();
        let mut st = self.state.lock();
        st.bar0.write_u32(EDU_REG_FACTORIAL, n)?;
        let mut ready = false;
        for _ in 0..EDU_FACTORIAL_POLL_LIMIT {
            if (st.bar0.read_u32(EDU_REG_STATUS)? & EDU_STATUS_COMPUTING) == 0 {
                ready = true;
                break;
            }
            pause_for_hw_poll(use_hw_delay, 500_000);
        }
        if !ready {
            return Err(KernReturn::OperationTimedOut);
        }
        let result = st.bar0.read_u32(EDU_REG_FACTORIAL)?;
        self.audit_vtd_clean(&mut st)?;
        st.snap.factorial_ops = st.snap.factorial_ops.saturating_add(1);
        self.telemetry_seqlock.write(st.snap);
        Ok(result)
    }

    /// Transfers `src` (`sram_off + src.len() <= 4096`) from the VT-d Domain `24` `DmaCoherent`
    /// bounce page (`IOVA = 0x4100_0000`) into QEMU `edu` SRAM (`0x40000 + sram_off`) using 64-bit
    /// BAR0 DMA registers (`0x80..0x98`) with `<= 8192` bounded completion spins.
    pub fn dma_write_sram(&self, sram_off: usize, src: &[u8]) -> Result<usize, KernReturn> {
        let sram_addr =
            encode_edu_sram_addr(sram_off, src.len()).ok_or(KernReturn::InvalidArgument)?;
        if src.is_empty() {
            return Ok(0);
        }
        let use_hw_delay = self.vtd.is_some();
        let mut st = self.state.lock();
        if let Some(ref dma_io) = st.dma_io {
            write_iomem_bytes(dma_io, 0, src)?;
        } else if let BarAperture::Simulated(ref mut sim) = st.bar0 {
            sim.dma_bounce[..src.len()].copy_from_slice(src);
        }
        let bus_addr = st.dma_bus_addr;
        program_and_poll_dma(
            &mut st.bar0,
            bus_addr,
            sram_addr,
            src.len() as u64,
            EDU_DMA_CMD_START,
            use_hw_delay,
        )?;
        self.audit_vtd_clean(&mut st)?;
        st.snap.dma_transfers = st.snap.dma_transfers.saturating_add(1);
        st.snap.dma_bytes = st.snap.dma_bytes.saturating_add(src.len() as u64);
        self.telemetry_seqlock.write(st.snap);
        Ok(src.len())
    }

    /// Transfers `dst.len()` bytes (`sram_off + dst.len() <= 4096`) from QEMU `edu` SRAM
    /// (`0x40000 + sram_off`) into the VT-d Domain `24` `DmaCoherent` bounce page (`0x4100_0000`)
    /// via `EDU_DMA_CMD_START | EDU_DMA_CMD_DIR_TO_RAM (0x03)` and copies into `dst`.
    pub fn dma_read_sram(&self, sram_off: usize, dst: &mut [u8]) -> Result<usize, KernReturn> {
        let sram_addr =
            encode_edu_sram_addr(sram_off, dst.len()).ok_or(KernReturn::InvalidArgument)?;
        if dst.is_empty() {
            return Ok(0);
        }
        let use_hw_delay = self.vtd.is_some();
        let mut st = self.state.lock();
        let bus_addr = st.dma_bus_addr;
        program_and_poll_dma(
            &mut st.bar0,
            sram_addr,
            bus_addr,
            dst.len() as u64,
            EDU_DMA_CMD_START | EDU_DMA_CMD_DIR_TO_RAM,
            use_hw_delay,
        )?;
        if let Some(ref dma_io) = st.dma_io {
            read_iomem_bytes(dma_io, 0, dst)?;
        } else if let BarAperture::Simulated(ref sim) = st.bar0 {
            dst.copy_from_slice(&sim.dma_bounce[..dst.len()]);
        }
        self.audit_vtd_clean(&mut st)?;
        st.snap.dma_transfers = st.snap.dma_transfers.saturating_add(1);
        st.snap.dma_bytes = st.snap.dma_bytes.saturating_add(dst.len() as u64);
        self.telemetry_seqlock.write(st.snap);
        Ok(dst.len())
    }

    pub fn read_intr_status(&self) -> Result<u32, KernReturn> {
        self.state.lock().bar0.read_u32(EDU_REG_INTR_STATUS)
    }

    pub fn raise_intr(&self, mask: u32) -> Result<(), KernReturn> {
        self.state.lock().bar0.write_u32(EDU_REG_INTR_RAISE, mask)
    }

    pub fn ack_intr(&self, mask: u32) -> Result<(), KernReturn> {
        self.state.lock().bar0.write_u32(EDU_REG_INTR_ACK, mask)
    }

    #[inline]
    pub fn telemetry_snapshot(&self) -> EduTelemetry {
        self.telemetry_seqlock.read()
    }
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online={} liveness_ok={} vtd_domain={} iova_active={} iova_base=0x{:x} hw_ident=0x{:08x} factorial_ops={} dma_transfers={} dma_bytes={} seqlock_seq={}",
            u8::from(t.online),
            u8::from(t.liveness_ok),
            t.vtd_domain_id,
            u8::from(self.vtd_iova_active),
            t.iova_base,
            t.hw_ident,
            t.factorial_ops,
            t.dma_transfers,
            t.dma_bytes,
            self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for PciEduController {
    fn class_name(&self) -> &'static str {
        IOREG_EDU_CLASS
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_EDU_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_EDU_CLASS));
        out.insert("Transport", OsValue::string(IOREG_EDU_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("LivenessOk", OsValue::Bool(t.liveness_ok));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("HwIdent", OsValue::u64(t.hw_ident as u64));
        out.insert("FactorialOps", OsValue::u64(t.factorial_ops));
        out.insert("DmaTransfers", OsValue::u64(t.dma_transfers));
        out.insert("DmaBytes", OsValue::u64(t.dma_bytes));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding QEMU `edu` (`1234:11e8`).
pub struct PciEduDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<PciEduController>>>,
}

impl PciEduDriver {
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

    pub fn controller(&self) -> Option<Arc<PciEduController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
    }
}

impl Driver<PciBus> for PciEduDriver {
    fn driver_name(&self) -> &'static str {
        IOREG_EDU_DRIVER_NAME
    }
    fn bundle_id(&self) -> &'static str {
        IOREG_EDU_BUNDLE_ID
    }
    fn match_rules(&self) -> &[PciMatchRule] {
        &EDU_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciEduController::probe_pci_device(dev, &self.vtd)?;
        *self.bound_ctrl.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
