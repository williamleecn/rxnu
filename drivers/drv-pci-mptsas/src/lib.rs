#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-mptsas` — Secondary PCIe `Bus 6` (`06:00.0` behind `00:1e.5` `pcie-root-port` `rp6`
//! `1b36:000c`) LSI Logic `SAS1068` Fusion-MPT 8-Port SAS HBA / Darwin `AppleLSIFusionMPT`
//! (`mptsas1068` `1000:0054`, pure MMIO `BAR1` `16 KiB` MPI Doorbell / `REQUEST_POST_FIFO` /
//! `REPLY_POST_FIFO` + `BAR2` `64 KiB` Diag + `SGESimple64` Bus-Master DMA under Intel VT-d
//! Domain `39`, `IOVA = 0x5000_0000`, Stage M194 `v37.4.0`).

extern crate alloc;

pub mod consts;
mod hw;
pub mod sim;
pub use consts::*;
pub use sim::{
    seed_ram_backed_bar1_window, MptsasAperture, MptsasEngineCore, PassiveRamMptsasState,
    ShadowDmaPages, SimulatedMptsasBar1,
};

use crate::hw::{kfail, MptsasHwState};
use crate::sim::map_mptsas_bars;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::IntelVtdEngine;
use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// Exact PCI match rule table binding ONLY LSI Logic `SAS1068` Fusion-MPT (`1000:0054`).
pub static MPTSAS_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(PCI_VENDOR_ID, MPTSAS_PCI_DEVICE_ID)];

/// Hardware controller for Secondary PCIe `Bus 6` (`06:00.0` behind `00:1e.5` `pcie-root-port` `rp6`)
/// LSI Logic `SAS1068` Fusion-MPT 8-Port SAS HBA (`1000:0054`) isolated in Intel VT-d Domain `39`
/// (`IOVA = 0x5000_0000`) and published as Darwin `AppleLSIFusionMPTController`.
pub struct PciMptsasController {
    pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    bar_index: usize,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<MptsasTelemetry>,
    state: IrqSpinLock<MptsasHwState>,
}

pub type MptsasPciController = PciMptsasController;
pub type MptsasController = PciMptsasController;

impl PciMptsasController {
    #[inline]
    pub const fn default_vtd_bus_addrs() -> [u64; MPTSAS_DMA_PAGES] {
        [MPTSAS_REQ_POOL_IOVA, MPTSAS_REPLY_POOL_IOVA, MPTSAS_SENSE_BUF_IOVA, MPTSAS_DATA_BUF_IOVA]
    }

    fn from_test_aperture(
        pci_bus: u8, bar1: MptsasAperture, bar1_len_bytes: u64, bar2_diag_len_bytes: u64,
        passive_ram: Option<PassiveRamMptsasState>,
    ) -> Result<Arc<Self>, KernReturn> {
        let effective_bus = if pci_bus == 0 { MPTSAS_SECONDARY_BUS_DEFAULT } else { pci_bus };
        let shadow = Box::new([[0u8; MPTSAS_DMA_PAGE_BYTES]; MPTSAS_DMA_PAGES]);
        let mut hw = MptsasHwState {
            bar1, _bar2_diag: None, bar1_len_bytes, bar2_diag_len_bytes,
            _dma_pages: Vec::new(), dma_ios: None, shadow_dma: Some(shadow), passive_ram,
            _vtd_domain: None, page_bus_addrs: Self::default_vtd_bus_addrs(),
            req_slot: 1, cmd_seq: 0, last_reply_slot: 0, last_vtd_fsts: 0, snap: MptsasTelemetry::zeroed(),
        };
        hw.init_hardware(effective_bus)?;
        let snap = hw.snap;
        Ok(Arc::new(Self {
            pci_dev: None, vtd: None, bdf: PciBdf { bus: effective_bus, device: 0, function: 0 },
            bar_index: MPTSAS_BAR1_MMIO_INDEX, vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap), state: IrqSpinLock::new(hw),
        }))
    }

    pub fn probe_on_pci_bus(pci_mgr: &BusManager<PciBus>, vtd: Arc<IntelVtdEngine>) -> Option<Arc<Self>> {
        let drv = PciMptsasDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    pub fn probe_and_init_mptsas(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<Self>, KernReturn> {
        if dev.vendor_id != PCI_VENDOR_ID || dev.device_id != MPTSAS_PCI_DEVICE_ID {
            return Err(KernReturn::NotSupported);
        }
        kfail(dev.enable_bus_master_and_mem())?;
        let (bar_index, bar1_mmio, bar1_len_bytes, bar2_diag, bar2_diag_len_bytes) = map_mptsas_bars(dev)?;

        let mut dma_pages = Vec::with_capacity(MPTSAS_DMA_PAGES);
        for _ in 0..MPTSAS_DMA_PAGES {
            dma_pages.push(DmaCoherent::<[u8; MPTSAS_DMA_PAGE_BYTES]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?);
        }
        let dma_ios = [
            kfail(IoMem::from_phys_range(dma_pages[0].iova(), MPTSAS_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[1].iova(), MPTSAS_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[2].iova(), MPTSAS_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[3].iova(), MPTSAS_DMA_PAGE_BYTES))?,
        ];

        let domain = kfail(vtd.create_domain(VTD_MPTSAS_DOMAIN_ID))?;
        for (idx, page) in dma_pages.iter().enumerate() {
            let page_iova = MPTSAS_DMA_IOVA_BASE + (idx as u64) * (MPTSAS_DMA_PAGE_BYTES as u64);
            kfail(domain.map_iova_4k(page_iova, page.iova(), true, true))?;
        }
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 { return Err(KernReturn::Failure); }

        let vtd_iova_active = !vtd.is_passthrough() && (0..MPTSAS_DMA_PAGES).all(|idx| {
            domain.translate_iova(MPTSAS_DMA_IOVA_BASE + (idx as u64) * (MPTSAS_DMA_PAGE_BYTES as u64)) == Some(dma_pages[idx].iova())
        });
        let page_bus_addrs = if vtd.is_passthrough() {
            [dma_pages[0].iova(), dma_pages[1].iova(), dma_pages[2].iova(), dma_pages[3].iova()]
        } else {
            Self::default_vtd_bus_addrs()
        };

        let mut hw = MptsasHwState {
            bar1: MptsasAperture::Mmio(bar1_mmio), _bar2_diag: bar2_diag,
            bar1_len_bytes, bar2_diag_len_bytes, _dma_pages: dma_pages, dma_ios: Some(dma_ios),
            shadow_dma: None, passive_ram: None, _vtd_domain: Some(domain), page_bus_addrs,
            req_slot: 1, cmd_seq: 0, last_reply_slot: 0, last_vtd_fsts: 0, snap: MptsasTelemetry::zeroed(),
        };
        hw.init_hardware(dev.bdf.bus)?;
        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 {
            let _ = hw.bar1.write_u32(MPI_REG_DOORBELL, MPI_DOORBELL_FUNCTION_IOC_MESSAGE_UNIT_RESET);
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
        Self::probe_and_init_mptsas(dev, vtd)
    }

    pub fn from_mmio_for_test(bar1: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar1.len() < MPTSAS_MIN_MMIO_BYTES { return Err(KernReturn::NotSupported); }
        let bar_len = bar1.len() as u64;
        if kfail(bar1.read_u32(MPI_REG_DOORBELL))? == 0 { seed_ram_backed_bar1_window(&bar1)?; }
        Self::from_test_aperture(
            MPTSAS_SECONDARY_BUS_DEFAULT, MptsasAperture::Mmio(Revocable::new(bar1)),
            bar_len, MPTSAS_BAR2_DIAG_BYTES as u64, Some(PassiveRamMptsasState::new()),
        )
    }

    pub fn from_simulated_for_test(pci_bus: u8) -> Result<Arc<Self>, KernReturn> {
        Self::from_simulated_with_config_for_test(
            pci_bus, MPTSAS_SAS_ADDRESS_DEFAULT, MPTSAS_DEFAULT_TARGET0_BLOCKS, 0x0001,
        )
    }

    pub fn from_simulated_with_config_for_test(
        pci_bus: u8, sas_address: u64, target0_blocks: u64, attached_target_mask: u16,
    ) -> Result<Arc<Self>, KernReturn> {
        let sim = SimulatedMptsasBar1::new(sas_address, target0_blocks, attached_target_mask);
        Self::from_test_aperture(
            pci_bus, MptsasAperture::Simulated(sim),
            MPTSAS_BAR1_MMIO_BYTES as u64, MPTSAS_BAR2_DIAG_BYTES as u64, None,
        )
    }

    #[inline] pub fn pci_device(&self) -> Option<&Arc<PciDevice>> { self.pci_dev.as_ref() }
    #[inline] pub fn bdf(&self) -> PciBdf { self.bdf }
    #[inline] pub fn pci_bus(&self) -> u8 { self.telemetry_seqlock.read().pci_bus }
    #[inline] pub fn pci_bus_number(&self) -> u8 { self.pci_bus() }
    #[inline] pub fn sas_address(&self) -> u64 { self.telemetry_seqlock.read().sas_address }
    #[inline] pub fn port_count(&self) -> u8 { self.telemetry_seqlock.read().port_count }
    #[inline] pub fn bar1_len_bytes(&self) -> u64 { self.telemetry_seqlock.read().bar1_len_bytes }
    #[inline] pub fn bar2_diag_len_bytes(&self) -> u64 { self.telemetry_seqlock.read().bar2_diag_len_bytes }
    #[inline] pub fn target0_blocks(&self) -> u64 { self.telemetry_seqlock.read().target0_blocks }
    #[inline] pub fn target0_block_size(&self) -> u32 { self.telemetry_seqlock.read().target0_block_size }
    #[inline] pub fn target0_product_u64(&self) -> u64 { self.telemetry_seqlock.read().target0_product_u64 }
    #[inline] pub fn dma_iova_base(&self) -> u64 { self.telemetry_seqlock.read().iova_base }
    #[inline] pub fn vtd_domain_id(&self) -> u16 { self.telemetry_seqlock.read().vtd_domain_id }
    #[inline] pub fn mpi_cmds_completed(&self) -> u32 { self.telemetry_seqlock.read().mpi_cmds_completed }
    #[inline] pub fn doorbell_state(&self) -> u32 { self.telemetry_seqlock.read().doorbell_state }
    #[inline] pub fn mapped_bar_index(&self) -> usize { self.bar_index }
    #[inline] pub fn is_vtd_iova_active(&self) -> bool { self.vtd_iova_active }
    #[inline] pub fn last_vtd_fsts(&self) -> u32 { self.state.lock().last_vtd_fsts }
    #[inline] pub fn page_bus_addrs(&self) -> [u64; MPTSAS_DMA_PAGES] { self.state.lock().page_bus_addrs }
    #[inline] pub fn telemetry_snapshot(&self) -> MptsasTelemetry { self.telemetry_seqlock.read() }
    #[inline] pub fn telemetry_sequence(&self) -> u64 { self.telemetry_seqlock.sequence() }

    pub fn read_pci_cfg_u32(&self, offset: usize) -> Result<u32, KernReturn> {
        kfail(self.pci_dev.as_ref().ok_or(KernReturn::NotSupported)?.read_cfg_u32(offset))
    }

    /// Returns `(pci_bus, sas_address, bar1_len_bytes, target0_blocks, dma_iova_base)`.
    #[inline]
    pub fn controller_info(&self) -> (u8, u64, u64, u64, u64) {
        let t = self.telemetry_seqlock.read();
        (t.pci_bus, t.sas_address, t.bar1_len_bytes, t.target0_blocks, t.iova_base)
    }

    pub fn read_reg_u32(&self, reg_offset: usize) -> Result<u32, KernReturn> {
        self.state.lock().mmio_read_u32(reg_offset)
    }

    pub fn read_staged_ioc_init_dma(&self) -> Result<MpiIocInitReqWire, KernReturn> {
        let mut raw = [0u8; MpiIocInitReqWire::SIZE];
        self.state.lock().read_dma_page(MPTSAS_DMA_REQ_PAGE_IDX, 0, &mut raw)?;
        MpiIocInitReqWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_req_frame_dma(&self, slot: usize) -> Result<MpiScsiIoReqWire, KernReturn> {
        if slot >= MPTSAS_REQ_POOL_SLOTS { return Err(KernReturn::InvalidArgument); }
        let mut raw = [0u8; MpiScsiIoReqWire::SIZE];
        self.state.lock().read_dma_page(MPTSAS_DMA_REQ_PAGE_IDX, slot * MPTSAS_REQ_FRAME_BYTES, &mut raw)?;
        MpiScsiIoReqWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_reply_frame_dma(&self, slot: usize) -> Result<MpiScsiIoReplyWire, KernReturn> {
        if slot >= MPTSAS_REPLY_POOL_SLOTS { return Err(KernReturn::InvalidArgument); }
        let mut raw = [0u8; MpiScsiIoReplyWire::SIZE];
        self.state.lock().read_dma_page(MPTSAS_DMA_REPLY_PAGE_IDX, slot * MPTSAS_REPLY_FRAME_BYTES, &mut raw)?;
        MpiScsiIoReplyWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_sense_dma(&self, dst: &mut [u8]) -> Result<usize, KernReturn> {
        if dst.is_empty() { return Ok(0); }
        let take = dst.len().min(MPTSAS_SENSE_BUF_BYTES);
        self.state.lock().read_dma_page(MPTSAS_DMA_SENSE_PAGE_IDX, 0, &mut dst[..take])?;
        Ok(take)
    }

    pub fn read_data_dma(&self, dst: &mut [u8]) -> Result<usize, KernReturn> {
        if dst.is_empty() { return Ok(0); }
        let take = dst.len().min(MPTSAS_DMA_PAGE_BYTES);
        self.state.lock().read_dma_page(MPTSAS_DMA_DATA_PAGE_IDX, 0, &mut dst[..take])?;
        Ok(take)
    }

    fn audit_vtd_clean(&self, st: &mut MptsasHwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 { return Err(KernReturn::Failure); }
        }
        Ok(())
    }

    /// Submits a live Fusion-MPT `SGESimple64` Bus-Master DMA probe under Intel VT-d Domain `39`:
    /// - `op == 1` (`INQUIRY` 36B): returns `Ok((ioc_status, mpi_cmds_completed, product_ascii_u64))`.
    /// - `op == 2` (`READ CAPACITY(10)` 8B): returns `Ok((ioc_status, mpi_cmds_completed, total_blocks))`.
    pub fn submit_dma_probe(&self, op: u32, target_id: u32, probe_tag: u64) -> Result<(u32, u32, u64), KernReturn> {
        if (op != MPTSAS_PROBE_OP_INQUIRY && op != MPTSAS_PROBE_OP_READ_CAPACITY10) || target_id >= MPTSAS_MAX_TARGETS {
            return Err(KernReturn::InvalidArgument);
        }
        let mut st = self.state.lock();
        st.write_dma_page(MPTSAS_DMA_REQ_PAGE_IDX, MPTSAS_PROBE_TAG_SCRATCH_OFFSET, &probe_tag.to_le_bytes())?;

        let (ioc_status, product_or_blocks) = match op {
            MPTSAS_PROBE_OP_INQUIRY => {
                let (status, prod_u64) = st.execute_inquiry_dma(target_id as u8, probe_tag)?;
                if status == (MPI_IOCSTATUS_SUCCESS as u32) && target_id == 0 {
                    st.snap.target0_product_u64 = prod_u64;
                }
                (status, prod_u64)
            }
            MPTSAS_PROBE_OP_READ_CAPACITY10 => {
                let (status, blocks, blk_sz) = st.execute_read_capacity10_dma(target_id as u8, probe_tag)?;
                if status == (MPI_IOCSTATUS_SUCCESS as u32) && target_id == 0 && blocks > 0 {
                    st.snap.target0_blocks = blocks;
                    if blk_sz > 0 { st.snap.target0_block_size = blk_sz; }
                }
                (status, blocks)
            }
            _ => return Err(KernReturn::InvalidArgument),
        };

        self.audit_vtd_clean(&mut st)?;
        let mut tag_echo = [0u8; 8];
        st.read_dma_page(MPTSAS_DMA_REQ_PAGE_IDX, MPTSAS_PROBE_TAG_SCRATCH_OFFSET, &mut tag_echo)?;
        st.snap.doorbell_state = st.mmio_read_u32(MPI_REG_DOORBELL)? & MPI_IOC_STATE_MASK;
        st.snap.last_ioc_status = ioc_status;
        st.snap.last_probe_op = op;
        st.snap.last_probe_target = target_id;
        st.snap.last_probe_tag = u64::from_le_bytes(tag_echo);
        let done = st.snap.mpi_cmds_completed;
        self.telemetry_seqlock.write(st.snap);
        Ok((ioc_status, done, product_or_blocks))
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online={} vtd_domain={} iova_active={} pci_bus={} ports={} sas_addr=0x{:016x} iova_base=0x{:x} bar1_bytes={} bar2_bytes={} target0_blocks={} block_size={} mpi_cmds={} last_status=0x{:x} seqlock_seq={}",
            u8::from(t.online), t.vtd_domain_id, u8::from(self.vtd_iova_active), t.pci_bus,
            t.port_count, t.sas_address, t.iova_base, t.bar1_len_bytes, t.bar2_diag_len_bytes,
            t.target0_blocks, t.target0_block_size, t.mpi_cmds_completed, t.last_ioc_status,
            self.telemetry_sequence(),
        )
    }
}

#[inline]
pub fn probe_and_init_mptsas(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<PciMptsasController>, KernReturn> {
    PciMptsasController::probe_and_init_mptsas(dev, vtd)
}

impl ServiceInstance for PciMptsasController {
    fn class_name(&self) -> &'static str { IOREG_MPTSAS_CLASS }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_MPTSAS_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_MPTSAS_CLASS));
        out.insert("Transport", OsValue::string(IOREG_MPTSAS_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("PciSecondaryBus", OsValue::u64(t.pci_bus as u64));
        out.insert("SasPortCount", OsValue::u64(t.port_count as u64));
        out.insert("SASAddress", OsValue::u64(t.sas_address));
        out.insert("Bar1LenBytes", OsValue::u64(t.bar1_len_bytes));
        out.insert("Bar2DiagLenBytes", OsValue::u64(t.bar2_diag_len_bytes));
        out.insert("Target0Blocks", OsValue::u64(t.target0_blocks));
        out.insert("Target0BlockSize", OsValue::u64(t.target0_block_size as u64));
        out.insert("Target0ProductAsciiLE", OsValue::u64(t.target0_product_u64));
        out.insert("DoorbellState", OsValue::u64(t.doorbell_state as u64));
        out.insert("MpiCmdsCompleted", OsValue::u64(t.mpi_cmds_completed as u64));
        out.insert("LastIocStatus", OsValue::u64(t.last_ioc_status as u64));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding LSI Logic `SAS1068` Fusion-MPT (`1000:0054`)
/// and publishing `AppleLSIFusionMPTController` in `IoRegistry`.
pub struct PciMptsasDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<PciMptsasController>>>,
}

pub type MptsasPciDriver = PciMptsasDriver;

impl PciMptsasDriver {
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

    pub fn controller(&self) -> Option<Arc<PciMptsasController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
    }
}

impl Driver<PciBus> for PciMptsasDriver {
    fn driver_name(&self) -> &'static str { IOREG_MPTSAS_DRIVER_NAME }
    fn bundle_id(&self) -> &'static str { IOREG_MPTSAS_BUNDLE_ID }
    fn match_rules(&self) -> &[PciMatchRule] { &MPTSAS_PCI_MATCH_RULES }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciMptsasController::probe_and_init_mptsas(dev, &self.vtd)?;
        *self.bound_ctrl.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
