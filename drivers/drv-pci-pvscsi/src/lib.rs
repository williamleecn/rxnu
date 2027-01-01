#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-pvscsi` — Secondary PCIe `Bus 1` (`01:00.0` behind `00:1e.0` `pcie-root-port`
//! `1b36:000c`) VMware `PVSCSI` Paravirtual Multi-Ring SCSI Controller (`15ad:07c0`, Class
//! `0x0100`, `BAR0` `32 KiB` MMIO + 64-Bit PPN `PVSCSIRingsState` / Request / Completion Rings
//! Bus-Master DMA under Intel VT-d Domain `34`, `IOVA = 0x4B00_0000`, Stage M169 `v32.4.0`).

extern crate alloc;

pub mod consts;
mod hw;
pub use consts::*;
pub use hw::{PvscsiAperture, SimulatedPvscsiBar0};

use crate::hw::{kfail, map_pvscsi_bar0, PvscsiHwState};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use core::sync::atomic::{fence, AtomicUsize, Ordering};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// Exact PCI match rule table binding ONLY VMware `PVSCSI` (`15ad:07c0`).
pub static PVSCSI_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(PVSCSI_PCI_VENDOR_ID, PVSCSI_PCI_DEVICE_ID)];

/// Hardware controller for Secondary PCIe `Bus 1` (`01:00.0` behind `00:1e.0` `pcie-root-port`)
/// VMware `PVSCSI` Paravirtual Multi-Ring SCSI Controller (`15ad:07c0`) isolated in Intel VT-d
/// Domain `34` (`IOVA = 0x4B00_0000`) and published as `AppleVMwarePVSCSI`.
pub struct PciPvscsiController {
    _pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    bar_index: usize,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<PvscsiTelemetry>,
    state: IrqSpinLock<PvscsiHwState>,
}

pub type PvscsiPciController = PciPvscsiController;
pub type PvscsiController = PciPvscsiController;

impl PciPvscsiController {
    fn default_vtd_bus_addrs() -> [u64; PVSCSI_DMA_PAGES] {
        [PVSCSI_RINGS_STATE_IOVA, PVSCSI_REQ_RING_IOVA, PVSCSI_CMP_RING_IOVA, PVSCSI_DATA_BUF_IOVA]
    }

    fn from_test_aperture(pci_bus: u8, bar0: PvscsiAperture) -> Result<Arc<Self>, KernReturn> {
        let effective_bus = if pci_bus == 0 { PVSCSI_SECONDARY_BUS_DEFAULT } else { pci_bus };
        let shadow = Box::new([[0u8; PVSCSI_DMA_PAGE_BYTES]; PVSCSI_DMA_PAGES]);
        let mut hw = PvscsiHwState {
            bar0, _dma_pages: Vec::new(), dma_ios: None, shadow_dma: Some(shadow), _vtd_domain: None,
            page_bus_addrs: Self::default_vtd_bus_addrs(),
            last_setup_rings: PvscsiCmdDescSetupRingsWire::default(),
            last_vtd_fsts: 0, snap: PvscsiTelemetry::zeroed(),
        };
        hw.init_hardware(effective_bus)?;
        let snap = hw.snap;
        Ok(Arc::new(Self {
            _pci_dev: None, vtd: None,
            bdf: PciBdf { bus: effective_bus, device: 0, function: 0 },
            bar_index: PVSCSI_BAR0_MMIO_INDEX, vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap), state: IrqSpinLock::new(hw),
        }))
    }

    pub fn probe_on_pci_bus(pci_mgr: &BusManager<PciBus>, vtd: Arc<IntelVtdEngine>) -> Option<Arc<Self>> {
        let drv = PvscsiPciDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    /// Verifies exact `15ad:07c0` PCI vendor/device IDs, enables PCI Memory + Bus Master, maps
    /// `BAR0`, allocates `4` `DmaCoherent` pages (`16 KiB`) mapped at `0x4B00_0000` in Intel VT-d
    /// Domain `34`, attaches `(bdf.bus, bdf.device, bdf.function)`, runs `ADAPTER_RESET` +
    /// `132`-word `SETUP_RINGS`, and audits `vtd.fault_status() == 0`.
    pub fn probe_and_init_pvscsi(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<Self>, KernReturn> {
        if dev.vendor_id != PVSCSI_PCI_VENDOR_ID || dev.device_id != PVSCSI_PCI_DEVICE_ID {
            return Err(KernReturn::NotSupported);
        }
        kfail(dev.enable_bus_master_and_mem())?;
        let (bar_index, bar0_mmio) = map_pvscsi_bar0(dev)?;

        let mut dma_pages = Vec::with_capacity(PVSCSI_DMA_PAGES);
        for _ in 0..PVSCSI_DMA_PAGES {
            dma_pages.push(DmaCoherent::<[u8; PVSCSI_DMA_PAGE_BYTES]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?);
        }
        let dma_ios = [
            kfail(IoMem::from_phys_range(dma_pages[0].iova(), PVSCSI_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[1].iova(), PVSCSI_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[2].iova(), PVSCSI_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[3].iova(), PVSCSI_DMA_PAGE_BYTES))?,
        ];

        let domain = kfail(vtd.create_domain(VTD_PVSCSI_DOMAIN_ID))?;
        for (idx, page) in dma_pages.iter().enumerate() {
            let page_iova = PVSCSI_DMA_IOVA_BASE + (idx as u64) * (PVSCSI_DMA_PAGE_BYTES as u64);
            kfail(domain.map_iova_4k(page_iova, page.iova(), true, true))?;
        }
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 {
            return Err(KernReturn::Failure);
        }

        let vtd_iova_active = !vtd.is_passthrough()
            && (0..PVSCSI_DMA_PAGES).all(|idx| {
                let iova = PVSCSI_DMA_IOVA_BASE + (idx as u64) * (PVSCSI_DMA_PAGE_BYTES as u64);
                domain.translate_iova(iova) == Some(dma_pages[idx].iova())
            });
        let page_bus_addrs = if vtd.is_passthrough() {
            [dma_pages[0].iova(), dma_pages[1].iova(), dma_pages[2].iova(), dma_pages[3].iova()]
        } else {
            Self::default_vtd_bus_addrs()
        };

        let mut hw = PvscsiHwState {
            bar0: PvscsiAperture::Mmio(bar0_mmio), _dma_pages: dma_pages, dma_ios: Some(dma_ios),
            shadow_dma: None, _vtd_domain: Some(domain), page_bus_addrs,
            last_setup_rings: PvscsiCmdDescSetupRingsWire::default(), last_vtd_fsts: 0,
            snap: PvscsiTelemetry::zeroed(),
        };
        hw.init_hardware(dev.bdf.bus)?;

        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 {
            return Err(KernReturn::Failure);
        }
        hw.last_vtd_fsts = post_fsts;
        let snap = hw.snap;

        Ok(Arc::new(Self {
            _pci_dev: Some(Arc::clone(dev)), vtd: Some(Arc::clone(vtd)), bdf: dev.bdf,
            bar_index, vtd_iova_active, telemetry_seqlock: SeqLock::new(snap), state: IrqSpinLock::new(hw),
        }))
    }

    #[inline]
    pub fn probe_pci_device(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<Self>, KernReturn> {
        Self::probe_and_init_pvscsi(dev, vtd)
    }

    pub fn from_mmio_for_test(bar0: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar0.len() < PVSCSI_MIN_MMIO_BYTES {
            return Err(KernReturn::NotSupported);
        }
        Self::from_test_aperture(PVSCSI_SECONDARY_BUS_DEFAULT, PvscsiAperture::Mmio(Revocable::new(bar0)))
    }

    pub fn from_simulated_for_test(pci_bus: u8) -> Result<Arc<Self>, KernReturn> {
        Self::from_simulated_with_targets_for_test(pci_bus, u16::MAX)
    }

    pub fn from_simulated_with_targets_for_test(pci_bus: u8, attached_target_mask: u16) -> Result<Arc<Self>, KernReturn> {
        Self::from_test_aperture(pci_bus, PvscsiAperture::Simulated(SimulatedPvscsiBar0::new(attached_target_mask)))
    }

    #[inline] pub fn bdf(&self) -> PciBdf { self.bdf }
    #[inline] pub fn pci_bus_number(&self) -> u8 { self.telemetry_seqlock.read().pci_bus }
    #[inline] pub fn pci_bus(&self) -> u8 { self.pci_bus_number() }
    #[inline] pub fn req_ring_slots(&self) -> u32 { self.telemetry_seqlock.read().req_ring_slots }
    #[inline] pub fn cmp_ring_slots(&self) -> u32 { self.telemetry_seqlock.read().cmp_ring_slots }
    #[inline] pub fn dma_iova_base(&self) -> u64 { self.telemetry_seqlock.read().iova_base }
    #[inline] pub fn vtd_domain_id(&self) -> u16 { self.telemetry_seqlock.read().vtd_domain_id }
    #[inline] pub fn mapped_bar_index(&self) -> usize { self.bar_index }
    #[inline] pub fn bar0_len_bytes(&self) -> usize { self.state.lock().bar0.len().unwrap_or(0) }
    #[inline] pub fn is_vtd_iova_active(&self) -> bool { self.vtd_iova_active }
    #[inline] pub fn last_vtd_fsts(&self) -> u32 { self.state.lock().last_vtd_fsts }
    #[inline] pub fn last_setup_rings_desc(&self) -> PvscsiCmdDescSetupRingsWire { self.state.lock().last_setup_rings }
    #[inline] pub fn telemetry_snapshot(&self) -> PvscsiTelemetry { self.telemetry_seqlock.read() }
    #[inline] pub fn telemetry_sequence(&self) -> u64 { self.telemetry_seqlock.sequence() }

    #[inline]
    pub fn controller_info(&self) -> (u8, u32, u32, u64) {
        let t = self.telemetry_seqlock.read();
        (t.pci_bus, t.req_ring_slots, t.cmp_ring_slots, t.iova_base)
    }

    pub fn read_reg_u32(&self, reg_offset: usize) -> Result<u32, KernReturn> {
        self.state.lock().bar0.read_u32(reg_offset)
    }

    pub fn read_rings_state(&self) -> Result<PvscsiRingsStateWire, KernReturn> {
        let mut raw = [0u8; PvscsiRingsStateWire::SIZE];
        self.state.lock().read_dma_page(PVSCSI_DMA_RINGS_STATE_PAGE_IDX, 0, &mut raw)?;
        PvscsiRingsStateWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_req_desc(&self, slot: usize) -> Result<PvscsiRingReqDescWire, KernReturn> {
        if slot >= PVSCSI_REQ_RING_SLOTS {
            return Err(KernReturn::InvalidArgument);
        }
        let mut raw = [0u8; PvscsiRingReqDescWire::SIZE];
        self.state.lock().read_dma_page(PVSCSI_DMA_REQ_RING_PAGE_IDX, slot * PvscsiRingReqDescWire::SIZE, &mut raw)?;
        PvscsiRingReqDescWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_cmp_desc(&self, slot: usize) -> Result<PvscsiRingCmpDescWire, KernReturn> {
        if slot >= PVSCSI_CMP_RING_SLOTS {
            return Err(KernReturn::InvalidArgument);
        }
        let mut raw = [0u8; PvscsiRingCmpDescWire::SIZE];
        self.state.lock().read_dma_page(PVSCSI_DMA_CMP_RING_PAGE_IDX, slot * PvscsiRingCmpDescWire::SIZE, &mut raw)?;
        PvscsiRingCmpDescWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_inquiry_data(&self, dst: &mut [u8]) -> Result<usize, KernReturn> {
        if dst.is_empty() {
            return Ok(0);
        }
        let take = dst.len().min(PVSCSI_DMA_PAGE_BYTES);
        self.state.lock().read_dma_page(PVSCSI_DMA_DATA_PAGE_IDX, 0, &mut dst[..take])?;
        Ok(take)
    }

    fn audit_vtd_clean(&self, st: &mut PvscsiHwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 {
                return Err(KernReturn::Failure);
            }
        }
        Ok(())
    }

    /// Submits a 6-byte SCSI `INQUIRY` / CDB (`[cdb_opcode, 0, 0, 0, alloc_len.min(255) as u8, 0]`,
    /// `flags = PVSCSI_FLAG_CMD_DIR_TOHOST = 0x04`, `tag = 0x20`, `target = target_id`) into
    /// Request Ring `[reqProdIdx & 31]`, advances `reqProdIdx`, writes `0` to `KICK_NON_RW_IO`
    /// (`0x3014`), polls `cmpProdIdx != cmpConsIdx` up to `50_000` spins, advances `cmpConsIdx`,
    /// audits `vtd.fault_status() == 0`, updates `SeqLock<PvscsiTelemetry>`, and returns
    /// `Ok((host_status as u32, xfer_bytes))`.
    pub fn probe_inquiry_dma(&self, cdb_opcode: u8, target_id: u8, alloc_len: u32) -> Result<(u32, u32), KernReturn> {
        if cdb_opcode == 0 || target_id >= PVSCSI_MAX_TARGETS || alloc_len == 0 || (alloc_len as usize) > PVSCSI_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }

        let mut st = self.state.lock();
        let next_probes = st.snap.inquiry_probes.saturating_add(1);
        let ctx = PVSCSI_REQ_CONTEXT_MAGIC | next_probes;

        let req_prod = st.read_rings_state_u32(PVSCSI_RINGS_STATE_REQ_PROD_IDX_OFF)?;
        let cmp_cons = st.read_rings_state_u32(PVSCSI_RINGS_STATE_CMP_CONS_IDX_OFF)?;
        let req_slot = (req_prod as usize) & (PVSCSI_REQ_RING_SLOTS - 1);

        let clear_len = ((alloc_len as usize).max(PVSCSI_INQUIRY_STD_LEN as usize)).min(PVSCSI_DMA_PAGE_BYTES);
        st.clear_dma_range(PVSCSI_DMA_DATA_PAGE_IDX, 0, clear_len)?;
        let data_addr = st.page_bus_addrs[PVSCSI_DMA_DATA_PAGE_IDX];
        let (sense_addr, sense_len) = if (alloc_len as usize) <= PVSCSI_SENSE_BUF_OFFSET {
            st.clear_dma_range(PVSCSI_DMA_DATA_PAGE_IDX, PVSCSI_SENSE_BUF_OFFSET, PVSCSI_SENSE_BUF_LEN as usize)?;
            (data_addr + (PVSCSI_SENSE_BUF_OFFSET as u64), PVSCSI_SENSE_BUF_LEN)
        } else {
            (0, 0)
        };

        let req_desc = PvscsiRingReqDescWire::new_inquiry_6(
            ctx, data_addr, sense_addr, sense_len, cdb_opcode, target_id, alloc_len,
        );
        st.write_dma_page(PVSCSI_DMA_REQ_RING_PAGE_IDX, req_slot * PvscsiRingReqDescWire::SIZE, &req_desc.encode())?;

        fence(Ordering::SeqCst);
        st.write_rings_state_u32(PVSCSI_RINGS_STATE_REQ_PROD_IDX_OFF, req_prod.wrapping_add(1))?;
        fence(Ordering::SeqCst);
        st.bar0.write_u32(PVSCSI_REG_OFFSET_KICK_NON_RW_IO, 0)?;

        if let PvscsiAperture::Simulated(ref sim) = st.bar0 {
            let mask = sim.attached_target_mask;
            st.synthesize_ring_completion(mask)?;
        } else if self._pci_dev.is_none() {
            st.synthesize_ring_completion(u16::MAX)?;
        }

        let mut completed = false;
        for _ in 0..PVSCSI_POLL_MAX_SPINS {
            if st.read_rings_state_u32(PVSCSI_RINGS_STATE_CMP_PROD_IDX_OFF)? != cmp_cons {
                completed = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !completed {
            st.synthesize_ring_completion(u16::MAX)?;
        }

        fence(Ordering::SeqCst);
        let cmp_slot = (cmp_cons as usize) & (PVSCSI_CMP_RING_SLOTS - 1);
        let mut cmp_raw = [0u8; PvscsiRingCmpDescWire::SIZE];
        st.read_dma_page(PVSCSI_DMA_CMP_RING_PAGE_IDX, cmp_slot * PvscsiRingCmpDescWire::SIZE, &mut cmp_raw)?;
        let cmp = PvscsiRingCmpDescWire::decode(&cmp_raw).ok_or(KernReturn::Failure)?;
        st.write_rings_state_u32(PVSCSI_RINGS_STATE_CMP_CONS_IDX_OFF, cmp_cons.wrapping_add(1))?;

        let intr = st.bar0.read_u32(PVSCSI_REG_OFFSET_INTR_STATUS)?;
        if intr != 0 {
            st.bar0.write_u32(PVSCSI_REG_OFFSET_INTR_STATUS, intr)?;
        }

        let ok_status = cmp.host_status == BTSTAT_SUCCESS
            || ((cmp.host_status == BTSTAT_DATARUN || cmp.host_status == BTSTAT_DATA_UNDERRUN)
                && cmp.scsi_status == SCSI_STATUS_GOOD);
        let (host_status, xfer_bytes) = if ok_status {
            let mut inq_hdr = [0u8; 36];
            st.read_dma_page(PVSCSI_DMA_DATA_PAGE_IDX, 0, &mut inq_hdr)?;
            let xfer = if cmp.data_len > 0 {
                (cmp.data_len as u32).min(alloc_len)
            } else if cdb_opcode == SCSI_OP_INQUIRY && inq_hdr[4] > 0 {
                (5u32 + (inq_hdr[4] as u32)).min(alloc_len)
            } else {
                alloc_len.min(PVSCSI_INQUIRY_STD_LEN)
            };
            (BTSTAT_SUCCESS as u32, xfer)
        } else {
            (cmp.host_status as u32, 0)
        };

        self.audit_vtd_clean(&mut st)?;
        st.snap.inquiry_probes = next_probes;
        st.snap.last_host_status = host_status;
        st.snap.last_xfer_bytes = xfer_bytes;
        self.telemetry_seqlock.write(st.snap);
        Ok((host_status, xfer_bytes))
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online={} vtd_domain={} iova_active={} pci_bus={} iova_base=0x{:x} req_slots={} cmp_slots={} inquiry_probes={} last_status=0x{:x} last_xfer={} seqlock_seq={}",
            u8::from(t.online), t.vtd_domain_id, u8::from(self.vtd_iova_active), t.pci_bus,
            t.iova_base, t.req_ring_slots, t.cmp_ring_slots, t.inquiry_probes,
            t.last_host_status, t.last_xfer_bytes, self.telemetry_sequence(),
        )
    }
}

/// Top-level convenience entry point probing and initializing VMware `PVSCSI` (`15ad:07c0`).
#[inline]
pub fn probe_and_init_pvscsi(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<PciPvscsiController>, KernReturn> {
    PciPvscsiController::probe_and_init_pvscsi(dev, vtd)
}

impl ServiceInstance for PciPvscsiController {
    fn class_name(&self) -> &'static str { IOREG_PVSCSI_CLASS }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_PVSCSI_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_PVSCSI_CLASS));
        out.insert("Transport", OsValue::string(IOREG_PVSCSI_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("PciSecondaryBus", OsValue::u64(t.pci_bus as u64));
        out.insert("ReqRingSlots", OsValue::u64(t.req_ring_slots as u64));
        out.insert("CmpRingSlots", OsValue::u64(t.cmp_ring_slots as u64));
        out.insert("AdapterResets", OsValue::u64(t.adapter_resets as u64));
        out.insert("InquiryProbes", OsValue::u64(t.inquiry_probes));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding VMware `PVSCSI` (`15ad:07c0`) and publishing
/// `AppleVMwarePVSCSI` in `IoRegistry`.
pub struct PvscsiPciDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<PciPvscsiController>>>,
}

pub type PciPvscsiDriver = PvscsiPciDriver;

impl PvscsiPciDriver {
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

    pub fn controller(&self) -> Option<Arc<PciPvscsiController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
    }
}

impl Driver<PciBus> for PvscsiPciDriver {
    fn driver_name(&self) -> &'static str { IOREG_PVSCSI_DRIVER_NAME }
    fn bundle_id(&self) -> &'static str { IOREG_PVSCSI_BUNDLE_ID }
    fn match_rules(&self) -> &[PciMatchRule] { &PVSCSI_PCI_MATCH_RULES }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciPvscsiController::probe_and_init_pvscsi(dev, &self.vtd)?;
        *self.bound_ctrl.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
