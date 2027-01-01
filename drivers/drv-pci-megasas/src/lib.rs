#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-megasas` — LSI Logic / Broadcom `MegaRAID SAS 2108` (`megasas-gen2`) PCIe RAID
//! Controller (`1000:0079`, Class `0x0104`, `BAR1` `16 KiB` `0x4000` 64-Bit MMIO MFI Gen2
//! Doorbell/Queue Port + `64B` `MfiDcmdFrameWire` & `16B` `MfiSge64Wire` Bus-Master DMA, Intel
//! VT-d Domain `31` `IOVA = 0x4800_0000`, Stage M154 `v29.4.0`).

extern crate alloc;

pub mod consts;
mod hw;
pub use consts::*;

use crate::hw::{
    kfail, map_megasas_bar, MegasasAperture, MegasasHwState, SimulatedMegasasBar1,
};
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

/// Exact PCI match rule table binding ONLY LSI `MegaRAID SAS 2108` (`1000:0079`).
pub static MEGASAS_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(MEGASAS_PCI_VENDOR_ID, MEGASAS_PCI_DEVICE_ID)];

/// Hardware controller for LSI Logic / Broadcom `MegaRAID SAS 2108` (`megasas-gen2`, `1000:0079`)
/// isolated in Intel VT-d Domain `31` (`IOVA = 0x4800_0000`) and published as `AppleLsiMegaSAS`.
pub struct PciMegasasController {
    _pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    bar_index: usize,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<MegasasTelemetry>,
    state: IrqSpinLock<MegasasHwState>,
}

impl PciMegasasController {
    fn default_vtd_bus_addrs() -> [u64; MEGASAS_DMA_NUM_PAGES] {
        [
            MEGASAS_DMA_IOVA_BASE,
            MEGASAS_DMA_IOVA_BASE + 0x1000,
            MEGASAS_DMA_IOVA_BASE + 0x2000,
            MEGASAS_DMA_IOVA_BASE + 0x3000,
        ]
    }

    fn from_test_aperture(bar1: MegasasAperture) -> Result<Arc<Self>, KernReturn> {
        let page_bus_addrs = Self::default_vtd_bus_addrs();
        let mut hw = MegasasHwState {
            bar1,
            _dma_pages: Vec::new(),
            dma_ios: None,
            shadow_dma: Some(Box::new([[0u8; MEGASAS_DMA_PAGE_BYTES]; MEGASAS_DMA_NUM_PAGES])),
            _vtd_domain: None,
            page_bus_addrs,
            cmd_slot: 0,
            last_vtd_fsts: 0,
            snap: MegasasTelemetry::zeroed(),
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
            bar_index: MEGASAS_BAR1_MMIO_INDEX,
            vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(hw),
        }))
    }

    pub fn probe_on_pci_bus(
        pci_mgr: &BusManager<PciBus>,
        vtd: Arc<IntelVtdEngine>,
    ) -> Option<Arc<Self>> {
        let drv = PciMegasasDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    /// Verifies exact `1000:0079` PCI vendor/device IDs, enables PCI Memory + Bus Master, maps
    /// `BAR1` (`16 KiB` 64-bit MMIO, scanning `0..6` for any valid MMIO BAR `>= 0x100` bytes as
    /// fallback), allocates 16 KiB (`4`-page) `DmaCoherent` memory in Intel VT-d Domain `31`
    /// (`MEGASAS_DMA_IOVA_BASE = 0x4800_0000`), masks outbound interrupts, decodes `MFI_REG_OSP0`,
    /// stages the initial `64B` `MfiDcmdFrameWire`, and audits `vtd.fault_status() == 0`.
    pub fn probe_pci_device(
        dev: &Arc<PciDevice>,
        vtd: &Arc<IntelVtdEngine>,
    ) -> Result<Arc<Self>, KernReturn> {
        if dev.vendor_id != MEGASAS_PCI_VENDOR_ID || dev.device_id != MEGASAS_PCI_DEVICE_ID {
            return Err(KernReturn::NotSupported);
        }
        kfail(dev.enable_bus_master_and_mem())?;
        let (bar_index, bar1_mmio) = map_megasas_bar(dev)?;

        let mut dma_pages = Vec::with_capacity(MEGASAS_DMA_NUM_PAGES);
        for _ in 0..MEGASAS_DMA_NUM_PAGES {
            dma_pages.push(
                DmaCoherent::<[u8; MEGASAS_DMA_PAGE_BYTES]>::alloc_zeroed()
                    .map_err(|_| KernReturn::NoSpace)?,
            );
        }
        let dma_ios = [
            kfail(IoMem::from_phys_range(dma_pages[0].iova(), MEGASAS_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[1].iova(), MEGASAS_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[2].iova(), MEGASAS_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[3].iova(), MEGASAS_DMA_PAGE_BYTES))?,
        ];

        let domain = kfail(vtd.create_domain(VTD_MEGASAS_DOMAIN_ID))?;
        for (idx, page) in dma_pages.iter().enumerate() {
            let page_iova = MEGASAS_DMA_IOVA_BASE + (idx as u64) * (MEGASAS_DMA_PAGE_BYTES as u64);
            kfail(domain.map_iova_4k(page_iova, page.iova(), true, true))?;
        }
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 {
            return Err(KernReturn::Failure);
        }

        let vtd_iova_active = !vtd.is_passthrough()
            && (0..MEGASAS_DMA_NUM_PAGES).all(|idx| {
                let iova = MEGASAS_DMA_IOVA_BASE + (idx as u64) * (MEGASAS_DMA_PAGE_BYTES as u64);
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
            Self::default_vtd_bus_addrs()
        };

        let mut hw = MegasasHwState {
            bar1: MegasasAperture::Mmio(bar1_mmio),
            _dma_pages: dma_pages,
            dma_ios: Some(dma_ios),
            shadow_dma: None,
            _vtd_domain: Some(domain),
            page_bus_addrs,
            cmd_slot: 0,
            last_vtd_fsts: 0,
            snap: MegasasTelemetry::zeroed(),
        };
        hw.init_hardware()?;

        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 {
            let _ = hw.bar1.write_u32(MFI_REG_OMSK, MFI_OMSK_MASK_ALL);
            return Err(KernReturn::Failure);
        }
        hw.last_vtd_fsts = post_fsts;
        let snap = hw.snap;

        Ok(Arc::new(Self {
            _pci_dev: Some(Arc::clone(dev)),
            vtd: Some(Arc::clone(vtd)),
            bdf: dev.bdf,
            bar_index,
            vtd_iova_active,
            telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(hw),
        }))
    }

    pub fn from_mmio_for_test(bar1: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar1.len() < MEGASAS_MIN_MMIO_BYTES {
            return Err(KernReturn::NotSupported);
        }
        Self::from_test_aperture(MegasasAperture::Mmio(Revocable::new(bar1)))
    }

    pub fn from_simulated_for_test(
        fw_state: u32,
        max_cmds: u16,
        max_sge: u8,
    ) -> Result<Arc<Self>, KernReturn> {
        Self::from_test_aperture(MegasasAperture::Simulated(Box::new(
            SimulatedMegasasBar1::new(fw_state, max_cmds, max_sge),
        )))
    }

    #[inline]
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    #[inline]
    pub fn mapped_bar_index(&self) -> usize {
        self.bar_index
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
    pub fn active_cmd_slot(&self) -> usize {
        self.state.lock().cmd_slot
    }

    #[inline]
    pub fn fw_state_raw(&self) -> u32 {
        self.telemetry_seqlock.read().fw_state
    }

    #[inline]
    pub fn max_fw_cmds(&self) -> u16 {
        self.telemetry_seqlock.read().max_cmds
    }

    #[inline]
    pub fn max_sge(&self) -> u8 {
        self.telemetry_seqlock.read().max_sge
    }

    /// Reads a 32-bit MFI Gen2 MMIO register (`0x00..0x100`) from `BAR1`.
    pub fn read_reg_u32(&self, reg_offset: usize) -> Result<u32, KernReturn> {
        self.state.lock().bar1.read_u32(reg_offset)
    }

    /// Reads back and decodes the `64B` `MfiDcmdFrameWire` staged in DMA Page `0` for `slot` (`0..8`).
    pub fn read_staged_dcmd_frame(&self, slot: usize) -> Result<MfiDcmdFrameWire, KernReturn> {
        if slot >= MEGASAS_DCMD_RING_SLOTS {
            return Err(KernReturn::InvalidArgument);
        }
        let mut raw = [0u8; MfiDcmdFrameWire::SIZE];
        let off = MEGASAS_CMD_RING_OFFSET + slot * MfiDcmdFrameWire::SIZE;
        self.state
            .lock()
            .read_dma_page(MEGASAS_DMA_CMD_PAGE_IDX, off, &mut raw)?;
        MfiDcmdFrameWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    /// Reads back and decodes the `16B` `MfiSge64Wire` staged in DMA Page `0` for `slot` (`0..8`).
    pub fn read_staged_sge(&self, slot: usize) -> Result<MfiSge64Wire, KernReturn> {
        if slot >= MEGASAS_DCMD_RING_SLOTS {
            return Err(KernReturn::InvalidArgument);
        }
        let mut raw = [0u8; MfiSge64Wire::SIZE];
        let off = MEGASAS_SGL_RING_OFFSET + slot * MfiSge64Wire::SIZE;
        self.state
            .lock()
            .read_dma_page(MEGASAS_DMA_CMD_PAGE_IDX, off, &mut raw)?;
        MfiSge64Wire::decode(&raw).ok_or(KernReturn::Failure)
    }

    fn audit_vtd_clean(&self, st: &mut MegasasHwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 {
                return Err(KernReturn::Failure);
            }
        }
        Ok(())
    }

    /// Rejects `opcode == 0` with `KernReturn::InvalidArgument`, stages a `64B` `MfiDcmdFrameWire`
    /// + `16B` `MfiSge64Wire` pointing to `0x4800_2000` in the DMA command ring, samples
    /// `MFI_REG_OSP0`, increments `dcmd_submissions` in `SeqLock`, and returns `Ok(fw_state)`.
    pub fn submit_dcmd_probe(&self, opcode: u32) -> Result<u32, KernReturn> {
        if opcode == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let mut st = self.state.lock();
        let slot = st.cmd_slot;
        let next_sub = st.snap.dcmd_submissions.saturating_add(1);
        let context = (next_sub & 0xFFFF_FFFF) as u32;

        st.stage_dcmd_slot(slot, opcode, context)?;
        st.cmd_slot = (slot + 1) % MEGASAS_DCMD_RING_SLOTS;

        let osp0 = st.bar1.read_u32(MFI_REG_OSP0)?;
        let (fw_state, max_cmds, max_sge) = decode_mfi_osp0(osp0);
        st.snap.fw_state = fw_state;
        st.snap.max_cmds = max_cmds;
        st.snap.max_sge = max_sge;

        self.audit_vtd_clean(&mut st)?;
        st.snap.dcmd_submissions = next_sub;
        self.telemetry_seqlock.write(st.snap);
        Ok(fw_state)
    }

    #[inline]
    pub fn telemetry_snapshot(&self) -> MegasasTelemetry {
        self.telemetry_seqlock.read()
    }

    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online={} vtd_domain={} iova_active={} iova_base=0x{:x} fw_state=0x{:08x} max_cmds={} max_sge={} dcmd_submissions={} seqlock_seq={}",
            u8::from(t.online),
            t.vtd_domain_id,
            u8::from(self.vtd_iova_active),
            t.iova_base,
            t.fw_state,
            t.max_cmds,
            t.max_sge,
            t.dcmd_submissions,
            self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for PciMegasasController {
    fn class_name(&self) -> &'static str {
        IOREG_MEGASAS_CLASS
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_MEGASAS_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_MEGASAS_CLASS));
        out.insert("Transport", OsValue::string(IOREG_MEGASAS_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("MfiFwState", OsValue::u64(t.fw_state as u64));
        out.insert("MfiMaxCmds", OsValue::u64(t.max_cmds as u64));
        out.insert("MfiMaxSge", OsValue::u64(t.max_sge as u64));
        out.insert("DcmdSubmissions", OsValue::u64(t.dcmd_submissions));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding LSI `MegaRAID SAS 2108` (`1000:0079`).
pub struct PciMegasasDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<PciMegasasController>>>,
}

impl PciMegasasDriver {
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

    pub fn controller(&self) -> Option<Arc<PciMegasasController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
    }
}

impl Driver<PciBus> for PciMegasasDriver {
    fn driver_name(&self) -> &'static str {
        IOREG_MEGASAS_DRIVER_NAME
    }

    fn bundle_id(&self) -> &'static str {
        IOREG_MEGASAS_BUNDLE_ID
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &MEGASAS_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciMegasasController::probe_pci_device(dev, &self.vtd)?;
        *self.bound_ctrl.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
