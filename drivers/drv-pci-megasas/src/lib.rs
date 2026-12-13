#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-megasas` — LSI Logic / Broadcom `MegaRAID SAS 2108` (`megasas-gen2`) PCIe RAID
//! Controller (`1000:0079`, Class `0x0104`, `BAR1` `16 KiB` `0x4000` 64-Bit MMIO MFI Gen2
//! Doorbell/Queue Port + `64B` `MfiDcmdFrameWire` & `16B` `MfiSge64Wire` Bus-Master DMA, Intel
//! VT-d Domain `31` `IOVA = 0x4800_0000`, Stage M154 `v29.4.0`).

extern crate alloc;

pub mod consts;
pub use consts::*;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// Exact PCI match rule table binding ONLY LSI `MegaRAID SAS 2108` (`1000:0079`).
pub static MEGASAS_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(MEGASAS_PCI_VENDOR_ID, MEGASAS_PCI_DEVICE_ID)];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

#[inline]
fn make_init_snap(fw_state: u32, max_cmds: u16, max_sge: u8) -> MegasasTelemetry {
    MegasasTelemetry {
        online: true,
        vtd_domain_id: VTD_MEGASAS_DOMAIN_ID,
        iova_base: MEGASAS_DMA_IOVA_BASE,
        fw_state,
        max_cmds,
        max_sge,
        dcmd_submissions: 0,
    }
}

fn read_iomem_bytes(mmio: &IoMem, offset: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
    for (idx, byte) in dst.iter_mut().enumerate() {
        *byte = kfail(mmio.read_u8(offset + idx))?;
    }
    Ok(())
}

fn write_iomem_bytes(mmio: &IoMem, offset: usize, src: &[u8]) -> Result<(), KernReturn> {
    for (idx, &byte) in src.iter().enumerate() {
        kfail(mmio.write_u8(offset + idx, byte))?;
    }
    Ok(())
}

fn map_megasas_bar(dev: &PciDevice) -> Result<(usize, Revocable<IoMem>), KernReturn> {
    if let Ok(mmio) = dev.map_bar_mmio(MEGASAS_BAR1_MMIO_INDEX) {
        let len = mmio.try_access().map(|io| io.len()).unwrap_or(0);
        if len >= MEGASAS_MIN_MMIO_BYTES {
            return Ok((MEGASAS_BAR1_MMIO_INDEX, mmio));
        }
    }
    for bar_idx in 0..6usize {
        if bar_idx == MEGASAS_BAR1_MMIO_INDEX {
            continue;
        }
        if let Ok(mmio) = dev.map_bar_mmio(bar_idx) {
            let len = mmio.try_access().map(|io| io.len()).unwrap_or(0);
            if len >= MEGASAS_MIN_MMIO_BYTES {
                return Ok((bar_idx, mmio));
            }
        }
    }
    Err(KernReturn::NotSupported)
}

struct SimulatedMegasasBar1 {
    regs: [u8; MEGASAS_MIN_MMIO_BYTES],
}

impl SimulatedMegasasBar1 {
    fn new(fw_state: u32, max_cmds: u16, max_sge: u8) -> Self {
        let mut regs = [0u8; MEGASAS_MIN_MMIO_BYTES];
        let osp0 = encode_mfi_osp0(fw_state, max_cmds, max_sge);
        regs[MFI_REG_OSP0..MFI_REG_OSP0 + 4].copy_from_slice(&osp0.to_le_bytes());
        Self { regs }
    }
}

enum MegasasAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedMegasasBar1>),
}

impl MegasasAperture {
    fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio(bar1) => kfail(bar1.try_access().ok_or(KernReturn::Failure)?.read_u32(off)),
            Self::Simulated(sim) => {
                if (off & 3) != 0 || off + 4 > sim.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                let r = &sim.regs[off..off + 4];
                Ok(u32::from_le_bytes([r[0], r[1], r[2], r[3]]))
            }
        }
    }

    fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(bar1) => {
                kfail(bar1.try_access().ok_or(KernReturn::Failure)?.write_u32(off, val))
            }
            Self::Simulated(sim) => {
                if (off & 3) != 0 || off + 4 > sim.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                if off == MFI_REG_ODC {
                    let r = &sim.regs[MFI_REG_OSTS..MFI_REG_OSTS + 4];
                    let cur = u32::from_le_bytes([r[0], r[1], r[2], r[3]]);
                    let next = cur & !val;
                    sim.regs[MFI_REG_OSTS..MFI_REG_OSTS + 4].copy_from_slice(&next.to_le_bytes());
                }
                sim.regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
                Ok(())
            }
        }
    }
}

type ShadowDmaPages = [[u8; MEGASAS_DMA_PAGE_BYTES]; MEGASAS_DMA_NUM_PAGES];

struct MegasasHwState {
    bar1: MegasasAperture,
    _dma_pages: Vec<DmaCoherent<[u8; MEGASAS_DMA_PAGE_BYTES]>>,
    dma_ios: Option<[IoMem; MEGASAS_DMA_NUM_PAGES]>,
    shadow_dma: Option<Box<ShadowDmaPages>>,
    _vtd_domain: Option<VtdDomain>,
    page_bus_addrs: [u64; MEGASAS_DMA_NUM_PAGES],
    cmd_slot: usize,
    last_vtd_fsts: u32,
    snap: MegasasTelemetry,
}

impl MegasasHwState {
    fn write_dma_page(&mut self, page_idx: usize, offset: usize, src: &[u8]) -> Result<(), KernReturn> {
        if page_idx >= MEGASAS_DMA_NUM_PAGES || offset + src.len() > MEGASAS_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            write_iomem_bytes(&ios[page_idx], offset, src)?;
        } else if let Some(ref mut shadow) = self.shadow_dma {
            shadow[page_idx][offset..offset + src.len()].copy_from_slice(src);
        }
        Ok(())
    }

    fn read_dma_page(&self, page_idx: usize, offset: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
        if page_idx >= MEGASAS_DMA_NUM_PAGES || offset + dst.len() > MEGASAS_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            read_iomem_bytes(&ios[page_idx], offset, dst)?;
        } else if let Some(ref shadow) = self.shadow_dma {
            dst.copy_from_slice(&shadow[page_idx][offset..offset + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }

    fn stage_dcmd_slot(&mut self, slot: usize, opcode: u32, context: u32) -> Result<(), KernReturn> {
        let data_iova = self.page_bus_addrs[MEGASAS_DMA_DCMD_BUF_PAGE_IDX];
        let data_len = MEGASAS_DCMD_DATA_BYTES as u32;
        let frame = MfiDcmdFrameWire::new_dcmd(opcode, context, data_iova, data_len);
        let sge = frame.sge;

        let cmd_off = MEGASAS_CMD_RING_OFFSET + slot * MfiDcmdFrameWire::SIZE;
        self.write_dma_page(MEGASAS_DMA_CMD_PAGE_IDX, cmd_off, &frame.encode())?;

        let sge_off = MEGASAS_SGL_RING_OFFSET + slot * MfiSge64Wire::SIZE;
        self.write_dma_page(MEGASAS_DMA_CMD_PAGE_IDX, sge_off, &sge.encode())?;
        Ok(())
    }

    fn init_hardware(&mut self) -> Result<(), KernReturn> {
        // 1. Bounded non-hanging MFI Gen2 init: mask all outbound interrupts (`MFI_REG_OMSK = 0xFFFF_FFFF`).
        self.bar1.write_u32(MFI_REG_OMSK, MFI_OMSK_MASK_ALL)?;

        // 2. Sample `MFI_REG_OSP0` (`0xB0`) and decode `fw_state`, `max_cmds >= 64`, `max_sge >= 16`.
        let osp0 = self.bar1.read_u32(MFI_REG_OSP0)?;
        let (fw_state, max_cmds, max_sge) = decode_mfi_osp0(osp0);

        // 3. Stage initial 64B `MfiDcmdFrameWire` (`MFI_DCMD_CTRL_GET_INFO`) + 16B `MfiSge64Wire`
        //    in `0x4800_0000` DMA memory without ringing `MFI_REG_IQPL` or spinning for an IRQ.
        self.stage_dcmd_slot(0, MFI_DCMD_CTRL_GET_INFO, 0)?;
        self.cmd_slot = 0;
        self.snap = make_init_snap(fw_state, max_cmds, max_sge);
        Ok(())
    }
}

impl Drop for MegasasHwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self.bar1.write_u32(MFI_REG_OMSK, MFI_OMSK_MASK_ALL);
        }
    }
}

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
        self.state.lock().read_dma_page(MEGASAS_DMA_CMD_PAGE_IDX, off, &mut raw)?;
        MfiDcmdFrameWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    /// Reads back and decodes the `16B` `MfiSge64Wire` staged in DMA Page `0` for `slot` (`0..8`).
    pub fn read_staged_sge(&self, slot: usize) -> Result<MfiSge64Wire, KernReturn> {
        if slot >= MEGASAS_DCMD_RING_SLOTS {
            return Err(KernReturn::InvalidArgument);
        }
        let mut raw = [0u8; MfiSge64Wire::SIZE];
        let off = MEGASAS_SGL_RING_OFFSET + slot * MfiSge64Wire::SIZE;
        self.state.lock().read_dma_page(MEGASAS_DMA_CMD_PAGE_IDX, off, &mut raw)?;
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
    bound_ctrl: IrqSpinLock<Option<Arc<PciMegasasController>>>,
}

impl PciMegasasDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_ctrl: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<PciMegasasController>> {
        self.bound_ctrl.lock().clone()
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
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
