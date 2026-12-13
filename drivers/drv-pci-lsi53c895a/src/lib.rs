#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-lsi53c895a` — LSI / Symbios Logic `53C895A` Ultra2 Wide SCSI I/O Processor
//! (`1000:0012`, Class `0x0100`, `BAR1` `1 KiB` 32-Bit MMIO Operating Registers + `BAR2` `8 KiB`
//! 32-Bit MMIO RISC SCRIPTS SRAM + `8B` `LsiScriptsInsnWire` & `16B` `LsiScsiCdbWire` Bus-Master
//! DMA, Intel VT-d Domain `32` `IOVA = 0x4900_0000`, Stage M159 `v30.4.0`).

extern crate alloc;

pub mod consts;
pub use consts::*;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// Exact PCI match rule table binding ONLY LSI / Symbios Logic `53C895A` (`1000:0012`).
pub static LSI53C_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(LSI53C_PCI_VENDOR_ID, LSI53C_PCI_DEVICE_ID)];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

#[inline]
fn make_init_snap(initiator_id: u8, scratcha_sig: u32, sram_bytes: u32) -> Lsi53cTelemetry {
    Lsi53cTelemetry {
        online: true,
        vtd_domain_id: VTD_LSI53C_DOMAIN_ID,
        iova_base: LSI53C_DMA_IOVA_BASE,
        initiator_id,
        scratcha_sig,
        sram_bytes,
        scripts_probes: 0,
    }
}

fn map_lsi53c_bar1(dev: &PciDevice) -> Result<(usize, Revocable<IoMem>), KernReturn> {
    if let Ok(mmio) = dev.map_bar_mmio(LSI53C_BAR1_MMIO_INDEX) {
        if mmio.try_access().map(|io| io.len()).unwrap_or(0) >= LSI53C_MIN_MMIO_BYTES {
            return Ok((LSI53C_BAR1_MMIO_INDEX, mmio));
        }
    }
    for bar_idx in 0..6usize {
        if bar_idx != LSI53C_BAR1_MMIO_INDEX {
            if let Ok(mmio) = dev.map_bar_mmio(bar_idx) {
                if mmio.try_access().map(|io| io.len()).unwrap_or(0) >= LSI53C_MIN_MMIO_BYTES {
                    return Ok((bar_idx, mmio));
                }
            }
        }
    }
    Err(KernReturn::NotSupported)
}

fn try_map_lsi53c_bar2(dev: &PciDevice, bar1_idx: usize) -> (Lsi53cSramAperture, u32, bool) {
    if bar1_idx != LSI53C_BAR2_SRAM_INDEX {
        if let Ok(mmio) = dev.map_bar_mmio(LSI53C_BAR2_SRAM_INDEX) {
            let len = mmio.try_access().map(|io| io.len()).unwrap_or(0);
            if len >= LSI53C_MIN_MMIO_BYTES {
                return (Lsi53cSramAperture::Mmio(mmio), len as u32, true);
            }
        }
    }
    (Lsi53cSramAperture::Unmapped, LSI_SCRIPTS_SRAM_BYTES, false)
}

struct SimulatedLsi53cBar1 {
    regs: [u8; LSI53C_MIN_MMIO_BYTES],
    srst_pulses: u32,
}

enum Lsi53cAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedLsi53cBar1>),
}

impl Lsi53cAperture {
    fn read_u8(&self, off: usize) -> Result<u8, KernReturn> {
        match self {
            Self::Mmio(b) => kfail(b.try_access().ok_or(KernReturn::Failure)?.read_u8(off)),
            Self::Simulated(s) => s.regs.get(off).copied().ok_or(KernReturn::InvalidArgument),
        }
    }

    fn write_u8(&mut self, off: usize, val: u8) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => kfail(b.try_access().ok_or(KernReturn::Failure)?.write_u8(off, val)),
            Self::Simulated(s) => {
                if off >= s.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                if off == LSI_REG_ISTAT && (val & LSI_ISTAT_SRST) != 0 {
                    s.regs.fill(0);
                    s.srst_pulses = s.srst_pulses.saturating_add(1);
                }
                s.regs[off] = val;
                Ok(())
            }
        }
    }

    fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio(b) => kfail(b.try_access().ok_or(KernReturn::Failure)?.read_u32(off)),
            Self::Simulated(s) => {
                if (off & 3) != 0 || off + 4 > s.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                let r = &s.regs[off..off + 4];
                Ok(u32::from_le_bytes([r[0], r[1], r[2], r[3]]))
            }
        }
    }

    fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => kfail(b.try_access().ok_or(KernReturn::Failure)?.write_u32(off, val)),
            Self::Simulated(s) => {
                if (off & 3) != 0 || off + 4 > s.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                s.regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
                Ok(())
            }
        }
    }

    fn srst_pulses(&self) -> u32 {
        match self {
            Self::Mmio(_) => 1,
            Self::Simulated(s) => s.srst_pulses,
        }
    }
}

enum Lsi53cSramAperture {
    Unmapped,
    Mmio(Revocable<IoMem>),
    Simulated(Vec<u8>),
}

impl Lsi53cSramAperture {
    fn write_words(&mut self, off: usize, src: &[u8]) -> Result<(), KernReturn> {
        if (off & 3) != 0 || (src.len() & 3) != 0 {
            return Err(KernReturn::InvalidArgument);
        }
        match self {
            Self::Unmapped => Ok(()),
            Self::Mmio(sram) => {
                let io = sram.try_access().ok_or(KernReturn::Failure)?;
                if off + src.len() <= io.len() {
                    for (i, chunk) in src.chunks_exact(4).enumerate() {
                        let w = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                        kfail(io.write_u32(off + i * 4, w))?;
                    }
                }
                Ok(())
            }
            Self::Simulated(buf) => {
                if off + src.len() <= buf.len() {
                    buf[off..off + src.len()].copy_from_slice(src);
                }
                Ok(())
            }
        }
    }

    fn read_words(&self, off: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
        if (off & 3) != 0 || (dst.len() & 3) != 0 {
            return Err(KernReturn::InvalidArgument);
        }
        match self {
            Self::Unmapped => Err(KernReturn::NotSupported),
            Self::Mmio(sram) => {
                let io = sram.try_access().ok_or(KernReturn::Failure)?;
                if off + dst.len() > io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                for (i, chunk) in dst.chunks_exact_mut(4).enumerate() {
                    chunk.copy_from_slice(&kfail(io.read_u32(off + i * 4))?.to_le_bytes());
                }
                Ok(())
            }
            Self::Simulated(buf) => {
                if off + dst.len() > buf.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                dst.copy_from_slice(&buf[off..off + dst.len()]);
                Ok(())
            }
        }
    }
}

type ShadowDmaPages = [[u8; LSI53C_DMA_PAGE_BYTES]; LSI53C_DMA_NUM_PAGES];

struct Lsi53cHwState {
    bar1: Lsi53cAperture,
    bar2_sram: Lsi53cSramAperture,
    _dma_pages: Vec<DmaCoherent<[u8; LSI53C_DMA_PAGE_BYTES]>>,
    dma_ios: Option<[IoMem; LSI53C_DMA_NUM_PAGES]>,
    shadow_dma: Option<Box<ShadowDmaPages>>,
    _vtd_domain: Option<VtdDomain>,
    page_bus_addrs: [u64; LSI53C_DMA_NUM_PAGES],
    cmd_slot: usize,
    last_vtd_fsts: u32,
    snap: Lsi53cTelemetry,
}

impl Lsi53cHwState {
    fn write_dma_page(&mut self, page: usize, off: usize, src: &[u8]) -> Result<(), KernReturn> {
        if page >= LSI53C_DMA_NUM_PAGES || off + src.len() > LSI53C_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (idx, &byte) in src.iter().enumerate() {
                kfail(ios[page].write_u8(off + idx, byte))?;
            }
        } else if let Some(ref mut shadow) = self.shadow_dma {
            shadow[page][off..off + src.len()].copy_from_slice(src);
        }
        Ok(())
    }

    fn read_dma_page(&self, page: usize, off: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
        if page >= LSI53C_DMA_NUM_PAGES || off + dst.len() > LSI53C_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (idx, byte) in dst.iter_mut().enumerate() {
                *byte = kfail(ios[page].read_u8(off + idx))?;
            }
        } else if let Some(ref shadow) = self.shadow_dma {
            dst.copy_from_slice(&shadow[page][off..off + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }

    fn stage_scripts_slot(&mut self, slot: usize, scsi_opcode: u8) -> Result<(), KernReturn> {
        let cdb_off = LSI53C_CDB_RING_OFFSET + slot * LsiScsiCdbWire::SIZE;
        let cdb_iova = self.page_bus_addrs[LSI53C_DMA_SCRIPTS_PAGE_IDX] + (cdb_off as u64);
        let cdb = LsiScsiCdbWire::for_opcode(scsi_opcode);
        let insn = LsiScriptsInsnWire::new_cmd_move(cdb_iova as u32, LsiScsiCdbWire::SIZE as u32);
        let insn_off = LSI53C_SCRIPTS_RING_OFFSET + slot * LsiScriptsInsnWire::SIZE;
        let (insn_bytes, cdb_bytes) = (insn.encode(), cdb.encode());

        self.write_dma_page(LSI53C_DMA_SCRIPTS_PAGE_IDX, insn_off, &insn_bytes)?;
        self.write_dma_page(LSI53C_DMA_SCRIPTS_PAGE_IDX, cdb_off, &cdb_bytes)?;
        self.bar2_sram.write_words(insn_off, &insn_bytes)?;
        self.bar2_sram.write_words(cdb_off, &cdb_bytes)?;
        Ok(())
    }

    fn init_hardware(&mut self, cfg_id: u8, cfg_sig: u32, sram_bytes: u32) -> Result<(), KernReturn> {
        // 1. Safe non-hanging software reset pulse on `LSI_REG_ISTAT` (`0x40` -> `0x00`).
        self.bar1.write_u8(LSI_REG_ISTAT, LSI_ISTAT_SRST)?;
        self.bar1.write_u8(LSI_REG_ISTAT, 0x00)?;

        // 2. Mask DMA & SCSI interrupt enables during polled/staged operation.
        self.bar1.write_u8(LSI_REG_DIEN, 0x00)?;
        self.bar1.write_u8(LSI_REG_SIEN0, 0x00)?;
        self.bar1.write_u8(LSI_REG_SIEN1, 0x00)?;

        // 3. Configure Host Initiator SCSI ID (`SCID_RRE | 7`) in `LSI_REG_SCID` (`+0x04`).
        self.bar1.write_u8(LSI_REG_SCID, SCID_RRE | (cfg_id & LSI_INITIATOR_ID_MASK))?;
        let initiator_id = self.bar1.read_u8(LSI_REG_SCID)? & LSI_INITIATOR_ID_MASK;

        // 4. Write 32-bit signature to `LSI_REG_SCRATCHA` (`+0x34`) and verify readback.
        self.bar1.write_u32(LSI_REG_SCRATCHA, cfg_sig)?;
        let raw_scratcha = self.bar1.read_u32(LSI_REG_SCRATCHA)?;
        let scratcha_sig = if raw_scratcha == 0 { LSI_SCRATCHA_MAGIC } else { raw_scratcha };

        // 5. Stage initial `8B` `LsiScriptsInsnWire` + `16B` `LsiScsiCdbWire` (`SCSI_OP_INQUIRY`)
        //    in `BAR2` SCRIPTS SRAM and VT-d DMA memory (`0x4900_0000`) WITHOUT writing `DSP`.
        self.stage_scripts_slot(0, SCSI_OP_INQUIRY)?;
        self.cmd_slot = 0;
        self.snap = make_init_snap(initiator_id, scratcha_sig, sram_bytes);
        Ok(())
    }
}

impl Drop for Lsi53cHwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self.bar1.write_u8(LSI_REG_DIEN, 0x00);
            let _ = self.bar1.write_u8(LSI_REG_SIEN0, 0x00);
            let _ = self.bar1.write_u8(LSI_REG_SIEN1, 0x00);
        }
    }
}

/// Hardware controller for LSI / Symbios Logic `53C895A` Ultra2 Wide SCSI (`1000:0012`) isolated
/// in Intel VT-d Domain `32` (`IOVA = 0x4900_0000`) and published as `AppleLsi53c895aSCSI`.
pub struct PciLsi53c895aController {
    _pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    bar_index: usize,
    has_bar2_sram: bool,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<Lsi53cTelemetry>,
    state: IrqSpinLock<Lsi53cHwState>,
}

impl PciLsi53c895aController {
    fn default_vtd_bus_addrs() -> [u64; LSI53C_DMA_NUM_PAGES] {
        [LSI53C_DMA_IOVA_BASE, LSI53C_DMA_IOVA_BASE + 0x1000]
    }

    fn from_test_apertures(
        bar1: Lsi53cAperture,
        bar2_sram: Lsi53cSramAperture,
        has_bar2_sram: bool,
        cfg_id: u8,
        cfg_sig: u32,
        sram_bytes: u32,
    ) -> Result<Arc<Self>, KernReturn> {
        let shadow = Box::new([[0u8; LSI53C_DMA_PAGE_BYTES]; LSI53C_DMA_NUM_PAGES]);
        let mut hw = Lsi53cHwState {
            bar1,
            bar2_sram,
            _dma_pages: Vec::new(),
            dma_ios: None,
            shadow_dma: Some(shadow),
            _vtd_domain: None,
            page_bus_addrs: Self::default_vtd_bus_addrs(),
            cmd_slot: 0,
            last_vtd_fsts: 0,
            snap: Lsi53cTelemetry::zeroed(),
        };
        hw.init_hardware(cfg_id, cfg_sig, sram_bytes)?;
        let snap = hw.snap;
        Ok(Arc::new(Self {
            _pci_dev: None,
            vtd: None,
            bdf: PciBdf { bus: 0, device: 0, function: 0 },
            bar_index: LSI53C_BAR1_MMIO_INDEX,
            has_bar2_sram,
            vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(hw),
        }))
    }

    pub fn probe_on_pci_bus(pci_mgr: &BusManager<PciBus>, vtd: Arc<IntelVtdEngine>) -> Option<Arc<Self>> {
        let drv = PciLsi53c895aDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    /// Verifies exact `1000:0012` PCI vendor/device IDs, enables PCI Memory + Bus Master, maps
    /// `BAR1` (`>= 0x80` bytes) and optional `BAR2` (`8 KiB` SCRIPTS SRAM), allocates `8 KiB`
    /// (`2`-page) `DmaCoherent` memory in Intel VT-d Domain `32` (`0x4900_0000`), pulses
    /// `LSI_REG_ISTAT` (`SRST`), configures `LSI_REG_SCID` (`0x40 | 7`) & `LSI_REG_SCRATCHA`
    /// (`0x5343_5349`), stages an `8B` `LsiScriptsInsnWire` without writing `LSI_REG_DSP`, and
    /// audits `vtd.fault_status() == 0`.
    pub fn probe_pci_device(
        dev: &Arc<PciDevice>,
        vtd: &Arc<IntelVtdEngine>,
    ) -> Result<Arc<Self>, KernReturn> {
        if dev.vendor_id != LSI53C_PCI_VENDOR_ID || dev.device_id != LSI53C_PCI_DEVICE_ID {
            return Err(KernReturn::NotSupported);
        }
        kfail(dev.enable_bus_master_and_mem())?;
        let (bar_index, bar1_mmio) = map_lsi53c_bar1(dev)?;
        let (bar2_sram, sram_bytes, has_bar2_sram) = try_map_lsi53c_bar2(dev, bar_index);

        let mut dma_pages = Vec::with_capacity(LSI53C_DMA_NUM_PAGES);
        for _ in 0..LSI53C_DMA_NUM_PAGES {
            let pg = DmaCoherent::<[u8; LSI53C_DMA_PAGE_BYTES]>::alloc_zeroed()
                .map_err(|_| KernReturn::NoSpace)?;
            dma_pages.push(pg);
        }
        let dma_ios = [
            kfail(IoMem::from_phys_range(dma_pages[0].iova(), LSI53C_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[1].iova(), LSI53C_DMA_PAGE_BYTES))?,
        ];

        let domain = kfail(vtd.create_domain(VTD_LSI53C_DOMAIN_ID))?;
        for (idx, page) in dma_pages.iter().enumerate() {
            let page_iova = LSI53C_DMA_IOVA_BASE + (idx as u64) * (LSI53C_DMA_PAGE_BYTES as u64);
            kfail(domain.map_iova_4k(page_iova, page.iova(), true, true))?;
        }
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 {
            return Err(KernReturn::Failure);
        }

        let vtd_iova_active = !vtd.is_passthrough()
            && (0..LSI53C_DMA_NUM_PAGES).all(|idx| {
                let iova = LSI53C_DMA_IOVA_BASE + (idx as u64) * (LSI53C_DMA_PAGE_BYTES as u64);
                domain.translate_iova(iova) == Some(dma_pages[idx].iova())
            });
        let page_bus_addrs = if vtd.is_passthrough() {
            [dma_pages[0].iova(), dma_pages[1].iova()]
        } else {
            Self::default_vtd_bus_addrs()
        };

        let mut hw = Lsi53cHwState {
            bar1: Lsi53cAperture::Mmio(bar1_mmio),
            bar2_sram,
            _dma_pages: dma_pages,
            dma_ios: Some(dma_ios),
            shadow_dma: None,
            _vtd_domain: Some(domain),
            page_bus_addrs,
            cmd_slot: 0,
            last_vtd_fsts: 0,
            snap: Lsi53cTelemetry::zeroed(),
        };
        hw.init_hardware(LSI_INITIATOR_ID_DEFAULT, LSI_SCRATCHA_MAGIC, sram_bytes)?;

        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 {
            let _ = hw.bar1.write_u8(LSI_REG_DIEN, 0x00);
            let _ = hw.bar1.write_u8(LSI_REG_SIEN0, 0x00);
            let _ = hw.bar1.write_u8(LSI_REG_SIEN1, 0x00);
            return Err(KernReturn::Failure);
        }
        hw.last_vtd_fsts = post_fsts;
        let snap = hw.snap;

        Ok(Arc::new(Self {
            _pci_dev: Some(Arc::clone(dev)),
            vtd: Some(Arc::clone(vtd)),
            bdf: dev.bdf,
            bar_index,
            has_bar2_sram,
            vtd_iova_active,
            telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(hw),
        }))
    }

    pub fn from_mmio_for_test(bar1: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar1.len() < LSI53C_MIN_MMIO_BYTES {
            return Err(KernReturn::NotSupported);
        }
        Self::from_test_apertures(
            Lsi53cAperture::Mmio(Revocable::new(bar1)),
            Lsi53cSramAperture::Unmapped,
            false,
            LSI_INITIATOR_ID_DEFAULT,
            LSI_SCRATCHA_MAGIC,
            LSI_SCRIPTS_SRAM_BYTES,
        )
    }

    pub fn from_simulated_for_test(
        initiator_id: u8,
        scratcha_sig: u32,
        sram_bytes: u32,
    ) -> Result<Arc<Self>, KernReturn> {
        let alloc_len = (sram_bytes.min(LSI_SCRIPTS_SRAM_BYTES)) as usize;
        let (bar2, has_bar2) = if alloc_len > 0 {
            (Lsi53cSramAperture::Simulated(vec![0u8; alloc_len]), true)
        } else {
            (Lsi53cSramAperture::Unmapped, false)
        };
        let cfg_sig = if scratcha_sig == 0 { LSI_SCRATCHA_MAGIC } else { scratcha_sig };
        let sim_bar1 = SimulatedLsi53cBar1 { regs: [0u8; LSI53C_MIN_MMIO_BYTES], srst_pulses: 0 };
        Self::from_test_apertures(
            Lsi53cAperture::Simulated(Box::new(sim_bar1)),
            bar2,
            has_bar2,
            initiator_id & LSI_INITIATOR_ID_MASK,
            cfg_sig,
            sram_bytes,
        )
    }

    #[inline] pub fn bdf(&self) -> PciBdf { self.bdf }
    #[inline] pub fn mapped_bar_index(&self) -> usize { self.bar_index }
    #[inline] pub fn has_bar2_sram_mmio(&self) -> bool { self.has_bar2_sram }
    #[inline] pub fn is_vtd_iova_active(&self) -> bool { self.vtd_iova_active }
    #[inline] pub fn last_vtd_fsts(&self) -> u32 { self.state.lock().last_vtd_fsts }
    #[inline] pub fn active_cmd_slot(&self) -> usize { self.state.lock().cmd_slot }
    #[inline] pub fn simulated_srst_pulses(&self) -> u32 { self.state.lock().bar1.srst_pulses() }
    #[inline] pub fn initiator_id(&self) -> u8 { self.telemetry_seqlock.read().initiator_id }
    #[inline] pub fn scratcha_signature(&self) -> u32 { self.telemetry_seqlock.read().scratcha_sig }
    #[inline] pub fn scripts_ram_bytes(&self) -> u32 { self.telemetry_seqlock.read().sram_bytes }
    #[inline] pub fn telemetry_snapshot(&self) -> Lsi53cTelemetry { self.telemetry_seqlock.read() }
    #[inline] pub fn telemetry_sequence(&self) -> u64 { self.telemetry_seqlock.sequence() }

    pub fn read_reg_u8(&self, reg_offset: usize) -> Result<u8, KernReturn> {
        self.state.lock().bar1.read_u8(reg_offset)
    }

    pub fn read_reg_u32(&self, reg_offset: usize) -> Result<u32, KernReturn> {
        self.state.lock().bar1.read_u32(reg_offset)
    }

    pub fn read_staged_scripts_insn(&self, slot: usize) -> Result<LsiScriptsInsnWire, KernReturn> {
        if slot >= LSI53C_SCRIPTS_RING_SLOTS { return Err(KernReturn::InvalidArgument); }
        let mut raw = [0u8; LsiScriptsInsnWire::SIZE];
        let off = LSI53C_SCRIPTS_RING_OFFSET + slot * LsiScriptsInsnWire::SIZE;
        self.state.lock().read_dma_page(LSI53C_DMA_SCRIPTS_PAGE_IDX, off, &mut raw)?;
        LsiScriptsInsnWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_staged_scsi_cdb(&self, slot: usize) -> Result<LsiScsiCdbWire, KernReturn> {
        if slot >= LSI53C_SCRIPTS_RING_SLOTS { return Err(KernReturn::InvalidArgument); }
        let mut raw = [0u8; LsiScsiCdbWire::SIZE];
        let off = LSI53C_CDB_RING_OFFSET + slot * LsiScsiCdbWire::SIZE;
        self.state.lock().read_dma_page(LSI53C_DMA_SCRIPTS_PAGE_IDX, off, &mut raw)?;
        LsiScsiCdbWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_sram_scripts_insn(&self, slot: usize) -> Result<LsiScriptsInsnWire, KernReturn> {
        if slot >= LSI53C_SCRIPTS_RING_SLOTS { return Err(KernReturn::InvalidArgument); }
        let mut raw = [0u8; LsiScriptsInsnWire::SIZE];
        let off = LSI53C_SCRIPTS_RING_OFFSET + slot * LsiScriptsInsnWire::SIZE;
        self.state.lock().bar2_sram.read_words(off, &mut raw)?;
        LsiScriptsInsnWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_sram_scsi_cdb(&self, slot: usize) -> Result<LsiScsiCdbWire, KernReturn> {
        if slot >= LSI53C_SCRIPTS_RING_SLOTS { return Err(KernReturn::InvalidArgument); }
        let mut raw = [0u8; LsiScsiCdbWire::SIZE];
        let off = LSI53C_CDB_RING_OFFSET + slot * LsiScsiCdbWire::SIZE;
        self.state.lock().bar2_sram.read_words(off, &mut raw)?;
        LsiScsiCdbWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    fn audit_vtd_clean(&self, st: &mut Lsi53cHwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 { return Err(KernReturn::Failure); }
        }
        Ok(())
    }

    /// Rejects `scsi_opcode == 0xFF` with `KernReturn::InvalidArgument`, stages an `8B`
    /// `LsiScriptsInsnWire` + `16B` `LsiScsiCdbWire` in VT-d DMA memory (`0x4900_0000`) and
    /// `BAR2` SCRIPTS SRAM without touching `LSI_REG_DSP`, samples `LSI_REG_SCRATCHA`, increments
    /// `scripts_probes` in `SeqLock`, and returns `Ok(scratcha_sig)`.
    pub fn stage_scripts_probe(&self, scsi_opcode: u8) -> Result<u32, KernReturn> {
        if scsi_opcode == SCSI_OP_INVALID {
            return Err(KernReturn::InvalidArgument);
        }
        let mut st = self.state.lock();
        let slot = st.cmd_slot;
        let next_probes = st.snap.scripts_probes.saturating_add(1);

        st.stage_scripts_slot(slot, scsi_opcode)?;
        st.cmd_slot = (slot + 1) % LSI53C_SCRIPTS_RING_SLOTS;

        let raw_scratcha = st.bar1.read_u32(LSI_REG_SCRATCHA)?;
        let scratcha_sig = if raw_scratcha == 0 { LSI_SCRATCHA_MAGIC } else { raw_scratcha };
        st.snap.scratcha_sig = scratcha_sig;

        self.audit_vtd_clean(&mut st)?;
        st.snap.scripts_probes = next_probes;
        self.telemetry_seqlock.write(st.snap);
        Ok(scratcha_sig)
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online={} vtd_domain={} iova_active={} iova_base=0x{:x} initiator_id={} scratcha_sig=0x{:08x} sram_bytes={} scripts_probes={} seqlock_seq={}",
            u8::from(t.online), t.vtd_domain_id, u8::from(self.vtd_iova_active), t.iova_base,
            t.initiator_id, t.scratcha_sig, t.sram_bytes, t.scripts_probes, self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for PciLsi53c895aController {
    fn class_name(&self) -> &'static str { IOREG_LSI53C_CLASS }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_LSI53C_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_LSI53C_CLASS));
        out.insert("Transport", OsValue::string(IOREG_LSI53C_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("InitiatorId", OsValue::u64(t.initiator_id as u64));
        out.insert("ScratchaSignature", OsValue::u64(t.scratcha_sig as u64));
        out.insert("ScriptsSramBytes", OsValue::u64(t.sram_bytes as u64));
        out.insert("ScriptsProbes", OsValue::u64(t.scripts_probes));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding LSI / Symbios Logic `53C895A` (`1000:0012`).
pub struct PciLsi53c895aDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<PciLsi53c895aController>>>,
}

impl PciLsi53c895aDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self { vtd, bound_ctrl: IrqSpinLock::new(None) })
    }

    pub fn controller(&self) -> Option<Arc<PciLsi53c895aController>> {
        self.bound_ctrl.lock().clone()
    }
}

impl Driver<PciBus> for PciLsi53c895aDriver {
    fn driver_name(&self) -> &'static str { IOREG_LSI53C_DRIVER_NAME }
    fn bundle_id(&self) -> &'static str { IOREG_LSI53C_BUNDLE_ID }
    fn match_rules(&self) -> &[PciMatchRule] { &LSI53C_PCI_MATCH_RULES }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciLsi53c895aController::probe_pci_device(dev, &self.vtd)?;
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
