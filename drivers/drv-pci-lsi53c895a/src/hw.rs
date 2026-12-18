#![forbid(unsafe_code)]

//! LSI `53C895A` (`1000:0012`) BAR1/BAR2 MMIO & Simulated Apertures and SCRIPTS DMA State.

use alloc::boxed::Box;
use alloc::vec::Vec;
use bus_pcie::PciDevice;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

use crate::consts::*;

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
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

pub(crate) fn map_lsi53c_bar1(dev: &PciDevice) -> Result<(usize, Revocable<IoMem>), KernReturn> {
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

pub(crate) fn try_map_lsi53c_bar2(
    dev: &PciDevice,
    bar1_idx: usize,
) -> (Lsi53cSramAperture, u32, bool) {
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

pub(crate) struct SimulatedLsi53cBar1 {
    pub(crate) regs: [u8; LSI53C_MIN_MMIO_BYTES],
    pub(crate) srst_pulses: u32,
}

pub(crate) enum Lsi53cAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedLsi53cBar1>),
}

impl Lsi53cAperture {
    pub(crate) fn read_u8(&self, off: usize) -> Result<u8, KernReturn> {
        match self {
            Self::Mmio(b) => kfail(b.try_access().ok_or(KernReturn::Failure)?.read_u8(off)),
            Self::Simulated(s) => s.regs.get(off).copied().ok_or(KernReturn::InvalidArgument),
        }
    }

    pub(crate) fn write_u8(&mut self, off: usize, val: u8) -> Result<(), KernReturn> {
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

    pub(crate) fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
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

    pub(crate) fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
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

    pub(crate) fn srst_pulses(&self) -> u32 {
        match self {
            Self::Mmio(_) => 1,
            Self::Simulated(s) => s.srst_pulses,
        }
    }
}

pub(crate) enum Lsi53cSramAperture {
    Unmapped,
    Mmio(Revocable<IoMem>),
    Simulated(Vec<u8>),
}

impl Lsi53cSramAperture {
    pub(crate) fn write_words(&mut self, off: usize, src: &[u8]) -> Result<(), KernReturn> {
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

    pub(crate) fn read_words(&self, off: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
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

pub(crate) type ShadowDmaPages = [[u8; LSI53C_DMA_PAGE_BYTES]; LSI53C_DMA_NUM_PAGES];

pub(crate) struct Lsi53cHwState {
    pub(crate) bar1: Lsi53cAperture,
    pub(crate) bar2_sram: Lsi53cSramAperture,
    pub(crate) _dma_pages: Vec<DmaCoherent<[u8; LSI53C_DMA_PAGE_BYTES]>>,
    pub(crate) dma_ios: Option<[IoMem; LSI53C_DMA_NUM_PAGES]>,
    pub(crate) shadow_dma: Option<Box<ShadowDmaPages>>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) page_bus_addrs: [u64; LSI53C_DMA_NUM_PAGES],
    pub(crate) cmd_slot: usize,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: Lsi53cTelemetry,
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

    pub(crate) fn read_dma_page(
        &self,
        page: usize,
        off: usize,
        dst: &mut [u8],
    ) -> Result<(), KernReturn> {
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

    pub(crate) fn stage_scripts_slot(
        &mut self,
        slot: usize,
        scsi_opcode: u8,
    ) -> Result<(), KernReturn> {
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

    pub(crate) fn init_hardware(
        &mut self,
        cfg_id: u8,
        cfg_sig: u32,
        sram_bytes: u32,
    ) -> Result<(), KernReturn> {
        self.bar1.write_u8(LSI_REG_ISTAT, LSI_ISTAT_SRST)?;
        self.bar1.write_u8(LSI_REG_ISTAT, 0x00)?;

        self.bar1.write_u8(LSI_REG_DIEN, 0x00)?;
        self.bar1.write_u8(LSI_REG_SIEN0, 0x00)?;
        self.bar1.write_u8(LSI_REG_SIEN1, 0x00)?;

        self.bar1
            .write_u8(LSI_REG_SCID, SCID_RRE | (cfg_id & LSI_INITIATOR_ID_MASK))?;
        let initiator_id = self.bar1.read_u8(LSI_REG_SCID)? & LSI_INITIATOR_ID_MASK;

        self.bar1.write_u32(LSI_REG_SCRATCHA, cfg_sig)?;
        let raw_scratcha = self.bar1.read_u32(LSI_REG_SCRATCHA)?;
        let scratcha_sig = if raw_scratcha == 0 { LSI_SCRATCHA_MAGIC } else { raw_scratcha };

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
