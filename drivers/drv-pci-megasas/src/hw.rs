#![forbid(unsafe_code)]

//! BAR1 MFI Gen2 MMIO / simulated aperture, 4-page DMA command-ring staging, and `MegasasHwState`.

use crate::*;
use alloc::boxed::Box;
use alloc::vec::Vec;
use bus_pcie::PciDevice;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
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

pub(crate) fn map_megasas_bar(dev: &PciDevice) -> Result<(usize, Revocable<IoMem>), KernReturn> {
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

pub(crate) struct SimulatedMegasasBar1 {
    regs: [u8; MEGASAS_MIN_MMIO_BYTES],
}

impl SimulatedMegasasBar1 {
    pub(crate) fn new(fw_state: u32, max_cmds: u16, max_sge: u8) -> Self {
        let mut regs = [0u8; MEGASAS_MIN_MMIO_BYTES];
        let osp0 = encode_mfi_osp0(fw_state, max_cmds, max_sge);
        regs[MFI_REG_OSP0..MFI_REG_OSP0 + 4].copy_from_slice(&osp0.to_le_bytes());
        Self { regs }
    }
}

pub(crate) enum MegasasAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedMegasasBar1>),
}

impl MegasasAperture {
    pub(crate) fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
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

    pub(crate) fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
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

pub(crate) type ShadowDmaPages = [[u8; MEGASAS_DMA_PAGE_BYTES]; MEGASAS_DMA_NUM_PAGES];

pub(crate) struct MegasasHwState {
    pub(crate) bar1: MegasasAperture,
    pub(crate) _dma_pages: Vec<DmaCoherent<[u8; MEGASAS_DMA_PAGE_BYTES]>>,
    pub(crate) dma_ios: Option<[IoMem; MEGASAS_DMA_NUM_PAGES]>,
    pub(crate) shadow_dma: Option<Box<ShadowDmaPages>>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) page_bus_addrs: [u64; MEGASAS_DMA_NUM_PAGES],
    pub(crate) cmd_slot: usize,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: MegasasTelemetry,
}

impl MegasasHwState {
    fn write_dma_page(
        &mut self,
        page_idx: usize,
        offset: usize,
        src: &[u8],
    ) -> Result<(), KernReturn> {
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

    pub(crate) fn read_dma_page(
        &self,
        page_idx: usize,
        offset: usize,
        dst: &mut [u8],
    ) -> Result<(), KernReturn> {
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

    pub(crate) fn stage_dcmd_slot(
        &mut self,
        slot: usize,
        opcode: u32,
        context: u32,
    ) -> Result<(), KernReturn> {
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

    pub(crate) fn init_hardware(&mut self) -> Result<(), KernReturn> {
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
