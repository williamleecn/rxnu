#![forbid(unsafe_code)]

//! `drv-sdhci-pci` internal SDHCI v2.00 BAR0 aperture, simulated host register model,
//! ADMA2 bounce staging, and hardware controller state.

#[path = "hw_p64.rs"]
mod hw_p64;
pub(crate) use self::hw_p64::*;

use crate::consts::*;
use alloc::collections::BTreeMap;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

pub(crate) fn make_init_snap(
    card_ready: bool,
    spec_version: u16,
    capabilities: u64,
    rca: u16,
) -> SdhciTelemetry {
    SdhciTelemetry {
        online: true, card_ready, vtd_domain_id: VTD_SDHCI_DOMAIN_ID,
        iova_base: SDHCI_DMA_IOVA_BASE, spec_version, capabilities, rca,
        read_blocks: 0, write_blocks: 0, bytes_transferred: 0,
    }
}

pub(crate) fn stage_dma_adma2_and_bounce(
    dma_io: &IoMem,
    bounce_512: Option<&[u8; SDHCI_SECTOR_SIZE]>,
) -> Result<(), KernReturn> {
    let bounce_iova = (SDHCI_DMA_IOVA_BASE as u32).wrapping_add(SDHCI_DMA_BOUNCE_OFFSET as u32);
    let desc = Adma2Desc32Wire::single_sector(bounce_iova).encode();
    kfail(dma_io.write_u64(SDHCI_DMA_ADMA2_DESC_OFFSET, u64::from_le_bytes(desc)))?;
    if let Some(sec) = bounce_512 {
        for idx in 0..(SDHCI_SECTOR_SIZE / 8) {
            let o = idx * 8;
            let w = u64::from_le_bytes([
                sec[o], sec[o + 1], sec[o + 2], sec[o + 3],
                sec[o + 4], sec[o + 5], sec[o + 6], sec[o + 7],
            ]);
            kfail(dma_io.write_u64(SDHCI_DMA_BOUNCE_OFFSET + o, w))?;
        }
    }
    Ok(())
}

pub(crate) struct SimulatedSdhciBar {
    regs: [u8; SDHCI_BAR0_MIN_BYTES],
    card_present: bool,
    high_capacity: bool,
    app_cmd_next: bool,
    fifo: [u8; SDHCI_SECTOR_SIZE],
    fifo_pos: usize,
    reading_fifo: bool,
    pending_write_lba: Option<u32>,
    sectors: BTreeMap<u32, [u8; SDHCI_SECTOR_SIZE]>,
}

impl SimulatedSdhciBar {
    pub(crate) fn new(host_ver: u16, caps: u64, card_present: bool, high_capacity: bool) -> Self {
        let mut regs = [0u8; SDHCI_BAR0_MIN_BYTES];
        regs[SDHCI_REG_CAPABILITIES..SDHCI_REG_CAPABILITIES + 4].copy_from_slice(&(caps as u32).to_le_bytes());
        regs[SDHCI_REG_CAPABILITIES_HI..SDHCI_REG_CAPABILITIES_HI + 4].copy_from_slice(&((caps >> 32) as u32).to_le_bytes());
        regs[SDHCI_REG_HOST_VERSION..SDHCI_REG_HOST_VERSION + 2].copy_from_slice(&host_ver.to_le_bytes());
        if card_present {
            regs[SDHCI_REG_PRESENT_STATE..SDHCI_REG_PRESENT_STATE + 4].copy_from_slice(&SDHCI_STATE_CARD_INSERTED.to_le_bytes());
        }
        Self {
            regs, card_present, high_capacity, app_cmd_next: false,
            fifo: [0u8; SDHCI_SECTOR_SIZE], fifo_pos: 0, reading_fifo: false,
            pending_write_lba: None, sectors: BTreeMap::new(),
        }
    }

    fn raw_u32(&self, o: usize) -> u32 {
        u32::from_le_bytes([self.regs[o], self.regs[o + 1], self.regs[o + 2], self.regs[o + 3]])
    }

    fn set_raw_u32(&mut self, o: usize, val: u32) {
        self.regs[o..o + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn decode_lba(&self, arg: u32) -> Option<u32> {
        let sec = SDHCI_SECTOR_SIZE as u32;
        if self.high_capacity { Some(arg) } else if arg % sec == 0 { Some(arg / sec) } else { None }
    }

    fn finish_fifo_transfer(&mut self, clear_state_bit: u32) {
        let ps = self.raw_u32(SDHCI_REG_PRESENT_STATE) & !clear_state_bit;
        self.set_raw_u32(SDHCI_REG_PRESENT_STATE, ps);
        let st = self.raw_u32(SDHCI_REG_INT_STATUS) | SDHCI_INT_TRANSFER_COMPLETE;
        self.set_raw_u32(SDHCI_REG_INT_STATUS, st);
    }

    fn handle_command(&mut self, cmd_reg: u16) {
        if !self.card_present { return; }
        let cmd_idx = decode_sdhci_command_index(cmd_reg);
        let arg = self.raw_u32(SDHCI_REG_ARGUMENT);
        let is_acmd = self.app_cmd_next;
        self.app_cmd_next = false;

        let mut resp0 = 0u32;
        let mut int_bits = SDHCI_INT_CMD_COMPLETE;
        let err_to = SDHCI_INT_ERROR_SUMMARY | SDHCI_INT_CMD_TIMEOUT;
        if is_acmd && cmd_idx == SD_ACMD41_SD_SEND_OP_COND {
            resp0 = SD_OCR_BUSY_READY | (arg & 0x00FF_8000) | if self.high_capacity { SD_OCR_CCS_SDHC } else { 0 };
        } else {
            match cmd_idx {
                SD_CMD0_GO_IDLE_STATE | SD_CMD2_ALL_SEND_CID | SD_CMD7_SELECT_CARD => {}
                SD_CMD8_SEND_IF_COND => resp0 = arg & 0x0000_0FFF,
                SD_CMD55_APP_CMD => { self.app_cmd_next = true; resp0 = 1 << 5; }
                SD_CMD3_SEND_RELATIVE_ADDR => resp0 = (SDHCI_SIM_DEFAULT_RCA as u32) << 16,
                SD_CMD16_SET_BLOCKLEN if arg == (SDHCI_SECTOR_SIZE as u32) => {}
                SD_CMD17_READ_SINGLE_BLOCK => if let Some(lba) = self.decode_lba(arg) {
                    self.fifo = self.sectors.get(&lba).copied().unwrap_or([0u8; SDHCI_SECTOR_SIZE]);
                    self.fifo_pos = 0;
                    self.reading_fifo = true;
                    self.pending_write_lba = None;
                    let ps = self.raw_u32(SDHCI_REG_PRESENT_STATE) | SDHCI_STATE_BUFFER_READ_EN;
                    self.set_raw_u32(SDHCI_REG_PRESENT_STATE, ps);
                    int_bits |= SDHCI_INT_BUFFER_READ_READY;
                } else { int_bits = err_to; },
                SD_CMD24_WRITE_BLOCK => if let Some(lba) = self.decode_lba(arg) {
                    self.fifo = [0u8; SDHCI_SECTOR_SIZE];
                    self.fifo_pos = 0;
                    self.reading_fifo = false;
                    self.pending_write_lba = Some(lba);
                    let ps = self.raw_u32(SDHCI_REG_PRESENT_STATE) | SDHCI_STATE_BUFFER_WRITE_EN;
                    self.set_raw_u32(SDHCI_REG_PRESENT_STATE, ps);
                    int_bits |= SDHCI_INT_BUFFER_WRITE_READY;
                } else { int_bits = err_to; },
                _ => int_bits = err_to,
            }
        }
        self.set_raw_u32(SDHCI_REG_RESPONSE0, resp0);
        let cur = self.raw_u32(SDHCI_REG_INT_STATUS);
        self.set_raw_u32(SDHCI_REG_INT_STATUS, cur | int_bits);
    }
}

pub(crate) enum BarAperture {
    Mmio(Revocable<IoMem>),
    Simulated(SimulatedSdhciBar),
}

impl BarAperture {
    fn len(&self) -> Result<usize, KernReturn> {
        match self {
            Self::Mmio(rev) => Ok(rev.try_access().ok_or(KernReturn::Failure)?.len()),
            Self::Simulated(sim) => Ok(sim.regs.len()),
        }
    }

    fn read_u8(&self, off: usize) -> Result<u8, KernReturn> {
        match self {
            Self::Mmio(rev) => kfail(rev.try_access().ok_or(KernReturn::Failure)?.read_u8(off)),
            Self::Simulated(sim) => sim.regs.get(off).copied().ok_or(KernReturn::InvalidArgument),
        }
    }

    fn write_u8(&mut self, off: usize, val: u8) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(rev) => kfail(rev.try_access().ok_or(KernReturn::Failure)?.write_u8(off, val)),
            Self::Simulated(sim) => {
                if off >= sim.regs.len() { return Err(KernReturn::InvalidArgument); }
                if off == SDHCI_REG_SW_RESET && sim.card_present {
                    sim.regs[off] = 0;
                    if (val & SDHCI_RESET_ALL) != 0 {
                        sim.app_cmd_next = false;
                        sim.fifo_pos = 0;
                        sim.reading_fifo = false;
                        sim.pending_write_lba = None;
                        sim.set_raw_u32(SDHCI_REG_INT_STATUS, 0);
                    }
                } else {
                    sim.regs[off] = val;
                }
                Ok(())
            }
        }
    }

    fn read_u16(&self, off: usize) -> Result<u16, KernReturn> {
        match self {
            Self::Mmio(rev) => kfail(rev.try_access().ok_or(KernReturn::Failure)?.read_u16(off)),
            Self::Simulated(sim) => {
                if (off & 1) != 0 || off + 2 > sim.regs.len() { return Err(KernReturn::InvalidArgument); }
                Ok(u16::from_le_bytes([sim.regs[off], sim.regs[off + 1]]))
            }
        }
    }

    fn write_u16(&mut self, off: usize, mut val: u16) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(rev) => kfail(rev.try_access().ok_or(KernReturn::Failure)?.write_u16(off, val)),
            Self::Simulated(sim) => {
                if (off & 1) != 0 || off + 2 > sim.regs.len() { return Err(KernReturn::InvalidArgument); }
                if off == SDHCI_REG_CLOCK_CTL && sim.card_present && (val & SDHCI_CLOCK_INT_EN) != 0 {
                    val |= SDHCI_CLOCK_INT_STABLE;
                }
                sim.regs[off..off + 2].copy_from_slice(&val.to_le_bytes());
                if off == SDHCI_REG_COMMAND { sim.handle_command(val); }
                Ok(())
            }
        }
    }

    fn read_u32(&mut self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio(rev) => kfail(rev.try_access().ok_or(KernReturn::Failure)?.read_u32(off)),
            Self::Simulated(sim) => {
                if (off & 3) != 0 || off + 4 > sim.regs.len() { return Err(KernReturn::InvalidArgument); }
                if off == SDHCI_REG_BUFFER_DATA && sim.card_present && sim.reading_fifo && sim.fifo_pos + 4 <= SDHCI_SECTOR_SIZE {
                    let p = sim.fifo_pos;
                    let w = u32::from_le_bytes([sim.fifo[p], sim.fifo[p + 1], sim.fifo[p + 2], sim.fifo[p + 3]]);
                    sim.fifo_pos += 4;
                    if sim.fifo_pos == SDHCI_SECTOR_SIZE {
                        sim.reading_fifo = false;
                        sim.finish_fifo_transfer(SDHCI_STATE_BUFFER_READ_EN);
                    }
                    return Ok(w);
                }
                Ok(sim.raw_u32(off))
            }
        }
    }

    fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(rev) => kfail(rev.try_access().ok_or(KernReturn::Failure)?.write_u32(off, val)),
            Self::Simulated(sim) => {
                if (off & 3) != 0 || off + 4 > sim.regs.len() { return Err(KernReturn::InvalidArgument); }
                if off == SDHCI_REG_INT_STATUS && sim.card_present {
                    let cleared = sim.raw_u32(SDHCI_REG_INT_STATUS) & !val;
                    sim.set_raw_u32(SDHCI_REG_INT_STATUS, cleared);
                    return Ok(());
                }
                if off == SDHCI_REG_BUFFER_DATA && sim.card_present {
                    if let Some(lba) = sim.pending_write_lba {
                        let p = sim.fifo_pos;
                        if p + 4 <= SDHCI_SECTOR_SIZE {
                            sim.fifo[p..p + 4].copy_from_slice(&val.to_le_bytes());
                            sim.fifo_pos += 4;
                            if sim.fifo_pos == SDHCI_SECTOR_SIZE {
                                sim.sectors.insert(lba, sim.fifo);
                                sim.pending_write_lba = None;
                                sim.finish_fifo_transfer(SDHCI_STATE_BUFFER_WRITE_EN);
                            }
                            return Ok(());
                        }
                    }
                }
                sim.set_raw_u32(off, val);
                Ok(())
            }
        }
    }
}

pub(crate) struct SdhciHwState {
    pub(crate) bar0: BarAperture,
    pub(crate) _dma_page: Option<DmaCoherent<[u8; SDHCI_DMA_PAGE_BYTES]>>,
    pub(crate) dma_io: Option<IoMem>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) high_capacity: bool,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: SdhciTelemetry,
}

impl SdhciHwState {
    pub(crate) fn resolve_ready_arg(&self, lba: u32) -> Result<u32, KernReturn> {
        if !self.snap.card_ready { return Err(KernReturn::IoNoDevice); }
        if self.high_capacity {
            Ok(lba)
        } else {
            lba.checked_mul(SDHCI_SECTOR_SIZE as u32).ok_or(KernReturn::InvalidArgument)
        }
    }
}
