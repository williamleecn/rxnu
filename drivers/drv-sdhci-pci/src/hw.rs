//! `drv-sdhci-pci` internal SDHCI v2.00 BAR0 aperture, simulated host register model,
//! card enumeration (`CMD0/8/55+ACMD41/2/3/7/16`), PIO 512B block engine, and ADMA2 bounce staging.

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

fn bounded_sw_reset(bar0: &mut BarAperture, mask: u8) -> Result<(), KernReturn> {
    bar0.write_u8(SDHCI_REG_SW_RESET, mask)?;
    for _ in 0..SDHCI_POLL_LIMIT {
        if (bar0.read_u8(SDHCI_REG_SW_RESET)? & mask) == 0 { break; }
    }
    Ok(())
}

fn exec_nondata_cmd(bar0: &mut BarAperture, cmd_idx: u8, flags: u16, arg: u32) -> Result<Option<u32>, KernReturn> {
    let mut ready = false;
    for _ in 0..SDHCI_POLL_LIMIT {
        if (bar0.read_u32(SDHCI_REG_PRESENT_STATE)? & SDHCI_STATE_CMD_INHIBIT) == 0 { ready = true; break; }
    }
    if !ready { return Ok(None); }

    bar0.write_u32(SDHCI_REG_INT_STATUS, SDHCI_INT_ALL_CLEAR)?;
    bar0.write_u32(SDHCI_REG_ARGUMENT, arg)?;
    bar0.write_u16(SDHCI_REG_COMMAND, encode_sdhci_command(cmd_idx, flags))?;

    for _ in 0..SDHCI_POLL_LIMIT {
        let st = bar0.read_u32(SDHCI_REG_INT_STATUS)?;
        if (st & SDHCI_INT_ERROR_MASK) != 0 {
            bounded_sw_reset(bar0, SDHCI_RESET_CMD)?;
            bar0.write_u32(SDHCI_REG_INT_STATUS, SDHCI_INT_ALL_CLEAR)?;
            return Ok(None);
        }
        if (st & SDHCI_INT_CMD_COMPLETE) != 0 {
            bar0.write_u32(SDHCI_REG_INT_STATUS, SDHCI_INT_CMD_COMPLETE)?;
            return Ok(Some(bar0.read_u32(SDHCI_REG_RESPONSE0)?));
        }
    }
    Ok(None)
}

pub(crate) fn init_controller_and_card(
    bar0: &mut BarAperture,
    adma_iova_lo: Option<u32>,
) -> Result<(u16, u64, bool, bool, u16), KernReturn> {
    if bar0.len()? < SDHCI_BAR0_MIN_BYTES { return Err(KernReturn::NotSupported); }
    bounded_sw_reset(bar0, SDHCI_RESET_ALL)?;

    let clk_int = SDHCI_CLOCK_DEFAULT_DIV_SHIFTED | SDHCI_CLOCK_INT_EN;
    bar0.write_u16(SDHCI_REG_CLOCK_CTL, clk_int)?;
    for _ in 0..SDHCI_POLL_LIMIT {
        if (bar0.read_u16(SDHCI_REG_CLOCK_CTL)? & SDHCI_CLOCK_INT_STABLE) != 0 { break; }
    }
    bar0.write_u16(SDHCI_REG_CLOCK_CTL, clk_int | SDHCI_CLOCK_CARD_EN)?;
    bar0.write_u8(SDHCI_REG_POWER_CTL, SDHCI_POWER_ON_33V)?;
    bar0.write_u8(SDHCI_REG_TIMEOUT_CTL, SDHCI_TIMEOUT_MAX)?;
    bar0.write_u8(SDHCI_REG_HOST_CTL, 0)?;
    bar0.write_u32(SDHCI_REG_INT_ENABLE, SDHCI_INT_ENABLE_DEFAULT)?;
    bar0.write_u32(SDHCI_REG_SIGNAL_ENABLE, 0)?;
    bar0.write_u32(SDHCI_REG_INT_STATUS, SDHCI_INT_ALL_CLEAR)?;
    if let Some(iova_lo) = adma_iova_lo {
        bar0.write_u32(SDHCI_REG_ADMA_ADDR_LO, iova_lo)?;
        bar0.write_u32(SDHCI_REG_ADMA_ADDR_HI, 0)?;
    }

    let caps = (bar0.read_u32(SDHCI_REG_CAPABILITIES)? as u64)
        | ((bar0.read_u32(SDHCI_REG_CAPABILITIES_HI)? as u64) << 32);
    let spec = (bar0.read_u16(SDHCI_REG_HOST_VERSION)? & 0x00FF) + 1;

    if exec_nondata_cmd(bar0, SD_CMD0_GO_IDLE_STATE, SDHCI_CMD_FLAGS_NONE, 0)?.is_none() {
        return Ok((spec, caps, false, false, 0));
    }
    let _ = exec_nondata_cmd(bar0, SD_CMD8_SEND_IF_COND, SDHCI_CMD_FLAGS_R7, SD_CMD8_ARG_VHS_27_36)?;

    let mut ready_ocr: Option<u32> = None;
    for _ in 0..SDHCI_ACMD41_MAX_RETRIES {
        if exec_nondata_cmd(bar0, SD_CMD55_APP_CMD, SDHCI_CMD_FLAGS_R1, 0)?.is_none() {
            return Ok((spec, caps, false, false, 0));
        }
        let Some(ocr) = exec_nondata_cmd(bar0, SD_ACMD41_SD_SEND_OP_COND, SDHCI_CMD_FLAGS_R3, SD_ACMD41_ARG_HCS_33V)? else {
            return Ok((spec, caps, false, false, 0));
        };
        if (ocr & SD_OCR_BUSY_READY) != 0 { ready_ocr = Some(ocr); break; }
    }
    let Some(ocr) = ready_ocr else { return Ok((spec, caps, false, false, 0)); };
    let sdhc = (ocr & SD_OCR_CCS_SDHC) != 0;

    if exec_nondata_cmd(bar0, SD_CMD2_ALL_SEND_CID, SDHCI_CMD_FLAGS_R2, 0)?.is_none() {
        return Ok((spec, caps, false, false, 0));
    }
    let Some(r6) = exec_nondata_cmd(bar0, SD_CMD3_SEND_RELATIVE_ADDR, SDHCI_CMD_FLAGS_R6, 0)? else {
        return Ok((spec, caps, false, false, 0));
    };
    let rca = ((r6 >> 16) & 0xFFFF) as u16;
    if exec_nondata_cmd(bar0, SD_CMD7_SELECT_CARD, SDHCI_CMD_FLAGS_R1B, (rca as u32) << 16)?.is_none()
        || exec_nondata_cmd(bar0, SD_CMD16_SET_BLOCKLEN, SDHCI_CMD_FLAGS_R1, SDHCI_SECTOR_SIZE as u32)?.is_none()
    {
        return Ok((spec, caps, false, false, 0));
    }
    Ok((spec, caps, true, sdhc, rca))
}

fn wait_int_mask(bar0: &mut BarAperture, mask: u32) -> Result<u32, KernReturn> {
    for _ in 0..SDHCI_POLL_LIMIT {
        let st = bar0.read_u32(SDHCI_REG_INT_STATUS)?;
        if (st & SDHCI_INT_ERROR_MASK) != 0 {
            let _ = bounded_sw_reset(bar0, SDHCI_RESET_CMD | SDHCI_RESET_DATA);
            let _ = bar0.write_u32(SDHCI_REG_INT_STATUS, SDHCI_INT_ALL_CLEAR);
            return Err(KernReturn::Failure);
        }
        if (st & mask) != 0 { return Ok(st); }
    }
    Err(KernReturn::OperationTimedOut)
}

fn begin_pio_block_cmd(
    bar0: &mut BarAperture,
    card_arg: u32,
    trn_mode: u16,
    cmd_idx: u8,
    buf_int_flag: u32,
    buf_state_flag: u32,
) -> Result<(), KernReturn> {
    let inhibit = SDHCI_STATE_CMD_INHIBIT | SDHCI_STATE_DATA_INHIBIT;
    let mut free = false;
    for _ in 0..SDHCI_POLL_LIMIT {
        if (bar0.read_u32(SDHCI_REG_PRESENT_STATE)? & inhibit) == 0 { free = true; break; }
    }
    if !free { return Err(KernReturn::OperationTimedOut); }

    bar0.write_u32(SDHCI_REG_INT_STATUS, SDHCI_INT_ALL_CLEAR)?;
    bar0.write_u16(SDHCI_REG_BLOCK_SIZE, SDHCI_SECTOR_SIZE as u16)?;
    bar0.write_u16(SDHCI_REG_BLOCK_COUNT, 1)?;
    bar0.write_u32(SDHCI_REG_ARGUMENT, card_arg)?;
    bar0.write_u16(SDHCI_REG_TRANSFER_MODE, trn_mode)?;
    bar0.write_u16(SDHCI_REG_COMMAND, encode_sdhci_command(cmd_idx, SDHCI_CMD_DATA_PRESENT | SDHCI_CMD_FLAGS_R1))?;

    wait_int_mask(bar0, SDHCI_INT_CMD_COMPLETE)?;
    bar0.write_u32(SDHCI_REG_INT_STATUS, SDHCI_INT_CMD_COMPLETE)?;

    for _ in 0..SDHCI_POLL_LIMIT {
        let st = bar0.read_u32(SDHCI_REG_INT_STATUS)?;
        if (st & SDHCI_INT_ERROR_MASK) != 0 {
            let _ = bounded_sw_reset(bar0, SDHCI_RESET_CMD | SDHCI_RESET_DATA);
            let _ = bar0.write_u32(SDHCI_REG_INT_STATUS, SDHCI_INT_ALL_CLEAR);
            return Err(KernReturn::Failure);
        }
        let ps = bar0.read_u32(SDHCI_REG_PRESENT_STATE)?;
        if (st & buf_int_flag) != 0 || (ps & buf_state_flag) != 0 {
            bar0.write_u32(SDHCI_REG_INT_STATUS, buf_int_flag)?;
            return Ok(());
        }
    }
    Err(KernReturn::OperationTimedOut)
}

pub(crate) fn pio_read_sector512(bar0: &mut BarAperture, card_arg: u32, dst: &mut [u8; SDHCI_SECTOR_SIZE]) -> Result<(), KernReturn> {
    begin_pio_block_cmd(
        bar0, card_arg, SDHCI_TRNS_READ | SDHCI_TRNS_BLK_CNT_EN,
        SD_CMD17_READ_SINGLE_BLOCK, SDHCI_INT_BUFFER_READ_READY, SDHCI_STATE_BUFFER_READ_EN,
    )?;
    for i in 0..SDHCI_PIO_WORDS_PER_SECTOR {
        let word = bar0.read_u32(SDHCI_REG_BUFFER_DATA)?;
        dst[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    wait_int_mask(bar0, SDHCI_INT_TRANSFER_COMPLETE)?;
    bar0.write_u32(SDHCI_REG_INT_STATUS, SDHCI_INT_TRANSFER_COMPLETE | SDHCI_INT_BUFFER_READ_READY)
}

pub(crate) fn pio_write_sector512(bar0: &mut BarAperture, card_arg: u32, src: &[u8; SDHCI_SECTOR_SIZE]) -> Result<(), KernReturn> {
    begin_pio_block_cmd(
        bar0, card_arg, SDHCI_TRNS_BLK_CNT_EN,
        SD_CMD24_WRITE_BLOCK, SDHCI_INT_BUFFER_WRITE_READY, SDHCI_STATE_BUFFER_WRITE_EN,
    )?;
    for i in 0..SDHCI_PIO_WORDS_PER_SECTOR {
        let o = i * 4;
        bar0.write_u32(SDHCI_REG_BUFFER_DATA, u32::from_le_bytes([src[o], src[o + 1], src[o + 2], src[o + 3]]))?;
    }
    wait_int_mask(bar0, SDHCI_INT_TRANSFER_COMPLETE)?;
    bar0.write_u32(SDHCI_REG_INT_STATUS, SDHCI_INT_TRANSFER_COMPLETE | SDHCI_INT_BUFFER_WRITE_READY)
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
