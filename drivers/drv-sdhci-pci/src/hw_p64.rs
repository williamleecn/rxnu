#![forbid(unsafe_code)]

//! `drv-sdhci-pci` SDHCI v2.00 card enumeration (`CMD0/8/55+ACMD41/2/3/7/16`) & PIO 512B block engine
//! (extracted from `hw.rs`).

use rxnu_mach::KernReturn;

use super::BarAperture;
use crate::consts::*;

fn bounded_sw_reset(bar0: &mut BarAperture, mask: u8) -> Result<(), KernReturn> {
    bar0.write_u8(SDHCI_REG_SW_RESET, mask)?;
    for _ in 0..SDHCI_POLL_LIMIT {
        if (bar0.read_u8(SDHCI_REG_SW_RESET)? & mask) == 0 {
            break;
        }
    }
    Ok(())
}

fn exec_nondata_cmd(
    bar0: &mut BarAperture,
    cmd_idx: u8,
    flags: u16,
    arg: u32,
) -> Result<Option<u32>, KernReturn> {
    let mut ready = false;
    for _ in 0..SDHCI_POLL_LIMIT {
        if (bar0.read_u32(SDHCI_REG_PRESENT_STATE)? & SDHCI_STATE_CMD_INHIBIT) == 0 {
            ready = true;
            break;
        }
    }
    if !ready {
        return Ok(None);
    }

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
    if bar0.len()? < SDHCI_BAR0_MIN_BYTES {
        return Err(KernReturn::NotSupported);
    }
    bounded_sw_reset(bar0, SDHCI_RESET_ALL)?;

    let clk_int = SDHCI_CLOCK_DEFAULT_DIV_SHIFTED | SDHCI_CLOCK_INT_EN;
    bar0.write_u16(SDHCI_REG_CLOCK_CTL, clk_int)?;
    for _ in 0..SDHCI_POLL_LIMIT {
        if (bar0.read_u16(SDHCI_REG_CLOCK_CTL)? & SDHCI_CLOCK_INT_STABLE) != 0 {
            break;
        }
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
    let _ = exec_nondata_cmd(
        bar0,
        SD_CMD8_SEND_IF_COND,
        SDHCI_CMD_FLAGS_R7,
        SD_CMD8_ARG_VHS_27_36,
    )?;

    let mut ready_ocr: Option<u32> = None;
    for _ in 0..SDHCI_ACMD41_MAX_RETRIES {
        if exec_nondata_cmd(bar0, SD_CMD55_APP_CMD, SDHCI_CMD_FLAGS_R1, 0)?.is_none() {
            return Ok((spec, caps, false, false, 0));
        }
        let Some(ocr) = exec_nondata_cmd(
            bar0,
            SD_ACMD41_SD_SEND_OP_COND,
            SDHCI_CMD_FLAGS_R3,
            SD_ACMD41_ARG_HCS_33V,
        )?
        else {
            return Ok((spec, caps, false, false, 0));
        };
        if (ocr & SD_OCR_BUSY_READY) != 0 {
            ready_ocr = Some(ocr);
            break;
        }
    }
    let Some(ocr) = ready_ocr else {
        return Ok((spec, caps, false, false, 0));
    };
    let sdhc = (ocr & SD_OCR_CCS_SDHC) != 0;

    if exec_nondata_cmd(bar0, SD_CMD2_ALL_SEND_CID, SDHCI_CMD_FLAGS_R2, 0)?.is_none() {
        return Ok((spec, caps, false, false, 0));
    }
    let Some(r6) = exec_nondata_cmd(bar0, SD_CMD3_SEND_RELATIVE_ADDR, SDHCI_CMD_FLAGS_R6, 0)?
    else {
        return Ok((spec, caps, false, false, 0));
    };
    let rca = ((r6 >> 16) & 0xFFFF) as u16;
    if exec_nondata_cmd(
        bar0,
        SD_CMD7_SELECT_CARD,
        SDHCI_CMD_FLAGS_R1B,
        (rca as u32) << 16,
    )?
    .is_none()
        || exec_nondata_cmd(
            bar0,
            SD_CMD16_SET_BLOCKLEN,
            SDHCI_CMD_FLAGS_R1,
            SDHCI_SECTOR_SIZE as u32,
        )?
        .is_none()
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
        if (st & mask) != 0 {
            return Ok(st);
        }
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
        if (bar0.read_u32(SDHCI_REG_PRESENT_STATE)? & inhibit) == 0 {
            free = true;
            break;
        }
    }
    if !free {
        return Err(KernReturn::OperationTimedOut);
    }

    bar0.write_u32(SDHCI_REG_INT_STATUS, SDHCI_INT_ALL_CLEAR)?;
    bar0.write_u16(SDHCI_REG_BLOCK_SIZE, SDHCI_SECTOR_SIZE as u16)?;
    bar0.write_u16(SDHCI_REG_BLOCK_COUNT, 1)?;
    bar0.write_u32(SDHCI_REG_ARGUMENT, card_arg)?;
    bar0.write_u16(SDHCI_REG_TRANSFER_MODE, trn_mode)?;
    bar0.write_u16(
        SDHCI_REG_COMMAND,
        encode_sdhci_command(cmd_idx, SDHCI_CMD_DATA_PRESENT | SDHCI_CMD_FLAGS_R1),
    )?;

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

pub(crate) fn pio_read_sector512(
    bar0: &mut BarAperture,
    card_arg: u32,
    dst: &mut [u8; SDHCI_SECTOR_SIZE],
) -> Result<(), KernReturn> {
    begin_pio_block_cmd(
        bar0,
        card_arg,
        SDHCI_TRNS_READ | SDHCI_TRNS_BLK_CNT_EN,
        SD_CMD17_READ_SINGLE_BLOCK,
        SDHCI_INT_BUFFER_READ_READY,
        SDHCI_STATE_BUFFER_READ_EN,
    )?;
    for i in 0..SDHCI_PIO_WORDS_PER_SECTOR {
        let word = bar0.read_u32(SDHCI_REG_BUFFER_DATA)?;
        dst[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    wait_int_mask(bar0, SDHCI_INT_TRANSFER_COMPLETE)?;
    bar0.write_u32(
        SDHCI_REG_INT_STATUS,
        SDHCI_INT_TRANSFER_COMPLETE | SDHCI_INT_BUFFER_READ_READY,
    )
}

pub(crate) fn pio_write_sector512(
    bar0: &mut BarAperture,
    card_arg: u32,
    src: &[u8; SDHCI_SECTOR_SIZE],
) -> Result<(), KernReturn> {
    begin_pio_block_cmd(
        bar0,
        card_arg,
        SDHCI_TRNS_BLK_CNT_EN,
        SD_CMD24_WRITE_BLOCK,
        SDHCI_INT_BUFFER_WRITE_READY,
        SDHCI_STATE_BUFFER_WRITE_EN,
    )?;
    for i in 0..SDHCI_PIO_WORDS_PER_SECTOR {
        let o = i * 4;
        bar0.write_u32(
            SDHCI_REG_BUFFER_DATA,
            u32::from_le_bytes([src[o], src[o + 1], src[o + 2], src[o + 3]]),
        )?;
    }
    wait_int_mask(bar0, SDHCI_INT_TRANSFER_COMPLETE)?;
    bar0.write_u32(
        SDHCI_REG_INT_STATUS,
        SDHCI_INT_TRANSFER_COMPLETE | SDHCI_INT_BUFFER_WRITE_READY,
    )
}
