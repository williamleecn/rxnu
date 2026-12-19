#![forbid(unsafe_code)]

//! BAR0 MMIO / simulated QEMU `edu` (`1234:11e8`) aperture, DMA poll helpers, and `EduHwState`.

use crate::*;
use alloc::boxed::Box;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

#[inline]
pub(crate) fn make_init_snap(hw_ident: u32, liveness_ok: bool) -> EduTelemetry {
    EduTelemetry {
        online: true,
        vtd_domain_id: VTD_EDU_DOMAIN_ID,
        iova_base: EDU_DMA_IOVA_BASE,
        hw_ident,
        liveness_ok,
        factorial_ops: 0,
        dma_transfers: 0,
        dma_bytes: 0,
    }
}

#[inline]
pub(crate) fn pause_for_hw_poll(use_hw_delay: bool, divisor: u64) {
    if !use_hw_delay {
        core::hint::spin_loop();
        return;
    }
    let hz = rxnu_hal::time::tsc_freq_hz();
    if hz == 0 || divisor == 0 {
        core::hint::spin_loop();
        return;
    }
    let wait_ticks = (hz / divisor).max(1);
    let start = rxnu_hal::time::read_tsc();
    for _ in 0..65_536 {
        if rxnu_hal::time::read_tsc().wrapping_sub(start) >= wait_ticks {
            break;
        }
        core::hint::spin_loop();
    }
}

pub(crate) fn read_iomem_bytes(
    mmio: &IoMem,
    offset: usize,
    dst: &mut [u8],
) -> Result<(), KernReturn> {
    let (total, mut done) = (dst.len(), 0usize);
    while done < total && (((offset + done) & 7) != 0 || (total - done) < 8) {
        dst[done] = kfail(mmio.read_u8(offset + done))?;
        done += 1;
    }
    while (total - done) >= 8 {
        let word = kfail(mmio.read_u64(offset + done))?;
        dst[done..done + 8].copy_from_slice(&word.to_le_bytes());
        done += 8;
    }
    while done < total {
        dst[done] = kfail(mmio.read_u8(offset + done))?;
        done += 1;
    }
    Ok(())
}

pub(crate) fn write_iomem_bytes(
    mmio: &IoMem,
    offset: usize,
    src: &[u8],
) -> Result<(), KernReturn> {
    let (total, mut done) = (src.len(), 0usize);
    while done < total && (((offset + done) & 7) != 0 || (total - done) < 8) {
        kfail(mmio.write_u8(offset + done, src[done]))?;
        done += 1;
    }
    while (total - done) >= 8 {
        let s = &src[done..done + 8];
        let word = u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
        kfail(mmio.write_u64(offset + done, word))?;
        done += 8;
    }
    while done < total {
        kfail(mmio.write_u8(offset + done, src[done]))?;
        done += 1;
    }
    Ok(())
}

#[inline]
fn wrapping_factorial_u32(n: u32) -> u32 {
    let (mut acc, mut i) = (1u32, 2u32);
    while i <= n {
        acc = acc.wrapping_mul(i);
        i += 1;
    }
    acc
}

pub(crate) struct SimulatedEduBar {
    regs: [u8; EDU_MMIO_REG_MIN_BYTES],
    sram: [u8; EDU_SRAM_WINDOW_BYTES],
    pub(crate) dma_bounce: [u8; EDU_DMA_PAGE_BYTES],
    responsive: bool,
    pending_fact_polls: u8,
    pending_fact_result: u32,
    pending_dma_polls: u8,
}

impl SimulatedEduBar {
    pub(crate) fn new(hw_ident: u32, responsive: bool) -> Self {
        let mut regs = [0u8; EDU_MMIO_REG_MIN_BYTES];
        regs[EDU_REG_IDENT..EDU_REG_IDENT + 4].copy_from_slice(&hw_ident.to_le_bytes());
        if !responsive {
            regs[EDU_REG_STATUS..EDU_REG_STATUS + 4]
                .copy_from_slice(&EDU_STATUS_COMPUTING.to_le_bytes());
        }
        Self {
            regs,
            sram: [0u8; EDU_SRAM_WINDOW_BYTES],
            dma_bounce: [0u8; EDU_DMA_PAGE_BYTES],
            responsive,
            pending_fact_polls: 0,
            pending_fact_result: 1,
            pending_dma_polls: 0,
        }
    }

    fn raw_u32(&self, o: usize) -> u32 {
        let r = &self.regs[o..o + 4];
        u32::from_le_bytes([r[0], r[1], r[2], r[3]])
    }

    fn set_raw_u32(&mut self, o: usize, val: u32) {
        self.regs[o..o + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn raw_u64(&self, o: usize) -> u64 {
        let r = &self.regs[o..o + 8];
        u64::from_le_bytes([r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]])
    }

    fn set_raw_u64(&mut self, o: usize, val: u64) {
        self.regs[o..o + 8].copy_from_slice(&val.to_le_bytes());
    }

    fn check_window(
        addr: u64,
        base: u64,
        cap: usize,
        cnt: usize,
    ) -> Result<(usize, usize), KernReturn> {
        let off = addr
            .checked_sub(base)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(KernReturn::InvalidArgument)?;
        let end = off.checked_add(cnt).ok_or(KernReturn::InvalidArgument)?;
        if end > cap {
            return Err(KernReturn::InvalidArgument);
        }
        Ok((off, end))
    }

    fn execute_dma(&mut self, cmd: u64) -> Result<(), KernReturn> {
        let (src, dst) = (self.raw_u64(EDU_REG_DMA_SRC), self.raw_u64(EDU_REG_DMA_DST));
        let cnt =
            usize::try_from(self.raw_u64(EDU_REG_DMA_CNT)).map_err(|_| KernReturn::InvalidArgument)?;
        if (cmd & EDU_DMA_CMD_DIR_TO_RAM) == 0 {
            let (b0, b1) = Self::check_window(src, EDU_DMA_IOVA_BASE, EDU_DMA_PAGE_BYTES, cnt)?;
            let (s0, s1) =
                Self::check_window(dst, EDU_SRAM_BASE_OFFSET as u64, EDU_SRAM_WINDOW_BYTES, cnt)?;
            self.sram[s0..s1].copy_from_slice(&self.dma_bounce[b0..b1]);
        } else {
            let (s0, s1) =
                Self::check_window(src, EDU_SRAM_BASE_OFFSET as u64, EDU_SRAM_WINDOW_BYTES, cnt)?;
            let (b0, b1) = Self::check_window(dst, EDU_DMA_IOVA_BASE, EDU_DMA_PAGE_BYTES, cnt)?;
            self.dma_bounce[b0..b1].copy_from_slice(&self.sram[s0..s1]);
        }
        Ok(())
    }
}

pub(crate) enum BarAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedEduBar>),
}

impl BarAperture {
    pub(crate) fn read_u32(&mut self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio(rev) => kfail(rev.try_access().ok_or(KernReturn::Failure)?.read_u32(off)),
            Self::Simulated(sim) => {
                if (off & 3) != 0 || off >= EDU_REG_DMA_SRC || off + 4 > sim.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                if off == EDU_REG_STATUS && sim.responsive && sim.pending_fact_polls > 0 {
                    let cur = sim.raw_u32(EDU_REG_STATUS);
                    sim.pending_fact_polls -= 1;
                    if sim.pending_fact_polls == 0 {
                        let res = sim.pending_fact_result;
                        sim.set_raw_u32(EDU_REG_FACTORIAL, res);
                        sim.set_raw_u32(EDU_REG_STATUS, cur & !EDU_STATUS_COMPUTING);
                        if (cur & EDU_STATUS_IRQFACT) != 0 {
                            let intr = sim.raw_u32(EDU_REG_INTR_STATUS) | EDU_INTR_FACTORIAL;
                            sim.set_raw_u32(EDU_REG_INTR_STATUS, intr);
                        }
                    }
                    return Ok(cur);
                }
                Ok(sim.raw_u32(off))
            }
        }
    }

    pub(crate) fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(rev) => {
                kfail(rev.try_access().ok_or(KernReturn::Failure)?.write_u32(off, val))
            }
            Self::Simulated(sim) => {
                if (off & 3) != 0 || off >= EDU_REG_DMA_SRC || off + 4 > sim.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                match off {
                    EDU_REG_IDENT | EDU_REG_INTR_STATUS => {}
                    EDU_REG_LIVENESS => {
                        sim.set_raw_u32(EDU_REG_LIVENESS, if sim.responsive { !val } else { val })
                    }
                    EDU_REG_FACTORIAL => {
                        let st = sim.raw_u32(EDU_REG_STATUS);
                        if (st & EDU_STATUS_COMPUTING) == 0 {
                            sim.set_raw_u32(EDU_REG_STATUS, st | EDU_STATUS_COMPUTING);
                            if sim.responsive {
                                sim.pending_fact_result = wrapping_factorial_u32(val);
                                sim.pending_fact_polls = 1;
                            }
                        }
                    }
                    EDU_REG_STATUS => {
                        let cur = sim.raw_u32(EDU_REG_STATUS) & EDU_STATUS_COMPUTING;
                        sim.set_raw_u32(EDU_REG_STATUS, cur | (val & EDU_STATUS_IRQFACT));
                    }
                    EDU_REG_INTR_RAISE => {
                        let intr = sim.raw_u32(EDU_REG_INTR_STATUS) | val;
                        sim.set_raw_u32(EDU_REG_INTR_STATUS, intr);
                    }
                    EDU_REG_INTR_ACK => {
                        let intr = sim.raw_u32(EDU_REG_INTR_STATUS) & !val;
                        sim.set_raw_u32(EDU_REG_INTR_STATUS, intr);
                    }
                    _ => sim.set_raw_u32(off, val),
                }
                Ok(())
            }
        }
    }

    pub(crate) fn read_u64(&mut self, off: usize) -> Result<u64, KernReturn> {
        match self {
            Self::Mmio(rev) => kfail(rev.try_access().ok_or(KernReturn::Failure)?.read_u64(off)),
            Self::Simulated(sim) => {
                if (off & 7) != 0 || off < EDU_REG_DMA_SRC || off + 8 > sim.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                if off == EDU_REG_DMA_CMD && sim.responsive && sim.pending_dma_polls > 0 {
                    let cur = sim.raw_u64(EDU_REG_DMA_CMD);
                    sim.pending_dma_polls -= 1;
                    if sim.pending_dma_polls == 0 {
                        sim.set_raw_u64(EDU_REG_DMA_CMD, cur & !EDU_DMA_CMD_START);
                        if (cur & EDU_DMA_CMD_IRQ) != 0 {
                            let intr = sim.raw_u32(EDU_REG_INTR_STATUS) | EDU_INTR_DMA;
                            sim.set_raw_u32(EDU_REG_INTR_STATUS, intr);
                        }
                    }
                    return Ok(cur);
                }
                Ok(sim.raw_u64(off))
            }
        }
    }

    pub(crate) fn write_u64(&mut self, off: usize, val: u64) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(rev) => {
                kfail(rev.try_access().ok_or(KernReturn::Failure)?.write_u64(off, val))
            }
            Self::Simulated(sim) => {
                if (off & 7) != 0 || off < EDU_REG_DMA_SRC || off + 8 > sim.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                match off {
                    EDU_REG_DMA_SRC | EDU_REG_DMA_DST | EDU_REG_DMA_CNT => {
                        if (sim.raw_u64(EDU_REG_DMA_CMD) & EDU_DMA_CMD_START) == 0 {
                            sim.set_raw_u64(off, val);
                        }
                    }
                    EDU_REG_DMA_CMD => {
                        if (val & EDU_DMA_CMD_START) != 0 {
                            sim.set_raw_u64(EDU_REG_DMA_CMD, val);
                            if sim.responsive {
                                sim.execute_dma(val)?;
                                sim.pending_dma_polls = 1;
                            }
                        }
                    }
                    _ => sim.set_raw_u64(off, val),
                }
                Ok(())
            }
        }
    }
}

pub(crate) fn probe_ident_and_liveness(bar0: &mut BarAperture) -> Result<(u32, bool), KernReturn> {
    let hw_ident = bar0.read_u32(EDU_REG_IDENT)?;
    bar0.write_u32(EDU_REG_LIVENESS, EDU_LIVENESS_PROBE_DEFAULT)?;
    let inverted = bar0.read_u32(EDU_REG_LIVENESS)?;
    Ok((hw_ident, inverted == !EDU_LIVENESS_PROBE_DEFAULT))
}

pub(crate) fn program_and_poll_dma(
    bar0: &mut BarAperture,
    src_addr: u64,
    dst_addr: u64,
    byte_cnt: u64,
    cmd: u64,
    use_hw_delay: bool,
) -> Result<(), KernReturn> {
    bar0.write_u64(EDU_REG_DMA_SRC, src_addr)?;
    bar0.write_u64(EDU_REG_DMA_DST, dst_addr)?;
    bar0.write_u64(EDU_REG_DMA_CNT, byte_cnt)?;
    bar0.write_u64(EDU_REG_DMA_CMD, cmd)?;
    for _ in 0..EDU_DMA_POLL_LIMIT {
        if (bar0.read_u64(EDU_REG_DMA_CMD)? & EDU_DMA_CMD_START) == 0 {
            return Ok(());
        }
        pause_for_hw_poll(use_hw_delay, 40_000);
    }
    Err(KernReturn::OperationTimedOut)
}

pub(crate) struct EduHwState {
    pub(crate) bar0: BarAperture,
    pub(crate) _dma_page: Option<DmaCoherent<[u8; EDU_DMA_PAGE_BYTES]>>,
    pub(crate) dma_io: Option<IoMem>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) dma_bus_addr: u64,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: EduTelemetry,
}
