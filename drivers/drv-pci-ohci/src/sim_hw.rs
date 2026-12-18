#![forbid(unsafe_code)]

//! OHCI 1.0a BAR0 Hardware/Simulated Aperture, Control `ED`/`TD` List Model, and Hardware Init State.

use alloc::boxed::Box;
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
pub(crate) fn make_init_snap(
    revision: u8,
    num_ports: u8,
    connected_ports_mask: u8,
) -> OhciTelemetry {
    OhciTelemetry {
        online: true,
        vtd_domain_id: VTD_OHCI_DOMAIN_ID,
        iova_base: OHCI_DMA_IOVA_BASE,
        revision,
        num_ports,
        connected_ports_mask,
        hcca_frame_samples: 0,
        control_xfers: 0,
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
    let (wait_ticks, start) = ((hz / divisor).max(1), rxnu_hal::time::read_tsc());
    for _ in 0..65_536 {
        if rxnu_hal::time::read_tsc().wrapping_sub(start) >= wait_ticks {
            break;
        }
        core::hint::spin_loop();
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

pub(crate) struct SimulatedOhciBar {
    regs: [u8; OHCI_BAR0_MIN_BYTES],
    dma_page: [u8; OHCI_DMA_PAGE_BYTES],
    frame_counter: u16,
}

impl SimulatedOhciBar {
    pub(crate) fn new(revision: u8, num_ports: u8, connected_mask: u8) -> Self {
        let mut regs = [0u8; OHCI_BAR0_MIN_BYTES];
        let clamped = num_ports.clamp(1, OHCI_MAX_PORTS);
        regs[OHCI_REG_REVISION..OHCI_REG_REVISION + 4]
            .copy_from_slice(&(revision as u32).to_le_bytes());
        regs[OHCI_REG_FM_INTERVAL..OHCI_REG_FM_INTERVAL + 4]
            .copy_from_slice(&OHCI_FM_INTERVAL_DEFAULT.to_le_bytes());
        regs[OHCI_REG_RH_DESC_A..OHCI_REG_RH_DESC_A + 4]
            .copy_from_slice(&(clamped as u32).to_le_bytes());
        for i in 0..clamped {
            if (connected_mask & (1u8 << i)) != 0 {
                let off = OHCI_REG_RH_PORT_STATUS0 + (i as usize) * 4;
                regs[off..off + 4].copy_from_slice(&OHCI_RHPS_CCS.to_le_bytes());
            }
        }
        Self {
            regs,
            dma_page: [0u8; OHCI_DMA_PAGE_BYTES],
            frame_counter: 0,
        }
    }

    fn raw_u32(&self, off: usize) -> u32 {
        let r = &self.regs[off..off + 4];
        u32::from_le_bytes([r[0], r[1], r[2], r[3]])
    }

    fn set_raw_u32(&mut self, off: usize, val: u32) {
        self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn iova_off(iova: u32, len: usize) -> Option<usize> {
        let off = iova.checked_sub(OHCI_DMA_IOVA_BASE as u32)? as usize;
        (off.checked_add(len)? <= OHCI_DMA_PAGE_BYTES).then_some(off)
    }

    fn soft_reset(&mut self) {
        let (rev, desc_a) = (
            self.raw_u32(OHCI_REG_REVISION),
            self.raw_u32(OHCI_REG_RH_DESC_A),
        );
        let ndp = ((desc_a & OHCI_RHA_NDP_MASK) as usize).clamp(1, OHCI_MAX_PORTS as usize);
        let mut ccs = [0u32; OHCI_MAX_PORTS as usize];
        for (i, slot) in ccs.iter_mut().enumerate().take(ndp) {
            *slot = self.raw_u32(OHCI_REG_RH_PORT_STATUS0 + i * 4) & OHCI_RHPS_CCS;
        }
        self.regs = [0u8; OHCI_BAR0_MIN_BYTES];
        self.set_raw_u32(OHCI_REG_REVISION, rev);
        self.set_raw_u32(OHCI_REG_FM_INTERVAL, OHCI_FM_INTERVAL_DEFAULT);
        self.set_raw_u32(OHCI_REG_RH_DESC_A, desc_a);
        for (i, &c) in ccs.iter().enumerate().take(ndp) {
            self.set_raw_u32(OHCI_REG_RH_PORT_STATUS0 + i * 4, c);
        }
    }

    fn find_enabled_connected_port(&self) -> Option<u8> {
        let ndp =
            ((self.raw_u32(OHCI_REG_RH_DESC_A) & OHCI_RHA_NDP_MASK) as u8).clamp(1, OHCI_MAX_PORTS);
        (0..ndp).find(|&i| {
            let st = self.raw_u32(OHCI_REG_RH_PORT_STATUS0 + (i as usize) * 4);
            (st & (OHCI_RHPS_CCS | OHCI_RHPS_PES)) == (OHCI_RHPS_CCS | OHCI_RHPS_PES)
        })
    }

    fn process_control_list(&mut self) {
        let ctrl = self.raw_u32(OHCI_REG_CONTROL);
        if (ctrl & OHCI_CTRL_HCFS_MASK) != OHCI_CTRL_HCFS_OPERATIONAL
            || (ctrl & OHCI_CTRL_CLE) == 0
        {
            return;
        }
        let ed_iova = self.raw_u32(OHCI_REG_CONTROL_HEAD_ED) & OHCI_ED_PTR_MASK;
        let Some(ed_off) = Self::iova_off(ed_iova, OhciEdWire::SIZE) else { return };
        let Some(mut ed) =
            OhciEdWire::decode(&self.dma_page[ed_off..ed_off + OhciEdWire::SIZE])
        else {
            return;
        };
        if (ed.control & OHCI_ED_SKIP) != 0 || (ed.head_p & OHCI_ED_HEAD_HALTED) != 0 {
            return;
        }
        let Some(active_port) = self.find_enabled_connected_port() else {
            ed.head_p |= OHCI_ED_HEAD_HALTED;
            self.dma_page[ed_off..ed_off + OhciEdWire::SIZE].copy_from_slice(&ed.encode());
            self.set_raw_u32(
                OHCI_REG_INTR_STATUS,
                self.raw_u32(OHCI_REG_INTR_STATUS) | OHCI_INTR_WDH,
            );
            return;
        };

        for _ in 0..8 {
            let (head_ptr, tail_ptr) = (ed.head_p & OHCI_ED_PTR_MASK, ed.tail_p & OHCI_ED_PTR_MASK);
            if head_ptr == tail_ptr || head_ptr == 0 {
                break;
            }
            let Some(td_off) = Self::iova_off(head_ptr, OhciTdWire::SIZE) else {
                ed.head_p |= OHCI_ED_HEAD_HALTED;
                break;
            };
            let Some(mut td) =
                OhciTdWire::decode(&self.dma_page[td_off..td_off + OhciTdWire::SIZE])
            else {
                break;
            };
            if ((td.control >> OHCI_TD_DP_SHIFT) & 0x3) == OHCI_TD_DP_IN
                && td.cbp != 0
                && td.be >= td.cbp
            {
                let xfer_len = ((td.be - td.cbp + 1) as usize).min(USB_DEVICE_DESC_BYTES);
                if let Some(buf_off) = Self::iova_off(td.cbp, xfer_len) {
                    let desc = synthesized_usb11_device_desc(active_port);
                    self.dma_page[buf_off..buf_off + xfer_len].copy_from_slice(&desc[..xfer_len]);
                }
            }
            let (next_td, prev_done) =
                (td.next_td & OHCI_ED_PTR_MASK, self.raw_u32(OHCI_REG_DONE_HEAD));
            td.control &= !(0x0Fu32 << OHCI_TD_CC_SHIFT);
            td.cbp = 0;
            td.next_td = prev_done;
            self.dma_page[td_off..td_off + OhciTdWire::SIZE].copy_from_slice(&td.encode());
            self.set_raw_u32(OHCI_REG_DONE_HEAD, head_ptr);
            self.dma_page[OHCI_HCCA_DONE_HEAD_OFFSET..OHCI_HCCA_DONE_HEAD_OFFSET + 4]
                .copy_from_slice(&head_ptr.to_le_bytes());
            ed.head_p = next_td | (ed.head_p & OHCI_ED_HEAD_CARRY);
        }
        self.dma_page[ed_off..ed_off + OhciEdWire::SIZE].copy_from_slice(&ed.encode());
        self.set_raw_u32(
            OHCI_REG_INTR_STATUS,
            self.raw_u32(OHCI_REG_INTR_STATUS) | OHCI_INTR_WDH,
        );
    }
}

pub(crate) enum BarAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedOhciBar>),
}

impl BarAperture {
    pub(crate) fn read_u32(&mut self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio(rev) => kfail(rev.try_access().ok_or(KernReturn::Failure)?.read_u32(off)),
            Self::Simulated(sim) => {
                if (off & 3) != 0 || off + 4 > sim.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                if off == OHCI_REG_FM_NUMBER
                    && (sim.raw_u32(OHCI_REG_CONTROL) & OHCI_CTRL_HCFS_MASK)
                        == OHCI_CTRL_HCFS_OPERATIONAL
                {
                    sim.frame_counter = sim.frame_counter.wrapping_add(1);
                    sim.set_raw_u32(OHCI_REG_FM_NUMBER, sim.frame_counter as u32);
                    sim.dma_page[OHCI_HCCA_FRAME_NUM_OFFSET..OHCI_HCCA_FRAME_NUM_OFFSET + 2]
                        .copy_from_slice(&sim.frame_counter.to_le_bytes());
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
                if (off & 3) != 0 || off + 4 > sim.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                let max_port_end = OHCI_REG_RH_PORT_STATUS0 + (OHCI_MAX_PORTS as usize) * 4;
                match off {
                    OHCI_REG_REVISION
                    | OHCI_REG_DONE_HEAD
                    | OHCI_REG_FM_NUMBER
                    | OHCI_REG_RH_DESC_A => {}
                    OHCI_REG_CMD_STATUS => {
                        if (val & OHCI_CMD_HCR) != 0 {
                            sim.soft_reset();
                        } else if (val & OHCI_CMD_CLF) != 0 {
                            sim.process_control_list();
                        }
                    }
                    OHCI_REG_INTR_STATUS => sim.set_raw_u32(off, sim.raw_u32(off) & !val),
                    OHCI_REG_INTR_ENABLE => sim.set_raw_u32(off, sim.raw_u32(off) | val),
                    OHCI_REG_INTR_DISABLE => {
                        sim.set_raw_u32(
                            OHCI_REG_INTR_ENABLE,
                            sim.raw_u32(OHCI_REG_INTR_ENABLE) & !val,
                        );
                    }
                    OHCI_REG_HCCA => sim.set_raw_u32(OHCI_REG_HCCA, val & 0xFFFF_FF00),
                    OHCI_REG_CONTROL_HEAD_ED | OHCI_REG_BULK_HEAD_ED => {
                        sim.set_raw_u32(off, val & OHCI_ED_PTR_MASK)
                    }
                    OHCI_REG_RH_STATUS if (val & OHCI_RHS_LPSC) != 0 => {
                        let ndp = ((sim.raw_u32(OHCI_REG_RH_DESC_A) & OHCI_RHA_NDP_MASK) as usize)
                            .clamp(1, OHCI_MAX_PORTS as usize);
                        for i in 0..ndp {
                            let poff = OHCI_REG_RH_PORT_STATUS0 + i * 4;
                            sim.set_raw_u32(poff, sim.raw_u32(poff) | OHCI_RHPS_PPS);
                        }
                    }
                    poff if (OHCI_REG_RH_PORT_STATUS0..max_port_end).contains(&poff) => {
                        let mut cur = sim.raw_u32(poff);
                        if (val & OHCI_RHPS_PPS) != 0 {
                            cur |= OHCI_RHPS_PPS;
                        }
                        if (val & OHCI_RHPS_PES) != 0 && (cur & OHCI_RHPS_CCS) != 0 {
                            cur |= OHCI_RHPS_PES;
                        }
                        if (val & OHCI_RHPS_PRS) != 0 {
                            cur = if (cur & OHCI_RHPS_CCS) != 0 {
                                (cur & !OHCI_RHPS_PRS) | OHCI_RHPS_PES | OHCI_RHPS_PRSC
                            } else {
                                cur & !OHCI_RHPS_PRS
                            };
                        }
                        sim.set_raw_u32(poff, cur & !(val & 0xFFFF_0000));
                    }
                    _ => sim.set_raw_u32(off, val),
                }
                Ok(())
            }
        }
    }
}

pub(crate) fn init_ohci_hardware(
    bar0: &mut BarAperture,
    hcca_iova_u32: u32,
    use_hw_delay: bool,
) -> Result<(u8, u8, u8), KernReturn> {
    let revision = (bar0.read_u32(OHCI_REG_REVISION)? & 0xFF) as u8;
    bar0.write_u32(OHCI_REG_INTR_DISABLE, OHCI_INTR_MIE)?;
    bar0.write_u32(OHCI_REG_CMD_STATUS, OHCI_CMD_HCR)?;
    for _ in 0..OHCI_HCR_POLL_LIMIT {
        if (bar0.read_u32(OHCI_REG_CMD_STATUS)? & OHCI_CMD_HCR) == 0 {
            break;
        }
        pause_for_hw_poll(use_hw_delay, 250_000);
    }
    bar0.write_u32(OHCI_REG_CONTROL_HEAD_ED, 0)?;
    bar0.write_u32(OHCI_REG_BULK_HEAD_ED, 0)?;
    bar0.write_u32(OHCI_REG_FM_INTERVAL, OHCI_FM_INTERVAL_DEFAULT)?;
    bar0.write_u32(OHCI_REG_PERIODIC_START, OHCI_PERIODIC_START_DEFAULT)?;
    bar0.write_u32(OHCI_REG_HCCA, hcca_iova_u32)?;
    bar0.write_u32(OHCI_REG_INTR_STATUS, 0x7FFF_FFFF)?;
    bar0.write_u32(OHCI_REG_CONTROL, OHCI_CTRL_HCFS_OPERATIONAL)?;
    bar0.write_u32(OHCI_REG_RH_STATUS, OHCI_RHS_LPSC)?;

    let num_ports =
        ((bar0.read_u32(OHCI_REG_RH_DESC_A)? & OHCI_RHA_NDP_MASK) as u8).clamp(1, OHCI_MAX_PORTS);
    let mut connected_mask = 0u8;
    for i in 0..num_ports {
        if (bar0.read_u32(OHCI_REG_RH_PORT_STATUS0 + (i as usize) * 4)? & OHCI_RHPS_CCS) != 0 {
            connected_mask |= 1u8 << i;
        }
    }
    Ok((revision, num_ports, connected_mask))
}

pub(crate) struct OhciHwState {
    pub(crate) bar0: BarAperture,
    pub(crate) _dma_page: Option<DmaCoherent<[u8; OHCI_DMA_PAGE_BYTES]>>,
    pub(crate) dma_io: Option<IoMem>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) dma_bus_addr: u64,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: OhciTelemetry,
}

impl OhciHwState {
    pub(crate) fn write_dma(&mut self, offset: usize, src: &[u8]) -> Result<(), KernReturn> {
        if let Some(ref dma_io) = self.dma_io {
            write_iomem_bytes(dma_io, offset, src)?;
        } else if let BarAperture::Simulated(ref mut sim) = self.bar0 {
            sim.dma_page[offset..offset + src.len()].copy_from_slice(src);
        }
        Ok(())
    }

    pub(crate) fn read_dma(&self, offset: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
        if let Some(ref dma_io) = self.dma_io {
            read_iomem_bytes(dma_io, offset, dst)?;
        } else if let BarAperture::Simulated(ref sim) = self.bar0 {
            dst.copy_from_slice(&sim.dma_page[offset..offset + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }
}

impl Drop for OhciHwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self.bar0.write_u32(OHCI_REG_CONTROL, OHCI_CTRL_HCFS_RESET);
        }
    }
}
