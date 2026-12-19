#![forbid(unsafe_code)]

//! EHCI 1.0 `BarAperture`, hardware initialization routine, and `EhciHwState`.

use alloc::boxed::Box;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

use super::{
    kfail, pause_for_hw_poll, read_iomem_bytes, write_iomem_bytes, SimulatedEhciBar,
};
use crate::consts::*;

pub(crate) enum BarAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedEhciBar>),
}

impl BarAperture {
    pub(crate) fn read_u32(&mut self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio(rev) => kfail(rev.try_access().ok_or(KernReturn::Failure)?.read_u32(off)),
            Self::Simulated(sim) => {
                if (off & 3) != 0 || off + 4 > sim.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                if off == sim.cap_len + EHCI_OP_FRINDEX
                    && (sim.op_u32(EHCI_OP_USBCMD) & EHCI_CMD_RS) != 0
                {
                    sim.uframe_counter =
                        sim.uframe_counter.wrapping_add(1) & (EHCI_FRINDEX_MASK as u16);
                    sim.set_op_u32(EHCI_OP_FRINDEX, sim.uframe_counter as u32);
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
                if off < sim.cap_len {
                    return Ok(());
                }
                let (op, max_port_end) =
                    (off - sim.cap_len, EHCI_OP_PORTSC0 + (EHCI_MAX_PORTS as usize) * 4);
                match op {
                    EHCI_OP_USBCMD if (val & EHCI_CMD_HCRESET) != 0 => sim.soft_reset(),
                    EHCI_OP_USBCMD => {
                        let cmd = val & !EHCI_CMD_IAAD;
                        sim.set_op_u32(EHCI_OP_USBCMD, cmd);
                        let mut sts = sim.op_u32(EHCI_OP_USBSTS);
                        if (val & EHCI_CMD_IAAD) != 0 {
                            sts |= EHCI_STS_IAA;
                        }
                        if (cmd & EHCI_CMD_RS) != 0 {
                            sts &= !EHCI_STS_HCHALTED;
                        } else {
                            sts |= EHCI_STS_HCHALTED;
                        }
                        if (cmd & (EHCI_CMD_RS | EHCI_CMD_ASE)) == (EHCI_CMD_RS | EHCI_CMD_ASE) {
                            sim.set_op_u32(EHCI_OP_USBSTS, sts | EHCI_STS_ASS);
                            sim.process_async_schedule();
                        } else {
                            sim.set_op_u32(EHCI_OP_USBSTS, sts & !EHCI_STS_ASS);
                        }
                    }
                    EHCI_OP_USBSTS => sim.set_op_u32(
                        EHCI_OP_USBSTS,
                        sim.op_u32(EHCI_OP_USBSTS) & !(val & EHCI_STS_W1C_MASK),
                    ),
                    EHCI_OP_FRINDEX => {
                        sim.uframe_counter = (val & EHCI_FRINDEX_MASK) as u16;
                        sim.set_op_u32(EHCI_OP_FRINDEX, val & EHCI_FRINDEX_MASK);
                    }
                    EHCI_OP_PERIODICLISTBASE => {
                        sim.set_op_u32(EHCI_OP_PERIODICLISTBASE, val & 0xFFFF_F000)
                    }
                    EHCI_OP_ASYNCLISTADDR => {
                        sim.set_op_u32(EHCI_OP_ASYNCLISTADDR, val & EHCI_QH_ADDR_MASK)
                    }
                    EHCI_OP_CONFIGFLAG => {
                        let cf = val & EHCI_CF_ROUTE_EHCI;
                        sim.set_op_u32(EHCI_OP_CONFIGFLAG, cf);
                        sim.apply_config_flag(cf != 0);
                    }
                    poff if (EHCI_OP_PORTSC0..max_port_end).contains(&poff) => {
                        let mut cur = sim.op_u32(poff) & !(val & EHCI_PORTSC_W1C_MASK);
                        if (val & EHCI_PORTSC_PP) != 0 {
                            cur |= EHCI_PORTSC_PP;
                        } else {
                            cur &= !EHCI_PORTSC_PP;
                        }
                        if (val & EHCI_PORTSC_PR) != 0 {
                            cur &= !EHCI_PORTSC_PR;
                            if (cur & EHCI_PORTSC_CCS) != 0 {
                                cur |= EHCI_PORTSC_PE;
                            }
                        } else if (val & EHCI_PORTSC_PE) == 0 {
                            cur &= !EHCI_PORTSC_PE;
                        }
                        sim.set_op_u32(poff, cur);
                    }
                    _ => sim.set_op_u32(op, val),
                }
                Ok(())
            }
        }
    }
}

pub(crate) fn init_ehci_hardware(
    bar0: &mut BarAperture,
    dma_io: Option<&IoMem>,
    async_head_iova: u32,
    use_hw_delay: bool,
) -> Result<(usize, u16, u8, u8), KernReturn> {
    let cap_ver = bar0.read_u32(EHCI_CAP_CAPLENGTH_HCIVER)?;
    let cap_len = ((cap_ver & 0xFF) as usize).clamp(0x20, 0x40);
    let hci_version = ((cap_ver >> 16) & 0xFFFF) as u16;
    let num_ports =
        ((bar0.read_u32(EHCI_CAP_HCSPARAMS)? & EHCI_HCS_N_PORTS_MASK) as u8).clamp(1, EHCI_MAX_PORTS);

    bar0.write_u32(cap_len + EHCI_OP_USBINTR, 0)?;
    let pre_cmd = bar0.read_u32(cap_len + EHCI_OP_USBCMD)?;
    if (pre_cmd & EHCI_CMD_RS) != 0 {
        bar0.write_u32(cap_len + EHCI_OP_USBCMD, pre_cmd & !EHCI_CMD_RS)?;
    }

    bar0.write_u32(cap_len + EHCI_OP_USBCMD, EHCI_CMD_HCRESET)?;
    for _ in 0..EHCI_HCRESET_POLL_LIMIT {
        if (bar0.read_u32(cap_len + EHCI_OP_USBCMD)? & EHCI_CMD_HCRESET) == 0 {
            break;
        }
        pause_for_hw_poll(use_hw_delay, 250_000);
    }

    let head_qh = EhciQhWire::reclamation_head(async_head_iova).encode();
    if let Some(io) = dma_io {
        write_iomem_bytes(io, EHCI_DMA_HEAD_QH_OFFSET, &head_qh)?;
    } else if let BarAperture::Simulated(ref mut sim) = *bar0 {
        sim.dma_page[EHCI_DMA_HEAD_QH_OFFSET..EHCI_DMA_HEAD_QH_OFFSET + EhciQhWire::SIZE]
            .copy_from_slice(&head_qh);
    }

    bar0.write_u32(cap_len + EHCI_OP_CTRLDSSEGMENT, 0)?;
    bar0.write_u32(cap_len + EHCI_OP_USBINTR, 0)?;
    bar0.write_u32(cap_len + EHCI_OP_USBSTS, EHCI_STS_W1C_MASK)?;
    bar0.write_u32(cap_len + EHCI_OP_PERIODICLISTBASE, 0)?;
    bar0.write_u32(cap_len + EHCI_OP_ASYNCLISTADDR, async_head_iova)?;
    bar0.write_u32(cap_len + EHCI_OP_USBCMD, EHCI_CMD_ITC_1MF | EHCI_CMD_RS)?;
    bar0.write_u32(cap_len + EHCI_OP_CONFIGFLAG, EHCI_CF_ROUTE_EHCI)?;

    let mut connected_mask = 0u8;
    for i in 0..num_ports {
        let port_off = cap_len + EHCI_OP_PORTSC0 + (i as usize) * 4;
        let cur = bar0.read_u32(port_off)?;
        bar0.write_u32(port_off, (cur & !EHCI_PORTSC_W1C_MASK) | EHCI_PORTSC_PP)?;
        if use_hw_delay {
            pause_for_hw_poll(true, 100_000);
        }
        if (bar0.read_u32(port_off)? & EHCI_PORTSC_CCS) != 0 {
            connected_mask |= 1u8 << i;
        }
    }
    Ok((cap_len, hci_version, num_ports, connected_mask))
}

pub(crate) struct EhciHwState {
    pub(crate) bar0: BarAperture,
    pub(crate) cap_len: usize,
    pub(crate) _dma_page: Option<DmaCoherent<[u8; EHCI_DMA_PAGE_BYTES]>>,
    pub(crate) dma_io: Option<IoMem>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) dma_bus_addr: u64,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: EhciTelemetry,
}

impl EhciHwState {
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

impl Drop for EhciHwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self.bar0.write_u32(self.cap_len + EHCI_OP_USBCMD, 0);
        }
    }
}
