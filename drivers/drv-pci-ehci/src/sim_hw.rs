#![forbid(unsafe_code)]

//! EHCI 1.0 BAR0 Hardware/Simulated Aperture, Async Schedule Model, and Hardware Init State.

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
    hci_version: u16,
    num_ports: u8,
    connected_ports_mask: u8,
) -> EhciTelemetry {
    EhciTelemetry {
        online: true,
        vtd_domain_id: VTD_EHCI_DOMAIN_ID,
        iova_base: EHCI_DMA_IOVA_BASE,
        hci_version,
        num_ports,
        connected_ports_mask,
        uframe_samples: 0,
        async_control_xfers: 0,
    }
}

#[inline]
pub(crate) fn pause_for_hw_poll(use_hw_delay: bool, divisor: u64) {
    let hz = if use_hw_delay { rxnu_hal::time::tsc_freq_hz() } else { 0 };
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

pub(crate) struct SimulatedEhciBar {
    regs: [u8; EHCI_BAR0_MIN_BYTES],
    pub(crate) dma_page: [u8; EHCI_DMA_PAGE_BYTES],
    cap_len: usize,
    pending_connected_mask: u8,
    uframe_counter: u16,
}

impl SimulatedEhciBar {
    pub(crate) fn new(hci_version: u16, num_ports: u8, connected_mask: u8) -> Self {
        let mut regs = [0u8; EHCI_BAR0_MIN_BYTES];
        let (cap_len, clamped) = (
            EHCI_DEFAULT_CAPLENGTH as usize,
            num_ports.clamp(1, EHCI_MAX_PORTS),
        );
        let cap_ver = (EHCI_DEFAULT_CAPLENGTH as u32) | ((hci_version as u32) << 16);
        let hcsparams = (clamped as u32) | EHCI_HCS_PPC;
        regs[EHCI_CAP_CAPLENGTH_HCIVER..EHCI_CAP_CAPLENGTH_HCIVER + 4]
            .copy_from_slice(&cap_ver.to_le_bytes());
        regs[EHCI_CAP_HCSPARAMS..EHCI_CAP_HCSPARAMS + 4]
            .copy_from_slice(&hcsparams.to_le_bytes());
        let sts_off = cap_len + EHCI_OP_USBSTS;
        regs[sts_off..sts_off + 4].copy_from_slice(&EHCI_STS_HCHALTED.to_le_bytes());
        for i in 0..clamped {
            let poff = cap_len + EHCI_OP_PORTSC0 + (i as usize) * 4;
            regs[poff..poff + 4].copy_from_slice(&EHCI_PORTSC_OWNER.to_le_bytes());
        }
        Self {
            regs,
            dma_page: [0u8; EHCI_DMA_PAGE_BYTES],
            cap_len,
            pending_connected_mask: connected_mask,
            uframe_counter: 0,
        }
    }

    fn raw_u32(&self, off: usize) -> u32 {
        let r = &self.regs[off..off + 4];
        u32::from_le_bytes([r[0], r[1], r[2], r[3]])
    }

    fn set_raw_u32(&mut self, off: usize, val: u32) {
        self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }
    fn op_u32(&self, op_off: usize) -> u32 {
        self.raw_u32(self.cap_len + op_off)
    }
    fn set_op_u32(&mut self, op_off: usize, val: u32) {
        self.set_raw_u32(self.cap_len + op_off, val);
    }

    fn num_ports(&self) -> u8 {
        ((self.raw_u32(EHCI_CAP_HCSPARAMS) & EHCI_HCS_N_PORTS_MASK) as u8).clamp(1, EHCI_MAX_PORTS)
    }

    fn iova_off(iova: u32, len: usize) -> Option<usize> {
        let off = iova.checked_sub(EHCI_DMA_IOVA_BASE as u32)? as usize;
        (off.checked_add(len)? <= EHCI_DMA_PAGE_BYTES).then_some(off)
    }

    fn apply_config_flag(&mut self, routed_to_ehci: bool) {
        for i in 0..self.num_ports() {
            let op_poff = EHCI_OP_PORTSC0 + (i as usize) * 4;
            let mut cur = self.op_u32(op_poff);
            if routed_to_ehci {
                cur &= !EHCI_PORTSC_OWNER;
                if (self.pending_connected_mask & (1u8 << i)) != 0 {
                    cur |= EHCI_PORTSC_CCS;
                } else {
                    cur &= !(EHCI_PORTSC_CCS | EHCI_PORTSC_PE);
                }
            } else {
                cur = (cur & !(EHCI_PORTSC_CCS | EHCI_PORTSC_PE)) | EHCI_PORTSC_OWNER;
            }
            self.set_op_u32(op_poff, cur);
        }
    }

    fn soft_reset(&mut self) {
        let (cv, hs, hc) = (
            self.raw_u32(EHCI_CAP_CAPLENGTH_HCIVER),
            self.raw_u32(EHCI_CAP_HCSPARAMS),
            self.raw_u32(EHCI_CAP_HCCPARAMS),
        );
        self.regs = [0u8; EHCI_BAR0_MIN_BYTES];
        self.set_raw_u32(EHCI_CAP_CAPLENGTH_HCIVER, cv);
        self.set_raw_u32(EHCI_CAP_HCSPARAMS, hs);
        self.set_raw_u32(EHCI_CAP_HCCPARAMS, hc);
        self.set_op_u32(EHCI_OP_USBCMD, 0x0008_0000);
        self.set_op_u32(EHCI_OP_USBSTS, EHCI_STS_HCHALTED);
        self.uframe_counter = 0;
        self.apply_config_flag(false);
    }

    fn find_enabled_connected_port(&self) -> Option<u8> {
        if (self.op_u32(EHCI_OP_CONFIGFLAG) & EHCI_CF_ROUTE_EHCI) == 0 {
            return None;
        }
        let req = EHCI_PORTSC_PP | EHCI_PORTSC_CCS | EHCI_PORTSC_PE;
        (0..self.num_ports())
            .find(|&i| (self.op_u32(EHCI_OP_PORTSC0 + (i as usize) * 4) & req) == req)
    }

    fn process_async_schedule(&mut self) {
        if (self.op_u32(EHCI_OP_USBCMD) & (EHCI_CMD_RS | EHCI_CMD_ASE))
            != (EHCI_CMD_RS | EHCI_CMD_ASE)
        {
            return;
        }
        let head_iova = self.op_u32(EHCI_OP_ASYNCLISTADDR) & EHCI_QH_ADDR_MASK;
        if head_iova == 0 {
            return;
        }
        let mut qh_iova = head_iova;
        for _ in 0..4 {
            let Some(qh_off) = Self::iova_off(qh_iova, EhciQhWire::SIZE) else { break };
            let Some(mut qh) =
                EhciQhWire::decode(&self.dma_page[qh_off..qh_off + EhciQhWire::SIZE])
            else {
                break;
            };
            let next_qh_iova = qh.horiz_link & EHCI_QH_ADDR_MASK;

            if (qh.overlay.next_qtd & EHCI_QTD_TERMINATE) == 0 {
                let Some(active_port) = self.find_enabled_connected_port() else {
                    qh.overlay.token = EHCI_QTD_STATUS_HALTED;
                    self.dma_page[qh_off..qh_off + EhciQhWire::SIZE].copy_from_slice(&qh.encode());
                    self.set_op_u32(
                        EHCI_OP_USBSTS,
                        self.op_u32(EHCI_OP_USBSTS) | EHCI_STS_USBERRINT,
                    );
                    return;
                };

                let mut cur_qtd_iova = qh.overlay.next_qtd & EHCI_QTD_ADDR_MASK;
                for _ in 0..8 {
                    let Some(qtd_off) = Self::iova_off(cur_qtd_iova, EhciQtdWire::SIZE) else {
                        qh.overlay.token = EHCI_QTD_STATUS_HALTED;
                        break;
                    };
                    let Some(mut qtd) =
                        EhciQtdWire::decode(&self.dma_page[qtd_off..qtd_off + EhciQtdWire::SIZE])
                    else {
                        break;
                    };
                    if !qtd.is_active() {
                        break;
                    }
                    let xfer_req = qtd.total_bytes() as usize;
                    if qtd.pid() == EHCI_QTD_PID_IN && xfer_req > 0 && qtd.buf_ptr[0] != 0 {
                        let xfer_len = xfer_req.min(USB_DEVICE_DESC_BYTES);
                        if let Some(buf_off) = Self::iova_off(qtd.buf_ptr[0], xfer_len) {
                            let desc = synthesized_usb20_device_desc(active_port);
                            self.dma_page[buf_off..buf_off + xfer_len]
                                .copy_from_slice(&desc[..xfer_len]);
                        }
                    }
                    qtd.token &=
                        !(EHCI_QTD_STATUS_ACTIVE | (0x7FFFu32 << EHCI_QTD_TOTAL_BYTES_SHIFT));
                    self.dma_page[qtd_off..qtd_off + EhciQtdWire::SIZE]
                        .copy_from_slice(&qtd.encode());
                    qh.cur_qtd = cur_qtd_iova;
                    qh.overlay = qtd;
                    if (qtd.token & EHCI_QTD_IOC) != 0 {
                        self.set_op_u32(
                            EHCI_OP_USBSTS,
                            self.op_u32(EHCI_OP_USBSTS) | EHCI_STS_USBINT,
                        );
                    }
                    if (qtd.next_qtd & EHCI_QTD_TERMINATE) != 0 {
                        break;
                    }
                    cur_qtd_iova = qtd.next_qtd & EHCI_QTD_ADDR_MASK;
                }
                self.dma_page[qh_off..qh_off + EhciQhWire::SIZE].copy_from_slice(&qh.encode());
                self.set_op_u32(EHCI_OP_USBSTS, self.op_u32(EHCI_OP_USBSTS) | EHCI_STS_USBINT);
            }

            if next_qh_iova == head_iova || next_qh_iova == 0 {
                break;
            }
            qh_iova = next_qh_iova;
        }
    }
}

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
