#![forbid(unsafe_code)]

//! Secondary EHCI (`8086:293c`) `SimulatedEhci2Bar` and `BarAperture` MMIO/simulation dispatcher.

use alloc::boxed::Box;
use alloc::vec;
use rxnu_hal::io::IoMem;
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
    connected_mask: u32,
) -> Ehci2Telemetry {
    Ehci2Telemetry {
        online: true,
        vtd_domain_id: VTD_EHCI2_DOMAIN_ID,
        iova_base: EHCI2_DMA_IOVA_BASE,
        hci_version,
        num_ports,
        connected_mask,
        periodic_polls: 0,
    }
}

#[inline]
pub(super) fn pause_for_hw_poll(use_hw_delay: bool, divisor: u64) {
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

pub(super) fn write_iomem_bytes(mmio: &IoMem, offset: usize, src: &[u8]) -> Result<(), KernReturn> {
    for (idx, &byte) in src.iter().enumerate() {
        kfail(mmio.write_u8(offset + idx, byte))?;
    }
    Ok(())
}

pub(super) fn read_iomem_bytes(mmio: &IoMem, offset: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
    for (idx, slot) in dst.iter_mut().enumerate() {
        *slot = kfail(mmio.read_u8(offset + idx))?;
    }
    Ok(())
}

pub(crate) struct SimulatedEhci2Bar {
    regs: [u8; EHCI2_BAR0_MIN_BYTES],
    pub(super) dma_buf: Box<[u8]>,
    cap_len: usize,
    pending_connected_mask: u32,
    uframe_counter: u16,
}

impl SimulatedEhci2Bar {
    pub(crate) fn new(num_ports: u8, connected_mask: u32) -> Self {
        let mut regs = [0u8; EHCI2_BAR0_MIN_BYTES];
        let (cap_len, clamped) = (
            EHCI2_DEFAULT_CAPLENGTH as usize,
            num_ports.clamp(1, EHCI2_MAX_PORTS),
        );
        let cap_ver = (EHCI2_DEFAULT_CAPLENGTH as u32) | ((EHCI2_HCI_VERSION_1_0 as u32) << 16);
        let hcsparams = (clamped as u32) | EHCI2_HCS_PPC;
        regs[EHCI2_CAP_CAPLENGTH_HCIVER..EHCI2_CAP_CAPLENGTH_HCIVER + 4]
            .copy_from_slice(&cap_ver.to_le_bytes());
        regs[EHCI2_CAP_HCSPARAMS..EHCI2_CAP_HCSPARAMS + 4]
            .copy_from_slice(&hcsparams.to_le_bytes());
        let sts_off = cap_len + EHCI2_OP_USBSTS;
        regs[sts_off..sts_off + 4].copy_from_slice(&EHCI2_STS_HCHALTED.to_le_bytes());
        for i in 0..clamped {
            let poff = cap_len + EHCI2_OP_PORTSC0 + (i as usize) * 4;
            regs[poff..poff + 4].copy_from_slice(&EHCI2_PORTSC_OWNER.to_le_bytes());
        }
        Self {
            regs,
            dma_buf: vec![0u8; EHCI2_DMA_TOTAL_BYTES].into_boxed_slice(),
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
        ((self.raw_u32(EHCI2_CAP_HCSPARAMS) & EHCI2_HCS_N_PORTS_MASK) as u8)
            .clamp(1, EHCI2_MAX_PORTS)
    }

    fn apply_config_flag(&mut self, routed_to_ehci: bool) {
        for i in 0..self.num_ports() {
            let op_poff = EHCI2_OP_PORTSC0 + (i as usize) * 4;
            let mut cur = self.op_u32(op_poff);
            if routed_to_ehci {
                cur &= !EHCI2_PORTSC_OWNER;
                if (self.pending_connected_mask & (1u32 << (i as u32))) != 0 {
                    cur |= EHCI2_PORTSC_CCS;
                } else {
                    cur &= !(EHCI2_PORTSC_CCS | EHCI2_PORTSC_PE);
                }
            } else {
                cur = (cur & !(EHCI2_PORTSC_CCS | EHCI2_PORTSC_PE)) | EHCI2_PORTSC_OWNER;
            }
            self.set_op_u32(op_poff, cur);
        }
    }

    fn soft_reset(&mut self) {
        let (cv, hs, hc) = (
            self.raw_u32(EHCI2_CAP_CAPLENGTH_HCIVER),
            self.raw_u32(EHCI2_CAP_HCSPARAMS),
            self.raw_u32(EHCI2_CAP_HCCPARAMS),
        );
        self.regs = [0u8; EHCI2_BAR0_MIN_BYTES];
        self.set_raw_u32(EHCI2_CAP_CAPLENGTH_HCIVER, cv);
        self.set_raw_u32(EHCI2_CAP_HCSPARAMS, hs);
        self.set_raw_u32(EHCI2_CAP_HCCPARAMS, hc);
        self.set_op_u32(EHCI2_OP_USBCMD, 0x0008_0000);
        self.set_op_u32(EHCI2_OP_USBSTS, EHCI2_STS_HCHALTED);
        self.uframe_counter = 0;
        self.apply_config_flag(false);
    }
}

pub(crate) enum BarAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedEhci2Bar>),
}

impl BarAperture {
    pub(crate) fn read_u32(&mut self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio(rev) => kfail(rev.try_access().ok_or(KernReturn::Failure)?.read_u32(off)),
            Self::Simulated(sim) => {
                if (off & 3) != 0 || off + 4 > sim.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                if off == sim.cap_len + EHCI2_OP_FRINDEX
                    && (sim.op_u32(EHCI2_OP_USBCMD) & EHCI2_CMD_RS) != 0
                {
                    sim.uframe_counter =
                        sim.uframe_counter.wrapping_add(1) & (EHCI2_FRINDEX_MASK as u16);
                    sim.set_op_u32(EHCI2_OP_FRINDEX, sim.uframe_counter as u32);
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
                let (op, max_port_end) = (
                    off - sim.cap_len,
                    EHCI2_OP_PORTSC0 + (EHCI2_MAX_PORTS as usize) * 4,
                );
                match op {
                    EHCI2_OP_USBCMD if (val & EHCI2_CMD_HCRESET) != 0 => sim.soft_reset(),
                    EHCI2_OP_USBCMD => {
                        let cmd = val & !EHCI2_CMD_IAAD;
                        sim.set_op_u32(EHCI2_OP_USBCMD, cmd);
                        let mut sts = sim.op_u32(EHCI2_OP_USBSTS);
                        if (val & EHCI2_CMD_IAAD) != 0 {
                            sts |= EHCI2_STS_IAA;
                        }
                        if (cmd & EHCI2_CMD_RS) != 0 {
                            sts &= !EHCI2_STS_HCHALTED;
                        } else {
                            sts |= EHCI2_STS_HCHALTED;
                        }
                        if (cmd & (EHCI2_CMD_RS | EHCI2_CMD_PSE))
                            == (EHCI2_CMD_RS | EHCI2_CMD_PSE)
                        {
                            sts |= EHCI2_STS_PSS;
                        } else {
                            sts &= !EHCI2_STS_PSS;
                        }
                        if (cmd & (EHCI2_CMD_RS | EHCI2_CMD_ASE))
                            == (EHCI2_CMD_RS | EHCI2_CMD_ASE)
                        {
                            sts |= EHCI2_STS_ASS;
                        } else {
                            sts &= !EHCI2_STS_ASS;
                        }
                        sim.set_op_u32(EHCI2_OP_USBSTS, sts);
                    }
                    EHCI2_OP_USBSTS => sim.set_op_u32(
                        EHCI2_OP_USBSTS,
                        sim.op_u32(EHCI2_OP_USBSTS) & !(val & EHCI2_STS_W1C_MASK),
                    ),
                    EHCI2_OP_FRINDEX => {
                        sim.uframe_counter = (val & EHCI2_FRINDEX_MASK) as u16;
                        sim.set_op_u32(EHCI2_OP_FRINDEX, val & EHCI2_FRINDEX_MASK);
                    }
                    EHCI2_OP_PERIODICLISTBASE => sim.set_op_u32(
                        EHCI2_OP_PERIODICLISTBASE,
                        val & EHCI2_PERIODICLISTBASE_MASK,
                    ),
                    EHCI2_OP_ASYNCLISTADDR => {
                        sim.set_op_u32(EHCI2_OP_ASYNCLISTADDR, val & FL_ADDR_MASK)
                    }
                    EHCI2_OP_CONFIGFLAG => {
                        let cf = val & EHCI2_CF_ROUTE_EHCI;
                        sim.set_op_u32(EHCI2_OP_CONFIGFLAG, cf);
                        sim.apply_config_flag(cf != 0);
                    }
                    poff if (EHCI2_OP_PORTSC0..max_port_end).contains(&poff) => {
                        let mut cur = sim.op_u32(poff) & !(val & EHCI2_PORTSC_W1C_MASK);
                        if (val & EHCI2_PORTSC_PP) != 0 {
                            cur |= EHCI2_PORTSC_PP;
                        } else {
                            cur &= !EHCI2_PORTSC_PP;
                        }
                        if (val & EHCI2_PORTSC_PR) != 0 {
                            cur &= !EHCI2_PORTSC_PR;
                            if (cur & EHCI2_PORTSC_CCS) != 0 {
                                cur |= EHCI2_PORTSC_PE;
                            }
                        } else if (val & EHCI2_PORTSC_PE) == 0 {
                            cur &= !EHCI2_PORTSC_PE;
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

#[path = "sim_hw_p64.rs"]
mod sim_hw_p64;
pub(crate) use sim_hw_p64::*;
