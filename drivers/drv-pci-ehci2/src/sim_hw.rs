#![forbid(unsafe_code)]

//! Secondary EHCI (`8086:293c`) Simulated BAR, Periodic/Isoch DMA Schedule Programmer, & HW State.

use alloc::boxed::Box;
use alloc::vec;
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
fn pause_for_hw_poll(use_hw_delay: bool, divisor: u64) {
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

fn write_iomem_bytes(mmio: &IoMem, offset: usize, src: &[u8]) -> Result<(), KernReturn> {
    for (idx, &byte) in src.iter().enumerate() {
        kfail(mmio.write_u8(offset + idx, byte))?;
    }
    Ok(())
}

fn read_iomem_bytes(mmio: &IoMem, offset: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
    for (idx, slot) in dst.iter_mut().enumerate() {
        *slot = kfail(mmio.read_u8(offset + idx))?;
    }
    Ok(())
}

pub(crate) struct SimulatedEhci2Bar {
    regs: [u8; EHCI2_BAR0_MIN_BYTES],
    dma_buf: Box<[u8]>,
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

fn write_dma_page_bytes(
    bar0: &mut BarAperture,
    dma_ios: Option<&[IoMem; EHCI2_DMA_PAGE_COUNT]>,
    page_idx: usize,
    offset: usize,
    src: &[u8],
) -> Result<(), KernReturn> {
    if page_idx >= EHCI2_DMA_PAGE_COUNT || offset + src.len() > EHCI2_DMA_PAGE_BYTES {
        return Err(KernReturn::InvalidArgument);
    }
    if let Some(ios) = dma_ios {
        write_iomem_bytes(&ios[page_idx], offset, src)?;
    } else if let BarAperture::Simulated(ref mut sim) = *bar0 {
        let start = page_idx * EHCI2_DMA_PAGE_BYTES + offset;
        sim.dma_buf[start..start + src.len()].copy_from_slice(src);
    }
    Ok(())
}

fn program_dma_schedules(
    bar0: &mut BarAperture,
    dma_ios: Option<&[IoMem; EHCI2_DMA_PAGE_COUNT]>,
    page_bus_addrs: &[u32; EHCI2_DMA_PAGE_COUNT],
) -> Result<(u32, u32), KernReturn> {
    let periodic_base = page_bus_addrs[EHCI2_DMA_PAGE_PERIODIC_LIST];
    let desc_base = page_bus_addrs[EHCI2_DMA_PAGE_DESCRIPTORS];
    let hid_base = page_bus_addrs[EHCI2_DMA_PAGE_HID_BUFS];
    let isoch_base = page_bus_addrs[EHCI2_DMA_PAGE_ISOCH_BUF];

    let async_head_iova = desc_base.wrapping_add(EHCI2_DESC_ASYNC_HEAD_QH_OFF as u32);
    let mouse_qh_iova = desc_base.wrapping_add(EHCI2_DESC_INTR_MOUSE_QH_OFF as u32);
    let kbd_qh_iova = desc_base.wrapping_add(EHCI2_DESC_INTR_KBD_QH_OFF as u32);
    let mouse_qtd_iova = desc_base.wrapping_add(EHCI2_DESC_INTR_MOUSE_QTD_OFF as u32);
    let kbd_qtd_iova = desc_base.wrapping_add(EHCI2_DESC_INTR_KBD_QTD_OFF as u32);
    let isoch_itd_iova = desc_base.wrapping_add(EHCI2_DESC_ISOCH_ITD_OFF as u32);

    let mouse_buf_iova = hid_base.wrapping_add(EHCI2_HID_MOUSE_BUF_OFF as u32);
    let kbd_buf_iova = hid_base.wrapping_add(EHCI2_HID_KBD_BUF_OFF as u32);
    let isoch_buf_iova = isoch_base.wrapping_add(EHCI2_ISOCH_BUF_OFF as u32);

    let async_head = Ehci2QhWire::reclamation_head(async_head_iova);
    let mouse_qtd =
        Ehci2QtdWire::new_interrupt_in(mouse_buf_iova, EHCI2_HID_REPORT_MAX_BYTES, false, false);
    let kbd_qtd =
        Ehci2QtdWire::new_interrupt_in(kbd_buf_iova, EHCI2_HID_REPORT_MAX_BYTES, false, false);
    let mouse_qh = Ehci2QhWire::interrupt_ep(
        (kbd_qh_iova & FL_ADDR_MASK) | FL_TYPE_QH,
        1,
        1,
        EHCI2_HID_REPORT_MAX_BYTES,
        0x01,
        mouse_qtd_iova,
    );
    let kbd_qh = Ehci2QhWire::interrupt_ep(
        FL_T_BIT,
        2,
        1,
        EHCI2_HID_REPORT_MAX_BYTES,
        0x02,
        kbd_qtd_iova,
    );
    let isoch_itd = Ehci2ItdWire::new_high_speed_isoch(
        (mouse_qh_iova & FL_ADDR_MASK) | FL_TYPE_QH,
        3,
        2,
        true,
        EHCI2_ISOCH_DEFAULT_PKT_BYTES,
        1,
        isoch_buf_iova,
        EHCI2_ISOCH_DEFAULT_PKT_BYTES,
        false,
    );

    let pg = EHCI2_DMA_PAGE_DESCRIPTORS;
    write_dma_page_bytes(bar0, dma_ios, pg, EHCI2_DESC_ASYNC_HEAD_QH_OFF, &async_head.encode())?;
    write_dma_page_bytes(bar0, dma_ios, pg, EHCI2_DESC_INTR_MOUSE_QH_OFF, &mouse_qh.encode())?;
    write_dma_page_bytes(bar0, dma_ios, pg, EHCI2_DESC_INTR_KBD_QH_OFF, &kbd_qh.encode())?;
    write_dma_page_bytes(bar0, dma_ios, pg, EHCI2_DESC_INTR_MOUSE_QTD_OFF, &mouse_qtd.encode())?;
    write_dma_page_bytes(bar0, dma_ios, pg, EHCI2_DESC_INTR_KBD_QTD_OFF, &kbd_qtd.encode())?;
    write_dma_page_bytes(bar0, dma_ios, pg, EHCI2_DESC_ISOCH_ITD_OFF, &isoch_itd.encode())?;

    let even_entry = ((isoch_itd_iova & FL_ADDR_MASK) | FL_TYPE_ITD).to_le_bytes();
    let odd_entry = ((mouse_qh_iova & FL_ADDR_MASK) | FL_TYPE_QH).to_le_bytes();
    for slot in 0..EHCI2_PERIODIC_FRAME_COUNT {
        let entry = if (slot & 1) == 0 { &even_entry } else { &odd_entry };
        write_dma_page_bytes(bar0, dma_ios, EHCI2_DMA_PAGE_PERIODIC_LIST, slot * 4, entry)?;
    }

    Ok((periodic_base, async_head_iova))
}

pub(crate) fn init_ehci2_hardware(
    bar0: &mut BarAperture,
    dma_ios: Option<&[IoMem; EHCI2_DMA_PAGE_COUNT]>,
    page_bus_addrs: &[u32; EHCI2_DMA_PAGE_COUNT],
    use_hw_delay: bool,
) -> Result<(usize, u16, u8, u32), KernReturn> {
    let cap_ver = bar0.read_u32(EHCI2_CAP_CAPLENGTH_HCIVER)?;
    let cap_len = ((cap_ver & 0xFF) as usize).clamp(0x20, 0x40);
    let raw_ver = ((cap_ver >> 16) & 0xFFFF) as u16;
    let hci_version = if raw_ver == 0 { EHCI2_HCI_VERSION_1_0 } else { raw_ver };
    let raw_ports = (bar0.read_u32(EHCI2_CAP_HCSPARAMS)? & EHCI2_HCS_N_PORTS_MASK) as u8;
    let num_ports = if raw_ports == 0 {
        EHCI2_DEFAULT_NUM_PORTS
    } else {
        raw_ports.min(EHCI2_MAX_PORTS)
    };

    bar0.write_u32(cap_len + EHCI2_OP_USBINTR, 0)?;
    let pre_cmd = bar0.read_u32(cap_len + EHCI2_OP_USBCMD)?;
    if (pre_cmd & EHCI2_CMD_RS) != 0 {
        bar0.write_u32(cap_len + EHCI2_OP_USBCMD, pre_cmd & !EHCI2_CMD_RS)?;
    }

    bar0.write_u32(cap_len + EHCI2_OP_USBCMD, EHCI2_CMD_HCRESET)?;
    for _ in 0..EHCI2_HCRESET_POLL_LIMIT {
        if (bar0.read_u32(cap_len + EHCI2_OP_USBCMD)? & EHCI2_CMD_HCRESET) == 0 {
            break;
        }
        pause_for_hw_poll(use_hw_delay, 250_000);
    }

    let (periodic_base_iova, async_head_iova) =
        program_dma_schedules(bar0, dma_ios, page_bus_addrs)?;

    bar0.write_u32(cap_len + EHCI2_OP_CTRLDSSEGMENT, 0)?;
    bar0.write_u32(cap_len + EHCI2_OP_USBINTR, 0)?;
    bar0.write_u32(cap_len + EHCI2_OP_USBSTS, EHCI2_STS_W1C_MASK)?;
    bar0.write_u32(cap_len + EHCI2_OP_PERIODICLISTBASE, periodic_base_iova)?;
    bar0.write_u32(cap_len + EHCI2_OP_ASYNCLISTADDR, async_head_iova)?;
    bar0.write_u32(cap_len + EHCI2_OP_CONFIGFLAG, EHCI2_CF_ROUTE_EHCI)?;
    bar0.write_u32(
        cap_len + EHCI2_OP_USBCMD,
        EHCI2_CMD_ITC_1MF | EHCI2_CMD_FLS_1024 | EHCI2_CMD_RS | EHCI2_CMD_PSE | EHCI2_CMD_ASE,
    )?;

    let mut connected_mask = 0u32;
    for i in 0..num_ports {
        let port_off = cap_len + EHCI2_OP_PORTSC0 + (i as usize) * 4;
        let cur = bar0.read_u32(port_off)?;
        bar0.write_u32(port_off, (cur & !EHCI2_PORTSC_W1C_MASK) | EHCI2_PORTSC_PP)?;
        if use_hw_delay {
            pause_for_hw_poll(true, 100_000);
        }
        if (bar0.read_u32(port_off)? & EHCI2_PORTSC_CCS) != 0 {
            connected_mask |= 1u32 << (i as u32);
        }
    }

    Ok((cap_len, hci_version, num_ports, connected_mask))
}

pub(crate) struct Ehci2HwState {
    pub(crate) bar0: BarAperture,
    pub(crate) cap_len: usize,
    pub(crate) _dma_pages: Option<[DmaCoherent<[u8; EHCI2_DMA_PAGE_BYTES]>; EHCI2_DMA_PAGE_COUNT]>,
    pub(crate) dma_ios: Option<[IoMem; EHCI2_DMA_PAGE_COUNT]>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: Ehci2Telemetry,
}

impl Ehci2HwState {
    pub(crate) fn read_dma_page(
        &self,
        page_idx: usize,
        offset: usize,
        dst: &mut [u8],
    ) -> Result<(), KernReturn> {
        if page_idx >= EHCI2_DMA_PAGE_COUNT || offset + dst.len() > EHCI2_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            read_iomem_bytes(&ios[page_idx], offset, dst)?;
        } else if let BarAperture::Simulated(ref sim) = self.bar0 {
            let start = page_idx * EHCI2_DMA_PAGE_BYTES + offset;
            dst.copy_from_slice(&sim.dma_buf[start..start + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }
}

impl Drop for Ehci2HwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self.bar0.write_u32(self.cap_len + EHCI2_OP_USBCMD, 0);
        }
    }
}
