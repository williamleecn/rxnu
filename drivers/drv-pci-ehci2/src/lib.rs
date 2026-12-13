#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-ehci2` — Intel ICH9 Secondary High-Speed USB 2.0 Host Controller `ich9-usb-ehci2`
//! (`8086:293c`, Class `0x0C03`, ProgIF `0x20`, BAR0 `4 KiB` 32-bit MMIO + `4 KiB`
//! `PERIODICLISTBASE` 1024-Slot Periodic Frame List, Interrupt `QH`/`qTD` & High-Speed
//! Isochronous `iTD` Bus-Master DMA under Intel VT-d Domain `30`, `IOVA = 0x4700_0000`,
//! `SeqLock` lock-free telemetry, Stage M149 `v28.4.0`).

extern crate alloc;

pub mod consts;
pub use consts::*;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// Exact PCI match rule binding ONLY Intel ICH9 Secondary USB2 EHCI #2 (`8086:293c`) so there is
/// zero overlap with primary `8086:293a` (`drv-pci-ehci`) or `bus-xhci`.
pub static EHCI2_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(EHCI2_PCI_VENDOR_ID, EHCI2_PCI_DEVICE_ID)];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> { res.map_err(|_| KernReturn::Failure) }

#[inline]
fn make_init_snap(hci_version: u16, num_ports: u8, connected_mask: u32) -> Ehci2Telemetry {
    Ehci2Telemetry {
        online: true, vtd_domain_id: VTD_EHCI2_DOMAIN_ID, iova_base: EHCI2_DMA_IOVA_BASE,
        hci_version, num_ports, connected_mask, periodic_polls: 0,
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
        if rxnu_hal::time::read_tsc().wrapping_sub(start) >= wait_ticks { break; }
        core::hint::spin_loop();
    }
}

fn write_iomem_bytes(mmio: &IoMem, offset: usize, src: &[u8]) -> Result<(), KernReturn> {
    for (idx, &byte) in src.iter().enumerate() { kfail(mmio.write_u8(offset + idx, byte))?; }
    Ok(())
}

fn read_iomem_bytes(mmio: &IoMem, offset: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
    for (idx, slot) in dst.iter_mut().enumerate() { *slot = kfail(mmio.read_u8(offset + idx))?; }
    Ok(())
}

struct SimulatedEhci2Bar {
    regs: [u8; EHCI2_BAR0_MIN_BYTES],
    dma_buf: Box<[u8]>,
    cap_len: usize,
    pending_connected_mask: u32,
    uframe_counter: u16,
}

impl SimulatedEhci2Bar {
    fn new(num_ports: u8, connected_mask: u32) -> Self {
        let mut regs = [0u8; EHCI2_BAR0_MIN_BYTES];
        let (cap_len, clamped) = (EHCI2_DEFAULT_CAPLENGTH as usize, num_ports.clamp(1, EHCI2_MAX_PORTS));
        let cap_ver = (EHCI2_DEFAULT_CAPLENGTH as u32) | ((EHCI2_HCI_VERSION_1_0 as u32) << 16);
        let hcsparams = (clamped as u32) | EHCI2_HCS_PPC;
        regs[EHCI2_CAP_CAPLENGTH_HCIVER..EHCI2_CAP_CAPLENGTH_HCIVER + 4].copy_from_slice(&cap_ver.to_le_bytes());
        regs[EHCI2_CAP_HCSPARAMS..EHCI2_CAP_HCSPARAMS + 4].copy_from_slice(&hcsparams.to_le_bytes());
        let sts_off = cap_len + EHCI2_OP_USBSTS;
        regs[sts_off..sts_off + 4].copy_from_slice(&EHCI2_STS_HCHALTED.to_le_bytes());
        for i in 0..clamped {
            let poff = cap_len + EHCI2_OP_PORTSC0 + (i as usize) * 4;
            regs[poff..poff + 4].copy_from_slice(&EHCI2_PORTSC_OWNER.to_le_bytes());
        }
        Self {
            regs, dma_buf: vec![0u8; EHCI2_DMA_TOTAL_BYTES].into_boxed_slice(),
            cap_len, pending_connected_mask: connected_mask, uframe_counter: 0,
        }
    }

    fn raw_u32(&self, off: usize) -> u32 {
        let r = &self.regs[off..off + 4];
        u32::from_le_bytes([r[0], r[1], r[2], r[3]])
    }

    fn set_raw_u32(&mut self, off: usize, val: u32) { self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes()); }
    fn op_u32(&self, op_off: usize) -> u32 { self.raw_u32(self.cap_len + op_off) }
    fn set_op_u32(&mut self, op_off: usize, val: u32) { self.set_raw_u32(self.cap_len + op_off, val); }

    fn num_ports(&self) -> u8 {
        ((self.raw_u32(EHCI2_CAP_HCSPARAMS) & EHCI2_HCS_N_PORTS_MASK) as u8).clamp(1, EHCI2_MAX_PORTS)
    }

    fn apply_config_flag(&mut self, routed_to_ehci: bool) {
        for i in 0..self.num_ports() {
            let op_poff = EHCI2_OP_PORTSC0 + (i as usize) * 4;
            let mut cur = self.op_u32(op_poff);
            if routed_to_ehci {
                cur &= !EHCI2_PORTSC_OWNER;
                if (self.pending_connected_mask & (1u32 << (i as u32))) != 0 { cur |= EHCI2_PORTSC_CCS; }
                else { cur &= !(EHCI2_PORTSC_CCS | EHCI2_PORTSC_PE); }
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

enum BarAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedEhci2Bar>),
}

impl BarAperture {
    fn read_u32(&mut self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio(rev) => kfail(rev.try_access().ok_or(KernReturn::Failure)?.read_u32(off)),
            Self::Simulated(sim) => {
                if (off & 3) != 0 || off + 4 > sim.regs.len() { return Err(KernReturn::InvalidArgument); }
                if off == sim.cap_len + EHCI2_OP_FRINDEX && (sim.op_u32(EHCI2_OP_USBCMD) & EHCI2_CMD_RS) != 0 {
                    sim.uframe_counter = sim.uframe_counter.wrapping_add(1) & (EHCI2_FRINDEX_MASK as u16);
                    sim.set_op_u32(EHCI2_OP_FRINDEX, sim.uframe_counter as u32);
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
                if off < sim.cap_len { return Ok(()); }
                let (op, max_port_end) = (off - sim.cap_len, EHCI2_OP_PORTSC0 + (EHCI2_MAX_PORTS as usize) * 4);
                match op {
                    EHCI2_OP_USBCMD if (val & EHCI2_CMD_HCRESET) != 0 => sim.soft_reset(),
                    EHCI2_OP_USBCMD => {
                        let cmd = val & !EHCI2_CMD_IAAD;
                        sim.set_op_u32(EHCI2_OP_USBCMD, cmd);
                        let mut sts = sim.op_u32(EHCI2_OP_USBSTS);
                        if (val & EHCI2_CMD_IAAD) != 0 { sts |= EHCI2_STS_IAA; }
                        if (cmd & EHCI2_CMD_RS) != 0 { sts &= !EHCI2_STS_HCHALTED; } else { sts |= EHCI2_STS_HCHALTED; }
                        if (cmd & (EHCI2_CMD_RS | EHCI2_CMD_PSE)) == (EHCI2_CMD_RS | EHCI2_CMD_PSE) { sts |= EHCI2_STS_PSS; }
                        else { sts &= !EHCI2_STS_PSS; }
                        if (cmd & (EHCI2_CMD_RS | EHCI2_CMD_ASE)) == (EHCI2_CMD_RS | EHCI2_CMD_ASE) { sts |= EHCI2_STS_ASS; }
                        else { sts &= !EHCI2_STS_ASS; }
                        sim.set_op_u32(EHCI2_OP_USBSTS, sts);
                    }
                    EHCI2_OP_USBSTS => sim.set_op_u32(EHCI2_OP_USBSTS, sim.op_u32(EHCI2_OP_USBSTS) & !(val & EHCI2_STS_W1C_MASK)),
                    EHCI2_OP_FRINDEX => {
                        sim.uframe_counter = (val & EHCI2_FRINDEX_MASK) as u16;
                        sim.set_op_u32(EHCI2_OP_FRINDEX, val & EHCI2_FRINDEX_MASK);
                    }
                    EHCI2_OP_PERIODICLISTBASE => sim.set_op_u32(EHCI2_OP_PERIODICLISTBASE, val & EHCI2_PERIODICLISTBASE_MASK),
                    EHCI2_OP_ASYNCLISTADDR => sim.set_op_u32(EHCI2_OP_ASYNCLISTADDR, val & FL_ADDR_MASK),
                    EHCI2_OP_CONFIGFLAG => {
                        let cf = val & EHCI2_CF_ROUTE_EHCI;
                        sim.set_op_u32(EHCI2_OP_CONFIGFLAG, cf);
                        sim.apply_config_flag(cf != 0);
                    }
                    poff if (EHCI2_OP_PORTSC0..max_port_end).contains(&poff) => {
                        let mut cur = sim.op_u32(poff) & !(val & EHCI2_PORTSC_W1C_MASK);
                        if (val & EHCI2_PORTSC_PP) != 0 { cur |= EHCI2_PORTSC_PP; } else { cur &= !EHCI2_PORTSC_PP; }
                        if (val & EHCI2_PORTSC_PR) != 0 {
                            cur &= !EHCI2_PORTSC_PR;
                            if (cur & EHCI2_PORTSC_CCS) != 0 { cur |= EHCI2_PORTSC_PE; }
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
    let mouse_qtd = Ehci2QtdWire::new_interrupt_in(mouse_buf_iova, EHCI2_HID_REPORT_MAX_BYTES, false, false);
    let kbd_qtd = Ehci2QtdWire::new_interrupt_in(kbd_buf_iova, EHCI2_HID_REPORT_MAX_BYTES, false, false);
    let mouse_qh = Ehci2QhWire::interrupt_ep(
        (kbd_qh_iova & FL_ADDR_MASK) | FL_TYPE_QH, 1, 1, EHCI2_HID_REPORT_MAX_BYTES, 0x01, mouse_qtd_iova,
    );
    let kbd_qh = Ehci2QhWire::interrupt_ep(FL_T_BIT, 2, 1, EHCI2_HID_REPORT_MAX_BYTES, 0x02, kbd_qtd_iova);
    let isoch_itd = Ehci2ItdWire::new_high_speed_isoch(
        (mouse_qh_iova & FL_ADDR_MASK) | FL_TYPE_QH, 3, 2, true,
        EHCI2_ISOCH_DEFAULT_PKT_BYTES, 1, isoch_buf_iova, EHCI2_ISOCH_DEFAULT_PKT_BYTES, false,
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

fn init_ehci2_hardware(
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
    let num_ports = if raw_ports == 0 { EHCI2_DEFAULT_NUM_PORTS } else { raw_ports.min(EHCI2_MAX_PORTS) };

    bar0.write_u32(cap_len + EHCI2_OP_USBINTR, 0)?;
    let pre_cmd = bar0.read_u32(cap_len + EHCI2_OP_USBCMD)?;
    if (pre_cmd & EHCI2_CMD_RS) != 0 { bar0.write_u32(cap_len + EHCI2_OP_USBCMD, pre_cmd & !EHCI2_CMD_RS)?; }

    bar0.write_u32(cap_len + EHCI2_OP_USBCMD, EHCI2_CMD_HCRESET)?;
    for _ in 0..EHCI2_HCRESET_POLL_LIMIT {
        if (bar0.read_u32(cap_len + EHCI2_OP_USBCMD)? & EHCI2_CMD_HCRESET) == 0 { break; }
        pause_for_hw_poll(use_hw_delay, 250_000);
    }

    let (periodic_base_iova, async_head_iova) = program_dma_schedules(bar0, dma_ios, page_bus_addrs)?;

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
        if use_hw_delay { pause_for_hw_poll(true, 100_000); }
        if (bar0.read_u32(port_off)? & EHCI2_PORTSC_CCS) != 0 { connected_mask |= 1u32 << (i as u32); }
    }

    Ok((cap_len, hci_version, num_ports, connected_mask))
}

struct Ehci2HwState {
    bar0: BarAperture,
    cap_len: usize,
    _dma_pages: Option<[DmaCoherent<[u8; EHCI2_DMA_PAGE_BYTES]>; EHCI2_DMA_PAGE_COUNT]>,
    dma_ios: Option<[IoMem; EHCI2_DMA_PAGE_COUNT]>,
    _vtd_domain: Option<VtdDomain>,
    last_vtd_fsts: u32,
    snap: Ehci2Telemetry,
}

impl Ehci2HwState {
    fn read_dma_page(&self, page_idx: usize, offset: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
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
        if self._vtd_domain.is_some() { let _ = self.bar0.write_u32(self.cap_len + EHCI2_OP_USBCMD, 0); }
    }
}

/// Hardware controller for Intel ICH9 Secondary High-Speed USB 2.0 Host Controller
/// `ich9-usb-ehci2` (`8086:293c`) isolated in Intel VT-d Domain `30` (`IOVA = 0x4700_0000`)
/// and published as `AppleUSBEHCIPCI2`.
pub struct PciEhci2Controller {
    _pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    cap_len: u8,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<Ehci2Telemetry>,
    state: IrqSpinLock<Ehci2HwState>,
}

impl PciEhci2Controller {
    fn default_test_page_bus_addrs() -> [u32; EHCI2_DMA_PAGE_COUNT] {
        let base = EHCI2_DMA_IOVA_BASE as u32;
        [base, base + 0x1000, base + 0x2000, base + 0x3000]
    }

    fn from_test_aperture(mut bar0: BarAperture) -> Result<Arc<Self>, KernReturn> {
        let addrs = Self::default_test_page_bus_addrs();
        let (cap_len, ver, ports, mask) = init_ehci2_hardware(&mut bar0, None, &addrs, false)?;
        let snap = make_init_snap(ver, ports, mask);
        Ok(Arc::new(Self {
            _pci_dev: None, vtd: None, bdf: PciBdf { bus: 0, device: 0, function: 0 },
            cap_len: cap_len as u8, vtd_iova_active: false, telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(Ehci2HwState {
                bar0, cap_len, _dma_pages: None, dma_ios: None, _vtd_domain: None, last_vtd_fsts: 0, snap,
            }),
        }))
    }

    pub fn probe_on_pci_bus(pci_mgr: &BusManager<PciBus>, vtd: Arc<IntelVtdEngine>) -> Option<Arc<Self>> {
        let drv = PciEhci2Driver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    /// Enables PCI Memory + Bus Master on Intel `8086:293c`, maps BAR0 (`>= 0x100` bytes),
    /// allocates a 16 KiB (`4` pages) `DmaCoherent` region mapped into Intel VT-d Domain `30`
    /// (`IOVA = 0x4700_0000`), programs the 1024-entry `PERIODICLISTBASE`, Interrupt `QH`/`qTD`,
    /// High-Speed Isochronous `iTD`, `ASYNCLISTADDR`, `CONFIGFLAG = 1`, and `USBCMD = RS | PSE | ASE`.
    pub fn probe_pci_device(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<Self>, KernReturn> {
        kfail(dev.enable_bus_master_and_mem())?;
        let bar0_mmio = kfail(dev.map_bar_mmio(EHCI2_BAR0_INDEX))?;
        if bar0_mmio.try_access().ok_or(KernReturn::Failure)?.len() < EHCI2_BAR0_MIN_BYTES {
            return Err(KernReturn::NotSupported);
        }

        let p0 = DmaCoherent::<[u8; EHCI2_DMA_PAGE_BYTES]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let p1 = DmaCoherent::<[u8; EHCI2_DMA_PAGE_BYTES]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let p2 = DmaCoherent::<[u8; EHCI2_DMA_PAGE_BYTES]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let p3 = DmaCoherent::<[u8; EHCI2_DMA_PAGE_BYTES]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let dma_pages = [p0, p1, p2, p3];
        let dma_ios = [
            kfail(IoMem::from_phys_range(dma_pages[0].iova(), EHCI2_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[1].iova(), EHCI2_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[2].iova(), EHCI2_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[3].iova(), EHCI2_DMA_PAGE_BYTES))?,
        ];

        let domain = kfail(vtd.create_domain(VTD_EHCI2_DOMAIN_ID))?;
        for (idx, page) in dma_pages.iter().enumerate() {
            let iova = EHCI2_DMA_IOVA_BASE + (idx as u64) * (EHCI2_DMA_PAGE_BYTES as u64);
            kfail(domain.map_iova_4k(iova, page.iova(), true, true))?;
        }
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 { return Err(KernReturn::Failure); }

        let vtd_iova_active = !vtd.is_passthrough()
            && (0..EHCI2_DMA_PAGE_COUNT).all(|idx| {
                let iova = EHCI2_DMA_IOVA_BASE + (idx as u64) * (EHCI2_DMA_PAGE_BYTES as u64);
                domain.translate_iova(iova) == Some(dma_pages[idx].iova())
            });
        let mut page_bus_addrs = [0u32; EHCI2_DMA_PAGE_COUNT];
        for (idx, slot) in page_bus_addrs.iter_mut().enumerate() {
            let addr = if vtd.is_passthrough() {
                dma_pages[idx].iova()
            } else {
                EHCI2_DMA_IOVA_BASE + (idx as u64) * (EHCI2_DMA_PAGE_BYTES as u64)
            };
            if addr > (u32::MAX as u64) { return Err(KernReturn::NotSupported); }
            *slot = addr as u32;
        }

        let mut bar0 = BarAperture::Mmio(bar0_mmio);
        let (cap_len, hci_version, num_ports, connected_mask) =
            init_ehci2_hardware(&mut bar0, Some(&dma_ios), &page_bus_addrs, true)?;
        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 {
            let _ = bar0.write_u32(cap_len + EHCI2_OP_USBCMD, 0);
            return Err(KernReturn::Failure);
        }

        let snap = make_init_snap(hci_version, num_ports, connected_mask);
        Ok(Arc::new(Self {
            _pci_dev: Some(Arc::clone(dev)), vtd: Some(Arc::clone(vtd)), bdf: dev.bdf,
            cap_len: cap_len as u8, vtd_iova_active, telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(Ehci2HwState {
                bar0, cap_len, _dma_pages: Some(dma_pages), dma_ios: Some(dma_ios),
                _vtd_domain: Some(domain), last_vtd_fsts: post_fsts, snap,
            }),
        }))
    }

    pub fn from_mmio_for_test(bar0: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar0.len() < EHCI2_BAR0_MIN_BYTES { return Err(KernReturn::NotSupported); }
        Self::from_test_aperture(BarAperture::Mmio(Revocable::new(bar0)))
    }

    pub fn from_simulated_for_test(num_ports: u8, connected_mask: u32) -> Result<Arc<Self>, KernReturn> {
        Self::from_test_aperture(BarAperture::Simulated(Box::new(SimulatedEhci2Bar::new(
            num_ports, connected_mask,
        ))))
    }

    #[inline]
    pub fn bdf(&self) -> PciBdf { self.bdf }
    #[inline]
    pub fn cap_length(&self) -> u8 { self.cap_len }
    #[inline]
    pub fn is_vtd_iova_active(&self) -> bool { self.vtd_iova_active }
    #[inline]
    pub fn last_vtd_fsts(&self) -> u32 { self.state.lock().last_vtd_fsts }
    #[inline]
    pub fn hci_version(&self) -> u16 { self.telemetry_seqlock.read().hci_version }
    #[inline]
    pub fn num_ports(&self) -> u8 { self.telemetry_seqlock.read().num_ports }
    #[inline]
    pub fn connected_port_mask(&self) -> u32 { self.telemetry_seqlock.read().connected_mask }

    fn audit_vtd_clean(&self, st: &mut Ehci2HwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 { return Err(KernReturn::Failure); }
        }
        Ok(())
    }

    /// Reads Root Hub downstream `PORTSC[port_idx]` (`BAR0 + cap_len + 0x44 + 4 * port_idx`).
    pub fn read_port_status(&self, port_idx: u8) -> Result<u32, KernReturn> {
        let mut st = self.state.lock();
        if port_idx >= st.snap.num_ports { return Err(KernReturn::InvalidArgument); }
        let cap = st.cap_len;
        st.bar0.read_u32(cap + EHCI2_OP_PORTSC0 + (port_idx as usize) * 4)
    }

    /// Reads 32-bit Periodic Frame List link pointer `slot` (`0..1024`) from DMA Page 0.
    pub fn read_periodic_frame_entry(&self, slot: usize) -> Result<u32, KernReturn> {
        if slot >= EHCI2_PERIODIC_FRAME_COUNT { return Err(KernReturn::InvalidArgument); }
        let st = self.state.lock();
        let mut raw = [0u8; 4];
        st.read_dma_page(EHCI2_DMA_PAGE_PERIODIC_LIST, slot * 4, &mut raw)?;
        Ok(u32::from_le_bytes(raw))
    }

    /// Reads Operational `USBCMD`, `USBSTS`, `PERIODICLISTBASE`, `ASYNCLISTADDR`, `CONFIGFLAG`.
    pub fn read_operational_u32(&self, op_offset: usize) -> Result<u32, KernReturn> {
        let mut st = self.state.lock();
        let cap = st.cap_len;
        st.bar0.read_u32(cap + op_offset)
    }

    /// Re-scans `FRINDEX` and `PORTSC[0..num_ports]`, updates `connected_mask`, increments
    /// `periodic_polls` in `SeqLock<Ehci2Telemetry>`, and returns `Ok(connected_mask)`.
    pub fn poll_periodic_schedule(&self) -> Result<u32, KernReturn> {
        let mut st = self.state.lock();
        let cap = st.cap_len;
        let _frindex = st.bar0.read_u32(cap + EHCI2_OP_FRINDEX)? & EHCI2_FRINDEX_MASK;
        let mut connected_mask = 0u32;
        for i in 0..st.snap.num_ports {
            let port_off = cap + EHCI2_OP_PORTSC0 + (i as usize) * 4;
            if (st.bar0.read_u32(port_off)? & EHCI2_PORTSC_CCS) != 0 {
                connected_mask |= 1u32 << (i as u32);
            }
        }
        self.audit_vtd_clean(&mut st)?;
        st.snap.connected_mask = connected_mask;
        st.snap.periodic_polls = st.snap.periodic_polls.saturating_add(1);
        self.telemetry_seqlock.write(st.snap);
        Ok(connected_mask)
    }

    #[inline]
    pub fn telemetry_snapshot(&self) -> Ehci2Telemetry { self.telemetry_seqlock.read() }
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 { self.telemetry_seqlock.sequence() }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online={} vtd_domain={} iova_active={} iova_base=0x{:x} hci_ver=0x{:04x} ports={} connected_mask=0x{:x} periodic_polls={} seqlock_seq={}",
            u8::from(t.online), t.vtd_domain_id, u8::from(self.vtd_iova_active), t.iova_base,
            t.hci_version, t.num_ports, t.connected_mask, t.periodic_polls, self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for PciEhci2Controller {
    fn class_name(&self) -> &'static str { IOREG_EHCI2_CLASS }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_EHCI2_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_EHCI2_CLASS));
        out.insert("Transport", OsValue::string(IOREG_EHCI2_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("EhciHciVersion", OsValue::u64(t.hci_version as u64));
        out.insert("NumPorts", OsValue::u64(t.num_ports as u64));
        out.insert("ConnectedPortMask", OsValue::u64(t.connected_mask as u64));
        out.insert("PeriodicPolls", OsValue::u64(t.periodic_polls));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding Intel ICH9 Secondary USB2 EHCI (`8086:293c`).
pub struct PciEhci2Driver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<PciEhci2Controller>>>,
}

impl PciEhci2Driver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self { vtd, bound_ctrl: IrqSpinLock::new(None) })
    }

    pub fn controller(&self) -> Option<Arc<PciEhci2Controller>> {
        self.bound_ctrl.lock().clone()
    }
}

impl Driver<PciBus> for PciEhci2Driver {
    fn driver_name(&self) -> &'static str { IOREG_EHCI2_DRIVER_NAME }
    fn bundle_id(&self) -> &'static str { IOREG_EHCI2_BUNDLE_ID }
    fn match_rules(&self) -> &[PciMatchRule] { &EHCI2_PCI_MATCH_RULES }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciEhci2Controller::probe_pci_device(dev, &self.vtd)?;
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
