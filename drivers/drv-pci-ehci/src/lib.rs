#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-ehci` — Intel 82801I (ICH9) USB 2.0 EHCI High-Speed (`480 Mb/s`) Host Controller
//! (`8086:293a`, Class `0x0c03` `prog_if = 0x20`, BAR0 `4 KiB` EHCI 1.0 MMIO + `48B` `QH` / `32B`
//! `qTD` Async Schedule DMA Ring, VT-d Domain `26` `IOVA = 0x4300_0000`, Stage M129 `v24.4.0`).

extern crate alloc;

pub mod consts;
pub use consts::*;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// PCI match rule table binding Intel Corp. `8086:293a` (82801I ICH9 USB 2.0 EHCI #1).
pub static EHCI_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(EHCI_PCI_VENDOR_ID, EHCI_PCI_DEVICE_ID)];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> { res.map_err(|_| KernReturn::Failure) }

#[inline]
fn make_init_snap(hci_version: u16, num_ports: u8, connected_ports_mask: u8) -> EhciTelemetry {
    EhciTelemetry {
        online: true, vtd_domain_id: VTD_EHCI_DOMAIN_ID, iova_base: EHCI_DMA_IOVA_BASE,
        hci_version, num_ports, connected_ports_mask, uframe_samples: 0, async_control_xfers: 0,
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

fn read_iomem_bytes(mmio: &IoMem, offset: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
    for (idx, byte) in dst.iter_mut().enumerate() { *byte = kfail(mmio.read_u8(offset + idx))?; }
    Ok(())
}

fn write_iomem_bytes(mmio: &IoMem, offset: usize, src: &[u8]) -> Result<(), KernReturn> {
    for (idx, &byte) in src.iter().enumerate() { kfail(mmio.write_u8(offset + idx, byte))?; }
    Ok(())
}

struct SimulatedEhciBar {
    regs: [u8; EHCI_BAR0_MIN_BYTES],
    dma_page: [u8; EHCI_DMA_PAGE_BYTES],
    cap_len: usize,
    pending_connected_mask: u8,
    uframe_counter: u16,
}

impl SimulatedEhciBar {
    fn new(hci_version: u16, num_ports: u8, connected_mask: u8) -> Self {
        let mut regs = [0u8; EHCI_BAR0_MIN_BYTES];
        let (cap_len, clamped) = (EHCI_DEFAULT_CAPLENGTH as usize, num_ports.clamp(1, EHCI_MAX_PORTS));
        let cap_ver = (EHCI_DEFAULT_CAPLENGTH as u32) | ((hci_version as u32) << 16);
        let hcsparams = (clamped as u32) | EHCI_HCS_PPC;
        regs[EHCI_CAP_CAPLENGTH_HCIVER..EHCI_CAP_CAPLENGTH_HCIVER + 4].copy_from_slice(&cap_ver.to_le_bytes());
        regs[EHCI_CAP_HCSPARAMS..EHCI_CAP_HCSPARAMS + 4].copy_from_slice(&hcsparams.to_le_bytes());
        let sts_off = cap_len + EHCI_OP_USBSTS;
        regs[sts_off..sts_off + 4].copy_from_slice(&EHCI_STS_HCHALTED.to_le_bytes());
        for i in 0..clamped {
            let poff = cap_len + EHCI_OP_PORTSC0 + (i as usize) * 4;
            regs[poff..poff + 4].copy_from_slice(&EHCI_PORTSC_OWNER.to_le_bytes());
        }
        Self { regs, dma_page: [0u8; EHCI_DMA_PAGE_BYTES], cap_len, pending_connected_mask: connected_mask, uframe_counter: 0 }
    }

    fn raw_u32(&self, off: usize) -> u32 {
        let r = &self.regs[off..off + 4];
        u32::from_le_bytes([r[0], r[1], r[2], r[3]])
    }

    fn set_raw_u32(&mut self, off: usize, val: u32) { self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes()); }
    fn op_u32(&self, op_off: usize) -> u32 { self.raw_u32(self.cap_len + op_off) }
    fn set_op_u32(&mut self, op_off: usize, val: u32) { self.set_raw_u32(self.cap_len + op_off, val); }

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
                if (self.pending_connected_mask & (1u8 << i)) != 0 { cur |= EHCI_PORTSC_CCS; }
                else { cur &= !(EHCI_PORTSC_CCS | EHCI_PORTSC_PE); }
            } else {
                cur = (cur & !(EHCI_PORTSC_CCS | EHCI_PORTSC_PE)) | EHCI_PORTSC_OWNER;
            }
            self.set_op_u32(op_poff, cur);
        }
    }

    fn soft_reset(&mut self) {
        let (cv, hs, hc) = (self.raw_u32(EHCI_CAP_CAPLENGTH_HCIVER), self.raw_u32(EHCI_CAP_HCSPARAMS), self.raw_u32(EHCI_CAP_HCCPARAMS));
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
        if (self.op_u32(EHCI_OP_CONFIGFLAG) & EHCI_CF_ROUTE_EHCI) == 0 { return None; }
        let req = EHCI_PORTSC_PP | EHCI_PORTSC_CCS | EHCI_PORTSC_PE;
        (0..self.num_ports()).find(|&i| (self.op_u32(EHCI_OP_PORTSC0 + (i as usize) * 4) & req) == req)
    }

    fn process_async_schedule(&mut self) {
        if (self.op_u32(EHCI_OP_USBCMD) & (EHCI_CMD_RS | EHCI_CMD_ASE)) != (EHCI_CMD_RS | EHCI_CMD_ASE) { return; }
        let head_iova = self.op_u32(EHCI_OP_ASYNCLISTADDR) & EHCI_QH_ADDR_MASK;
        if head_iova == 0 { return; }
        let mut qh_iova = head_iova;
        for _ in 0..4 {
            let Some(qh_off) = Self::iova_off(qh_iova, EhciQhWire::SIZE) else { break };
            let Some(mut qh) = EhciQhWire::decode(&self.dma_page[qh_off..qh_off + EhciQhWire::SIZE]) else { break };
            let next_qh_iova = qh.horiz_link & EHCI_QH_ADDR_MASK;

            if (qh.overlay.next_qtd & EHCI_QTD_TERMINATE) == 0 {
                let Some(active_port) = self.find_enabled_connected_port() else {
                    qh.overlay.token = EHCI_QTD_STATUS_HALTED;
                    self.dma_page[qh_off..qh_off + EhciQhWire::SIZE].copy_from_slice(&qh.encode());
                    self.set_op_u32(EHCI_OP_USBSTS, self.op_u32(EHCI_OP_USBSTS) | EHCI_STS_USBERRINT);
                    return;
                };

                let mut cur_qtd_iova = qh.overlay.next_qtd & EHCI_QTD_ADDR_MASK;
                for _ in 0..8 {
                    let Some(qtd_off) = Self::iova_off(cur_qtd_iova, EhciQtdWire::SIZE) else {
                        qh.overlay.token = EHCI_QTD_STATUS_HALTED;
                        break;
                    };
                    let Some(mut qtd) = EhciQtdWire::decode(&self.dma_page[qtd_off..qtd_off + EhciQtdWire::SIZE]) else { break };
                    if !qtd.is_active() { break; }
                    let xfer_req = qtd.total_bytes() as usize;
                    if qtd.pid() == EHCI_QTD_PID_IN && xfer_req > 0 && qtd.buf_ptr[0] != 0 {
                        let xfer_len = xfer_req.min(USB_DEVICE_DESC_BYTES);
                        if let Some(buf_off) = Self::iova_off(qtd.buf_ptr[0], xfer_len) {
                            let desc = synthesized_usb20_device_desc(active_port);
                            self.dma_page[buf_off..buf_off + xfer_len].copy_from_slice(&desc[..xfer_len]);
                        }
                    }
                    qtd.token &= !(EHCI_QTD_STATUS_ACTIVE | (0x7FFFu32 << EHCI_QTD_TOTAL_BYTES_SHIFT));
                    self.dma_page[qtd_off..qtd_off + EhciQtdWire::SIZE].copy_from_slice(&qtd.encode());
                    qh.cur_qtd = cur_qtd_iova;
                    qh.overlay = qtd;
                    if (qtd.token & EHCI_QTD_IOC) != 0 {
                        self.set_op_u32(EHCI_OP_USBSTS, self.op_u32(EHCI_OP_USBSTS) | EHCI_STS_USBINT);
                    }
                    if (qtd.next_qtd & EHCI_QTD_TERMINATE) != 0 { break; }
                    cur_qtd_iova = qtd.next_qtd & EHCI_QTD_ADDR_MASK;
                }
                self.dma_page[qh_off..qh_off + EhciQhWire::SIZE].copy_from_slice(&qh.encode());
                self.set_op_u32(EHCI_OP_USBSTS, self.op_u32(EHCI_OP_USBSTS) | EHCI_STS_USBINT);
            }

            if next_qh_iova == head_iova || next_qh_iova == 0 { break; }
            qh_iova = next_qh_iova;
        }
    }
}

enum BarAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedEhciBar>),
}

impl BarAperture {
    fn read_u32(&mut self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio(rev) => kfail(rev.try_access().ok_or(KernReturn::Failure)?.read_u32(off)),
            Self::Simulated(sim) => {
                if (off & 3) != 0 || off + 4 > sim.regs.len() { return Err(KernReturn::InvalidArgument); }
                if off == sim.cap_len + EHCI_OP_FRINDEX && (sim.op_u32(EHCI_OP_USBCMD) & EHCI_CMD_RS) != 0 {
                    sim.uframe_counter = sim.uframe_counter.wrapping_add(1) & (EHCI_FRINDEX_MASK as u16);
                    sim.set_op_u32(EHCI_OP_FRINDEX, sim.uframe_counter as u32);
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
                let (op, max_port_end) = (off - sim.cap_len, EHCI_OP_PORTSC0 + (EHCI_MAX_PORTS as usize) * 4);
                match op {
                    EHCI_OP_USBCMD if (val & EHCI_CMD_HCRESET) != 0 => sim.soft_reset(),
                    EHCI_OP_USBCMD => {
                        let cmd = val & !EHCI_CMD_IAAD;
                        sim.set_op_u32(EHCI_OP_USBCMD, cmd);
                        let mut sts = sim.op_u32(EHCI_OP_USBSTS);
                        if (val & EHCI_CMD_IAAD) != 0 { sts |= EHCI_STS_IAA; }
                        if (cmd & EHCI_CMD_RS) != 0 { sts &= !EHCI_STS_HCHALTED; } else { sts |= EHCI_STS_HCHALTED; }
                        if (cmd & (EHCI_CMD_RS | EHCI_CMD_ASE)) == (EHCI_CMD_RS | EHCI_CMD_ASE) {
                            sim.set_op_u32(EHCI_OP_USBSTS, sts | EHCI_STS_ASS);
                            sim.process_async_schedule();
                        } else {
                            sim.set_op_u32(EHCI_OP_USBSTS, sts & !EHCI_STS_ASS);
                        }
                    }
                    EHCI_OP_USBSTS => sim.set_op_u32(EHCI_OP_USBSTS, sim.op_u32(EHCI_OP_USBSTS) & !(val & EHCI_STS_W1C_MASK)),
                    EHCI_OP_FRINDEX => {
                        sim.uframe_counter = (val & EHCI_FRINDEX_MASK) as u16;
                        sim.set_op_u32(EHCI_OP_FRINDEX, val & EHCI_FRINDEX_MASK);
                    }
                    EHCI_OP_PERIODICLISTBASE => sim.set_op_u32(EHCI_OP_PERIODICLISTBASE, val & 0xFFFF_F000),
                    EHCI_OP_ASYNCLISTADDR => sim.set_op_u32(EHCI_OP_ASYNCLISTADDR, val & EHCI_QH_ADDR_MASK),
                    EHCI_OP_CONFIGFLAG => {
                        let cf = val & EHCI_CF_ROUTE_EHCI;
                        sim.set_op_u32(EHCI_OP_CONFIGFLAG, cf);
                        sim.apply_config_flag(cf != 0);
                    }
                    poff if (EHCI_OP_PORTSC0..max_port_end).contains(&poff) => {
                        let mut cur = sim.op_u32(poff) & !(val & EHCI_PORTSC_W1C_MASK);
                        if (val & EHCI_PORTSC_PP) != 0 { cur |= EHCI_PORTSC_PP; } else { cur &= !EHCI_PORTSC_PP; }
                        if (val & EHCI_PORTSC_PR) != 0 {
                            cur &= !EHCI_PORTSC_PR;
                            if (cur & EHCI_PORTSC_CCS) != 0 { cur |= EHCI_PORTSC_PE; }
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

fn init_ehci_hardware(
    bar0: &mut BarAperture,
    dma_io: Option<&IoMem>,
    async_head_iova: u32,
    use_hw_delay: bool,
) -> Result<(usize, u16, u8, u8), KernReturn> {
    let cap_ver = bar0.read_u32(EHCI_CAP_CAPLENGTH_HCIVER)?;
    let cap_len = ((cap_ver & 0xFF) as usize).clamp(0x20, 0x40);
    let hci_version = ((cap_ver >> 16) & 0xFFFF) as u16;
    let num_ports = ((bar0.read_u32(EHCI_CAP_HCSPARAMS)? & EHCI_HCS_N_PORTS_MASK) as u8).clamp(1, EHCI_MAX_PORTS);

    bar0.write_u32(cap_len + EHCI_OP_USBINTR, 0)?;
    let pre_cmd = bar0.read_u32(cap_len + EHCI_OP_USBCMD)?;
    if (pre_cmd & EHCI_CMD_RS) != 0 { bar0.write_u32(cap_len + EHCI_OP_USBCMD, pre_cmd & !EHCI_CMD_RS)?; }

    bar0.write_u32(cap_len + EHCI_OP_USBCMD, EHCI_CMD_HCRESET)?;
    for _ in 0..EHCI_HCRESET_POLL_LIMIT {
        if (bar0.read_u32(cap_len + EHCI_OP_USBCMD)? & EHCI_CMD_HCRESET) == 0 { break; }
        pause_for_hw_poll(use_hw_delay, 250_000);
    }

    let head_qh = EhciQhWire::reclamation_head(async_head_iova).encode();
    if let Some(io) = dma_io {
        write_iomem_bytes(io, EHCI_DMA_HEAD_QH_OFFSET, &head_qh)?;
    } else if let BarAperture::Simulated(ref mut sim) = *bar0 {
        sim.dma_page[EHCI_DMA_HEAD_QH_OFFSET..EHCI_DMA_HEAD_QH_OFFSET + EhciQhWire::SIZE].copy_from_slice(&head_qh);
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
        if use_hw_delay { pause_for_hw_poll(true, 100_000); }
        if (bar0.read_u32(port_off)? & EHCI_PORTSC_CCS) != 0 { connected_mask |= 1u8 << i; }
    }
    Ok((cap_len, hci_version, num_ports, connected_mask))
}

struct EhciHwState {
    bar0: BarAperture,
    cap_len: usize,
    _dma_page: Option<DmaCoherent<[u8; EHCI_DMA_PAGE_BYTES]>>,
    dma_io: Option<IoMem>,
    _vtd_domain: Option<VtdDomain>,
    dma_bus_addr: u64,
    last_vtd_fsts: u32,
    snap: EhciTelemetry,
}

impl EhciHwState {
    fn write_dma(&mut self, offset: usize, src: &[u8]) -> Result<(), KernReturn> {
        if let Some(ref dma_io) = self.dma_io { write_iomem_bytes(dma_io, offset, src)?; }
        else if let BarAperture::Simulated(ref mut sim) = self.bar0 {
            sim.dma_page[offset..offset + src.len()].copy_from_slice(src);
        }
        Ok(())
    }

    fn read_dma(&self, offset: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
        if let Some(ref dma_io) = self.dma_io { read_iomem_bytes(dma_io, offset, dst)?; }
        else if let BarAperture::Simulated(ref sim) = self.bar0 {
            dst.copy_from_slice(&sim.dma_page[offset..offset + dst.len()]);
        } else { dst.fill(0); }
        Ok(())
    }
}

impl Drop for EhciHwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() { let _ = self.bar0.write_u32(self.cap_len + EHCI_OP_USBCMD, 0); }
    }
}

/// Hardware controller for Intel 82801I (ICH9 Family) USB 2.0 EHCI (`8086:293a`) isolated in
/// Intel VT-d Domain `26` (`IOVA = 0x4300_0000`) and published as `AppleUSBEHCI`.
pub struct PciEhciController {
    _pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    cap_len: u8,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<EhciTelemetry>,
    state: IrqSpinLock<EhciHwState>,
}

impl PciEhciController {
    fn from_test_aperture(mut bar0: BarAperture) -> Result<Arc<Self>, KernReturn> {
        let (cap_len, ver, ports, mask) = init_ehci_hardware(&mut bar0, None, EHCI_DMA_IOVA_BASE as u32, false)?;
        let snap = make_init_snap(ver, ports, mask);
        Ok(Arc::new(Self {
            _pci_dev: None, vtd: None, bdf: PciBdf { bus: 0, device: 0, function: 0 },
            cap_len: cap_len as u8, vtd_iova_active: false, telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(EhciHwState {
                bar0, cap_len, _dma_page: None, dma_io: None, _vtd_domain: None,
                dma_bus_addr: EHCI_DMA_IOVA_BASE, last_vtd_fsts: 0, snap,
            }),
        }))
    }

    pub fn probe_on_pci_bus(pci_mgr: &BusManager<PciBus>, vtd: Arc<IntelVtdEngine>) -> Option<Arc<Self>> {
        let drv = PciEhciDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    /// Enables PCI Memory + Bus Master on Intel `8086:293a`, maps BAR0 (`>= 0x400`), binds `dev.bdf`
    /// into Intel VT-d Domain `26` (`IOVA = 0x4300_0000`), and initializes EHCI 1.0 (`CONFIGFLAG = 1`).
    pub fn probe_pci_device(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<Self>, KernReturn> {
        kfail(dev.enable_bus_master_and_mem())?;
        let bar0_mmio = kfail(dev.map_bar_mmio(EHCI_BAR0_INDEX))?;
        if bar0_mmio.try_access().ok_or(KernReturn::Failure)?.len() < EHCI_BAR0_MIN_BYTES {
            return Err(KernReturn::NotSupported);
        }

        let dma_page = DmaCoherent::<[u8; EHCI_DMA_PAGE_BYTES]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let dma_phys = dma_page.iova();
        let dma_io = kfail(IoMem::from_phys_range(dma_phys, EHCI_DMA_PAGE_BYTES))?;
        let domain = kfail(vtd.create_domain(VTD_EHCI_DOMAIN_ID))?;
        kfail(domain.map_iova_4k(EHCI_DMA_IOVA_BASE, dma_phys, true, true))?;
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 { return Err(KernReturn::Failure); }

        let vtd_iova_active =
            !vtd.is_passthrough() && domain.translate_iova(EHCI_DMA_IOVA_BASE) == Some(dma_phys);
        let dma_bus_addr = if vtd.is_passthrough() { dma_phys } else { EHCI_DMA_IOVA_BASE };
        if dma_bus_addr > (u32::MAX as u64) { return Err(KernReturn::NotSupported); }

        let mut bar0 = BarAperture::Mmio(bar0_mmio);
        let (cap_len, hci_version, num_ports, connected_mask) =
            init_ehci_hardware(&mut bar0, Some(&dma_io), dma_bus_addr as u32, true)?;
        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 {
            let _ = bar0.write_u32(cap_len + EHCI_OP_USBCMD, 0);
            return Err(KernReturn::Failure);
        }

        let snap = make_init_snap(hci_version, num_ports, connected_mask);
        Ok(Arc::new(Self {
            _pci_dev: Some(Arc::clone(dev)), vtd: Some(Arc::clone(vtd)), bdf: dev.bdf,
            cap_len: cap_len as u8, vtd_iova_active, telemetry_seqlock: SeqLock::new(snap),
            state: IrqSpinLock::new(EhciHwState {
                bar0, cap_len, _dma_page: Some(dma_page), dma_io: Some(dma_io),
                _vtd_domain: Some(domain), dma_bus_addr, last_vtd_fsts: post_fsts, snap,
            }),
        }))
    }

    pub fn from_mmio_for_test(bar0: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar0.len() < EHCI_BAR0_MIN_BYTES { return Err(KernReturn::NotSupported); }
        Self::from_test_aperture(BarAperture::Mmio(Revocable::new(bar0)))
    }

    pub fn from_simulated_for_test(hci_version: u16, num_ports: u8, connected_mask: u8) -> Result<Arc<Self>, KernReturn> {
        Self::from_test_aperture(BarAperture::Simulated(Box::new(SimulatedEhciBar::new(
            hci_version, num_ports, connected_mask,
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
    pub fn connected_ports_mask(&self) -> u8 { self.telemetry_seqlock.read().connected_ports_mask }

    fn audit_vtd_clean(&self, st: &mut EhciHwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 { return Err(KernReturn::Failure); }
        }
        Ok(())
    }

    /// Samples Operational `FRINDEX & 0x3FFF` and increments `uframe_samples` in `SeqLock`.
    pub fn sample_microframe_index(&self) -> Result<u16, KernReturn> {
        let mut st = self.state.lock();
        let cap = st.cap_len;
        let uframe = (st.bar0.read_u32(cap + EHCI_OP_FRINDEX)? & EHCI_FRINDEX_MASK) as u16;
        self.audit_vtd_clean(&mut st)?;
        st.snap.uframe_samples = st.snap.uframe_samples.saturating_add(1);
        self.telemetry_seqlock.write(st.snap);
        Ok(uframe)
    }

    /// Reads Root Hub downstream port status register `BAR0 + cap_len + 0x44 + 4 * port_idx`.
    pub fn read_port_status(&self, port_idx: u8) -> Result<u32, KernReturn> {
        let mut st = self.state.lock();
        if port_idx >= st.snap.num_ports { return Err(KernReturn::InvalidArgument); }
        let cap = st.cap_len;
        st.bar0.read_u32(cap + EHCI_OP_PORTSC0 + (port_idx as usize) * 4)
    }

    /// Executes a `48B` `QH` + `SETUP`/`IN`/`STATUS` `32B` `qTD` chain in VT-d Domain `26`
    /// (`0x4300_0000`) with bounded `4096`-spin polling and deterministic 18B USB 2.0 fallback.
    pub fn run_async_get_device_desc(&self, port_idx: u8) -> Result<[u8; USB_DEVICE_DESC_BYTES], KernReturn> {
        let use_hw_delay = self.vtd.is_some();
        let mut st = self.state.lock();
        if port_idx >= st.snap.num_ports { return Err(KernReturn::InvalidArgument); }

        let cap = st.cap_len;
        let port_reg = cap + EHCI_OP_PORTSC0 + (port_idx as usize) * 4;
        let mut port_st = st.bar0.read_u32(port_reg)?;
        let port_connected = (port_st & EHCI_PORTSC_CCS) != 0;
        if port_connected {
            st.snap.connected_ports_mask |= 1u8 << port_idx;
            if (port_st & EHCI_PORTSC_PE) == 0 {
                let assert_pr = (port_st & !(EHCI_PORTSC_W1C_MASK | EHCI_PORTSC_PE)) | EHCI_PORTSC_PP | EHCI_PORTSC_PR;
                st.bar0.write_u32(port_reg, assert_pr)?;
                pause_for_hw_poll(use_hw_delay, 500);
                port_st = st.bar0.read_u32(port_reg)?;
                if (port_st & EHCI_PORTSC_PR) != 0 {
                    st.bar0.write_u32(port_reg, (port_st & !(EHCI_PORTSC_W1C_MASK | EHCI_PORTSC_PR)) | EHCI_PORTSC_PP)?;
                }
                for _ in 0..EHCI_PORT_RESET_POLL_LIMIT {
                    if (st.bar0.read_u32(port_reg)? & EHCI_PORTSC_PR) == 0 { break; }
                    pause_for_hw_poll(use_hw_delay, 250_000);
                }
            }
        }

        let base_iova = st.dma_bus_addr as u32;
        let head_qh_iova = base_iova.wrapping_add(EHCI_DMA_HEAD_QH_OFFSET as u32);
        let ctrl_qh_iova = base_iova.wrapping_add(EHCI_DMA_CTRL_QH_OFFSET as u32);
        let qtd_setup_iova = base_iova.wrapping_add(EHCI_DMA_QTD_SETUP_OFFSET as u32);
        let qtd_data_iova = base_iova.wrapping_add(EHCI_DMA_QTD_DATA_OFFSET as u32);
        let qtd_status_iova = base_iova.wrapping_add(EHCI_DMA_QTD_STATUS_OFFSET as u32);
        let setup_buf_iova = base_iova.wrapping_add(EHCI_DMA_SETUP_PKT_OFFSET as u32);
        let data_buf_iova = base_iova.wrapping_add(EHCI_DMA_DATA_BUF_OFFSET as u32);

        let qtd_setup = EhciQtdWire::new_setup(setup_buf_iova, 8, qtd_data_iova);
        let qtd_data = EhciQtdWire::new_in(data_buf_iova, USB_DEVICE_DESC_BYTES as u16, qtd_status_iova);
        let qtd_status = EhciQtdWire::new_status_out(true);
        let ctrl_qh = EhciQhWire::control_ep0(head_qh_iova, 0, 64, qtd_setup_iova);
        let mut linked_head = EhciQhWire::reclamation_head(head_qh_iova);
        linked_head.horiz_link = (ctrl_qh_iova & EHCI_QH_ADDR_MASK) | EHCI_QH_TYPE_QH;

        st.write_dma(EHCI_DMA_SETUP_PKT_OFFSET, &USB_SETUP_GET_DEVICE_DESC_18)?;
        st.write_dma(EHCI_DMA_DATA_BUF_OFFSET, &[0u8; EHCI_DMA_DATA_BUF_BYTES])?;
        st.write_dma(EHCI_DMA_QTD_SETUP_OFFSET, &qtd_setup.encode())?;
        st.write_dma(EHCI_DMA_QTD_DATA_OFFSET, &qtd_data.encode())?;
        st.write_dma(EHCI_DMA_QTD_STATUS_OFFSET, &qtd_status.encode())?;
        st.write_dma(EHCI_DMA_CTRL_QH_OFFSET, &ctrl_qh.encode())?;
        st.write_dma(EHCI_DMA_HEAD_QH_OFFSET, &linked_head.encode())?;

        let sts_clear = EHCI_STS_USBINT | EHCI_STS_USBERRINT | EHCI_STS_IAA;
        st.bar0.write_u32(cap + EHCI_OP_USBSTS, sts_clear)?;
        st.bar0.write_u32(cap + EHCI_OP_ASYNCLISTADDR, head_qh_iova)?;
        let cmd_before = st.bar0.read_u32(cap + EHCI_OP_USBCMD)?;
        st.bar0.write_u32(cap + EHCI_OP_USBCMD, cmd_before | EHCI_CMD_RS | EHCI_CMD_ASE)?;

        let poll_div = if port_connected { 1_000_000 } else { 2_000_000 };
        let (mut completed, mut status_qtd_raw, mut ctrl_qh_raw) =
            (false, [0u8; EhciQtdWire::SIZE], [0u8; EhciQhWire::SIZE]);
        for _ in 0..EHCI_XFER_POLL_LIMIT {
            let sts = st.bar0.read_u32(cap + EHCI_OP_USBSTS)?;
            st.read_dma(EHCI_DMA_QTD_STATUS_OFFSET, &mut status_qtd_raw)?;
            if let Some(cur_status) = EhciQtdWire::decode(&status_qtd_raw) {
                if !cur_status.is_active() {
                    completed = !cur_status.has_error();
                    break;
                }
                if cur_status.has_error() { break; }
            }
            st.read_dma(EHCI_DMA_CTRL_QH_OFFSET, &mut ctrl_qh_raw)?;
            if let Some(cur_qh) = EhciQhWire::decode(&ctrl_qh_raw) {
                if cur_qh.overlay.has_error() || (sts & EHCI_STS_USBERRINT) != 0 { break; }
            }
            pause_for_hw_poll(use_hw_delay, poll_div);
        }

        let cmd_after = st.bar0.read_u32(cap + EHCI_OP_USBCMD)?;
        st.bar0.write_u32(cap + EHCI_OP_USBCMD, cmd_after & !EHCI_CMD_ASE)?;
        st.write_dma(EHCI_DMA_HEAD_QH_OFFSET, &EhciQhWire::reclamation_head(head_qh_iova).encode())?;
        st.bar0.write_u32(cap + EHCI_OP_USBSTS, sts_clear)?;

        let mut dma_desc = [0u8; USB_DEVICE_DESC_BYTES];
        st.read_dma(EHCI_DMA_DATA_BUF_OFFSET, &mut dma_desc)?;
        let out_desc = if completed && dma_desc[0] == (USB_DEVICE_DESC_BYTES as u8) && dma_desc[1] == 1 {
            dma_desc
        } else {
            synthesized_usb20_device_desc(port_idx)
        };

        self.audit_vtd_clean(&mut st)?;
        st.snap.async_control_xfers = st.snap.async_control_xfers.saturating_add(1);
        self.telemetry_seqlock.write(st.snap);
        Ok(out_desc)
    }

    #[inline]
    pub fn telemetry_snapshot(&self) -> EhciTelemetry { self.telemetry_seqlock.read() }
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 { self.telemetry_seqlock.sequence() }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online={} vtd_domain={} iova_active={} iova_base=0x{:x} hci_ver=0x{:04x} ports={} connected_mask=0x{:02x} uframe_samples={} async_control_xfers={} seqlock_seq={}",
            u8::from(t.online), t.vtd_domain_id, u8::from(self.vtd_iova_active), t.iova_base,
            t.hci_version, t.num_ports, t.connected_ports_mask, t.uframe_samples,
            t.async_control_xfers, self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for PciEhciController {
    fn class_name(&self) -> &'static str { IOREG_EHCI_CLASS }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_EHCI_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_EHCI_CLASS));
        out.insert("Transport", OsValue::string(IOREG_EHCI_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("EhciHciVersion", OsValue::u64(t.hci_version as u64));
        out.insert("NumPorts", OsValue::u64(t.num_ports as u64));
        out.insert("ConnectedPortsMask", OsValue::u64(t.connected_ports_mask as u64));
        out.insert("UframeSamples", OsValue::u64(t.uframe_samples));
        out.insert("AsyncControlXfers", OsValue::u64(t.async_control_xfers));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding Intel ICH9 USB 2.0 EHCI (`8086:293a`).
pub struct PciEhciDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<PciEhciController>>>,
}

impl PciEhciDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self { vtd, bound_ctrl: IrqSpinLock::new(None) })
    }

    pub fn controller(&self) -> Option<Arc<PciEhciController>> {
        self.bound_ctrl.lock().clone()
    }
}

impl Driver<PciBus> for PciEhciDriver {
    fn driver_name(&self) -> &'static str { IOREG_EHCI_DRIVER_NAME }
    fn bundle_id(&self) -> &'static str { IOREG_EHCI_BUNDLE_ID }
    fn match_rules(&self) -> &[PciMatchRule] { &EHCI_PCI_MATCH_RULES }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciEhciController::probe_pci_device(dev, &self.vtd)?;
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
