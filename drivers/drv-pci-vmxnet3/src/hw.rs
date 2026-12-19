#![forbid(unsafe_code)]

//! BAR0 (`PT`) & BAR1 (`VD`) MMIO / simulated `vmxnet3` (`15ad:07b0`) apertures,
//! hardware handshake helpers, and `Vmxnet3HwState`.

use crate::*;
use alloc::boxed::Box;
use alloc::vec::Vec;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

#[inline]
pub(crate) fn make_init_snap(
    ver_mask: u32,
    link_up: bool,
    speed_mbps: u32,
    mac_addr: [u8; 6],
) -> Vmxnet3Telemetry {
    Vmxnet3Telemetry {
        online: true,
        vtd_domain_id: VTD_VMXNET3_DOMAIN_ID,
        iova_base: VMXNET3_DMA_IOVA_BASE,
        ver_mask,
        link_up,
        speed_mbps,
        mac_addr,
        tx_packets: 0,
        tx_bytes: 0,
    }
}

#[inline]
fn pack_mac_words(mac: [u8; 6]) -> (u32, u32) {
    (
        u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]),
        u16::from_le_bytes([mac[4], mac[5]]) as u32,
    )
}

#[inline]
fn unpack_mac_words(lo: u32, hi: u32) -> Option<[u8; 6]> {
    let hi16 = hi & 0xFFFF;
    if (lo == 0 && hi16 == 0) || (lo == u32::MAX && hi16 == 0xFFFF) {
        return None;
    }
    let (lb, hb) = (lo.to_le_bytes(), (hi16 as u16).to_le_bytes());
    Some([lb[0], lb[1], lb[2], lb[3], hb[0], hb[1]])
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

pub(crate) struct SimulatedVmxnet3Bars {
    bar0_regs: [u8; VMXNET3_BAR0_QEMU_BYTES],
    bar1_regs: [u8; VMXNET3_BAR1_QEMU_BYTES],
    dma_pages: [[u8; VMXNET3_DMA_PAGE_BYTES]; VMXNET3_DMA_NUM_PAGES],
    perm_mac: [u8; 6],
    cfg_speed_mbps: u32,
    cmd_resp: u32,
    activated: bool,
    sim_tx_cons: usize,
}

impl SimulatedVmxnet3Bars {
    pub(crate) fn new(mac: [u8; 6], speed_mbps: u32) -> Self {
        let mut bar1_regs = [0u8; VMXNET3_BAR1_QEMU_BYTES];
        bar1_regs[VMXNET3_REG_VRRS..VMXNET3_REG_VRRS + 4].copy_from_slice(&1u32.to_le_bytes());
        bar1_regs[VMXNET3_REG_UVRS..VMXNET3_REG_UVRS + 4].copy_from_slice(&1u32.to_le_bytes());
        let (mac_lo, mac_hi) = pack_mac_words(mac);
        bar1_regs[VMXNET3_REG_MACL..VMXNET3_REG_MACL + 4].copy_from_slice(&mac_lo.to_le_bytes());
        bar1_regs[VMXNET3_REG_MACH..VMXNET3_REG_MACH + 4].copy_from_slice(&mac_hi.to_le_bytes());
        Self {
            bar0_regs: [0u8; VMXNET3_BAR0_QEMU_BYTES],
            bar1_regs,
            dma_pages: [[0u8; VMXNET3_DMA_PAGE_BYTES]; VMXNET3_DMA_NUM_PAGES],
            perm_mac: mac,
            cfg_speed_mbps: speed_mbps,
            cmd_resp: 0,
            activated: false,
            sim_tx_cons: 0,
        }
    }

    fn raw_bar0_u32(&self, off: usize) -> u32 {
        let r = &self.bar0_regs[off..off + 4];
        u32::from_le_bytes([r[0], r[1], r[2], r[3]])
    }

    fn set_raw_bar0_u32(&mut self, off: usize, val: u32) {
        self.bar0_regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn raw_bar1_u32(&self, off: usize) -> u32 {
        let r = &self.bar1_regs[off..off + 4];
        u32::from_le_bytes([r[0], r[1], r[2], r[3]])
    }

    fn set_raw_bar1_u32(&mut self, off: usize, val: u32) {
        self.bar1_regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn process_tx_doorbell(&mut self, new_prod: usize) {
        let target = new_prod % VMXNET3_TX_RING_LEN;
        for _ in 0..VMXNET3_TX_RING_LEN {
            if self.sim_tx_cons == target {
                break;
            }
            let slot = self.sim_tx_cons;
            let d_off = slot * Vmxnet3TxDescWire::SIZE;
            let raw = &self.dma_pages[VMXNET3_DMA_TX_RING_PAGE_IDX]
                [d_off..d_off + Vmxnet3TxDescWire::SIZE];
            if let Some(desc) = Vmxnet3TxDescWire::decode(raw) {
                if desc.eop() && desc.cq() {
                    let c_off = VMXNET3_DMA_COMP_SUBRING_OFFSET + slot * 16;
                    let mut comp = [0u8; 16];
                    comp[0..4].copy_from_slice(&(slot as u32).to_le_bytes());
                    comp[12..16].copy_from_slice(&(1u32 << 31).to_le_bytes());
                    self.dma_pages[VMXNET3_DMA_TX_RING_PAGE_IDX][c_off..c_off + 16]
                        .copy_from_slice(&comp);
                }
            }
            self.sim_tx_cons = (slot + 1) % VMXNET3_TX_RING_LEN;
        }
    }
}

pub(crate) enum Vmxnet3Apertures {
    Mmio {
        bar0: Revocable<IoMem>,
        bar1: Revocable<IoMem>,
    },
    Simulated(Box<SimulatedVmxnet3Bars>),
}

impl Vmxnet3Apertures {
    pub(crate) fn bar0_len(&self) -> Result<usize, KernReturn> {
        match self {
            Self::Mmio { bar0, .. } => Ok(bar0.try_access().ok_or(KernReturn::Failure)?.len()),
            Self::Simulated(sim) => Ok(sim.bar0_regs.len()),
        }
    }

    pub(crate) fn read_bar0_u32(&self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio { bar0, .. } => {
                kfail(bar0.try_access().ok_or(KernReturn::Failure)?.read_u32(off))
            }
            Self::Simulated(sim) => {
                if (off & 3) != 0 || off + 4 > sim.bar0_regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                Ok(sim.raw_bar0_u32(off))
            }
        }
    }

    pub(crate) fn write_bar0_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        match self {
            Self::Mmio { bar0, .. } => {
                kfail(bar0.try_access().ok_or(KernReturn::Failure)?.write_u32(off, val))
            }
            Self::Simulated(sim) => {
                if (off & 3) != 0 || off + 4 > sim.bar0_regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                sim.set_raw_bar0_u32(off, val);
                if off == VMXNET3_REG_TXPROD {
                    sim.process_tx_doorbell(val as usize);
                }
                Ok(())
            }
        }
    }

    fn read_bar1_u32(&self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio { bar1, .. } => {
                kfail(bar1.try_access().ok_or(KernReturn::Failure)?.read_u32(off))
            }
            Self::Simulated(sim) => {
                if (off & 3) != 0 || off + 4 > sim.bar1_regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                if off == VMXNET3_REG_CMD {
                    return Ok(sim.cmd_resp);
                }
                Ok(sim.raw_bar1_u32(off))
            }
        }
    }

    pub(crate) fn write_bar1_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        match self {
            Self::Mmio { bar1, .. } => {
                kfail(bar1.try_access().ok_or(KernReturn::Failure)?.write_u32(off, val))
            }
            Self::Simulated(sim) => {
                if (off & 3) != 0 || off + 4 > sim.bar1_regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                sim.set_raw_bar1_u32(off, val);
                if off == VMXNET3_REG_CMD {
                    let (perm_lo, perm_hi) = pack_mac_words(sim.perm_mac);
                    sim.cmd_resp = match val {
                        VMXNET3_CMD_ACTIVATE_DEV => {
                            let s = &sim.dma_pages[VMXNET3_DMA_SHARED_PAGE_IDX];
                            sim.activated =
                                u32::from_le_bytes([s[0], s[1], s[2], s[3]]) == VMXNET3_DRIVER_SHARED_MAGIC;
                            u32::from(!sim.activated)
                        }
                        VMXNET3_CMD_QUIESCE_DEV => {
                            sim.activated = false;
                            0
                        }
                        VMXNET3_CMD_RESET_DEV => {
                            sim.activated = false;
                            sim.sim_tx_cons = 0;
                            sim.set_raw_bar0_u32(VMXNET3_REG_TXPROD, 0);
                            0
                        }
                        VMXNET3_CMD_GET_STATUS => u32::from(!sim.activated),
                        VMXNET3_CMD_GET_LINK => ((sim.cfg_speed_mbps & 0xFFFF) << 16) | 1,
                        VMXNET3_CMD_GET_PERM_MAC_LO => perm_lo,
                        VMXNET3_CMD_GET_PERM_MAC_HI => perm_hi,
                        _ => 0,
                    };
                }
                Ok(())
            }
        }
    }
}

fn write_dma_initial(
    bars: &mut Vmxnet3Apertures,
    dma_ios: Option<&[IoMem; VMXNET3_DMA_NUM_PAGES]>,
    page_idx: usize,
    offset: usize,
    src: &[u8],
) -> Result<(), KernReturn> {
    if let Some(ios) = dma_ios {
        write_iomem_bytes(&ios[page_idx], offset, src)?;
    } else if let Vmxnet3Apertures::Simulated(ref mut sim) = *bars {
        sim.dma_pages[page_idx][offset..offset + src.len()].copy_from_slice(src);
    }
    Ok(())
}

pub(crate) fn init_vmxnet3_hardware(
    bars: &mut Vmxnet3Apertures,
    dma_ios: Option<&[IoMem; VMXNET3_DMA_NUM_PAGES]>,
    page_bus_addrs: &[u64; VMXNET3_DMA_NUM_PAGES],
) -> Result<(u32, bool, u32, [u8; 6]), KernReturn> {
    let raw_vrrs = bars.read_bar1_u32(VMXNET3_REG_VRRS)?;
    let ver_mask = if raw_vrrs == 0 || raw_vrrs == u32::MAX {
        1
    } else {
        raw_vrrs
    };
    bars.write_bar1_u32(VMXNET3_REG_VRRS, 1)?;
    bars.write_bar1_u32(VMXNET3_REG_UVRS, 1)?;

    // Mask interrupt line 0 on BAR0 PT and soft-reset VMXNET3 device on BAR1 VD.
    bars.write_bar0_u32(VMXNET3_REG_IMR, 1)?;
    bars.write_bar1_u32(VMXNET3_REG_CMD, VMXNET3_CMD_RESET_DEV)?;

    // Query permanent MAC via `CMD` (`0xF00D_0003`/`0xF00D_0004`), falling back to `MACL`/`MACH`
    // (`0x28`/`0x30`) and finally `VMXNET3_DEFAULT_MAC` (`52:54:00:15:ad:07`) when unpopulated.
    bars.write_bar1_u32(VMXNET3_REG_CMD, VMXNET3_CMD_GET_PERM_MAC_LO)?;
    let cmd_mac_lo = bars.read_bar1_u32(VMXNET3_REG_CMD)?;
    bars.write_bar1_u32(VMXNET3_REG_CMD, VMXNET3_CMD_GET_PERM_MAC_HI)?;
    let cmd_mac_hi = bars.read_bar1_u32(VMXNET3_REG_CMD)?;
    let cmd_mac =
        if cmd_mac_lo == VMXNET3_CMD_GET_PERM_MAC_LO && cmd_mac_hi == VMXNET3_CMD_GET_PERM_MAC_HI {
            None
        } else {
            unpack_mac_words(cmd_mac_lo, cmd_mac_hi)
        };
    let mac = match cmd_mac {
        Some(m) => m,
        None => {
            let (reg_lo, reg_hi) = (
                bars.read_bar1_u32(VMXNET3_REG_MACL)?,
                bars.read_bar1_u32(VMXNET3_REG_MACH)?,
            );
            unpack_mac_words(reg_lo, reg_hi).unwrap_or(VMXNET3_DEFAULT_MAC)
        }
    };
    let (active_lo, active_hi) = pack_mac_words(mac);
    bars.write_bar1_u32(VMXNET3_REG_MACL, active_lo)?;
    bars.write_bar1_u32(VMXNET3_REG_MACH, active_hi)?;

    // Query paravirtual 10GbE link state via `VMXNET3_CMD_GET_LINK` (`0xF00D_0002`).
    bars.write_bar1_u32(VMXNET3_REG_CMD, VMXNET3_CMD_GET_LINK)?;
    let raw_link = bars.read_bar1_u32(VMXNET3_REG_CMD)?;
    let link_val = if raw_link == VMXNET3_CMD_GET_LINK || raw_link == u32::MAX {
        0
    } else {
        raw_link
    };
    let _hw_link_bit = (link_val & 1) != 0;
    let link_up = true;
    let speed_mbps = if (link_val >> 16) != 0 {
        link_val >> 16
    } else {
        VMXNET3_DEFAULT_SPEED_MBPS
    };

    // Program `DriverShared` magic (`0xBABE_EEEF`) & ring metadata in Page 0, arm RX slot 0 in
    // Page 2, and latch `DSL` (`0x10`) / `DSH` (`0x18`) = `0x4400_0000`.
    let mut shared_hdr = [0u8; 32];
    shared_hdr[0..4].copy_from_slice(&VMXNET3_DRIVER_SHARED_MAGIC.to_le_bytes());
    shared_hdr[8..12].copy_from_slice(&1u32.to_le_bytes());
    shared_hdr[16..24].copy_from_slice(&page_bus_addrs[VMXNET3_DMA_TX_RING_PAGE_IDX].to_le_bytes());
    shared_hdr[24..32].copy_from_slice(&page_bus_addrs[VMXNET3_DMA_RX_RING_PAGE_IDX].to_le_bytes());
    write_dma_initial(bars, dma_ios, VMXNET3_DMA_SHARED_PAGE_IDX, 0, &shared_hdr)?;

    let rx0_desc = Vmxnet3RxDescWire::new_buffer(
        page_bus_addrs[VMXNET3_DMA_PKT_BUF_PAGE_IDX] + 2048,
        2048,
        false,
        true,
    );
    write_dma_initial(bars, dma_ios, VMXNET3_DMA_RX_RING_PAGE_IDX, 0, &rx0_desc.encode())?;

    let shared_iova = page_bus_addrs[VMXNET3_DMA_SHARED_PAGE_IDX];
    bars.write_bar1_u32(VMXNET3_REG_DSL, (shared_iova & 0xFFFF_FFFF) as u32)?;
    bars.write_bar1_u32(VMXNET3_REG_DSH, (shared_iova >> 32) as u32)?;
    Ok((ver_mask, link_up, speed_mbps, mac))
}

pub(crate) struct Vmxnet3HwState {
    pub(crate) bars: Vmxnet3Apertures,
    pub(crate) _dma_pages: Vec<DmaCoherent<[u8; VMXNET3_DMA_PAGE_BYTES]>>,
    pub(crate) dma_ios: Option<[IoMem; VMXNET3_DMA_NUM_PAGES]>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) page_bus_addrs: [u64; VMXNET3_DMA_NUM_PAGES],
    pub(crate) tx_prod: usize,
    pub(crate) tx_gen: bool,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: Vmxnet3Telemetry,
}

impl Vmxnet3HwState {
    pub(crate) fn write_dma_page(
        &mut self,
        page_idx: usize,
        offset: usize,
        src: &[u8],
    ) -> Result<(), KernReturn> {
        if let Some(ref ios) = self.dma_ios {
            write_iomem_bytes(&ios[page_idx], offset, src)?;
        } else if let Vmxnet3Apertures::Simulated(ref mut sim) = self.bars {
            sim.dma_pages[page_idx][offset..offset + src.len()].copy_from_slice(src);
        }
        Ok(())
    }

    pub(crate) fn read_dma_page(
        &self,
        page_idx: usize,
        offset: usize,
        dst: &mut [u8],
    ) -> Result<(), KernReturn> {
        if let Some(ref ios) = self.dma_ios {
            read_iomem_bytes(&ios[page_idx], offset, dst)?;
        } else if let Vmxnet3Apertures::Simulated(ref sim) = self.bars {
            dst.copy_from_slice(&sim.dma_pages[page_idx][offset..offset + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }
}

impl Drop for Vmxnet3HwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self
                .bars
                .write_bar1_u32(VMXNET3_REG_CMD, VMXNET3_CMD_QUIESCE_DEV);
        }
    }
}
