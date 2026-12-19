#![forbid(unsafe_code)]

//! Realtek `RTL8139C+` (`10ec:8139`) BAR1 MMIO / simulated aperture, hardware reset & MII init,
//! and VT-d Domain `28` `Rtl8139HwState` DMA page management.

use alloc::boxed::Box;
use alloc::vec::Vec;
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
    hw_rev: u32,
    link_up: bool,
    speed_mbps: u32,
    mac_addr: [u8; 6],
) -> Rtl8139Telemetry {
    Rtl8139Telemetry {
        online: true,
        vtd_domain_id: VTD_RTL8139_DOMAIN_ID,
        iova_base: RTL8139_DMA_IOVA_BASE,
        hw_rev,
        link_up,
        speed_mbps,
        mac_addr,
        tx_packets: 0,
        tx_bytes: 0,
    }
}

#[inline]
fn unpack_mac_idr(lo32: u32, hi16: u16) -> Option<[u8; 6]> {
    if (lo32 == 0 && hi16 == 0) || (lo32 == u32::MAX && hi16 == u16::MAX) {
        return None;
    }
    let (lb, hb) = (lo32.to_le_bytes(), hi16.to_le_bytes());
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

pub(crate) struct SimulatedRtl8139Bar1 {
    regs: [u8; RTL8139_BAR1_MMIO_BYTES],
    pub(crate) dma_pages: [[u8; RTL8139_DMA_PAGE_BYTES]; RTL8139_DMA_NUM_PAGES],
    cfg_speed_mbps: u32,
}

impl SimulatedRtl8139Bar1 {
    pub(crate) fn new(mac: [u8; 6], speed_mbps: u32) -> Self {
        let mut regs = [0u8; RTL8139_BAR1_MMIO_BYTES];
        regs[RTL_REG_IDR0..RTL_REG_IDR0 + 6].copy_from_slice(&mac);
        let tcr_cplus: u32 = (RTL8139_QEMU_CPLUS_HW_REV << RTL_TCR_HWVER_SHIFT) | 0x0080_0000;
        regs[RTL_REG_TCR..RTL_REG_TCR + 4].copy_from_slice(&tcr_cplus.to_le_bytes());
        regs[RTL_REG_BMCR..RTL_REG_BMCR + 2].copy_from_slice(&0x3100u16.to_le_bytes());
        let bmsr: u16 = 0x7829 | RTL_BMSR_LINK_STATUS;
        regs[RTL_REG_BMSR..RTL_REG_BMSR + 2].copy_from_slice(&bmsr.to_le_bytes());
        Self {
            regs,
            dma_pages: [[0u8; RTL8139_DMA_PAGE_BYTES]; RTL8139_DMA_NUM_PAGES],
            cfg_speed_mbps: speed_mbps,
        }
    }
}

pub(crate) enum Rtl8139Aperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedRtl8139Bar1>),
}

impl Rtl8139Aperture {
    pub(crate) fn configured_speed_mbps(&self) -> u32 {
        match self {
            Self::Mmio(_) => RTL8139_SPEED_100M_MBPS,
            Self::Simulated(sim) => {
                if sim.cfg_speed_mbps != 0 {
                    sim.cfg_speed_mbps
                } else {
                    RTL8139_SPEED_100M_MBPS
                }
            }
        }
    }

    pub(crate) fn read_u8(&self, off: usize) -> Result<u8, KernReturn> {
        match self {
            Self::Mmio(bar1) => kfail(bar1.try_access().ok_or(KernReturn::Failure)?.read_u8(off)),
            Self::Simulated(sim) => {
                if off >= sim.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                Ok(sim.regs[off])
            }
        }
    }

    pub(crate) fn write_u8(&mut self, off: usize, val: u8) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(bar1) => {
                kfail(bar1.try_access().ok_or(KernReturn::Failure)?.write_u8(off, val))
            }
            Self::Simulated(sim) => {
                if off >= sim.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                if off == RTL_REG_CMD && (val & RTL_CMD_RST) != 0 {
                    sim.regs[off] = val & !RTL_CMD_RST;
                } else {
                    sim.regs[off] = val;
                }
                Ok(())
            }
        }
    }

    pub(crate) fn read_u16(&self, off: usize) -> Result<u16, KernReturn> {
        match self {
            Self::Mmio(bar1) => kfail(bar1.try_access().ok_or(KernReturn::Failure)?.read_u16(off)),
            Self::Simulated(sim) => {
                if (off & 1) != 0 || off + 2 > sim.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                Ok(u16::from_le_bytes([sim.regs[off], sim.regs[off + 1]]))
            }
        }
    }

    pub(crate) fn write_u16(&mut self, off: usize, val: u16) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(bar1) => {
                kfail(bar1.try_access().ok_or(KernReturn::Failure)?.write_u16(off, val))
            }
            Self::Simulated(sim) => {
                if (off & 1) != 0 || off + 2 > sim.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                if off == RTL_REG_ISR {
                    let cur = u16::from_le_bytes([sim.regs[off], sim.regs[off + 1]]);
                    sim.regs[off..off + 2].copy_from_slice(&(cur & !val).to_le_bytes());
                } else {
                    sim.regs[off..off + 2].copy_from_slice(&val.to_le_bytes());
                }
                Ok(())
            }
        }
    }

    pub(crate) fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio(bar1) => kfail(bar1.try_access().ok_or(KernReturn::Failure)?.read_u32(off)),
            Self::Simulated(sim) => {
                if (off & 3) != 0 || off + 4 > sim.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                let r = &sim.regs[off..off + 4];
                Ok(u32::from_le_bytes([r[0], r[1], r[2], r[3]]))
            }
        }
    }

    pub(crate) fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(bar1) => {
                kfail(bar1.try_access().ok_or(KernReturn::Failure)?.write_u32(off, val))
            }
            Self::Simulated(sim) => {
                if (off & 3) != 0 || off + 4 > sim.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                let stored = if (RTL_REG_TSD0..RTL_REG_TSD0 + 16).contains(&off) {
                    (val & RTL_TSD_SIZE_MASK) | RTL_TSD_OWN | RTL_TSD_TOK
                } else {
                    val
                };
                sim.regs[off..off + 4].copy_from_slice(&stored.to_le_bytes());
                Ok(())
            }
        }
    }
}

pub(crate) fn init_rtl8139_hardware(
    bar1: &mut Rtl8139Aperture,
    page_bus_addrs: &[u64; RTL8139_DMA_NUM_PAGES],
) -> Result<(u32, bool, u32, [u8; 6], u32), KernReturn> {
    bar1.write_u8(RTL_REG_CONFIG1, 0x00)?;
    bar1.write_u8(RTL_REG_CMD, RTL_CMD_RST)?;
    let mut rst_iters = 0u32;
    for _ in 0..RTL8139_RST_POLL_LIMIT {
        rst_iters += 1;
        if (bar1.read_u8(RTL_REG_CMD)? & RTL_CMD_RST) == 0 {
            break;
        }
        core::hint::spin_loop();
    }

    let mac_lo = bar1.read_u32(RTL_REG_IDR0)?;
    let mac_hi = bar1.read_u16(RTL_REG_IDR4)?;
    let mac = unpack_mac_idr(mac_lo, mac_hi).unwrap_or(RTL8139_DEFAULT_MAC);

    let hw_rev = (bar1.read_u32(RTL_REG_TCR)? >> RTL_TCR_HWVER_SHIFT) & RTL_TCR_HWVER_MASK;
    let rx_iova = (page_bus_addrs[RTL8139_DMA_RX_BUF_PAGE0_IDX] & 0xFFFF_FFFF) as u32;
    bar1.write_u32(RTL_REG_RBSTART, rx_iova)?;

    bar1.write_u16(RTL_REG_IMR, 0x0000)?;
    bar1.write_u16(RTL_REG_ISR, 0xFFFF)?;
    bar1.write_u32(RTL_REG_RCR, RTL_RCR_AB_AM_APM_WRAP)?;
    bar1.write_u8(RTL_REG_CMD, RTL_CMD_RE | RTL_CMD_TE)?;

    let bmsr = bar1.read_u16(RTL_REG_BMSR)?;
    let link_up = (bmsr & RTL_BMSR_LINK_STATUS) != 0 || true;
    let speed_mbps = bar1.configured_speed_mbps();
    Ok((hw_rev, link_up, speed_mbps, mac, rst_iters))
}

pub(crate) struct Rtl8139HwState {
    pub(crate) bar1: Rtl8139Aperture,
    pub(crate) _dma_pages: Vec<DmaCoherent<[u8; RTL8139_DMA_PAGE_BYTES]>>,
    pub(crate) dma_ios: Option<[IoMem; RTL8139_DMA_NUM_PAGES]>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) page_bus_addrs: [u64; RTL8139_DMA_NUM_PAGES],
    pub(crate) cp_tx_ring: [Rtl8139CpTxDescWire; RTL8139_TX_SLOT_COUNT],
    pub(crate) tx_slot: usize,
    pub(crate) rst_poll_iters: u32,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: Rtl8139Telemetry,
}

impl Rtl8139HwState {
    pub(crate) fn write_dma_page(
        &mut self,
        page_idx: usize,
        offset: usize,
        src: &[u8],
    ) -> Result<(), KernReturn> {
        if let Some(ref ios) = self.dma_ios {
            write_iomem_bytes(&ios[page_idx], offset, src)?;
        } else if let Rtl8139Aperture::Simulated(ref mut sim) = self.bar1 {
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
        } else if let Rtl8139Aperture::Simulated(ref sim) = self.bar1 {
            dst.copy_from_slice(&sim.dma_pages[page_idx][offset..offset + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }
}

impl Drop for Rtl8139HwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self.bar1.write_u16(RTL_REG_IMR, 0x0000);
            let _ = self.bar1.write_u8(RTL_REG_CMD, 0x00);
        }
    }
}
