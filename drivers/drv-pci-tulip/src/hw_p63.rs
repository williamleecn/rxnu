#![forbid(unsafe_code)]

//! DECchip `21143` (`tulip` `1011:0019`) BAR1 `CSR0..CSR15` MMIO / simulated aperture
//! and VT-d Domain `29` `TulipHwState` ring, Setup Frame, and DMA page initialization.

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
fn sanitize_mac(mac: [u8; 6]) -> [u8; 6] {
    if mac == [0u8; 6] || mac == [0xFFu8; 6] {
        TULIP_DEFAULT_MAC
    } else {
        mac
    }
}

#[inline]
fn make_init_snap(
    csr5_status: u32,
    link_up: bool,
    speed_mbps: u32,
    mac_addr: [u8; 6],
) -> TulipTelemetry {
    TulipTelemetry {
        online: true,
        vtd_domain_id: VTD_TULIP_DOMAIN_ID,
        iova_base: TULIP_DMA_IOVA_BASE,
        csr5_status,
        link_up,
        speed_mbps,
        mac_addr,
        tx_packets: 0,
        tx_bytes: 0,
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

pub(crate) struct SimulatedTulipBar1 {
    regs: [u8; TULIP_BAR1_MMIO_BYTES],
    pub(crate) dma_pages: [[u8; TULIP_DMA_PAGE_BYTES]; TULIP_DMA_NUM_PAGES],
    cfg_mac: [u8; 6],
    cfg_speed_mbps: u32,
}

impl SimulatedTulipBar1 {
    pub(crate) fn new(mac: [u8; 6], speed_mbps: u32) -> Self {
        Self {
            regs: [0u8; TULIP_BAR1_MMIO_BYTES],
            dma_pages: [[0u8; TULIP_DMA_PAGE_BYTES]; TULIP_DMA_NUM_PAGES],
            cfg_mac: mac,
            cfg_speed_mbps: speed_mbps,
        }
    }
}

pub(crate) enum TulipAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedTulipBar1>),
}

impl TulipAperture {
    fn configured_mac(&self, csr9_raw: u32) -> [u8; 6] {
        match self {
            Self::Mmio(_) => {
                let _ = csr9_raw;
                TULIP_DEFAULT_MAC
            }
            Self::Simulated(sim) => sanitize_mac(sim.cfg_mac),
        }
    }

    fn configured_speed_mbps(&self) -> u32 {
        match self {
            Self::Mmio(_) => TULIP_SPEED_100M_MBPS,
            Self::Simulated(sim) => {
                if sim.cfg_speed_mbps != 0 {
                    sim.cfg_speed_mbps
                } else {
                    TULIP_SPEED_100M_MBPS
                }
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
                if off == TULIP_CSR0_BUS_MODE && (val & CSR0_SWR) != 0 {
                    sim.regs.fill(0);
                    sim.regs[0..4].copy_from_slice(&(val & !CSR0_SWR).to_le_bytes());
                } else if off == TULIP_CSR5_STATUS {
                    let r = &sim.regs[off..off + 4];
                    let cur = u32::from_le_bytes([r[0], r[1], r[2], r[3]]);
                    let next = (cur & !0x0001_FFFF) | ((cur & 0x0001_FFFF) & !val);
                    sim.regs[off..off + 4].copy_from_slice(&next.to_le_bytes());
                } else {
                    sim.regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
                    if off == TULIP_CSR6_OP_MODE {
                        let mut csr5 = 0u32;
                        if (val & CSR6_ST) != 0 {
                            csr5 |= CSR5_TS_SUSPENDED;
                        }
                        if (val & CSR6_SR) != 0 {
                            csr5 |= CSR5_RS_WAITING;
                        }
                        sim.regs[TULIP_CSR5_STATUS..TULIP_CSR5_STATUS + 4]
                            .copy_from_slice(&csr5.to_le_bytes());
                    } else if off == TULIP_CSR1_TX_POLL {
                        let r = &sim.regs[TULIP_CSR5_STATUS..TULIP_CSR5_STATUS + 4];
                        let cur = u32::from_le_bytes([r[0], r[1], r[2], r[3]]);
                        let next = cur | CSR5_TI | CSR5_NIS;
                        sim.regs[TULIP_CSR5_STATUS..TULIP_CSR5_STATUS + 4]
                            .copy_from_slice(&next.to_le_bytes());
                    }
                }
                Ok(())
            }
        }
    }
}

pub(crate) struct TulipHwState {
    pub(crate) bar1: TulipAperture,
    pub(crate) _dma_pages: Vec<DmaCoherent<[u8; TULIP_DMA_PAGE_BYTES]>>,
    pub(crate) dma_ios: Option<[IoMem; TULIP_DMA_NUM_PAGES]>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) page_bus_addrs: [u64; TULIP_DMA_NUM_PAGES],
    pub(crate) tx_ring: [TulipTxDescWire; TULIP_TX_SLOT_COUNT],
    pub(crate) rx_ring: [TulipRxDescWire; TULIP_RX_SLOT_COUNT],
    pub(crate) tx_slot: usize,
    pub(crate) tx_doorbells: u64,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: TulipTelemetry,
}

impl TulipHwState {
    pub(crate) fn write_dma_page(
        &mut self,
        page_idx: usize,
        offset: usize,
        src: &[u8],
    ) -> Result<(), KernReturn> {
        if let Some(ref ios) = self.dma_ios {
            write_iomem_bytes(&ios[page_idx], offset, src)?;
        } else if let TulipAperture::Simulated(ref mut sim) = self.bar1 {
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
        } else if let TulipAperture::Simulated(ref sim) = self.bar1 {
            dst.copy_from_slice(&sim.dma_pages[page_idx][offset..offset + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }

    pub(crate) fn init_hardware(&mut self) -> Result<(), KernReturn> {
        self.bar1.write_u32(TULIP_CSR0_BUS_MODE, CSR0_SWR)?;
        self.bar1.write_u32(TULIP_CSR7_INT_ENABLE, 0x0000_0000)?;

        let csr9_raw = self.bar1.read_u32(TULIP_CSR9_SROM_MII)?;
        let mac = self.bar1.configured_mac(csr9_raw);

        let rx_buf_base = self.page_bus_addrs[TULIP_DMA_RX_BUF_PAGE_IDX];
        for slot in 0..TULIP_RX_SLOT_COUNT {
            let buf_iova =
                ((rx_buf_base + (slot * TULIP_RX_SLOT_STRIDE_BYTES) as u64) & 0xFFFF_FFFF) as u32;
            let is_rer = slot + 1 == TULIP_RX_SLOT_COUNT;
            let rdesc = TulipRxDescWire::new_buffer(
                buf_iova,
                TULIP_RX_SLOT_STRIDE_BYTES as u16,
                false,
                is_rer,
            );
            self.rx_ring[slot] = rdesc;
            let off = TULIP_RX_RING_OFFSET + slot * TulipRxDescWire::SIZE;
            self.write_dma_page(TULIP_DMA_RING_PAGE_IDX, off, &rdesc.encode())?;
        }

        for slot in 0..TULIP_TX_SLOT_COUNT {
            let is_ter = slot + 1 == TULIP_TX_SLOT_COUNT;
            let tdesc = TulipTxDescWire::new_frame(0, 0, false, false, false, is_ter);
            self.tx_ring[slot] = tdesc;
            let off = TULIP_TX_RING_OFFSET + slot * TulipTxDescWire::SIZE;
            self.write_dma_page(TULIP_DMA_RING_PAGE_IDX, off, &tdesc.encode())?;
        }

        let setup_frame = build_tulip_perfect_setup_frame(mac);
        self.write_dma_page(TULIP_DMA_RING_PAGE_IDX, TULIP_SETUP_FRAME_OFFSET, &setup_frame)?;

        let ring_page_bus = self.page_bus_addrs[TULIP_DMA_RING_PAGE_IDX];
        let rx_ring_iova = ((ring_page_bus + TULIP_RX_RING_OFFSET as u64) & 0xFFFF_FFFF) as u32;
        let tx_ring_iova = ((ring_page_bus + TULIP_TX_RING_OFFSET as u64) & 0xFFFF_FFFF) as u32;
        self.bar1.write_u32(TULIP_CSR3_RX_LIST_BASE, rx_ring_iova)?;
        self.bar1.write_u32(TULIP_CSR4_TX_LIST_BASE, tx_ring_iova)?;
        self.bar1.write_u32(TULIP_CSR6_OP_MODE, CSR6_ST | CSR6_SR)?;

        let csr5 = self.bar1.read_u32(TULIP_CSR5_STATUS)?;
        let csr12 = self.bar1.read_u32(TULIP_CSR12_SIA_STATUS)?;
        let link_up = csr12 != u32::MAX && (csr12 & CSR12_LKF_100) == 0;
        let speed_mbps = self.bar1.configured_speed_mbps();
        self.snap = make_init_snap(csr5, link_up, speed_mbps, mac);
        Ok(())
    }
}

impl Drop for TulipHwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self.bar1.write_u32(TULIP_CSR7_INT_ENABLE, 0x0000_0000);
            let _ = self.bar1.write_u32(TULIP_CSR6_OP_MODE, 0x0000_0000);
        }
    }
}
