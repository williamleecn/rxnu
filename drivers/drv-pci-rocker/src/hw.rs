#![forbid(unsafe_code)]

//! `drv-pci-rocker` internal BAR0 mapper, simulated BAR0 register model, `RockerAperture`,
//! and VT-d Domain `33` OF-DPA command/TLV DMA ring staging state (`RockerHwState`).

use crate::consts::*;
use alloc::boxed::Box;
use alloc::vec::Vec;
use bus_pcie::PciDevice;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

#[inline]
fn make_init_snap(bogus_magic: u32, switch_id: u64, phys_ports: u32) -> RockerTelemetry {
    RockerTelemetry {
        online: true,
        vtd_domain_id: VTD_ROCKER_DOMAIN_ID,
        iova_base: ROCKER_DMA_IOVA_BASE,
        bogus_magic,
        switch_id,
        phys_ports,
        ofdpa_cmd_probes: 0,
    }
}

pub(crate) fn map_rocker_bar0(dev: &PciDevice) -> Result<(usize, Revocable<IoMem>), KernReturn> {
    if let Ok(mmio) = dev.map_bar_mmio(ROCKER_BAR0_MMIO_INDEX) {
        if mmio.try_access().map(|io| io.len()).unwrap_or(0) >= ROCKER_MIN_MMIO_BYTES {
            return Ok((ROCKER_BAR0_MMIO_INDEX, mmio));
        }
    }
    for bar_idx in 0..6usize {
        if bar_idx != ROCKER_BAR0_MMIO_INDEX {
            if let Ok(mmio) = dev.map_bar_mmio(bar_idx) {
                if mmio.try_access().map(|io| io.len()).unwrap_or(0) >= ROCKER_MIN_MMIO_BYTES {
                    return Ok((bar_idx, mmio));
                }
            }
        }
    }
    Err(KernReturn::NotSupported)
}

pub(crate) struct SimulatedRockerBar0 {
    regs: [u8; ROCKER_MIN_MMIO_BYTES],
}

impl SimulatedRockerBar0 {
    pub(crate) fn new(bogus_magic: u32, switch_id: u64, phys_ports: u32) -> Self {
        let mut s = Self {
            regs: [0u8; ROCKER_MIN_MMIO_BYTES],
        };
        for off in [
            ROCKER_REG_BOGUS0,
            ROCKER_REG_BOGUS1,
            ROCKER_REG_BOGUS2,
            ROCKER_REG_BOGUS3,
        ] {
            s.regs[off..off + 4].copy_from_slice(&bogus_magic.to_le_bytes());
        }
        s.regs[ROCKER_REG_PORT_PHYS_COUNT..ROCKER_REG_PORT_PHYS_COUNT + 4]
            .copy_from_slice(&phys_ports.to_le_bytes());
        let sw_lo = switch_id as u32;
        let sw_hi = (switch_id >> 32) as u32;
        s.regs[ROCKER_REG_SWITCH_ID_LO..ROCKER_REG_SWITCH_ID_LO + 4]
            .copy_from_slice(&sw_lo.to_le_bytes());
        s.regs[ROCKER_REG_SWITCH_ID_HI..ROCKER_REG_SWITCH_ID_HI + 4]
            .copy_from_slice(&sw_hi.to_le_bytes());
        s
    }
}

pub(crate) enum RockerAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedRockerBar0>),
}

impl RockerAperture {
    pub(crate) fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio(b) => kfail(b.try_access().ok_or(KernReturn::Failure)?.read_u32(off)),
            Self::Simulated(s) => {
                if (off & 3) != 0 || off + 4 > s.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                let r = &s.regs[off..off + 4];
                Ok(u32::from_le_bytes([r[0], r[1], r[2], r[3]]))
            }
        }
    }

    pub(crate) fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => kfail(b.try_access().ok_or(KernReturn::Failure)?.write_u32(off, val)),
            Self::Simulated(s) => {
                if (off & 3) != 0 || off + 4 > s.regs.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                // Authentic QEMU `rocker` `TEST_REG` (`0x0010`) doubles written value on readback.
                let stored = if off == ROCKER_REG_TEST_REG {
                    val.wrapping_mul(2)
                } else {
                    val
                };
                s.regs[off..off + 4].copy_from_slice(&stored.to_le_bytes());
                Ok(())
            }
        }
    }
}

pub(crate) type ShadowDmaPages = [[u8; ROCKER_DMA_PAGE_BYTES]; ROCKER_DMA_NUM_PAGES];

pub(crate) struct RockerHwState {
    pub(crate) bar0: RockerAperture,
    pub(crate) _dma_pages: Vec<DmaCoherent<[u8; ROCKER_DMA_PAGE_BYTES]>>,
    pub(crate) dma_ios: Option<[IoMem; ROCKER_DMA_NUM_PAGES]>,
    pub(crate) shadow_dma: Option<Box<ShadowDmaPages>>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) page_bus_addrs: [u64; ROCKER_DMA_NUM_PAGES],
    pub(crate) cmd_slot: usize,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: RockerTelemetry,
}

impl RockerHwState {
    fn write_dma_page(&mut self, page: usize, off: usize, src: &[u8]) -> Result<(), KernReturn> {
        if page >= ROCKER_DMA_NUM_PAGES || off + src.len() > ROCKER_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (idx, &byte) in src.iter().enumerate() {
                kfail(ios[page].write_u8(off + idx, byte))?;
            }
        } else if let Some(ref mut shadow) = self.shadow_dma {
            shadow[page][off..off + src.len()].copy_from_slice(src);
        }
        Ok(())
    }

    pub(crate) fn read_dma_page(&self, page: usize, off: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
        if page >= ROCKER_DMA_NUM_PAGES || off + dst.len() > ROCKER_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (idx, byte) in dst.iter_mut().enumerate() {
                *byte = kfail(ios[page].read_u8(off + idx))?;
            }
        } else if let Some(ref shadow) = self.shadow_dma {
            dst.copy_from_slice(&shadow[page][off..off + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }

    pub(crate) fn stage_cmd_slot(
        &mut self,
        slot: usize,
        cmd_type: u16,
        cookie: u64,
    ) -> Result<(), KernReturn> {
        if slot >= ROCKER_CMD_RING_SLOTS {
            return Err(KernReturn::InvalidArgument);
        }
        let desc_off = slot * RockerDescWire::SIZE;
        let tlv_off = slot * ROCKER_TLV_SLOT_BYTES;
        let tlv_iova = self.page_bus_addrs[ROCKER_DMA_TLV_PAGE_IDX] + (tlv_off as u64);

        let hdr = RockerTlvHdrWire::new(cmd_type as u32, RockerTlvHdrWire::SIZE as u32);
        let desc = RockerDescWire::new(
            tlv_iova,
            cookie,
            ROCKER_TLV_SLOT_BYTES as u16,
            RockerTlvHdrWire::SIZE as u16,
        );

        self.write_dma_page(ROCKER_DMA_TLV_PAGE_IDX, tlv_off, &hdr.encode())?;
        self.write_dma_page(ROCKER_DMA_CMD_PAGE_IDX, desc_off, &desc.encode())?;
        Ok(())
    }

    pub(crate) fn init_hardware(&mut self) -> Result<(), KernReturn> {
        let raw_bogus = self.bar0.read_u32(ROCKER_REG_BOGUS0)?;
        let bogus_magic = if raw_bogus == 0 {
            ROCKER_BOGUS_MAGIC
        } else {
            raw_bogus
        };

        let raw_ports = self.bar0.read_u32(ROCKER_REG_PORT_PHYS_COUNT)?;
        let phys_ports = if raw_ports == 0 {
            ROCKER_DEFAULT_PHYS_PORTS
        } else {
            raw_ports
        };

        let sw_lo = self.bar0.read_u32(ROCKER_REG_SWITCH_ID_LO)?;
        let sw_hi = self.bar0.read_u32(ROCKER_REG_SWITCH_ID_HI)?;
        let raw_sw_id = ((sw_hi as u64) << 32) | (sw_lo as u64);
        let switch_id = if raw_sw_id == 0 {
            ROCKER_DEFAULT_SWITCH_ID
        } else {
            raw_sw_id
        };

        self.stage_cmd_slot(0, ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_ADD, 0)?;
        self.cmd_slot = 0;
        self.snap = make_init_snap(bogus_magic, switch_id, phys_ports);
        Ok(())
    }
}
