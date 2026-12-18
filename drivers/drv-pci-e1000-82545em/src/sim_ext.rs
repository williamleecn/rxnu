#![forbid(unsafe_code)]

//! Simulated `128 KiB` `BAR0` Model (`SimulatedEm82545Bar0`), `Em82545Aperture`, and
//! `4096`-Byte Host `IoMem` Companion Synchronizers (`PassiveRamEm82545State`).

use alloc::boxed::Box;
use alloc::vec;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

use super::{kfail, Em82545EngineCore, ShadowDmaPages};
use crate::consts::*;

/// Heap-allocated `128 KiB` simulated QEMU 7.2.22 `e1000-82545em` (`8086:100f`) `BAR0` model.
pub struct SimulatedEm82545Bar0 {
    pub regs: Box<[u8]>,
    pub core: Em82545EngineCore,
}

impl SimulatedEm82545Bar0 {
    pub fn new(mac: [u8; 6], speed_mbps: u32, link_up: bool) -> Box<Self> {
        let mut sim = Box::new(Self {
            regs: vec![0u8; EM82545_BAR0_MMIO_BYTES].into_boxed_slice(),
            core: Em82545EngineCore::new(mac, speed_mbps, link_up),
        });
        sim.sync_mirror_regs();
        sim
    }

    fn write_mirror_u32(&mut self, off: usize, val: u32) {
        self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    pub fn sync_mirror_regs(&mut self) {
        self.write_mirror_u32(REG_CTRL, self.core.ctrl);
        self.write_mirror_u32(REG_STATUS, self.core.status);
        self.write_mirror_u32(REG_EECD, self.core.eecd);
        self.write_mirror_u32(REG_EERD, self.core.eerd);
        self.write_mirror_u32(REG_CTRL_EXT, self.core.ctrl_ext);
        self.write_mirror_u32(REG_MDIC, self.core.mdic);
        self.write_mirror_u32(REG_VET, self.core.vet);
        self.write_mirror_u32(REG_ICR, self.core.icr);
        self.write_mirror_u32(REG_IMS, self.core.ims);
        self.write_mirror_u32(REG_RCTL, self.core.rctl);
        self.write_mirror_u32(REG_TCTL, self.core.tctl);
        self.write_mirror_u32(REG_TIPG, self.core.tipg);
        self.write_mirror_u32(REG_PBA, self.core.pba);
        self.write_mirror_u32(REG_RDBAL, self.core.rdbal);
        self.write_mirror_u32(REG_RDBAH, self.core.rdbah);
        self.write_mirror_u32(REG_RDLEN, self.core.rdlen);
        self.write_mirror_u32(REG_RDH, self.core.rdh);
        self.write_mirror_u32(REG_RDT, self.core.rdt);
        self.write_mirror_u32(REG_TDBAL, self.core.tdbal);
        self.write_mirror_u32(REG_TDBAH, self.core.tdbah);
        self.write_mirror_u32(REG_TDLEN, self.core.tdlen);
        self.write_mirror_u32(REG_TDH, self.core.tdh);
        self.write_mirror_u32(REG_TDT, self.core.tdt);
        self.write_mirror_u32(REG_GPTC, self.core.gptc);
        self.write_mirror_u32(REG_GOTCL, self.core.gotcl);
        self.write_mirror_u32(REG_GOTCH, self.core.gotch);
        self.write_mirror_u32(REG_TPR, self.core.tpr);
        self.write_mirror_u32(REG_TPT, self.core.tpt);
        self.write_mirror_u32(REG_RAL0, self.core.ral0);
        self.write_mirror_u32(REG_RAH0, self.core.rah0);
    }

    pub fn read_u32(&mut self, off: usize) -> Result<u32, KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(val) = self.core.read_reg(off) {
            if off == REG_ICR {
                self.write_mirror_u32(REG_ICR, self.core.icr);
            }
            return Ok(val);
        }
        let s = &self.regs[off..off + 4];
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() {
            return Err(KernReturn::InvalidArgument);
        }
        self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
        self.core.handle_mmio_write(off, val);
        self.sync_mirror_regs();
        Ok(())
    }

    pub fn service_pending_dma(
        &mut self,
        shadow_dma: &mut ShadowDmaPages,
        page_bus_addrs: &[u64; EM82545_DMA_PAGES],
    ) -> Result<(), KernReturn> {
        let res = self.core.service_tx_ring(shadow_dma, page_bus_addrs);
        self.sync_mirror_regs();
        res
    }
}

/// Companion hardware emulator state for `from_mmio_for_test` (`4096B` RAM-backed `IoMem`).
pub struct PassiveRamEm82545State {
    pub core: Em82545EngineCore,
}

impl Default for PassiveRamEm82545State {
    fn default() -> Self {
        Self::new()
    }
}

impl PassiveRamEm82545State {
    #[inline]
    pub fn new() -> Self {
        Self {
            core: Em82545EngineCore::new(EM82545_DEFAULT_MAC, EM82545_LINK_SPEED_MBPS, true),
        }
    }
}

/// Hardware (`128 KiB` `BAR0` MMIO or `4096B` RAM-backed test `IoMem`) or simulated `BAR0` aperture.
pub enum Em82545Aperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedEm82545Bar0>),
}

impl Em82545Aperture {
    pub fn len(&self) -> Result<usize, KernReturn> {
        match self {
            Self::Mmio(b) => Ok(b.try_access().ok_or(KernReturn::Failure)?.len()),
            Self::Simulated(s) => Ok(s.regs.len()),
        }
    }

    pub fn read_u32(&mut self, off: usize) -> Result<u32, KernReturn> {
        if (off & 3) != 0 || off + 4 > EM82545_BAR0_MMIO_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if off >= EM82545_MIN_MMIO_BYTES && off + 4 > io.len() {
                    return Ok(0);
                }
                kfail(io.read_u32(off))
            }
            Self::Simulated(s) => s.read_u32(off),
        }
    }

    pub fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        if (off & 3) != 0 || off + 4 > EM82545_BAR0_MMIO_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if off >= EM82545_MIN_MMIO_BYTES && off + 4 > io.len() {
                    return Ok(());
                }
                kfail(io.write_u32(off, val))
            }
            Self::Simulated(s) => s.write_u32(off, val),
        }
    }
}

/// Synchronizes `PassiveRamEm82545State` with a `4096B` RAM-backed `IoMem` window on MMIO writes.
pub fn sync_passive_ram_write(
    bar0: &mut Em82545Aperture,
    pram: &mut PassiveRamEm82545State,
    shadow_dma: &mut ShadowDmaPages,
    page_bus_addrs: &[u64; EM82545_DMA_PAGES],
    off: usize,
    val: u32,
) -> Result<(), KernReturn> {
    pram.core.handle_mmio_write(off, val);
    if off == REG_TDT {
        pram.core.service_tx_ring(shadow_dma, page_bus_addrs)?;
    }
    bar0.write_u32(REG_CTRL, pram.core.ctrl)?;
    bar0.write_u32(REG_STATUS, pram.core.status)?;
    bar0.write_u32(REG_EERD, pram.core.eerd)?;
    bar0.write_u32(REG_MDIC, pram.core.mdic)?;
    bar0.write_u32(REG_ICR, pram.core.icr)?;
    bar0.write_u32(REG_IMS, pram.core.ims)
}

/// Synchronizes `PassiveRamEm82545State` with a `4096B` RAM-backed `IoMem` window on MMIO reads.
pub fn sync_passive_ram_read(
    bar0: &mut Em82545Aperture,
    pram: &mut PassiveRamEm82545State,
    off: usize,
) -> Result<u32, KernReturn> {
    if let Some(val) = pram.core.read_reg(off) {
        if off == REG_ICR {
            bar0.write_u32(REG_ICR, pram.core.icr)?;
        }
        return Ok(val);
    }
    bar0.read_u32(off)
}
