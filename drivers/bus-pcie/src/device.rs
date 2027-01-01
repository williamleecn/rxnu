#![forbid(unsafe_code)]

//! PCIe function configuration space accessors, BAR mapping, VirtIO capability walking,
//! and MSI / MSI-X hardware interrupt programming (`PciDevice`, `PciBdf`, `PciBar`, `VirtioPciCap`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use rxnu_hal::io::IoMem;
use rxnu_hal::sync::{IrqRwLock, Revocable};
use rxnu_hal::HalError;

use crate::consts::*;
use crate::PcieError;

#[derive(Debug, Clone, Copy)]
pub struct VirtioPciCap {
    pub cfg_type: u8,
    pub bar: u8,
    pub offset: u32,
    pub length: u32,
    pub notify_off_multiplier: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciBdf {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciBar {
    pub index: u8,
    pub phys_addr: u64,
    pub size_bytes: u64,
    pub is_64bit: bool,
    pub prefetchable: bool,
}

enum CfgSpaceBacking {
    Mmio(Revocable<IoMem>),
    Simulated(IrqRwLock<Vec<u8>>, AtomicUsize),
}

impl CfgSpaceBacking {
    fn read_u8(&self, offset: usize) -> Result<u8, HalError> {
        match self {
            Self::Mmio(r) => r.try_access().ok_or(HalError::Revoked)?.read_u8(offset),
            Self::Simulated(buf, len) => {
                if offset >= len.load(Ordering::Acquire) {
                    return Err(HalError::OutOfBounds);
                }
                buf.read().get(offset).copied().ok_or(HalError::OutOfBounds)
            }
        }
    }

    fn write_u8(&self, offset: usize, val: u8) -> Result<(), HalError> {
        match self {
            Self::Mmio(r) => r
                .try_access()
                .ok_or(HalError::Revoked)?
                .write_u8(offset, val),
            Self::Simulated(buf, len) => {
                if offset >= len.load(Ordering::Acquire) {
                    return Err(HalError::OutOfBounds);
                }
                let mut g = buf.write();
                let slot = g.get_mut(offset).ok_or(HalError::OutOfBounds)?;
                *slot = val;
                Ok(())
            }
        }
    }

    fn read_u16(&self, offset: usize) -> Result<u16, HalError> {
        match self {
            Self::Mmio(r) => r.try_access().ok_or(HalError::Revoked)?.read_u16(offset),
            Self::Simulated(buf, len) => {
                if (offset & 1) != 0 {
                    return Err(HalError::MisalignedAccess);
                }
                let end = offset.checked_add(2).ok_or(HalError::OutOfBounds)?;
                if end > len.load(Ordering::Acquire) {
                    return Err(HalError::OutOfBounds);
                }
                let g = buf.read();
                let s = g.get(offset..end).ok_or(HalError::OutOfBounds)?;
                Ok(u16::from_le_bytes([s[0], s[1]]))
            }
        }
    }

    fn write_u16(&self, offset: usize, val: u16) -> Result<(), HalError> {
        match self {
            Self::Mmio(r) => r
                .try_access()
                .ok_or(HalError::Revoked)?
                .write_u16(offset, val),
            Self::Simulated(buf, len) => {
                if (offset & 1) != 0 {
                    return Err(HalError::MisalignedAccess);
                }
                let end = offset.checked_add(2).ok_or(HalError::OutOfBounds)?;
                if end > len.load(Ordering::Acquire) {
                    return Err(HalError::OutOfBounds);
                }
                let mut g = buf.write();
                let s = g.get_mut(offset..end).ok_or(HalError::OutOfBounds)?;
                s.copy_from_slice(&val.to_le_bytes());
                Ok(())
            }
        }
    }

    fn read_u32(&self, offset: usize) -> Result<u32, HalError> {
        match self {
            Self::Mmio(r) => r.try_access().ok_or(HalError::Revoked)?.read_u32(offset),
            Self::Simulated(buf, len) => {
                if (offset & 3) != 0 {
                    return Err(HalError::MisalignedAccess);
                }
                let end = offset.checked_add(4).ok_or(HalError::OutOfBounds)?;
                if end > len.load(Ordering::Acquire) {
                    return Err(HalError::OutOfBounds);
                }
                let g = buf.read();
                let s = g.get(offset..end).ok_or(HalError::OutOfBounds)?;
                Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
            }
        }
    }

    fn write_u32(&self, offset: usize, val: u32) -> Result<(), HalError> {
        match self {
            Self::Mmio(r) => r
                .try_access()
                .ok_or(HalError::Revoked)?
                .write_u32(offset, val),
            Self::Simulated(buf, len) => {
                if (offset & 3) != 0 {
                    return Err(HalError::MisalignedAccess);
                }
                let end = offset.checked_add(4).ok_or(HalError::OutOfBounds)?;
                if end > len.load(Ordering::Acquire) {
                    return Err(HalError::OutOfBounds);
                }
                let mut g = buf.write();
                let s = g.get_mut(offset..end).ok_or(HalError::OutOfBounds)?;
                s.copy_from_slice(&val.to_le_bytes());
                Ok(())
            }
        }
    }
}

/// Concrete PCIe function payload exposed to `Driver<PciBus>` without any runtime downcasting!
pub struct PciDevice {
    pub bdf: PciBdf,
    pub vendor_id: u16,
    pub device_id: u16,
    pub subsystem_vendor_id: u16,
    pub subsystem_id: u16,
    pub revision_id: u8,
    pub prog_if: u8,
    pub subclass: u8,
    pub class_code: u8,
    pub interrupt_line: u8,
    pub interrupt_pin: u8,
    pub bars: [Option<PciBar>; 6],
    fn_cfg: CfgSpaceBacking,
}

impl PciDevice {
    /// Constructs a `PciDevice` from explicit PCI metadata and a hardware `IoMem` config window.
    #[allow(clippy::too_many_arguments)]
    pub fn with_config_space(
        bdf: PciBdf,
        vendor_id: u16,
        device_id: u16,
        subsystem_vendor_id: u16,
        subsystem_id: u16,
        revision_id: u8,
        prog_if: u8,
        subclass: u8,
        class_code: u8,
        interrupt_line: u8,
        interrupt_pin: u8,
        bars: [Option<PciBar>; 6],
        fn_cfg: Revocable<IoMem>,
    ) -> Self {
        Self {
            bdf,
            vendor_id,
            device_id,
            subsystem_vendor_id,
            subsystem_id,
            revision_id,
            prog_if,
            subclass,
            class_code,
            interrupt_line,
            interrupt_pin,
            bars,
            fn_cfg: CfgSpaceBacking::Mmio(fn_cfg),
        }
    }

    /// Constructs a `PciDevice` backed by an in-memory 256B/4KiB PCIe config buffer (host tests & sim).
    #[allow(clippy::too_many_arguments)]
    pub fn with_simulated_config_space(
        bdf: PciBdf,
        vendor_id: u16,
        device_id: u16,
        subsystem_vendor_id: u16,
        subsystem_id: u16,
        revision_id: u8,
        prog_if: u8,
        subclass: u8,
        class_code: u8,
        interrupt_line: u8,
        interrupt_pin: u8,
        bars: [Option<PciBar>; 6],
        cfg_bytes: Vec<u8>,
    ) -> Self {
        let cfg_len = cfg_bytes.len();
        Self {
            bdf,
            vendor_id,
            device_id,
            subsystem_vendor_id,
            subsystem_id,
            revision_id,
            prog_if,
            subclass,
            class_code,
            interrupt_line,
            interrupt_pin,
            bars,
            fn_cfg: CfgSpaceBacking::Simulated(
                IrqRwLock::new(cfg_bytes),
                AtomicUsize::new(cfg_len),
            ),
        }
    }

    /// Maps a Memory BAR (`0..6`) as a hotplug-safe `Revocable<IoMem>` window.
    pub fn map_bar_mmio(&self, bar_index: usize) -> Result<Revocable<IoMem>, HalError> {
        let bar = self
            .bars
            .get(bar_index)
            .and_then(|b| *b)
            .ok_or(HalError::InvalidArgument)?;
        if bar.phys_addr == 0 || bar.size_bytes == 0 {
            return Err(HalError::InvalidArgument);
        }
        let io = IoMem::map_mmio(bar.phys_addr, bar.size_bytes as usize)?;
        Ok(Revocable::new(io))
    }

    /// Maps a bounded `[offset .. offset + len)` sub-range of a Memory BAR (`0..6`) as a
    /// hotplug-safe `Revocable<IoMem>` window (e.g. splitting Intel GPU BAR0 MMIO vs GGTT
    /// or mapping a bounded window inside a large 256 MiB `GMADR` BAR2 aperture).
    pub fn map_bar_range(
        &self,
        bar_index: usize,
        offset: u64,
        len: usize,
    ) -> Result<Revocable<IoMem>, PcieError> {
        if len == 0 {
            return Err(HalError::InvalidArgument);
        }
        let bar = self
            .bars
            .get(bar_index)
            .and_then(|b| *b)
            .ok_or(HalError::InvalidArgument)?;
        if bar.phys_addr == 0 || bar.size_bytes == 0 {
            return Err(HalError::InvalidArgument);
        }
        let end_off = offset
            .checked_add(len as u64)
            .ok_or(HalError::OutOfBounds)?;
        if end_off > bar.size_bytes {
            return Err(HalError::OutOfBounds);
        }
        let phys = bar
            .phys_addr
            .checked_add(offset)
            .ok_or(HalError::OutOfBounds)?;
        let io = IoMem::map_mmio(phys, len)?;
        Ok(Revocable::new(io))
    }

    /// Enables PCI Command Memory Space (`bit 1`) and Bus Master DMA (`bit 2`).
    pub fn enable_bus_master_and_mem(&self) -> Result<(), HalError> {
        let cmd_status = self.fn_cfg.read_u32(PCI_CFG_COMMAND)?;
        let new_cmd = cmd_status | PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER;
        self.fn_cfg.write_u32(PCI_CFG_COMMAND, new_cmd)
    }

    /// Reads a 32-bit word from the function's 4KiB PCIe ECAM configuration space.
    pub fn read_cfg_u32(&self, offset: usize) -> Result<u32, HalError> {
        self.fn_cfg.read_u32(offset)
    }

    /// Reads a 16-bit halfword from the function's 4KiB PCIe ECAM configuration space.
    pub fn read_cfg_u16(&self, offset: usize) -> Result<u16, PcieError> {
        self.fn_cfg.read_u16(offset)
    }

    /// Reads an 8-bit byte from the function's 4KiB PCIe ECAM configuration space.
    pub fn read_cfg_u8(&self, offset: usize) -> Result<u8, HalError> {
        self.fn_cfg.read_u8(offset)
    }

    /// Writes an 8-bit byte to the function's 4KiB PCIe ECAM configuration space.
    pub fn write_cfg_u8(&self, offset: usize, val: u8) -> Result<(), PcieError> {
        self.fn_cfg.write_u8(offset, val)
    }

    /// Writes a 16-bit halfword to the function's 4KiB PCIe ECAM configuration space.
    pub fn write_cfg_u16(&self, offset: usize, val: u16) -> Result<(), PcieError> {
        self.fn_cfg.write_u16(offset, val)
    }

    /// Writes a 32-bit word to the function's 4KiB PCIe ECAM configuration space.
    pub fn write_cfg_u32(&self, offset: usize, val: u32) -> Result<(), PcieError> {
        self.fn_cfg.write_u32(offset, val)
    }

    /// Encodes Apple `IOPCIFamily`'s 5-cell (`20-byte` little-endian `u32`) `assigned-addresses`
    /// Open Firmware property blob for all valid memory BARs on this PCIe function.
    pub fn apple_pci_assigned_addresses(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for bar in self.bars.iter().flatten() {
            if bar.phys_addr == 0 || bar.size_bytes == 0 {
                continue;
            }
            let space = if bar.is_64bit {
                APPLE_PCI_ADDR_SPACE_MEM64
            } else {
                APPLE_PCI_ADDR_SPACE_MEM32
            };
            let pref = if bar.prefetchable {
                APPLE_PCI_ADDR_PREFETCHABLE
            } else {
                0
            };
            let reg_off = (PCI_CFG_BAR0 as u32) + (bar.index as u32) * 4;
            let phys_hi = APPLE_PCI_ADDR_NON_RELOCATABLE
                | pref
                | space
                | ((self.bdf.bus as u32) << 16)
                | (((self.bdf.device as u32) & 0x1F) << 11)
                | (((self.bdf.function as u32) & 0x07) << 8)
                | (reg_off & 0xFF);
            let phys_mid = (bar.phys_addr >> 32) as u32;
            let phys_lo = bar.phys_addr as u32;
            let size_hi = (bar.size_bytes >> 32) as u32;
            let size_lo = bar.size_bytes as u32;

            out.extend_from_slice(&phys_hi.to_le_bytes());
            out.extend_from_slice(&phys_mid.to_le_bytes());
            out.extend_from_slice(&phys_lo.to_le_bytes());
            out.extend_from_slice(&size_hi.to_le_bytes());
            out.extend_from_slice(&size_lo.to_le_bytes());
        }
        out
    }
}

#[path = "device_p64.rs"]
mod device_p64;
