//! PCIe function configuration space accessors, BAR mapping, VirtIO capability walking,
//! and MSI / MSI-X hardware interrupt programming (`PciDevice`, `PciBdf`, `PciBar`, `VirtioPciCap`).

use alloc::vec::Vec;

use rxnu_hal::io::IoMem;
use rxnu_hal::sync::{IrqSpinLock, Revocable};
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
    Simulated(IrqSpinLock<Vec<u8>>),
}

impl CfgSpaceBacking {
    fn read_u8(&self, offset: usize) -> Result<u8, HalError> {
        match self {
            Self::Mmio(r) => r.try_access().ok_or(HalError::Revoked)?.read_u8(offset),
            Self::Simulated(buf) => buf.lock().get(offset).copied().ok_or(HalError::OutOfBounds),
        }
    }

    fn write_u8(&self, offset: usize, val: u8) -> Result<(), HalError> {
        match self {
            Self::Mmio(r) => r
                .try_access()
                .ok_or(HalError::Revoked)?
                .write_u8(offset, val),
            Self::Simulated(buf) => {
                let mut g = buf.lock();
                let slot = g.get_mut(offset).ok_or(HalError::OutOfBounds)?;
                *slot = val;
                Ok(())
            }
        }
    }

    fn read_u16(&self, offset: usize) -> Result<u16, HalError> {
        match self {
            Self::Mmio(r) => r.try_access().ok_or(HalError::Revoked)?.read_u16(offset),
            Self::Simulated(buf) => {
                if (offset & 1) != 0 {
                    return Err(HalError::MisalignedAccess);
                }
                let g = buf.lock();
                let s = g
                    .get(offset..offset.checked_add(2).ok_or(HalError::OutOfBounds)?)
                    .ok_or(HalError::OutOfBounds)?;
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
            Self::Simulated(buf) => {
                if (offset & 1) != 0 {
                    return Err(HalError::MisalignedAccess);
                }
                let mut g = buf.lock();
                let s = g
                    .get_mut(offset..offset.checked_add(2).ok_or(HalError::OutOfBounds)?)
                    .ok_or(HalError::OutOfBounds)?;
                s.copy_from_slice(&val.to_le_bytes());
                Ok(())
            }
        }
    }

    fn read_u32(&self, offset: usize) -> Result<u32, HalError> {
        match self {
            Self::Mmio(r) => r.try_access().ok_or(HalError::Revoked)?.read_u32(offset),
            Self::Simulated(buf) => {
                if (offset & 3) != 0 {
                    return Err(HalError::MisalignedAccess);
                }
                let g = buf.lock();
                let s = g
                    .get(offset..offset.checked_add(4).ok_or(HalError::OutOfBounds)?)
                    .ok_or(HalError::OutOfBounds)?;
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
            Self::Simulated(buf) => {
                if (offset & 3) != 0 {
                    return Err(HalError::MisalignedAccess);
                }
                let mut g = buf.lock();
                let s = g
                    .get_mut(offset..offset.checked_add(4).ok_or(HalError::OutOfBounds)?)
                    .ok_or(HalError::OutOfBounds)?;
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
            fn_cfg: CfgSpaceBacking::Simulated(IrqSpinLock::new(cfg_bytes)),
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

    /// Walks the PCI Capabilities linked list (`Status bit 4`, `CapPtr 0x34`) to find `target_cap_id`.
    pub fn find_capability(&self, target_cap_id: u8) -> Result<Option<usize>, HalError> {
        let status = self.fn_cfg.read_u16(PCI_CFG_STATUS)?;
        if (status & PCI_STATUS_CAP_LIST) == 0 {
            return Ok(None);
        }
        let mut ptr = (self.fn_cfg.read_u8(PCI_CFG_CAP_PTR)? & !0x03u8) as usize;
        let mut hops = 0usize;
        while ptr >= 0x40 && ptr <= 0xFC && hops < 48 {
            let cap_id = self.fn_cfg.read_u8(ptr)?;
            if cap_id == target_cap_id {
                return Ok(Some(ptr));
            }
            ptr = (self.fn_cfg.read_u8(ptr + 1)? & !0x03u8) as usize;
            hops += 1;
        }
        Ok(None)
    }

    /// Walks PCI Vendor-Specific Capabilities (`0x09`) to locate a VirtIO 1.0 `cfg_type` region!
    pub fn find_virtio_pci_cap(&self, target_cfg_type: u8) -> Result<Option<VirtioPciCap>, HalError> {
        let status = self.fn_cfg.read_u16(PCI_CFG_STATUS)?;
        if (status & PCI_STATUS_CAP_LIST) == 0 {
            return Ok(None);
        }
        let mut ptr = (self.fn_cfg.read_u8(PCI_CFG_CAP_PTR)? & !0x03u8) as usize;
        let mut hops = 0usize;
        while ptr >= 0x40 && ptr <= 0xEC && hops < 48 {
            let cap_id = self.fn_cfg.read_u8(ptr)?;
            let next = (self.fn_cfg.read_u8(ptr + 1)? & !0x03u8) as usize;
            let cap_len = self.fn_cfg.read_u8(ptr + 2)? as usize;
            if cap_id == PCI_CAP_ID_VENDOR_VIRTIO && cap_len >= 16 && ptr + cap_len <= 256 {
                let ctype = self.fn_cfg.read_u8(ptr + 3)?;
                if ctype == target_cfg_type {
                    let bar = self.fn_cfg.read_u8(ptr + 4)?;
                    let offset = self.fn_cfg.read_u32(ptr + 8)?;
                    let length = self.fn_cfg.read_u32(ptr + 12)?;
                    let mult = if ctype == VIRTIO_PCI_CAP_NOTIFY_CFG && cap_len >= 20 {
                        self.fn_cfg.read_u32(ptr + 16)?
                    } else {
                        0
                    };
                    return Ok(Some(VirtioPciCap {
                        cfg_type: ctype,
                        bar,
                        offset,
                        length,
                        notify_off_multiplier: mult,
                    }));
                }
            }
            ptr = next;
            hops += 1;
        }
        Ok(None)
    }

    /// Programs PCIe MSI-X (`Capability 0x11`) Table entry `entry_idx` -> `(apic_id, vector)`!
    pub fn enable_msix_entry(
        &self,
        entry_idx: usize,
        apic_id: u8,
        vector: u8,
    ) -> Result<(usize, u8), HalError> {
        let cap_off = self
            .find_capability(PCI_CAP_ID_MSIX)?
            .ok_or(HalError::NotInitialized)?;
        let msg_ctl = self.fn_cfg.read_u16(cap_off + 2)?;
        let table_size = ((msg_ctl & 0x07FF) as usize) + 1;
        if entry_idx >= table_size {
            return Err(HalError::InvalidArgument);
        }
        let table_off_bir = self.fn_cfg.read_u32(cap_off + 4)?;
        let bir = (table_off_bir & 0x7) as usize;
        let table_off = (table_off_bir & !0x7u32) as usize;

        let bar_io = self.map_bar_mmio(bir)?;
        {
            let tbl = bar_io.try_access().ok_or(HalError::Revoked)?;
            let e_off = table_off + entry_idx * 16;
            let msg_addr_lo: u32 = X86_LAPIC_MSI_ADDR_BASE | ((apic_id as u32) << 12);
            tbl.write_u32(e_off, msg_addr_lo)?;
            tbl.write_u32(e_off + 4, 0)?;
            tbl.write_u32(e_off + 8, vector as u32)?;
            tbl.write_u32(e_off + 12, 0)?; // Vector Control: bit 0 = 0 (unmasked)
        }

        // Disable legacy INTx (`bit 10`) & enable Bus Master + Memory Space
        let cmd = self.fn_cfg.read_u16(PCI_CFG_COMMAND)?;
        self.fn_cfg.write_u16(
            PCI_CFG_COMMAND,
            cmd | PCI_CMD_INTX_DISABLE | (PCI_CMD_BUS_MASTER as u16) | (PCI_CMD_MEM_SPACE as u16),
        )?;

        // Enable MSI-X (`bit 15 = 1`) and clear Function Mask (`bit 14 = 0`)
        let new_ctl = (msg_ctl & !(1 << 14)) | (1 << 15);
        self.fn_cfg.write_u16(cap_off + 2, new_ctl)?;
        Ok((cap_off, bir as u8))
    }

    /// Programs PCIe MSI (`Capability 0x05`) targeting `apic_id` and IDT `vector`,
    /// masking legacy `INTx` (`Command bit 10 = 1`) and returning the MSI capability offset!
    pub fn enable_msi(&self, apic_id: u8, vector: u8) -> Result<usize, HalError> {
        let cap_off = self
            .find_capability(PCI_CAP_ID_MSI)?
            .ok_or(HalError::NotInitialized)?;

        let msg_ctl = self.fn_cfg.read_u16(cap_off + 2)?;
        let is_64bit = (msg_ctl & (1 << 7)) != 0;
        let msi_addr_lo: u32 = X86_LAPIC_MSI_ADDR_BASE | ((apic_id as u32) << 12);
        let msi_data: u16 = vector as u16; // Fixed delivery, edge-triggered

        self.fn_cfg.write_u32(cap_off + 4, msi_addr_lo)?;
        if is_64bit {
            self.fn_cfg.write_u32(cap_off + 8, 0)?;
            self.fn_cfg.write_u16(cap_off + 12, msi_data)?;
        } else {
            self.fn_cfg.write_u16(cap_off + 8, msi_data)?;
        }

        // Single-message enable (`MME = 000b`, `MSI Enable = bit 0`)
        let new_ctl = (msg_ctl & !(0x7u16 << 4)) | 0x0001;
        self.fn_cfg.write_u16(cap_off + 2, new_ctl)?;

        // Disable legacy INTx pin assertion (`PCI Command bit 10`)
        let cmd = self.fn_cfg.read_u16(PCI_CFG_COMMAND)?;
        self.fn_cfg
            .write_u16(PCI_CFG_COMMAND, cmd | PCI_CMD_INTX_DISABLE)?;

        Ok(cap_off)
    }

    #[inline]
    pub fn class_triplet_u32(&self) -> u32 {
        ((self.class_code as u32) << 16) | ((self.subclass as u32) << 8) | (self.prog_if as u32)
    }
}
