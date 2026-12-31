#![forbid(unsafe_code)]

//! PCIe capability linked-list traversal, VirtIO 1.0 vendor capability lookup,
//! and MSI / MSI-X interrupt programming for `PciDevice`.

use rxnu_hal::HalError;

use super::{PciDevice, VirtioPciCap};
use crate::consts::*;

impl PciDevice {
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
        while ptr >= 0x40 && ptr <= 0xFC && hops < 48 {
            let cap_id = self.fn_cfg.read_u8(ptr)?;
            let next = (self.fn_cfg.read_u8(ptr + 1)? & !0x03u8) as usize;
            let cap_len = if ptr + 2 < 256 { self.fn_cfg.read_u8(ptr + 2)? as usize } else { 0 };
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
