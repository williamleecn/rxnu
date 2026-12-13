#![no_std]
#![forbid(unsafe_code)]

//! `bus-pcie` — 100% `#![forbid(unsafe_code)]` PCIe ECAM enumerator, `PciBus` implementation,
//! and PCIe MSI (`Capability 0x05`) hardware interrupt programmer.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};

pub mod consts;
pub use consts::*;

/// Error type returned by PCIe BAR mapping and configuration space accessors.
pub type PcieError = HalError;

static NEXT_UNASSIGNED_MMIO_PHYS: AtomicU64 = AtomicU64::new(UNASSIGNED_PCI_MMIO_BASE);

fn alloc_unassigned_pci_mmio(size: u64) -> u64 {
    let step = size.max(0x1_0000).next_power_of_two();
    let mask = step - 1;
    let mut cur = NEXT_UNASSIGNED_MMIO_PHYS.load(Ordering::Relaxed);
    loop {
        let aligned = (cur + mask) & !mask;
        let next = aligned + step;
        match NEXT_UNASSIGNED_MMIO_PHYS.compare_exchange_weak(
            cur,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return aligned,
            Err(actual) => cur = actual,
        }
    }
}

use rio_kit::{Bus, BusManager, Driver, IoRegistry};
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::{IrqSpinLock, Revocable};
use rxnu_hal::HalError;
use rxnu_osserialize::{OsValue, PropMap};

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
    pub fn enable_msix_entry(&self, entry_idx: usize, apic_id: u8, vector: u8) -> Result<(usize, u8), HalError> {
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

/// Compile-time match rule declared by `Driver<PciBus>` modules.
#[derive(Debug, Clone, Copy)]
pub struct PciMatchRule {
    pub vendor_id: Option<u16>,
    pub device_id: Option<u16>,
    pub class_code: Option<u8>,
    pub subclass: Option<u8>,
    pub prog_if: Option<u8>,
}

impl PciMatchRule {
    pub const fn vendor_device(vendor_id: u16, device_id: u16) -> Self {
        Self {
            vendor_id: Some(vendor_id),
            device_id: Some(device_id),
            class_code: None,
            subclass: None,
            prog_if: None,
        }
    }

    pub const fn class(class_code: u8, subclass: u8, prog_if: u8) -> Self {
        Self {
            vendor_id: None,
            device_id: None,
            class_code: Some(class_code),
            subclass: Some(subclass),
            prog_if: Some(prog_if),
        }
    }
}

pub struct PciBus;

impl Bus for PciBus {
    const NAME: &'static str = "PCI0";
    const PROVIDER_CLASS: &'static str = "IOPCIDevice";
    type Device = PciDevice;
    type MatchRule = PciMatchRule;

    fn matches(&self, dev: &Self::Device, rule: &Self::MatchRule) -> bool {
        if let Some(v) = rule.vendor_id {
            if dev.vendor_id != v {
                return false;
            }
        }
        if let Some(d) = rule.device_id {
            if dev.device_id != d {
                return false;
            }
        }
        if let Some(c) = rule.class_code {
            if dev.class_code != c {
                return false;
            }
        }
        if let Some(sc) = rule.subclass {
            if dev.subclass != sc {
                return false;
            }
        }
        if let Some(pi) = rule.prog_if {
            if dev.prog_if != pi {
                return false;
            }
        }
        true
    }

    fn device_name(&self, dev: &Self::Device) -> String {
        let mut s = String::new();
        if dev.bdf.bus == 0 {
            let _ = write!(
                s,
                "pci{:04x},{:04x}@{:x},{:x}",
                dev.vendor_id, dev.device_id, dev.bdf.device, dev.bdf.function
            );
        } else {
            let _ = write!(
                s,
                "pci{:04x},{:04x}@{:x}:{:x},{:x}",
                dev.vendor_id, dev.device_id, dev.bdf.bus, dev.bdf.device, dev.bdf.function
            );
        }
        s
    }

    fn populate_bus_properties(&self, dev: &Self::Device, props: &mut PropMap) {
        props.insert("vendor-id", OsValue::u32(dev.vendor_id as u32));
        props.insert("device-id", OsValue::u32(dev.device_id as u32));
        props.insert(
            "subsystem-vendor-id",
            OsValue::u32(dev.subsystem_vendor_id as u32),
        );
        props.insert("subsystem-id", OsValue::u32(dev.subsystem_id as u32));
        props.insert("revision-id", OsValue::u32(dev.revision_id as u32));
        props.insert("class-code", OsValue::u32(dev.class_triplet_u32()));
        props.insert(
            "assigned-addresses",
            OsValue::Data(dev.apple_pci_assigned_addresses()),
        );
        props.insert(
            "IOName",
            OsValue::string(&format!("pci{:04x},{:04x}", dev.vendor_id, dev.device_id)),
        );
        props.insert(
            "pcidebug",
            OsValue::string(&format!(
                "{}:{}:{}",
                dev.bdf.bus, dev.bdf.device, dev.bdf.function
            )),
        );
    }
}

/// Concrete Kernel API surface handed to `.rkext` PCIe driver modules at load time.
pub struct PciRkextKernelApi {
    pub registry: Arc<IoRegistry>,
    pub pci_manager: Arc<BusManager<PciBus>>,
    pub register_pci_driver: fn(&BusManager<PciBus>, Arc<dyn Driver<PciBus>>) -> usize,
}

/// Scans PCIe ECAM configuration space (`bus_start..=bus_end`) and registers discovered PCIe functions.
pub fn enumerate_pcie_ecam(
    ecam_phys_base: u64,
    start_bus: u8,
    end_bus: u8,
    pci_mgr: &BusManager<PciBus>,
) -> Result<usize, HalError> {
    if ecam_phys_base == 0 {
        return Err(HalError::InvalidArgument);
    }
    let scan_end_bus = end_bus.min(start_bus.saturating_add(15));
    let mut found = 0usize;

    for bus in start_bus..=scan_end_bus {
        let bus_ecam_phys = ecam_phys_base + ((bus as u64) << 20);
        let bus_io = IoMem::map_mmio(bus_ecam_phys, 1024 * 1024)?;

        for device in 0..32u8 {
            let fn0_off = (device as usize) << 15;
            let id_reg0 = bus_io.read_u32(fn0_off)?;
            let vendor0 = (id_reg0 & 0xFFFF) as u16;
            if vendor0 == 0xFFFF || vendor0 == 0x0000 {
                continue;
            }
            let hdr_type0 = bus_io.read_u8(fn0_off + 0x0E)?;
            let max_fn = if (hdr_type0 & 0x80) != 0 { 8u8 } else { 1u8 };

            for function in 0..max_fn {
                let fn_off = ((device as usize) << 15) | ((function as usize) << 12);
                let id_reg = bus_io.read_u32(fn_off)?;
                let vendor_id = (id_reg & 0xFFFF) as u16;
                if vendor_id == 0xFFFF || vendor_id == 0x0000 {
                    continue;
                }
                let device_id = (id_reg >> 16) as u16;
                let class_rev = bus_io.read_u32(fn_off + 0x08)?;
                let revision_id = (class_rev & 0xFF) as u8;
                let prog_if = ((class_rev >> 8) & 0xFF) as u8;
                let subclass = ((class_rev >> 16) & 0xFF) as u8;
                let class_code = ((class_rev >> 24) & 0xFF) as u8;
                let hdr_kind = bus_io.read_u8(fn_off + 0x0E)? & 0x7F;

                let fn_phys = bus_ecam_phys + (fn_off as u64);
                let fn_cfg = IoMem::map_mmio(fn_phys, 4096)?;
                let (subsystem_vendor_id, subsystem_id, bars) = if hdr_kind == 0x00 {
                    let sub_vid = fn_cfg.read_u16(PCI_CFG_SUBSYS_VENDOR_ID)?;
                    let sub_id = fn_cfg.read_u16(PCI_CFG_SUBSYS_ID)?;
                    let bars = probe_type0_bars(&fn_cfg)?;
                    (sub_vid, sub_id, bars)
                } else {
                    (0, 0, [None; 6])
                };
                let interrupt_line = fn_cfg.read_u8(PCI_CFG_INTERRUPT_LINE)?;
                let interrupt_pin = fn_cfg.read_u8(PCI_CFG_INTERRUPT_PIN)?;

                pci_mgr.add_device(PciDevice {
                    bdf: PciBdf {
                        bus,
                        device,
                        function,
                    },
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
                    fn_cfg: CfgSpaceBacking::Mmio(Revocable::new(fn_cfg)),
                });
                found += 1;
            }
        }
    }

    Ok(found)
}

/// Enables PCIe MSI on a specific `(vendor_id, device_id)` function directly via ECAM `0xb000_0000`
/// and returns `(bdf, msi_cap_offset, programmed_msg_addr)`!
pub fn enable_pcie_msi_for_device(
    ecam_phys_base: u64,
    vendor_id: u16,
    device_id: u16,
    apic_id: u8,
    vector: u8,
) -> Result<(PciBdf, usize, u32), HalError> {
    for bus in 0..=15u8 {
        let bus_ecam_phys = ecam_phys_base + ((bus as u64) << 20);
        let bus_io = IoMem::map_mmio(bus_ecam_phys, 1024 * 1024)?;
        for dev in 0..32u8 {
            for func in 0..8u8 {
                let fn_off = ((dev as usize) << 15) | ((func as usize) << 12);
                let id = bus_io.read_u32(fn_off)?;
                let v = (id & 0xFFFF) as u16;
                if v == 0xFFFF || v == 0x0000 {
                    if func == 0 {
                        break;
                    }
                    continue;
                }
                let d = (id >> 16) as u16;
                if v == vendor_id && d == device_id {
                    let fn_cfg = IoMem::map_mmio(bus_ecam_phys + (fn_off as u64), 4096)?;
                    let hdr_kind = fn_cfg.read_u8(PCI_CFG_HEADER_TYPE)? & 0x7F;
                    let (sub_vid, sub_id) = if hdr_kind == 0x00 {
                        (
                            fn_cfg.read_u16(PCI_CFG_SUBSYS_VENDOR_ID)?,
                            fn_cfg.read_u16(PCI_CFG_SUBSYS_ID)?,
                        )
                    } else {
                        (0, 0)
                    };
                    let intr_line = fn_cfg.read_u8(PCI_CFG_INTERRUPT_LINE)?;
                    let intr_pin = fn_cfg.read_u8(PCI_CFG_INTERRUPT_PIN)?;
                    let pdev = PciDevice {
                        bdf: PciBdf {
                            bus,
                            device: dev,
                            function: func,
                        },
                        vendor_id: v,
                        device_id: d,
                        subsystem_vendor_id: sub_vid,
                        subsystem_id: sub_id,
                        revision_id: 0,
                        prog_if: 0,
                        subclass: 0,
                        class_code: 0,
                        interrupt_line: intr_line,
                        interrupt_pin: intr_pin,
                        bars: [None; 6],
                        fn_cfg: CfgSpaceBacking::Mmio(Revocable::new(fn_cfg)),
                    };
                    let cap_off = pdev.enable_msi(apic_id, vector)?;
                    let readback_addr = pdev.read_cfg_u32(cap_off + 4)?;
                    return Ok((pdev.bdf, cap_off, readback_addr));
                }
                if func == 0 && (bus_io.read_u8(fn_off + 0x0E)? & 0x80) == 0 {
                    break;
                }
            }
        }
    }
    Err(HalError::NotInitialized)
}

fn probe_type0_bars(fn_cfg: &IoMem) -> Result<[Option<PciBar>; 6], HalError> {
    let mut bars = [None; 6];
    let orig_cmd = fn_cfg.read_u32(0x04)?;
    fn_cfg.write_u32(0x04, orig_cmd & !0x03)?;

    let mut idx = 0usize;
    while idx < 6 {
        let reg_off = 0x10 + idx * 4;
        let orig_low = fn_cfg.read_u32(reg_off)?;
        if (orig_low & 0x1) != 0 {
            idx += 1;
            continue;
        }

        let mem_type = (orig_low >> 1) & 0x3;
        let is_64bit = mem_type == 0x2;
        let prefetchable = (orig_low & 0x8) != 0;

        if is_64bit && idx + 1 < 6 {
            let orig_high = fn_cfg.read_u32(reg_off + 4)?;
            fn_cfg.write_u32(reg_off, 0xFFFF_FFFF)?;
            fn_cfg.write_u32(reg_off + 4, 0xFFFF_FFFF)?;
            let raw_mask_low = fn_cfg.read_u32(reg_off)?;
            let mask_high = fn_cfg.read_u32(reg_off + 4)?;
            if raw_mask_low == 0 && mask_high == 0 {
                fn_cfg.write_u32(reg_off, orig_low)?;
                fn_cfg.write_u32(reg_off + 4, orig_high)?;
                idx += 2;
                continue;
            }
            let mask_low = raw_mask_low & !0xFu32;
            let combined_mask = ((mask_high as u64) << 32) | (mask_low as u64);
            let size = (!combined_mask).wrapping_add(1);
            let mut phys = ((orig_high as u64) << 32) | ((orig_low & !0xFu32) as u64);
            if phys == 0 && size > 0 {
                phys = alloc_unassigned_pci_mmio(size);
                fn_cfg.write_u32(reg_off, (phys as u32) | (orig_low & 0xFu32))?;
                fn_cfg.write_u32(reg_off + 4, (phys >> 32) as u32)?;
            } else {
                fn_cfg.write_u32(reg_off, orig_low)?;
                fn_cfg.write_u32(reg_off + 4, orig_high)?;
            }
            if phys != 0 && size > 0 {
                bars[idx] = Some(PciBar {
                    index: idx as u8,
                    phys_addr: phys,
                    size_bytes: size,
                    is_64bit: true,
                    prefetchable,
                });
            }
            idx += 2;
        } else {
            fn_cfg.write_u32(reg_off, 0xFFFF_FFFF)?;
            let raw_mask_low = fn_cfg.read_u32(reg_off)?;
            if raw_mask_low == 0 || (raw_mask_low & 0x1) != 0 {
                fn_cfg.write_u32(reg_off, orig_low)?;
                idx += 1;
                continue;
            }
            let mask_low = raw_mask_low & !0xFu32;
            let size = if mask_low != 0 { ((!mask_low).wrapping_add(1)) as u64 } else { 16 };
            let mut phys = (orig_low & !0xFu32) as u64;
            if phys == 0 && size > 0 {
                phys = alloc_unassigned_pci_mmio(size);
                fn_cfg.write_u32(reg_off, (phys as u32) | (orig_low & 0xFu32))?;
            } else {
                fn_cfg.write_u32(reg_off, orig_low)?;
            }
            if phys != 0 && size > 0 {
                bars[idx] = Some(PciBar {
                    index: idx as u8,
                    phys_addr: phys,
                    size_bytes: size,
                    is_64bit: false,
                    prefetchable,
                });
            }
            idx += 1;
        }
    }

    fn_cfg.write_u32(0x04, orig_cmd)?;
    Ok(bars)
}
