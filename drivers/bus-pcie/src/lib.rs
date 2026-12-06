#![no_std]
#![forbid(unsafe_code)]

//! `bus-pcie` — 100% `#![forbid(unsafe_code)]` PCIe ECAM enumerator & `PciBus` implementation.
//!
//! Uses `rxnu_hal::io::IoMem::map_mmio` + `Revocable<IoMem>` to scan PCIe configuration space,
//! decode 32/64-bit Memory BARs, enable BusMaster/MemSpace when requested, and publish standard
//! Apple `IOPCIDevice` properties (`vendor-id`, `device-id`, `class-code`, `IOName`) to `IoRegistry`.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write;

use rio_kit::{Bus, BusManager, Driver, IoRegistry};
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::Revocable;
use rxnu_hal::HalError;
use rxnu_osserialize::{OsValue, PropMap};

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

/// Concrete PCIe function payload exposed to `Driver<PciBus>` without any runtime downcasting!
pub struct PciDevice {
    pub bdf: PciBdf,
    pub vendor_id: u16,
    pub device_id: u16,
    pub revision_id: u8,
    pub prog_if: u8,
    pub subclass: u8,
    pub class_code: u8,
    pub bars: [Option<PciBar>; 6],
    fn_cfg: Revocable<IoMem>,
}

impl PciDevice {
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

    /// Enables PCI Command Memory Space (`bit 1`) and Bus Master DMA (`bit 2`).
    pub fn enable_bus_master_and_mem(&self) -> Result<(), HalError> {
        let cfg = self.fn_cfg.try_access().ok_or(HalError::Revoked)?;
        let cmd_status = cfg.read_u32(0x04)?;
        let new_cmd = cmd_status | (1 << 1) | (1 << 2);
        cfg.write_u32(0x04, new_cmd)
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
        let _ = write!(
            s,
            "pci{:04x},{:04x}@{:x},{:x}",
            dev.vendor_id, dev.device_id, dev.bdf.device, dev.bdf.function
        );
        s
    }

    fn populate_bus_properties(&self, dev: &Self::Device, props: &mut PropMap) {
        props.insert("vendor-id", OsValue::u32(dev.vendor_id as u32));
        props.insert("device-id", OsValue::u32(dev.device_id as u32));
        props.insert("revision-id", OsValue::u32(dev.revision_id as u32));
        props.insert("class-code", OsValue::u32(dev.class_triplet_u32()));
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
    let scan_end_bus = end_bus.min(start_bus.saturating_add(3));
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
                let bars = if hdr_kind == 0x00 {
                    probe_type0_bars(&fn_cfg)?
                } else {
                    [None; 6]
                };

                pci_mgr.add_device(PciDevice {
                    bdf: PciBdf {
                        bus,
                        device,
                        function,
                    },
                    vendor_id,
                    device_id,
                    revision_id,
                    prog_if,
                    subclass,
                    class_code,
                    bars,
                    fn_cfg: Revocable::new(fn_cfg),
                });
                found += 1;
            }
        }
    }

    Ok(found)
}

fn probe_type0_bars(fn_cfg: &IoMem) -> Result<[Option<PciBar>; 6], HalError> {
    let mut bars = [None; 6];
    let orig_cmd = fn_cfg.read_u32(0x04)?;
    fn_cfg.write_u32(0x04, orig_cmd & !0x03)?;

    let mut idx = 0usize;
    while idx < 6 {
        let reg_off = 0x10 + idx * 4;
        let orig_low = fn_cfg.read_u32(reg_off)?;
        if orig_low == 0 {
            idx += 1;
            continue;
        }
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
            let mask_low = fn_cfg.read_u32(reg_off)? & !0xFu32;
            let mask_high = fn_cfg.read_u32(reg_off + 4)?;
            fn_cfg.write_u32(reg_off, orig_low)?;
            fn_cfg.write_u32(reg_off + 4, orig_high)?;

            let phys = ((orig_high as u64) << 32) | ((orig_low & !0xFu32) as u64);
            let combined_mask = ((mask_high as u64) << 32) | (mask_low as u64);
            let size = (!combined_mask).wrapping_add(1);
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
            let mask_low = fn_cfg.read_u32(reg_off)? & !0xFu32;
            fn_cfg.write_u32(reg_off, orig_low)?;

            let phys = (orig_low & !0xFu32) as u64;
            let size = ((!mask_low).wrapping_add(1)) as u64;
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
