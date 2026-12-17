#![no_std]
#![forbid(unsafe_code)]

//! `bus-pcie` — 100% `#![forbid(unsafe_code)]` PCIe ECAM enumerator, `PciBus` implementation,
//! and PCIe MSI (`Capability 0x05`) hardware interrupt programmer.

extern crate alloc;

pub mod consts;
mod device;

pub use consts::*;
pub use device::{PciBar, PciBdf, PciDevice, VirtioPciCap};

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};

use rio_kit::{Bus, BusManager, Driver, IoRegistry};
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::Revocable;
use rxnu_hal::HalError;
use rxnu_osserialize::{OsValue, PropMap};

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

                pci_mgr.add_device(PciDevice::with_config_space(
                    PciBdf {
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
                    Revocable::new(fn_cfg),
                ));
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
                    let pdev = PciDevice::with_config_space(
                        PciBdf {
                            bus,
                            device: dev,
                            function: func,
                        },
                        v,
                        d,
                        sub_vid,
                        sub_id,
                        0,
                        0,
                        0,
                        0,
                        intr_line,
                        intr_pin,
                        [None; 6],
                        Revocable::new(fn_cfg),
                    );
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
            let size = if mask_low != 0 {
                ((!mask_low).wrapping_add(1)) as u64
            } else {
                16
            };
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
