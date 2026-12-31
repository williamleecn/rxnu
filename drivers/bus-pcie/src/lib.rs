#![forbid(unsafe_code)]
#![no_std]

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
        // Authentic Apple IOPCIFamily ABI encodes PCI IDs and class-code as 4-byte little-endian
        // `OSData` (`NSData`). `SPDisplaysReporter` and `SPPCIReporter` invoke `-bytes` on these
        // properties and crash with `NSInvalidArgumentException` if published as `OSNumber`.
        props.insert(
            "vendor-id",
            OsValue::Data((dev.vendor_id as u32).to_le_bytes().to_vec()),
        );
        props.insert(
            "device-id",
            OsValue::Data((dev.device_id as u32).to_le_bytes().to_vec()),
        );
        props.insert(
            "subsystem-vendor-id",
            OsValue::Data((dev.subsystem_vendor_id as u32).to_le_bytes().to_vec()),
        );
        props.insert(
            "subsystem-id",
            OsValue::Data((dev.subsystem_id as u32).to_le_bytes().to_vec()),
        );
        props.insert(
            "revision-id",
            OsValue::Data((dev.revision_id as u32).to_le_bytes().to_vec()),
        );
        props.insert(
            "class-code",
            OsValue::Data(dev.class_triplet_u32().to_le_bytes().to_vec()),
        );
        props.insert(
            "assigned-addresses",
            OsValue::Data(dev.apple_pci_assigned_addresses()),
        );
        let ioname = format!("pci{:04x},{:04x}", dev.vendor_id, dev.device_id);
        let mut name_cstr = ioname.as_bytes().to_vec();
        name_cstr.push(0);
        props.insert("IOName", OsValue::string(&ioname));
        props.insert("name", OsValue::Data(name_cstr));
        props.insert(
            "pcidebug",
            OsValue::string(&format!(
                "{}:{}:{}",
                dev.bdf.bus, dev.bdf.device, dev.bdf.function
            )),
        );
        if dev.class_code == 0x03 {
            // Note: Omit `device_type = "display"` on `IOPCIDevice` (matching real Apple Intel
            // Macs like AMD GFX0) because `SPDisplaysReporter` checks BOTH `device_type` AND
            // `class-code == 0x03xxxx` sequentially without short-circuiting, duplicating the GPU.
            props.insert(
                "AAPL,slot-name",
                OsValue::Data(format!("Slot-{}@{},{}\0", dev.bdf.device, dev.bdf.bus, dev.bdf.device).into_bytes()),
            );
            props.insert("built-in", OsValue::Data(alloc::vec![0x00]));
        }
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

mod lib_p65;
pub use self::lib_p65::*;
