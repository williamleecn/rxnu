#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `lib.rs`.

use super::*;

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

pub(crate) fn probe_type0_bars(fn_cfg: &IoMem) -> Result<[Option<PciBar>; 6], HalError> {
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
