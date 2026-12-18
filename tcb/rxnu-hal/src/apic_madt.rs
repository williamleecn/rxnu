#![cfg_attr(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))), allow(dead_code, unused_imports, unused_variables))]
//! ACPI `MADT` (`"APIC"`) multi-core CPU & I/O APIC topology parser and RSDP -> XSDT/RSDT walker.

use crate::apic::DEFAULT_LAPIC_PHYS;
use crate::mm::direct_map_limit;
use alloc::vec::Vec;
use rxnu_boot_proto::PHYS_DIRECT_MAP_BASE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MadtCpuEntry {
    pub acpi_processor_id: u8,
    pub apic_id: u8,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MadtIoApicEntry {
    pub ioapic_id: u8,
    pub phys_addr: u32,
    pub gsi_base: u32,
}

#[derive(Debug, Clone)]
pub struct AcpiMadtInfo {
    pub local_apic_phys: u64,
    pub cpus: Vec<MadtCpuEntry>,
    pub ioapics: Vec<MadtIoApicEntry>,
}

/// Parses raw ACPI `MADT` (`"APIC"`) table bytes in 100% safe bounds-checked code (also unit-tested on host!).
pub fn parse_madt_bytes(table: &[u8]) -> Option<AcpiMadtInfo> {
    if table.len() < 44 || &table[0..4] != b"APIC" {
        return None;
    }
    let total_len = u32::from_le_bytes([table[4], table[5], table[6], table[7]]) as usize;
    let len = total_len.min(table.len());
    if len < 44 {
        return None;
    }
    let lapic_phys = u32::from_le_bytes([table[36], table[37], table[38], table[39]]) as u64;
    let mut cpus = Vec::new();
    let mut ioapics = Vec::new();

    let mut off = 44usize;
    while off + 2 <= len {
        let entry_type = table[off];
        let entry_len = table[off + 1] as usize;
        if entry_len < 2 || off + entry_len > len {
            break;
        }
        match entry_type {
            0 if entry_len >= 8 => {
                let proc_id = table[off + 2];
                let apic_id = table[off + 3];
                let flags = u32::from_le_bytes([
                    table[off + 4],
                    table[off + 5],
                    table[off + 6],
                    table[off + 7],
                ]);
                if (flags & 0x3) != 0 {
                    cpus.push(MadtCpuEntry {
                        acpi_processor_id: proc_id,
                        apic_id,
                        enabled: true,
                    });
                }
            }
            1 if entry_len >= 12 => {
                let ioapic_id = table[off + 2];
                let phys_addr = u32::from_le_bytes([
                    table[off + 4],
                    table[off + 5],
                    table[off + 6],
                    table[off + 7],
                ]);
                let gsi_base = u32::from_le_bytes([
                    table[off + 8],
                    table[off + 9],
                    table[off + 10],
                    table[off + 11],
                ]);
                ioapics.push(MadtIoApicEntry {
                    ioapic_id,
                    phys_addr,
                    gsi_base,
                });
            }
            _ => {}
        }
        off += entry_len;
    }

    Some(AcpiMadtInfo {
        local_apic_phys: if lapic_phys != 0 {
            lapic_phys
        } else {
            DEFAULT_LAPIC_PHYS
        },
        cpus,
        ioapics,
    })
}

/// Walks ACPI RSDP -> XSDT/RSDT in high-half direct map to locate and parse `"APIC"` (`MADT`).
pub fn probe_acpi_madt(rsdp_phys: u64) -> Option<AcpiMadtInfo> {
    if rsdp_phys == 0 || rsdp_phys + 36 > direct_map_limit() {
        return None;
    }
    let rsdp_slice =
        unsafe { core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + rsdp_phys) as *const u8, 36) };
    if &rsdp_slice[0..8] != b"RSD PTR " {
        return None;
    }
    let rev = rsdp_slice[15];
    let rsdt_pa = u32::from_le_bytes([
        rsdp_slice[16],
        rsdp_slice[17],
        rsdp_slice[18],
        rsdp_slice[19],
    ]) as u64;
    let xsdt_pa = u64::from_le_bytes([
        rsdp_slice[24],
        rsdp_slice[25],
        rsdp_slice[26],
        rsdp_slice[27],
        rsdp_slice[28],
        rsdp_slice[29],
        rsdp_slice[30],
        rsdp_slice[31],
    ]);

    let inspect_table = |pa: u64| -> Option<AcpiMadtInfo> {
        if pa == 0 || pa + 44 > direct_map_limit() {
            return None;
        }
        let hdr = unsafe { core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + pa) as *const u8, 8) };
        if &hdr[0..4] != b"APIC" {
            return None;
        }
        let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        if len < 44 || pa + (len as u64) > direct_map_limit() {
            return None;
        }
        let full =
            unsafe { core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + pa) as *const u8, len) };
        parse_madt_bytes(full)
    };

    if rev >= 2 && xsdt_pa != 0 && xsdt_pa + 36 <= direct_map_limit() {
        let hdr =
            unsafe { core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + xsdt_pa) as *const u8, 8) };
        if &hdr[0..4] == b"XSDT" {
            let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
            if len >= 36 && xsdt_pa + (len as u64) <= direct_map_limit() {
                let bytes = unsafe {
                    core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + xsdt_pa) as *const u8, len)
                };
                for chunk in bytes[36..].chunks_exact(8) {
                    let pa = u64::from_le_bytes([
                        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6],
                        chunk[7],
                    ]);
                    if let Some(info) = inspect_table(pa) {
                        return Some(info);
                    }
                }
            }
        }
    }

    if rsdt_pa != 0 && rsdt_pa + 36 <= direct_map_limit() {
        let hdr =
            unsafe { core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + rsdt_pa) as *const u8, 8) };
        if &hdr[0..4] == b"RSDT" {
            let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
            if len >= 36 && rsdt_pa + (len as u64) <= direct_map_limit() {
                let bytes = unsafe {
                    core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + rsdt_pa) as *const u8, len)
                };
                for chunk in bytes[36..].chunks_exact(4) {
                    let pa = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64;
                    if let Some(info) = inspect_table(pa) {
                        return Some(info);
                    }
                }
            }
        }
    }

    None
}
