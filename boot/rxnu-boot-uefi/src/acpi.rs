//! Early ACPI RSDP -> RSDT/XSDT -> MCFG (PCIe ECAM) discovery in UEFI boot phase.

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct RsdpV2 {
    signature: [u8; 8],
    checksum: u8,
    oem_id: [u8; 6],
    revision: u8,
    rsdt_addr: u32,
    length: u32,
    xsdt_addr: u64,
    ext_checksum: u8,
    reserved: [u8; 3],
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct AcpiSdtHeader {
    signature: [u8; 4],
    length: u32,
    revision: u8,
    checksum: u8,
    oem_id: [u8; 6],
    oem_table_id: [u8; 8],
    oem_revision: u32,
    creator_id: u32,
    creator_revision: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct McfgAllocation {
    base_address: u64,
    pci_segment_group: u16,
    start_bus: u8,
    end_bus: u8,
    reserved: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct PcieEcamConfig {
    pub base_phys: u64,
    pub start_bus: u8,
    pub end_bus: u8,
}

/// Walks ACPI RSDP (v2 XSDT or v1 RSDT) while identity-mapped in UEFI to extract `MCFG`.
pub unsafe fn probe_pcie_ecam_from_rsdp(rsdp_phys: u64) -> Option<PcieEcamConfig> {
    if rsdp_phys == 0 {
        return None;
    }
    let rsdp = core::ptr::read_unaligned(rsdp_phys as *const RsdpV2);
    if &rsdp.signature != b"RSD PTR " {
        return None;
    }

    if rsdp.revision >= 2 && rsdp.xsdt_addr != 0 {
        let xsdt_hdr = core::ptr::read_unaligned(rsdp.xsdt_addr as *const AcpiSdtHeader);
        if &xsdt_hdr.signature == b"XSDT" && xsdt_hdr.length as usize >= core::mem::size_of::<AcpiSdtHeader>() {
            let entries_bytes = (xsdt_hdr.length as usize) - core::mem::size_of::<AcpiSdtHeader>();
            let count = entries_bytes / 8;
            let entries_ptr = (rsdp.xsdt_addr as usize + core::mem::size_of::<AcpiSdtHeader>()) as *const u64;
            for i in 0..count {
                let table_phys = core::ptr::read_unaligned(entries_ptr.add(i));
                if let Some(cfg) = parse_mcfg_if_match(table_phys) {
                    return Some(cfg);
                }
            }
        }
    }

    if rsdp.rsdt_addr != 0 {
        let rsdt_hdr = core::ptr::read_unaligned(rsdp.rsdt_addr as usize as *const AcpiSdtHeader);
        if &rsdt_hdr.signature == b"RSDT" && rsdt_hdr.length as usize >= core::mem::size_of::<AcpiSdtHeader>() {
            let entries_bytes = (rsdt_hdr.length as usize) - core::mem::size_of::<AcpiSdtHeader>();
            let count = entries_bytes / 4;
            let entries_ptr = (rsdp.rsdt_addr as usize + core::mem::size_of::<AcpiSdtHeader>()) as *const u32;
            for i in 0..count {
                let table_phys = core::ptr::read_unaligned(entries_ptr.add(i)) as u64;
                if let Some(cfg) = parse_mcfg_if_match(table_phys) {
                    return Some(cfg);
                }
            }
        }
    }

    None
}

unsafe fn parse_mcfg_if_match(table_phys: u64) -> Option<PcieEcamConfig> {
    if table_phys == 0 {
        return None;
    }
    let hdr = core::ptr::read_unaligned(table_phys as *const AcpiSdtHeader);
    if &hdr.signature != b"MCFG" {
        return None;
    }
    // MCFG has 8 reserved bytes immediately after AcpiSdtHeader before first 16-byte allocation.
    let min_len = core::mem::size_of::<AcpiSdtHeader>() + 8 + core::mem::size_of::<McfgAllocation>();
    if (hdr.length as usize) < min_len {
        return None;
    }
    let alloc_ptr = (table_phys as usize + core::mem::size_of::<AcpiSdtHeader>() + 8) as *const McfgAllocation;
    let alloc = core::ptr::read_unaligned(alloc_ptr);
    Some(PcieEcamConfig {
        base_phys: alloc.base_address,
        start_bus: alloc.start_bus,
        end_bus: alloc.end_bus,
    })
}
