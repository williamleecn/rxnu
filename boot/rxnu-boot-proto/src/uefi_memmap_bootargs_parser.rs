#![forbid(unsafe_code)]

//! Zero-allocation `#![no_std]` UEFI 2.10 `EFI_MEMORY_DESCRIPTOR` map normalizer
//! and XNU `PE_parse_boot_argn` / `PE_parse_boot_arg_str` command-line parser.

use crate::{PhysMemKind, PhysMemRegion, RustBootInfo, MAX_PHYS_MEM_REGIONS};

// UEFI 2.10 memory attributes.
pub const EFI_MEMORY_UC: u64 = 0x0000_0000_0000_0001;
pub const EFI_MEMORY_WC: u64 = 0x0000_0000_0000_0002;
pub const EFI_MEMORY_WT: u64 = 0x0000_0000_0000_0004;
pub const EFI_MEMORY_WB: u64 = 0x0000_0000_0000_0008;
pub const EFI_MEMORY_UCE: u64 = 0x0000_0000_0000_0010;
pub const EFI_MEMORY_WP: u64 = 0x0000_0000_0000_1000;
pub const EFI_MEMORY_RP: u64 = 0x0000_0000_0000_2000;
pub const EFI_MEMORY_XP: u64 = 0x0000_0000_0000_4000;
pub const EFI_MEMORY_NV: u64 = 0x0000_0000_0000_8000;
pub const EFI_MEMORY_MORE_RELIABLE: u64 = 0x0000_0000_0001_0000;
pub const EFI_MEMORY_RO: u64 = 0x0000_0000_0002_0000;
pub const EFI_MEMORY_SP: u64 = 0x0000_0000_0004_0000;
pub const EFI_MEMORY_CPU_CRYPTO: u64 = 0x0000_0000_0008_0000;
pub const EFI_MEMORY_RUNTIME: u64 = 0x8000_0000_0000_0000;

// UEFI 2.10 memory types.
pub const EFI_RESERVED_MEMORY_TYPE: u32 = 0;
pub const EFI_LOADER_CODE: u32 = 1;
pub const EFI_LOADER_DATA: u32 = 2;
pub const EFI_BOOT_SERVICES_CODE: u32 = 3;
pub const EFI_BOOT_SERVICES_DATA: u32 = 4;
pub const EFI_RUNTIME_SERVICES_CODE: u32 = 5;
pub const EFI_RUNTIME_SERVICES_DATA: u32 = 6;
pub const EFI_CONVENTIONAL_MEMORY: u32 = 7;
pub const EFI_UNUSABLE_MEMORY: u32 = 8;
pub const EFI_ACPI_RECLAIM_MEMORY: u32 = 9;
pub const EFI_ACPI_MEMORY_NVS: u32 = 10;
pub const EFI_MEMORY_MAPPED_IO: u32 = 11;
pub const EFI_MEMORY_MAPPED_IO_PORT_SPACE: u32 = 12;
pub const EFI_PAL_CODE: u32 = 13;
pub const EFI_PERSISTENT_MEMORY: u32 = 14;

pub const EFI_PAGE_SIZE: u64 = 4096;
pub const MIN_EFI_MEM_DESC_SIZE: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EfiMemoryDescriptor {
    pub type_u32: u32,
    pub physical_start: u64,
    pub virtual_start: u64,
    pub number_of_pages: u64,
    pub attribute: u64,
}

impl EfiMemoryDescriptor {
    #[inline]
    pub const fn size_bytes(self) -> u64 {
        self.number_of_pages.saturating_mul(EFI_PAGE_SIZE)
    }

    #[inline]
    pub const fn is_runtime(self) -> bool {
        (self.attribute & EFI_MEMORY_RUNTIME) != 0
    }
}

/// Zero-allocation iterator over a raw UEFI memory map with arbitrary `descriptor_size >= 40`.
pub struct EfiMemoryMapIter<'a> {
    buf: &'a [u8],
    desc_size: usize,
    offset: usize,
}

impl<'a> EfiMemoryMapIter<'a> {
    pub const fn new(buf: &'a [u8], descriptor_size: usize) -> Option<Self> {
        if descriptor_size < MIN_EFI_MEM_DESC_SIZE {
            return None;
        }
        Some(Self {
            buf,
            desc_size: descriptor_size,
            offset: 0,
        })
    }
}

impl<'a> Iterator for EfiMemoryMapIter<'a> {
    type Item = EfiMemoryDescriptor;

    fn next(&mut self) -> Option<Self::Item> {
        let end = self.offset.checked_add(self.desc_size)?;
        let s = self.buf.get(self.offset..end)?;
        self.offset = end;
        Some(EfiMemoryDescriptor {
            type_u32: u32::from_le_bytes([s[0], s[1], s[2], s[3]]),
            physical_start: u64::from_le_bytes([
                s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15],
            ]),
            virtual_start: u64::from_le_bytes([
                s[16], s[17], s[18], s[19], s[20], s[21], s[22], s[23],
            ]),
            number_of_pages: u64::from_le_bytes([
                s[24], s[25], s[26], s[27], s[28], s[29], s[30], s[31],
            ]),
            attribute: u64::from_le_bytes([
                s[32], s[33], s[34], s[35], s[36], s[37], s[38], s[39],
            ]),
        })
    }
}

pub const fn classify_efi_memory_type(ty: u32) -> PhysMemKind {
    match ty {
        EFI_CONVENTIONAL_MEMORY => PhysMemKind::Usable,
        EFI_LOADER_CODE | EFI_LOADER_DATA | EFI_BOOT_SERVICES_CODE | EFI_BOOT_SERVICES_DATA => {
            PhysMemKind::BootloaderReclaimable
        }
        EFI_ACPI_RECLAIM_MEMORY => PhysMemKind::AcpiReclaimable,
        EFI_ACPI_MEMORY_NVS => PhysMemKind::AcpiNvs,
        EFI_MEMORY_MAPPED_IO | EFI_MEMORY_MAPPED_IO_PORT_SPACE => PhysMemKind::Mmio,
        _ => PhysMemKind::Reserved,
    }
}

/// Sorts UEFI descriptors by `physical_start`, coalesces adjacent same-kind regions,
/// and appends them into `boot_info` without heap allocation.
pub fn normalize_uefi_memmap_into_boot_info(
    buf: &[u8],
    descriptor_size: usize,
    boot_info: &mut RustBootInfo,
) -> usize {
    let Some(iter) = EfiMemoryMapIter::new(buf, descriptor_size) else {
        return 0;
    };
    let mut regions = [PhysMemRegion::EMPTY; MAX_PHYS_MEM_REGIONS];
    let mut count = 0usize;
    for d in iter {
        let size = d.size_bytes();
        if size == 0 || count >= MAX_PHYS_MEM_REGIONS {
            continue;
        }
        regions[count] = PhysMemRegion {
            phys_start: d.physical_start,
            size_bytes: size,
            kind: classify_efi_memory_type(d.type_u32),
            reserved: 0,
        };
        count += 1;
    }
    // Insertion sort (zero-alloc, fast for typical <= 256 descriptor UEFI maps).
    for i in 1..count {
        let key = regions[i];
        let mut j = i;
        while j > 0 && regions[j - 1].phys_start > key.phys_start {
            regions[j] = regions[j - 1];
            j -= 1;
        }
        regions[j] = key;
    }

    let mut pushed = 0usize;
    let mut i = 0usize;
    while i < count {
        let mut cur = regions[i];
        i += 1;
        while i < count
            && regions[i].kind == cur.kind
            && regions[i].phys_start == cur.phys_end()
        {
            cur.size_bytes = cur.size_bytes.saturating_add(regions[i].size_bytes);
            i += 1;
        }
        if boot_info.push_mem_region(cur) {
            pushed += 1;
        }
    }
    pushed
}

/// Assigns contiguous page-aligned virtual addresses starting at `virt_base`
/// to all `EFI_MEMORY_RUNTIME` descriptors.
pub fn plan_runtime_services_virtual_map(
    buf: &[u8],
    descriptor_size: usize,
    virt_base: u64,
    out: &mut [EfiMemoryDescriptor],
) -> usize {
    let Some(iter) = EfiMemoryMapIter::new(buf, descriptor_size) else {
        return 0;
    };
    let mut next_va = virt_base;
    let mut written = 0usize;
    for mut d in iter {
        if !d.is_runtime() || d.number_of_pages == 0 {
            continue;
        }
        if written >= out.len() {
            break;
        }
        d.virtual_start = next_va;
        next_va = next_va.saturating_add(d.size_bytes());
        out[written] = d;
        written += 1;
    }
    written
}

// ---------------------------------------------------------------------------
// Zero-alloc XNU `PE_parse_boot_argn` / `PE_parse_boot_arg_str`
// ---------------------------------------------------------------------------

fn is_arg_delim(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn find_boot_arg_value<'a>(args: &'a str, name: &str) -> Option<Option<&'a str>> {
    let bytes = args.as_bytes();
    let nbytes = name.as_bytes();
    if nbytes.is_empty() {
        return None;
    }
    let mut i = 0usize;
    let mut last_match: Option<Option<&'a str>> = None;
    while i < bytes.len() {
        while i < bytes.len() && is_arg_delim(bytes[i]) {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let tok_start = i;
        while i < bytes.len() && !is_arg_delim(bytes[i]) && bytes[i] != b'=' {
            i += 1;
        }
        let key_end = i;
        let has_eq = i < bytes.len() && bytes[i] == b'=';
        let val_slice = if has_eq {
            i += 1;
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
                let qstart = i;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += 1;
                }
                let qend = i;
                if i < bytes.len() {
                    i += 1;
                }
                Some(&args[qstart..qend])
            } else {
                let vstart = i;
                while i < bytes.len() && !is_arg_delim(bytes[i]) {
                    i += 1;
                }
                Some(&args[vstart..i])
            }
        } else {
            None
        };
        if &bytes[tok_start..key_end] == nbytes {
            last_match = Some(val_slice);
        }
    }
    last_match
}

/// Zero-alloc XNU `PE_parse_boot_arg_str` supporting quoted strings and boundary safety.
pub fn pe_parse_boot_arg_str<'a>(args: &'a str, name: &str) -> Option<&'a str> {
    match find_boot_arg_value(args, name)? {
        Some(v) => Some(v),
        None => Some(""),
    }
}

/// Zero-alloc XNU `PE_parse_boot_argn` supporting `-v`/`-s`/`-x` flags, `0xHEX`, `-DEC`, and `DEC`.
pub fn pe_parse_boot_argn(args: &str, name: &str) -> Option<i64> {
    let val_opt = find_boot_arg_value(args, name)?;
    let Some(raw) = val_opt else {
        return Some(1);
    };
    if raw.is_empty() {
        return Some(1);
    }
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok().map(|v| v as i64)
    } else if let Some(neg) = raw.strip_prefix('-') {
        neg.parse::<i64>().ok().map(|v| -v)
    } else {
        raw.parse::<i64>().ok()
    }
}

pub fn extract_boot_arg_csr_active_config(args: &str) -> Option<u32> {
    pe_parse_boot_argn(args, "csr-active-config").map(|v| v as u32)
}

pub fn extract_boot_arg_amfi_get_out_of_my_way(args: &str) -> Option<u32> {
    pe_parse_boot_argn(args, "amfi_get_out_of_my_way").map(|v| v as u32)
}

pub fn extract_boot_arg_slide(args: &str) -> Option<u32> {
    pe_parse_boot_argn(args, "slide").map(|v| v as u32)
}
