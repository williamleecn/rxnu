#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) `EXTERNAL_HEADERS/acpi/Acpi.h` & ACPI 6.5
//! RSDP/RSDT/XSDT/FADT/MADT/DMAR signatures, flags, and pure `no_std` parsers
//! (zero `alloc`, zero `unsafe`).

// ---------------------------------------------------------------------------
// ACPI Table Signatures
// ---------------------------------------------------------------------------

pub const ACPI_RSDP_SIG: [u8; 8] = *b"RSD PTR ";
pub const ACPI_RSDT_SIG: [u8; 4] = *b"RSDT";
pub const ACPI_XSDT_SIG: [u8; 4] = *b"XSDT";
pub const ACPI_FADT_SIG: [u8; 4] = *b"FACP";
pub const ACPI_FACS_SIG: [u8; 4] = *b"FACS";
pub const ACPI_DSDT_SIG: [u8; 4] = *b"DSDT";
pub const ACPI_SSDT_SIG: [u8; 4] = *b"SSDT";
pub const ACPI_PSDT_SIG: [u8; 4] = *b"PSDT";
pub const ACPI_MADT_SIG: [u8; 4] = *b"APIC";
pub const ACPI_MCFG_SIG: [u8; 4] = *b"MCFG";
pub const ACPI_HPET_SIG: [u8; 4] = *b"HPET";
pub const ACPI_DMAR_SIG: [u8; 4] = *b"DMAR";
pub const ACPI_BGRT_SIG: [u8; 4] = *b"BGRT";
pub const ACPI_SRAT_SIG: [u8; 4] = *b"SRAT";
pub const ACPI_SLIT_SIG: [u8; 4] = *b"SLIT";
pub const ACPI_WAET_SIG: [u8; 4] = *b"WAET";

// ---------------------------------------------------------------------------
// ACPI Descriptor Sizes
// ---------------------------------------------------------------------------

pub const ACPI_RSDP_REV0_SIZE: usize = 20;
pub const ACPI_RSDP_REV2_SIZE: usize = 36;
pub const ACPI_SDT_HEADER_SIZE: usize = 36;

// ---------------------------------------------------------------------------
// Darwin 25 `EXTERNAL_HEADERS/acpi/Acpi.h` FADT & FACS constants
// ---------------------------------------------------------------------------

pub const PM_UNSPECIFIED: u8 = 0;
pub const PM_DESKTOP: u8 = 1;
pub const PM_MOBILE: u8 = 2;
pub const PM_WORKSTATION: u8 = 3;
pub const PM_ENTERPRISE_SERVER: u8 = 4;
pub const PM_SOHO_SERVER: u8 = 5;
pub const PM_APPLIANCE_PC: u8 = 6;

pub const BAF_LEGACY_DEVICES: u16 = 0x0001;
pub const BAF_8042_KEYBOARD_CONTROLLER: u16 = 0x0002;

pub const FADT2_REVISION_ID: u8 = 3;
pub const FADT2_MINUS_REVISION_ID: u8 = 2;

pub const ACPI_GLOCK_PENDING: u32 = 0x01;
pub const ACPI_GLOCK_OWNED: u32 = 0x02;

// ---------------------------------------------------------------------------
// MADT (APIC) interrupt controller types & flags (ACPI 6.5)
// ---------------------------------------------------------------------------

pub const ACPI_MADT_TYPE_LOCAL_APIC: u8 = 0;
pub const ACPI_MADT_TYPE_IO_APIC: u8 = 1;
pub const ACPI_MADT_TYPE_INT_OVERRIDE: u8 = 2;
pub const ACPI_MADT_TYPE_NMI_SRC: u8 = 3;
pub const ACPI_MADT_TYPE_LOCAL_APIC_NMI: u8 = 4;
pub const ACPI_MADT_TYPE_LOCAL_APIC_OVERRIDE: u8 = 5;
pub const ACPI_MADT_TYPE_LOCAL_X2APIC: u8 = 9;
pub const ACPI_MADT_TYPE_LOCAL_X2APIC_NMI: u8 = 10;

pub const ACPI_MADT_LAPIC_ENABLED: u32 = 1 << 0;
pub const ACPI_MADT_LAPIC_ONLINE_CAPABLE: u32 = 1 << 1;
pub const ACPI_MADT_PCAT_COMPAT: u32 = 1 << 0;

// ---------------------------------------------------------------------------
// DMAR (VT-d DMA Remapping) structure types & flags
// ---------------------------------------------------------------------------

pub const ACPI_DMAR_TYPE_DRHD: u16 = 0;
pub const ACPI_DMAR_TYPE_RMRR: u16 = 1;
pub const ACPI_DMAR_TYPE_ATSR: u16 = 2;
pub const ACPI_DMAR_TYPE_RHSA: u16 = 3;
pub const ACPI_DMAR_TYPE_ANDD: u16 = 4;
pub const ACPI_DMAR_TYPE_SATC: u16 = 5;

pub const ACPI_DMAR_INTR_REMAP: u8 = 1 << 0;
pub const ACPI_DMAR_X2APIC_OPT_OUT: u8 = 1 << 1;

// ---------------------------------------------------------------------------
// Pure `no_std` Checksum & Header Parsers
// ---------------------------------------------------------------------------

/// Returns `true` iff the wrapping byte sum of `bytes` is `0`.
#[inline]
pub fn acpi_checksum_is_zero(bytes: &[u8]) -> bool {
    let mut sum = 0u8;
    for &b in bytes {
        sum = sum.wrapping_add(b);
    }
    sum == 0
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let s = bytes.get(off..end)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let s = bytes.get(off..end)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Validated ACPI 1.0 (20-byte) or ACPI 2.0+ (36-byte) RSDP descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedAcpiRsdp {
    pub oem_id: [u8; 6],
    pub revision: u8,
    pub rsdt_phys_addr: u32,
    pub length: u32,
    pub xsdt_phys_addr: Option<u64>,
}

/// Parses and checksum-validates an ACPI RSDP descriptor.
///
/// Always validates `"RSD PTR "` and the 20-byte ACPI 1.0 checksum. For `revision >= 2`,
/// also requires `length >= 36`, `length <= bytes.len()`, and a valid extended checksum
/// covering `bytes[..length]`.
pub fn parse_acpi_rsdp(bytes: &[u8]) -> Option<ParsedAcpiRsdp> {
    let v1 = bytes.get(..ACPI_RSDP_REV0_SIZE)?;
    if v1[..8] != ACPI_RSDP_SIG {
        return None;
    }
    if !acpi_checksum_is_zero(v1) {
        return None;
    }

    let mut oem_id = [0u8; 6];
    oem_id.copy_from_slice(&v1[9..15]);
    let revision = v1[15];
    let rsdt_phys_addr = read_u32_le(v1, 16)?;

    if revision >= 2 {
        let rev2_hdr = bytes.get(..ACPI_RSDP_REV2_SIZE)?;
        let length = read_u32_le(rev2_hdr, 20)?;
        let len_usize = length as usize;
        if len_usize < ACPI_RSDP_REV2_SIZE {
            return None;
        }
        let full = bytes.get(..len_usize)?;
        if !acpi_checksum_is_zero(full) {
            return None;
        }
        let xsdt_phys_addr = read_u64_le(rev2_hdr, 24)?;
        Some(ParsedAcpiRsdp {
            oem_id,
            revision,
            rsdt_phys_addr,
            length,
            xsdt_phys_addr: Some(xsdt_phys_addr),
        })
    } else {
        Some(ParsedAcpiRsdp {
            oem_id,
            revision,
            rsdt_phys_addr,
            length: ACPI_RSDP_REV0_SIZE as u32,
            xsdt_phys_addr: None,
        })
    }
}

/// Parsed common 36-byte ACPI System Description Table header (`ACPI_TABLE_HEADER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedAcpiSdtHeader {
    pub signature: [u8; 4],
    pub length: u32,
    pub revision: u8,
    pub checksum: u8,
    pub oem_id: [u8; 6],
    pub oem_table_id: [u8; 8],
    pub oem_revision: u32,
    pub creator_id: [u8; 4],
    pub creator_revision: u32,
}

/// Parses an ACPI SDT header (36 bytes) and validates its length field (`>= 36`).
pub fn parse_acpi_sdt_header(bytes: &[u8]) -> Option<ParsedAcpiSdtHeader> {
    let hdr = bytes.get(..ACPI_SDT_HEADER_SIZE)?;
    let length = read_u32_le(hdr, 4)?;
    if (length as usize) < ACPI_SDT_HEADER_SIZE {
        return None;
    }

    let mut signature = [0u8; 4];
    signature.copy_from_slice(&hdr[0..4]);
    let mut oem_id = [0u8; 6];
    oem_id.copy_from_slice(&hdr[10..16]);
    let mut oem_table_id = [0u8; 8];
    oem_table_id.copy_from_slice(&hdr[16..24]);
    let mut creator_id = [0u8; 4];
    creator_id.copy_from_slice(&hdr[28..32]);

    Some(ParsedAcpiSdtHeader {
        signature,
        length,
        revision: hdr[8],
        checksum: hdr[9],
        oem_id,
        oem_table_id,
        oem_revision: read_u32_le(hdr, 24)?,
        creator_id,
        creator_revision: read_u32_le(hdr, 32)?,
    })
}
