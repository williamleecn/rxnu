#![forbid(unsafe_code)]

//! Zero-alloc ACPI 6.5 `FPDT` (Firmware Performance Data Table) &
//! `BERT` (Boot Error Record Table) parser.

pub const ACPI_SDT_HEADER_SIZE: usize = 36;
pub const FPDT_RECORD_HOST_BOOT_PTR: u16 = 0x0000;
pub const FPDT_RECORD_S3_PERF_PTR: u16 = 0x0001;
pub const FBPT_BASIC_BOOT_RECORD_TYPE: u16 = 0x0002;
pub const FBPT_BASIC_BOOT_RECORD_SIZE: usize = 48;
pub const BERT_TABLE_SIZE: usize = 48;
pub const GENERIC_ERROR_STATUS_BLOCK_SIZE: usize = 20;

// Generic Error Status Block `block_status` bitfield masks.
pub const GESB_UNCORRECTABLE_VALID: u32 = 1 << 0;
pub const GESB_CORRECTABLE_VALID: u32 = 1 << 1;
pub const GESB_MULTIPLE_UNCORRECTABLE: u32 = 1 << 2;
pub const GESB_MULTIPLE_CORRECTABLE: u32 = 1 << 3;
pub const GESB_ERROR_ENTRY_COUNT_SHIFT: u32 = 4;
pub const GESB_ERROR_ENTRY_COUNT_MASK: u32 = 0x3FF << GESB_ERROR_ENTRY_COUNT_SHIFT;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcpiPerfError {
    BufferTooShort,
    InvalidSignature,
    InvalidLength,
    ChecksumMismatch,
    InvalidRecordHeader,
    OutOfBounds,
}

fn read_u16(b: &[u8], off: usize) -> Result<u16, AcpiPerfError> {
    let s = b.get(off..off + 2).ok_or(AcpiPerfError::BufferTooShort)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(b: &[u8], off: usize) -> Result<u32, AcpiPerfError> {
    let s = b.get(off..off + 4).ok_or(AcpiPerfError::BufferTooShort)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(b: &[u8], off: usize) -> Result<u64, AcpiPerfError> {
    let s = b.get(off..off + 8).ok_or(AcpiPerfError::BufferTooShort)?;
    Ok(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// Validates an ACPI 36-byte SDT header signature, length, and 8-bit zero-sum checksum.
pub fn validate_acpi_sdt(table: &[u8], expected_sig: &[u8; 4]) -> Result<usize, AcpiPerfError> {
    if table.len() < ACPI_SDT_HEADER_SIZE {
        return Err(AcpiPerfError::BufferTooShort);
    }
    if &table[0..4] != expected_sig {
        return Err(AcpiPerfError::InvalidSignature);
    }
    let len = read_u32(table, 4)? as usize;
    if len < ACPI_SDT_HEADER_SIZE || len > table.len() {
        return Err(AcpiPerfError::InvalidLength);
    }
    let sum = table[..len].iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
    if sum != 0 {
        return Err(AcpiPerfError::ChecksumMismatch);
    }
    Ok(len)
}

/// Computes and writes the ACPI 8-bit zero-sum checksum into byte offset 9.
pub fn write_acpi_checksum(table: &mut [u8]) {
    if table.len() < ACPI_SDT_HEADER_SIZE {
        return;
    }
    table[9] = 0;
    let sum = table.iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
    table[9] = 0u8.wrapping_sub(sum);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FpdtPointers {
    pub host_boot_perf_ptr: Option<u64>,
    pub s3_perf_ptr: Option<u64>,
}

/// Parses an ACPI 6.5 `"FPDT"` table with zero allocations.
pub fn parse_fpdt_table(table: &[u8]) -> Result<FpdtPointers, AcpiPerfError> {
    let len = validate_acpi_sdt(table, b"FPDT")?;
    let mut off = ACPI_SDT_HEADER_SIZE;
    let mut out = FpdtPointers { host_boot_perf_ptr: None, s3_perf_ptr: None };
    while off < len {
        let rec_type = read_u16(table, off)?;
        let rec_len = read_u16(table, off + 2)? as usize;
        if rec_len < 4 || off.saturating_add(rec_len) > len {
            return Err(AcpiPerfError::InvalidRecordHeader);
        }
        if (rec_type == FPDT_RECORD_HOST_BOOT_PTR || rec_type == FPDT_RECORD_S3_PERF_PTR)
            && rec_len >= 16
        {
            let ptr = read_u64(table, off + 8)?;
            if rec_type == FPDT_RECORD_HOST_BOOT_PTR {
                out.host_boot_perf_ptr = Some(ptr);
            } else {
                out.s3_perf_ptr = Some(ptr);
            }
        }
        off += rec_len;
    }
    Ok(out)
}

/// ACPI 6.5 `"FBPT"` Firmware Basic Boot Performance Data Record (type `0x0002`, 48 B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FbptBasicBootPerf {
    pub reset_end_ns: u64,
    pub os_loader_load_image_start_ns: u64,
    pub os_loader_start_image_start_ns: u64,
    pub exit_boot_services_entry_ns: u64,
    pub exit_boot_services_exit_ns: u64,
}

impl FbptBasicBootPerf {
    pub fn total_firmware_boot_ns(&self) -> u64 {
        self.exit_boot_services_exit_ns.saturating_sub(self.reset_end_ns)
    }

    pub fn os_loader_phase_ns(&self) -> u64 {
        self.exit_boot_services_entry_ns.saturating_sub(self.os_loader_load_image_start_ns)
    }
}

/// Parses an `"FBPT"` buffer and extracts its `0x0002` Basic Boot Performance record.
pub fn parse_fbpt_basic_boot_perf(fbpt: &[u8]) -> Result<FbptBasicBootPerf, AcpiPerfError> {
    if fbpt.len() < 8 || &fbpt[0..4] != b"FBPT" {
        return Err(AcpiPerfError::InvalidSignature);
    }
    let len = read_u32(fbpt, 4)? as usize;
    if len < 8 || len > fbpt.len() {
        return Err(AcpiPerfError::InvalidLength);
    }
    let mut off = 8usize;
    while off < len {
        let rec_type = read_u16(fbpt, off)?;
        let rec_len = fbpt.get(off + 2).copied().ok_or(AcpiPerfError::InvalidRecordHeader)? as usize;
        if rec_len < 4 || off.saturating_add(rec_len) > len {
            return Err(AcpiPerfError::InvalidRecordHeader);
        }
        if rec_type == FBPT_BASIC_BOOT_RECORD_TYPE && rec_len >= FBPT_BASIC_BOOT_RECORD_SIZE {
            return Ok(FbptBasicBootPerf {
                reset_end_ns: read_u64(fbpt, off + 8)?,
                os_loader_load_image_start_ns: read_u64(fbpt, off + 16)?,
                os_loader_start_image_start_ns: read_u64(fbpt, off + 24)?,
                exit_boot_services_entry_ns: read_u64(fbpt, off + 32)?,
                exit_boot_services_exit_ns: read_u64(fbpt, off + 40)?,
            });
        }
        off += rec_len;
    }
    Err(AcpiPerfError::InvalidRecordHeader)
}

/// ACPI 6.5 `"BERT"` Boot Error Record Table (48 B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BertTable {
    pub boot_error_region_length: u32,
    pub boot_error_region_phys: u64,
}

pub fn parse_bert_table(table: &[u8]) -> Result<BertTable, AcpiPerfError> {
    let len = validate_acpi_sdt(table, b"BERT")?;
    if len < BERT_TABLE_SIZE {
        return Err(AcpiPerfError::InvalidLength);
    }
    Ok(BertTable {
        boot_error_region_length: read_u32(table, 36)?,
        boot_error_region_phys: read_u64(table, 40)?,
    })
}

/// ACPI Generic Error Status Block header (20 B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenericErrorStatusBlock {
    pub block_status: u32,
    pub raw_data_offset: u32,
    pub raw_data_length: u32,
    pub data_length: u32,
    pub error_severity: u32,
}

impl GenericErrorStatusBlock {
    pub const fn has_uncorrectable(&self) -> bool {
        (self.block_status & GESB_UNCORRECTABLE_VALID) != 0
    }

    pub const fn has_correctable(&self) -> bool {
        (self.block_status & GESB_CORRECTABLE_VALID) != 0
    }

    pub const fn error_entry_count(&self) -> u32 {
        (self.block_status & GESB_ERROR_ENTRY_COUNT_MASK) >> GESB_ERROR_ENTRY_COUNT_SHIFT
    }
}

pub fn parse_generic_error_status_block(region: &[u8]) -> Result<GenericErrorStatusBlock, AcpiPerfError> {
    if region.len() < GENERIC_ERROR_STATUS_BLOCK_SIZE {
        return Err(AcpiPerfError::BufferTooShort);
    }
    let blk = GenericErrorStatusBlock {
        block_status: read_u32(region, 0)?,
        raw_data_offset: read_u32(region, 4)?,
        raw_data_length: read_u32(region, 8)?,
        data_length: read_u32(region, 12)?,
        error_severity: read_u32(region, 16)?,
    };
    let data_end = GENERIC_ERROR_STATUS_BLOCK_SIZE
        .checked_add(blk.data_length as usize)
        .ok_or(AcpiPerfError::OutOfBounds)?;
    if data_end > region.len() {
        return Err(AcpiPerfError::OutOfBounds);
    }
    Ok(blk)
}
