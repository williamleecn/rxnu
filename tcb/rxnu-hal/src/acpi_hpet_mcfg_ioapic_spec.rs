#![forbid(unsafe_code)]
//! Pure-safe ACPI 6.5 `HPET`, `MCFG` (PCIe ECAM), `BGRT`, `WAET`, and
//! Intel 82093AA `IOAPIC` 64-bit Redirection Table Entry wire codecs & validators.
//!
//! Zero `unsafe` code; `#![no_std]` + `alloc` compatible.

use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcpiSpecError {
    InvalidLength { expected_min: usize, actual: usize },
    InvalidSignature { expected: [u8; 4], actual: [u8; 4] },
    InvalidChecksum,
    TruncatedTable { declared: usize, actual: usize },
    UnalignedEntries { payload_len: usize, entry_size: usize },
}

// ---------------------------------------------------------------------------
// ACPI Checksum helpers
// ---------------------------------------------------------------------------
/// Returns `true` when `table` is non-empty and the wrapping sum of all bytes is `0`.
pub fn acpi_table_checksum_valid(table: &[u8]) -> bool {
    if table.is_empty() {
        return false;
    }
    table.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)) == 0
}

/// Computes the checksum byte value (placed at SDT header offset `9`) so that
/// the wrapping sum of all bytes in `table` equals `0`.
pub fn compute_acpi_checksum_byte(table: &[u8]) -> u8 {
    let sum = table
        .iter()
        .enumerate()
        .fold(0u8, |acc, (i, &b)| if i == 9 { acc } else { acc.wrapping_add(b) });
    0u8.wrapping_sub(sum)
}

fn read_u16(b: &[u8], off: usize) -> u16 { u16::from_le_bytes([b[off], b[off + 1]]) }
fn read_u32(b: &[u8], off: usize) -> u32 { u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]) }
fn read_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7]])
}

// ---------------------------------------------------------------------------
// 36-byte ACPI SDT Header (`AcpiSdtHeaderWire`)
// ---------------------------------------------------------------------------
pub const ACPI_SDT_HEADER_SIZE: usize = 36;
pub const ACPI_SDT_CHECKSUM_OFFSET: usize = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcpiSdtHeaderWire {
    pub signature: [u8; 4],
    pub length: u32,
    pub revision: u8,
    pub checksum: u8,
    pub oem_id: [u8; 6],
    pub oem_table_id: [u8; 8],
    pub oem_revision: u32,
    pub creator_id: u32,
    pub creator_revision: u32,
}

impl AcpiSdtHeaderWire {
    pub fn encode(&self) -> [u8; ACPI_SDT_HEADER_SIZE] {
        let mut out = [0u8; ACPI_SDT_HEADER_SIZE];
        out[0..4].copy_from_slice(&self.signature);
        out[4..8].copy_from_slice(&self.length.to_le_bytes());
        out[8] = self.revision;
        out[9] = self.checksum;
        out[10..16].copy_from_slice(&self.oem_id);
        out[16..24].copy_from_slice(&self.oem_table_id);
        out[24..28].copy_from_slice(&self.oem_revision.to_le_bytes());
        out[28..32].copy_from_slice(&self.creator_id.to_le_bytes());
        out[32..36].copy_from_slice(&self.creator_revision.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, AcpiSpecError> {
        if bytes.len() < ACPI_SDT_HEADER_SIZE {
            return Err(AcpiSpecError::InvalidLength { expected_min: ACPI_SDT_HEADER_SIZE, actual: bytes.len() });
        }
        let mut signature = [0u8; 4];
        signature.copy_from_slice(&bytes[0..4]);
        let mut oem_id = [0u8; 6];
        oem_id.copy_from_slice(&bytes[10..16]);
        let mut oem_table_id = [0u8; 8];
        oem_table_id.copy_from_slice(&bytes[16..24]);
        Ok(Self {
            signature,
            length: read_u32(bytes, 4),
            revision: bytes[8],
            checksum: bytes[9],
            oem_id,
            oem_table_id,
            oem_revision: read_u32(bytes, 24),
            creator_id: read_u32(bytes, 28),
            creator_revision: read_u32(bytes, 32),
        })
    }
}

fn validate_fixed_table(bytes: &[u8], expected_sig: [u8; 4], expected_size: usize) -> Result<AcpiSdtHeaderWire, AcpiSpecError> {
    if bytes.len() < expected_size {
        return Err(AcpiSpecError::InvalidLength { expected_min: expected_size, actual: bytes.len() });
    }
    let header = AcpiSdtHeaderWire::decode(bytes)?;
    if header.signature != expected_sig {
        return Err(AcpiSpecError::InvalidSignature { expected: expected_sig, actual: header.signature });
    }
    let declared = header.length as usize;
    if declared < expected_size {
        return Err(AcpiSpecError::InvalidLength { expected_min: expected_size, actual: declared });
    }
    if declared > bytes.len() {
        return Err(AcpiSpecError::TruncatedTable { declared, actual: bytes.len() });
    }
    if !acpi_table_checksum_valid(&bytes[..declared]) {
        return Err(AcpiSpecError::InvalidChecksum);
    }
    Ok(header)
}

// ---------------------------------------------------------------------------
// 12-byte ACPI Generic Address Structure (`AcpiGasWire`)
// ---------------------------------------------------------------------------
pub const ACPI_GAS_SIZE: usize = 12;
pub const ACPI_GAS_SYSTEM_MEMORY: u8 = 0x00;
pub const ACPI_GAS_SYSTEM_IO: u8 = 0x01;
pub const ACPI_GAS_PCI_CONFIG: u8 = 0x02;

pub const ACPI_GAS_ACCESS_UNDEFINED: u8 = 0;
pub const ACPI_GAS_ACCESS_BYTE: u8 = 1;
pub const ACPI_GAS_ACCESS_WORD: u8 = 2;
pub const ACPI_GAS_ACCESS_DWORD: u8 = 3;
pub const ACPI_GAS_ACCESS_QWORD: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcpiGasWire {
    pub address_space_id: u8,
    pub register_bit_width: u8,
    pub register_bit_offset: u8,
    pub access_size: u8,
    pub address: u64,
}

impl AcpiGasWire {
    pub fn encode(&self) -> [u8; ACPI_GAS_SIZE] {
        let mut out = [0u8; ACPI_GAS_SIZE];
        out[0] = self.address_space_id;
        out[1] = self.register_bit_width;
        out[2] = self.register_bit_offset;
        out[3] = self.access_size;
        out[4..12].copy_from_slice(&self.address.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, AcpiSpecError> {
        if bytes.len() < ACPI_GAS_SIZE {
            return Err(AcpiSpecError::InvalidLength {
                expected_min: ACPI_GAS_SIZE,
                actual: bytes.len(),
            });
        }
        Ok(Self {
            address_space_id: bytes[0],
            register_bit_width: bytes[1],
            register_bit_offset: bytes[2],
            access_size: bytes[3],
            address: read_u64(bytes, 4),
        })
    }
}

// ---------------------------------------------------------------------------
// 56-byte ACPI `HPET` Table & MMIO Register Spec
// ---------------------------------------------------------------------------
pub const ACPI_HPET_SIG: [u8; 4] = *b"HPET";
pub const ACPI_HPET_TABLE_SIZE: usize = 56;
pub const HPET_MAX_PERIOD_FS: u32 = 100_000_000; // 10^8 fs = 100 ns (10 MHz min)
pub const HPET_FS_PER_SEC: u64 = 1_000_000_000_000_000;

pub const HPET_REG_GCAP_ID: usize = 0x000;
pub const HPET_REG_GEN_CONF: usize = 0x010;
pub const HPET_REG_GINTR_STA: usize = 0x020;
pub const HPET_REG_MAIN_CNT: usize = 0x0F0;

pub const HPET_GEN_CONF_ENABLE_CNF: u64 = 1 << 0;
pub const HPET_GEN_CONF_LEG_RT_CNF: u64 = 1 << 1;

#[inline]
pub const fn hpet_timer_conf_cap_off(timer_idx: usize) -> usize {
    0x100 + 0x20 * timer_idx
}

#[inline]
pub const fn hpet_timer_comp_val_off(timer_idx: usize) -> usize {
    0x108 + 0x20 * timer_idx
}

#[inline]
pub const fn hpet_timer_fsb_route_off(timer_idx: usize) -> usize {
    0x110 + 0x20 * timer_idx
}

/// Converts an HPET counter clock period in femtoseconds to Hz.
/// Returns `None` for zero or out-of-spec (> `100_000_000` fs) periods.
#[inline]
pub const fn hpet_femtoseconds_to_hz(period_fs: u32) -> Option<u64> {
    if period_fs == 0 || period_fs > HPET_MAX_PERIOD_FS {
        return None;
    }
    Some(HPET_FS_PER_SEC / (period_fs as u64))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcpiHpetTableWire {
    pub header: AcpiSdtHeaderWire,
    pub event_timer_block_id: u32,
    pub base_address: AcpiGasWire,
    pub hpet_number: u8,
    pub minimum_tick: u16,
    pub page_protection: u8,
}

impl AcpiHpetTableWire {
    pub const fn hardware_rev_id(&self) -> u8 {
        (self.event_timer_block_id & 0xFF) as u8
    }

    pub const fn comparator_count(&self) -> u8 {
        (((self.event_timer_block_id >> 8) & 0x1F) as u8) + 1
    }

    pub const fn counter_size_64bit(&self) -> bool {
        (self.event_timer_block_id & (1 << 13)) != 0
    }

    pub const fn legacy_replacement_capable(&self) -> bool {
        (self.event_timer_block_id & (1 << 15)) != 0
    }

    pub const fn pci_vendor_id(&self) -> u16 {
        ((self.event_timer_block_id >> 16) & 0xFFFF) as u16
    }

    /// Encodes the 56-byte HPET table with normalized length and valid checksum.
    pub fn encode(&self) -> [u8; ACPI_HPET_TABLE_SIZE] {
        let mut out = [0u8; ACPI_HPET_TABLE_SIZE];
        let mut hdr = self.header;
        hdr.signature = ACPI_HPET_SIG;
        hdr.length = ACPI_HPET_TABLE_SIZE as u32;
        out[0..36].copy_from_slice(&hdr.encode());
        out[36..40].copy_from_slice(&self.event_timer_block_id.to_le_bytes());
        out[40..52].copy_from_slice(&self.base_address.encode());
        out[52] = self.hpet_number;
        out[53..55].copy_from_slice(&self.minimum_tick.to_le_bytes());
        out[55] = self.page_protection;
        out[ACPI_SDT_CHECKSUM_OFFSET] = compute_acpi_checksum_byte(&out);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, AcpiSpecError> {
        let header = validate_fixed_table(bytes, ACPI_HPET_SIG, ACPI_HPET_TABLE_SIZE)?;
        Ok(Self {
            header,
            event_timer_block_id: read_u32(bytes, 36),
            base_address: AcpiGasWire::decode(&bytes[40..52])?,
            hpet_number: bytes[52],
            minimum_tick: read_u16(bytes, 53),
            page_protection: bytes[55],
        })
    }
}

// ---------------------------------------------------------------------------
// ACPI `MCFG` (PCIe ECAM) Table (44B header + N * 16B entries)
// ---------------------------------------------------------------------------
pub const ACPI_MCFG_SIG: [u8; 4] = *b"MCFG";
pub const ACPI_MCFG_HEADER_SIZE: usize = 44;
pub const ACPI_MCFG_ALLOC_SIZE: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcpiMcfgAllocationWire {
    pub base_address: u64,
    pub pci_segment_group: u16,
    pub start_bus_number: u8,
    pub end_bus_number: u8,
    pub reserved: u32,
}

impl AcpiMcfgAllocationWire {
    pub fn encode(&self) -> [u8; ACPI_MCFG_ALLOC_SIZE] {
        let mut out = [0u8; ACPI_MCFG_ALLOC_SIZE];
        out[0..8].copy_from_slice(&self.base_address.to_le_bytes());
        out[8..10].copy_from_slice(&self.pci_segment_group.to_le_bytes());
        out[10] = self.start_bus_number;
        out[11] = self.end_bus_number;
        out[12..16].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, AcpiSpecError> {
        if bytes.len() < ACPI_MCFG_ALLOC_SIZE {
            return Err(AcpiSpecError::InvalidLength {
                expected_min: ACPI_MCFG_ALLOC_SIZE,
                actual: bytes.len(),
            });
        }
        Ok(Self {
            base_address: read_u64(bytes, 0),
            pci_segment_group: read_u16(bytes, 8),
            start_bus_number: bytes[10],
            end_bus_number: bytes[11],
            reserved: read_u32(bytes, 12),
        })
    }
}

/// Computes the physical address of a PCIe ECAM configuration register.
pub fn pcie_ecam_config_phys_addr(
    alloc: &AcpiMcfgAllocationWire,
    bus: u8,
    device: u8,
    function: u8,
    reg_offset: u16,
) -> Option<u64> {
    if bus < alloc.start_bus_number || bus > alloc.end_bus_number {
        return None;
    }
    if device >= 32 || function >= 8 || reg_offset >= 4096 {
        return None;
    }
    let bus_delta = (bus - alloc.start_bus_number) as u64;
    let off = (bus_delta << 20)
        | ((device as u64) << 15)
        | ((function as u64) << 12)
        | (reg_offset as u64);
    alloc.base_address.checked_add(off)
}

/// Encodes an ACPI `MCFG` table (44-byte header + `allocs.len() * 16` bytes) with valid checksum.
pub fn encode_mcfg_table(
    header: &AcpiSdtHeaderWire,
    allocs: &[AcpiMcfgAllocationWire],
) -> Vec<u8> {
    let total_len = ACPI_MCFG_HEADER_SIZE + allocs.len() * ACPI_MCFG_ALLOC_SIZE;
    let mut out = Vec::with_capacity(total_len);
    let mut hdr = *header;
    hdr.signature = ACPI_MCFG_SIG;
    hdr.length = total_len as u32;
    out.extend_from_slice(&hdr.encode());
    out.extend_from_slice(&[0u8; 8]); // 8-byte reserved field @ 36..44
    for a in allocs {
        out.extend_from_slice(&a.encode());
    }
    out[ACPI_SDT_CHECKSUM_OFFSET] = compute_acpi_checksum_byte(&out);
    out
}

/// Parses and validates an ACPI `MCFG` table, returning its header and ECAM allocations.
pub fn parse_mcfg_table(
    bytes: &[u8],
) -> Result<(AcpiSdtHeaderWire, Vec<AcpiMcfgAllocationWire>), AcpiSpecError> {
    let header = validate_fixed_table(bytes, ACPI_MCFG_SIG, ACPI_MCFG_HEADER_SIZE)?;
    let declared = header.length as usize;
    let payload_len = declared - ACPI_MCFG_HEADER_SIZE;
    if payload_len % ACPI_MCFG_ALLOC_SIZE != 0 {
        return Err(AcpiSpecError::UnalignedEntries {
            payload_len,
            entry_size: ACPI_MCFG_ALLOC_SIZE,
        });
    }
    let count = payload_len / ACPI_MCFG_ALLOC_SIZE;
    let mut out = Vec::with_capacity(count);
    for chunk in bytes[ACPI_MCFG_HEADER_SIZE..declared].chunks_exact(ACPI_MCFG_ALLOC_SIZE) {
        out.push(AcpiMcfgAllocationWire::decode(chunk)?);
    }
    Ok((header, out))
}

// ---------------------------------------------------------------------------
// 56-byte ACPI `BGRT` Table (Boot Graphics Resource Table)
// ---------------------------------------------------------------------------
pub const ACPI_BGRT_SIG: [u8; 4] = *b"BGRT";
pub const ACPI_BGRT_TABLE_SIZE: usize = 56;
pub const BGRT_STATUS_VALID: u8 = 1 << 0;
pub const BGRT_IMAGE_TYPE_BMP: u8 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcpiBgrtTableWire {
    pub header: AcpiSdtHeaderWire,
    pub version: u16,
    pub status: u8,
    pub image_type: u8,
    pub image_address: u64,
    pub image_offset_x: u32,
    pub image_offset_y: u32,
}

impl AcpiBgrtTableWire {
    pub fn encode(&self) -> [u8; ACPI_BGRT_TABLE_SIZE] {
        let mut out = [0u8; ACPI_BGRT_TABLE_SIZE];
        let mut hdr = self.header;
        hdr.signature = ACPI_BGRT_SIG;
        hdr.length = ACPI_BGRT_TABLE_SIZE as u32;
        out[0..36].copy_from_slice(&hdr.encode());
        out[36..38].copy_from_slice(&self.version.to_le_bytes());
        out[38] = self.status;
        out[39] = self.image_type;
        out[40..48].copy_from_slice(&self.image_address.to_le_bytes());
        out[48..52].copy_from_slice(&self.image_offset_x.to_le_bytes());
        out[52..56].copy_from_slice(&self.image_offset_y.to_le_bytes());
        out[ACPI_SDT_CHECKSUM_OFFSET] = compute_acpi_checksum_byte(&out);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, AcpiSpecError> {
        let header = validate_fixed_table(bytes, ACPI_BGRT_SIG, ACPI_BGRT_TABLE_SIZE)?;
        Ok(Self {
            header,
            version: read_u16(bytes, 36),
            status: bytes[38],
            image_type: bytes[39],
            image_address: read_u64(bytes, 40),
            image_offset_x: read_u32(bytes, 48),
            image_offset_y: read_u32(bytes, 52),
        })
    }
}

// ---------------------------------------------------------------------------
// 40-byte ACPI `WAET` Table (Windows ACPI Emulated Devices Table)
// ---------------------------------------------------------------------------
pub const ACPI_WAET_SIG: [u8; 4] = *b"WAET";
pub const ACPI_WAET_TABLE_SIZE: usize = 40;
pub const WAET_RTC_GOOD: u32 = 1 << 0;
pub const WAET_ACPI_PM_TIMER_GOOD: u32 = 1 << 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcpiWaetTableWire {
    pub header: AcpiSdtHeaderWire,
    pub emulated_device_flags: u32,
}

impl AcpiWaetTableWire {
    pub const fn rtc_good(&self) -> bool {
        (self.emulated_device_flags & WAET_RTC_GOOD) != 0
    }

    pub const fn acpi_pm_timer_good(&self) -> bool {
        (self.emulated_device_flags & WAET_ACPI_PM_TIMER_GOOD) != 0
    }

    pub fn encode(&self) -> [u8; ACPI_WAET_TABLE_SIZE] {
        let mut out = [0u8; ACPI_WAET_TABLE_SIZE];
        let mut hdr = self.header;
        hdr.signature = ACPI_WAET_SIG;
        hdr.length = ACPI_WAET_TABLE_SIZE as u32;
        out[0..36].copy_from_slice(&hdr.encode());
        out[36..40].copy_from_slice(&self.emulated_device_flags.to_le_bytes());
        out[ACPI_SDT_CHECKSUM_OFFSET] = compute_acpi_checksum_byte(&out);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, AcpiSpecError> {
        let header = validate_fixed_table(bytes, ACPI_WAET_SIG, ACPI_WAET_TABLE_SIZE)?;
        Ok(Self {
            header,
            emulated_device_flags: read_u32(bytes, 36),
        })
    }
}

// ---------------------------------------------------------------------------
// Intel 82093AA `IOAPIC` Registers & 64-bit Redirection Table Entry
// ---------------------------------------------------------------------------
pub const IOAPIC_REG_IOREGSEL: usize = 0x00;
pub const IOAPIC_REG_IOWIN: usize = 0x10;
pub const IOAPIC_REG_ID: u8 = 0x00;
pub const IOAPIC_REG_VER: u8 = 0x01;
pub const IOAPIC_REG_ARB: u8 = 0x02;

pub const IOAPIC_DELIV_FIXED: u8 = 0b000;
pub const IOAPIC_DELIV_LOWEST_PRIORITY: u8 = 0b001;
pub const IOAPIC_DELIV_SMI: u8 = 0b010;
pub const IOAPIC_DELIV_NMI: u8 = 0b100;
pub const IOAPIC_DELIV_INIT: u8 = 0b101;
pub const IOAPIC_DELIV_EXTINT: u8 = 0b111;

#[inline]
pub const fn ioapic_redtbl_reg_lo(irq: u8) -> u8 {
    0x10 + irq * 2
}

#[inline]
pub const fn ioapic_redtbl_reg_hi(irq: u8) -> u8 {
    0x10 + irq * 2 + 1
}

/// Decoded 64-bit Intel 82093AA `IOAPIC` Redirection Table Entry (`IOREDTBL[n]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoApicRedirEntry {
    pub vector: u8,
    pub delivery_mode: u8,
    pub dest_mode_logical: bool,
    pub delivery_status: bool,
    pub pin_polarity_active_low: bool,
    pub remote_irr: bool,
    pub trigger_mode_level: bool,
    pub masked: bool,
    pub destination: u8,
}

impl IoApicRedirEntry {
    pub const fn to_u64(self) -> u64 {
        let mut v = self.vector as u64;
        v |= ((self.delivery_mode & 0x07) as u64) << 8;
        if self.dest_mode_logical { v |= 1 << 11; }
        if self.delivery_status { v |= 1 << 12; }
        if self.pin_polarity_active_low { v |= 1 << 13; }
        if self.remote_irr { v |= 1 << 14; }
        if self.trigger_mode_level { v |= 1 << 15; }
        if self.masked { v |= 1 << 16; }
        v |= (self.destination as u64) << 56;
        v
    }

    pub const fn from_u64(raw: u64) -> Self {
        Self {
            vector: (raw & 0xFF) as u8,
            delivery_mode: ((raw >> 8) & 0x07) as u8,
            dest_mode_logical: (raw & (1 << 11)) != 0,
            delivery_status: (raw & (1 << 12)) != 0,
            pin_polarity_active_low: (raw & (1 << 13)) != 0,
            remote_irr: (raw & (1 << 14)) != 0,
            trigger_mode_level: (raw & (1 << 15)) != 0,
            masked: (raw & (1 << 16)) != 0,
            destination: ((raw >> 56) & 0xFF) as u8,
        }
    }
}
