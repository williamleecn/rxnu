#![forbid(unsafe_code)]

//! SPC-4 / SBC-3 SCSI Command Descriptor Block (`CDB`) opcodes, SAM-5 Status Codes,
//! Sense Keys, Peripheral Device Types, ACS-4 ATA / SATA FIS & Command opcodes,
//! sector geometry constants, and pure `const fn` helpers.

// ---------------------------------------------------------------------------
// Sector Geometry Constants
// ---------------------------------------------------------------------------

/// Standard 4Kn (Advanced Format) block sector size in bytes.
pub const SECTOR_SIZE_4K: usize = 4096;
/// Standard ISO 9660 / CD-ROM (MMC) logical sector size in bytes.
pub const CDROM_SECTOR_SIZE: usize = 2048;

// ---------------------------------------------------------------------------
// SPC-4 / SBC-3 SCSI CDB Opcodes
// ---------------------------------------------------------------------------

pub const SCSI_OPC_TEST_UNIT_READY: u8 = 0x00;
pub const SCSI_OPC_REQUEST_SENSE: u8 = 0x03;
pub const SCSI_OPC_FORMAT_UNIT: u8 = 0x04;
pub const SCSI_OPC_READ_6: u8 = 0x08;
pub const SCSI_OPC_WRITE_6: u8 = 0x0A;
pub const SCSI_OPC_INQUIRY: u8 = 0x12;
pub const SCSI_OPC_MODE_SELECT_6: u8 = 0x15;
pub const SCSI_OPC_MODE_SENSE_6: u8 = 0x1A;
pub const SCSI_OPC_START_STOP_UNIT: u8 = 0x1B;
pub const SCSI_OPC_PREVENT_ALLOW_MEDIUM_REMOVAL: u8 = 0x1E;

pub const SCSI_OPC_READ_FORMAT_CAPACITIES: u8 = 0x23;
pub const SCSI_OPC_READ_CAPACITY_10: u8 = 0x25;
pub const SCSI_OPC_READ_10: u8 = 0x28;
pub const SCSI_OPC_WRITE_10: u8 = 0x2A;
pub const SCSI_OPC_VERIFY_10: u8 = 0x2F;
pub const SCSI_OPC_SYNCHRONIZE_CACHE_10: u8 = 0x35;
pub const SCSI_OPC_WRITE_BUFFER: u8 = 0x3B;
pub const SCSI_OPC_READ_BUFFER: u8 = 0x3C;

pub const SCSI_OPC_UNMAP: u8 = 0x42;
pub const SCSI_OPC_READ_TOC: u8 = 0x43;
pub const SCSI_OPC_MODE_SELECT_10: u8 = 0x55;
pub const SCSI_OPC_MODE_SENSE_10: u8 = 0x5A;
pub const SCSI_OPC_PERSISTENT_RESERVE_IN: u8 = 0x5E;
pub const SCSI_OPC_PERSISTENT_RESERVE_OUT: u8 = 0x5F;

pub const SCSI_OPC_READ_16: u8 = 0x88;
pub const SCSI_OPC_WRITE_16: u8 = 0x8A;
pub const SCSI_OPC_VERIFY_16: u8 = 0x8F;
pub const SCSI_OPC_SYNCHRONIZE_CACHE_16: u8 = 0x91;
pub const SCSI_OPC_WRITE_SAME_16: u8 = 0x93;
pub const SCSI_OPC_SERVICE_ACTION_IN_16: u8 = 0x9E;
/// Service Action for `SERVICE ACTION IN (16)`: `READ CAPACITY (16)`.
pub const SCSI_SA_READ_CAPACITY_16: u8 = 0x10;

pub const SCSI_OPC_REPORT_LUNS: u8 = 0xA0;
pub const SCSI_OPC_READ_12: u8 = 0xA8;
pub const SCSI_OPC_WRITE_12: u8 = 0xAA;

// ---------------------------------------------------------------------------
// SCSI SAM-5 Status Codes
// ---------------------------------------------------------------------------

pub const SCSI_STATUS_GOOD: u8 = 0x00;
pub const SCSI_STATUS_CHECK_CONDITION: u8 = 0x02;
pub const SCSI_STATUS_CONDITION_MET: u8 = 0x04;
pub const SCSI_STATUS_BUSY: u8 = 0x08;
pub const SCSI_STATUS_RESERVATION_CONFLICT: u8 = 0x18;
pub const SCSI_STATUS_TASK_SET_FULL: u8 = 0x28;
pub const SCSI_STATUS_ACA_ACTIVE: u8 = 0x30;
pub const SCSI_STATUS_TASK_ABORTED: u8 = 0x40;

// ---------------------------------------------------------------------------
// SCSI Sense Keys (SPC-4)
// ---------------------------------------------------------------------------

pub const SCSI_SENSE_NO_SENSE: u8 = 0x00;
pub const SCSI_SENSE_RECOVERED_ERROR: u8 = 0x01;
pub const SCSI_SENSE_NOT_READY: u8 = 0x02;
pub const SCSI_SENSE_MEDIUM_ERROR: u8 = 0x03;
pub const SCSI_SENSE_HARDWARE_ERROR: u8 = 0x04;
pub const SCSI_SENSE_ILLEGAL_REQUEST: u8 = 0x05;
pub const SCSI_SENSE_UNIT_ATTENTION: u8 = 0x06;
pub const SCSI_SENSE_DATA_PROTECT: u8 = 0x07;
pub const SCSI_SENSE_BLANK_CHECK: u8 = 0x08;
pub const SCSI_SENSE_VENDOR_SPECIFIC: u8 = 0x09;
pub const SCSI_SENSE_COPY_ABORTED: u8 = 0x0A;
pub const SCSI_SENSE_ABORTED_COMMAND: u8 = 0x0B;
pub const SCSI_SENSE_RESERVED_0C: u8 = 0x0C;
pub const SCSI_SENSE_VOLUME_OVERFLOW: u8 = 0x0D;
pub const SCSI_SENSE_MISCOMPARE: u8 = 0x0E;

// ---------------------------------------------------------------------------
// SCSI Peripheral Device Types (INQUIRY byte 0 bits 4:0)
// ---------------------------------------------------------------------------

pub const SCSI_PDT_DIRECT_ACCESS_SBC: u8 = 0x00;
pub const SCSI_PDT_CD_DVD_MMC: u8 = 0x05;
pub const SCSI_PDT_ENCLOSURE_SES: u8 = 0x0D;
pub const SCSI_PDT_NO_DEVICE: u8 = 0x1F;

// ---------------------------------------------------------------------------
// SATA Frame Information Structure (`FIS`) Types (AHCI / SATA 3.x)
// ---------------------------------------------------------------------------

pub const SATA_FIS_TYPE_REG_H2D: u8 = 0x27;
pub const SATA_FIS_TYPE_REG_D2H: u8 = 0x34;
pub const SATA_FIS_TYPE_DMA_ACT: u8 = 0x39;
pub const SATA_FIS_TYPE_DMA_SETUP: u8 = 0x41;
pub const SATA_FIS_TYPE_DATA: u8 = 0x46;
pub const SATA_FIS_TYPE_PIO_SETUP: u8 = 0x5F;
pub const SATA_FIS_TYPE_SDB: u8 = 0xA1;

// ---------------------------------------------------------------------------
// ACS-4 ATA Command Opcodes
// ---------------------------------------------------------------------------

pub const ATA_CMD_DATA_SET_MANAGEMENT: u8 = 0x06;
pub const ATA_CMD_READ_SECTORS_EXT: u8 = 0x24;
pub const ATA_CMD_READ_DMA_EXT: u8 = 0x25;
pub const ATA_CMD_WRITE_SECTORS_EXT: u8 = 0x34;
pub const ATA_CMD_WRITE_DMA_EXT: u8 = 0x35;
pub const ATA_CMD_READ_FPDMA_QUEUED: u8 = 0x60;
pub const ATA_CMD_WRITE_FPDMA_QUEUED: u8 = 0x61;
pub const ATA_CMD_PACKET: u8 = 0xA0;
pub const ATA_CMD_IDENTIFY_PACKET_DEVICE: u8 = 0xA1;
pub const ATA_CMD_SMART: u8 = 0xB0;
pub const ATA_CMD_READ_DMA: u8 = 0xC8;
pub const ATA_CMD_WRITE_DMA: u8 = 0xCA;
pub const ATA_CMD_STANDBY_IMMEDIATE: u8 = 0xE0;
pub const ATA_CMD_IDLE_IMMEDIATE: u8 = 0xE1;
pub const ATA_CMD_CHECK_POWER_MODE: u8 = 0xE5;
pub const ATA_CMD_SLEEP: u8 = 0xE6;
pub const ATA_CMD_FLUSH_CACHE: u8 = 0xE7;
pub const ATA_CMD_FLUSH_CACHE_EXT: u8 = 0xEA;
pub const ATA_CMD_IDENTIFY_DEVICE: u8 = 0xEC;
pub const ATA_CMD_SET_FEATURES: u8 = 0xEF;

// ---------------------------------------------------------------------------
// Pure `const fn` Helpers
// ---------------------------------------------------------------------------

/// Returns the standard SPC-4 CDB byte length for opcode groups 0, 1, 2, 4, and 5.
///
/// Group 3 (`0x60..=0x7F`, reserved/variable) and vendor-specific groups 6/7 (`0xC0..=0xFF`)
/// return `None`.
#[inline]
pub const fn scsi_cdb_group_length(opcode: u8) -> Option<usize> {
    match opcode >> 5 {
        0 => Some(6),
        1 | 2 => Some(10),
        4 => Some(16),
        5 => Some(12),
        _ => None,
    }
}

/// Returns `true` if `bytes` is a standard power-of-two logical block sector size (`512..=4096`).
#[inline]
pub const fn is_valid_block_sector_size(bytes: usize) -> bool {
    matches!(bytes, 512 | 1024 | 2048 | 4096)
}
