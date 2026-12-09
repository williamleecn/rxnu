//! USB Mass Storage Bulk-Only Transport (`BOT 1.0`) and INCITS SCSI `SPC-4`/`SBC-3` Constants.

pub const USB_BOT_CBW_SIGNATURE: u32 = 0x4342_5355; // "USBC" LE
pub const USB_BOT_CSW_SIGNATURE: u32 = 0x5342_5355; // "USBS" LE

pub const USB_BOT_CBW_LEN: usize = 31;
pub const USB_BOT_CSW_LEN: usize = 13;

pub const CBW_FLAG_DATA_OUT: u8 = 0x00;
pub const CBW_FLAG_DATA_IN: u8 = 0x80;

pub const CSW_STATUS_GOOD: u8 = 0x00;
pub const CSW_STATUS_FAILED: u8 = 0x01;
pub const CSW_STATUS_PHASE_ERROR: u8 = 0x02;

/// Max payload bytes per BOT transaction (`8 KiB = 16 * 512B` sectors, matching xHCI Bulk DMA buffer).
pub const USB_BOT_MAX_IO_BYTES: usize = 8192;

// Standard SCSI Opcodes (`SPC-4` / `SBC-3`)
pub const SCSI_OPC_TEST_UNIT_READY: u8 = 0x00;
pub const SCSI_OPC_REQUEST_SENSE: u8 = 0x03;
pub const SCSI_OPC_INQUIRY: u8 = 0x12;
pub const SCSI_OPC_READ_CAPACITY_10: u8 = 0x25;
pub const SCSI_OPC_READ_10: u8 = 0x28;
pub const SCSI_OPC_WRITE_10: u8 = 0x2A;
pub const SCSI_OPC_SYNCHRONIZE_CACHE_10: u8 = 0x35;
pub const SCSI_OPC_SERVICE_ACTION_IN_16: u8 = 0x9E;
pub const SCSI_SA_READ_CAPACITY_16: u8 = 0x10;

pub const SCSI_INQUIRY_ALLOC_LEN: usize = 36;
pub const SCSI_REQUEST_SENSE_LEN: usize = 18;
pub const SCSI_READ_CAP10_LEN: usize = 8;
pub const SCSI_READ_CAP16_LEN: usize = 32;
