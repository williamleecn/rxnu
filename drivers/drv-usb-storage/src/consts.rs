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

// --- Wave 27 Track 2 (Phase 162): USB MSC BBB/UASP 1.0 Specification Parity ---
pub const USB_CLASS_MASS_STORAGE: u8 = 0x08;

// USB Mass Storage Subclass Codes
pub const USB_MSC_SUBCLASS_RBC: u8 = 0x01;
pub const USB_MSC_SUBCLASS_MMC5_ATAPI: u8 = 0x02;
pub const USB_MSC_SUBCLASS_UFI: u8 = 0x04;
pub const USB_MSC_SUBCLASS_SCSI_TRANSPARENT: u8 = 0x06;
pub const USB_MSC_SUBCLASS_LSDFS: u8 = 0x07;
pub const USB_MSC_SUBCLASS_IEEE1667: u8 = 0x08;

// USB Mass Storage Protocol Codes
pub const USB_MSC_PROTO_CBI_IRQ: u8 = 0x00;
pub const USB_MSC_PROTO_CBI_NOIRQ: u8 = 0x01;
pub const USB_MSC_PROTO_BBB: u8 = 0x50;
pub const USB_MSC_PROTO_UAS: u8 = 0x62;

// BBB Class-Specific Requests (BOT 1.0 Section 3)
pub const USB_MSC_REQ_ADSC: u8 = 0x00;
pub const USB_MSC_REQ_GET_MAX_LUN: u8 = 0xFE;
pub const USB_MSC_REQ_BOMS_RESET: u8 = 0xFF;

// CSW Passed alias matching BOT 1.0 nomenclature
pub const CSW_STATUS_PASSED: u8 = CSW_STATUS_GOOD;

// UASP 1.0 Information Unit (IU) IDs (UAS Rev 1.0 Section 6.2)
pub const UAS_IU_ID_COMMAND: u8 = 0x01;
pub const UAS_IU_ID_SENSE: u8 = 0x03;
pub const UAS_IU_ID_RESPONSE: u8 = 0x04;
pub const UAS_IU_ID_TASK_MGMT: u8 = 0x05;
pub const UAS_IU_ID_READ_READY: u8 = 0x06;
pub const UAS_IU_ID_WRITE_READY: u8 = 0x07;

// UASP 1.0 Pipe Usage Descriptor IDs (UAS Rev 1.0 Section 5.3.2)
pub const UAS_PIPE_ID_CMD: u8 = 0x01;
pub const UAS_PIPE_ID_STS: u8 = 0x02;
pub const UAS_PIPE_ID_DATA_IN: u8 = 0x03;
pub const UAS_PIPE_ID_DATA_OUT: u8 = 0x04;

/// Pure `const fn` encoder for a 31-byte USB Mass Storage Bulk-Only Transport CBW.
pub const fn encode_usb_bbb_cbw_31(
    tag: u32,
    data_transfer_len: u32,
    flags: u8,
    lun: u8,
    cdb: &[u8],
) -> Option<[u8; USB_BOT_CBW_LEN]> {
    if cdb.is_empty() || cdb.len() > 16 {
        return None;
    }
    let mut cbw = [0u8; USB_BOT_CBW_LEN];
    let sig = USB_BOT_CBW_SIGNATURE.to_le_bytes();
    let tag_b = tag.to_le_bytes();
    let len_b = data_transfer_len.to_le_bytes();
    cbw[0] = sig[0];
    cbw[1] = sig[1];
    cbw[2] = sig[2];
    cbw[3] = sig[3];
    cbw[4] = tag_b[0];
    cbw[5] = tag_b[1];
    cbw[6] = tag_b[2];
    cbw[7] = tag_b[3];
    cbw[8] = len_b[0];
    cbw[9] = len_b[1];
    cbw[10] = len_b[2];
    cbw[11] = len_b[3];
    cbw[12] = flags;
    cbw[13] = lun & 0x0F;
    cbw[14] = cdb.len() as u8;
    let mut i = 0;
    while i < cdb.len() {
        cbw[15 + i] = cdb[i];
        i += 1;
    }
    Some(cbw)
}

/// Pure `const fn` decoder for a 13-byte USB Mass Storage Bulk-Only Transport CSW.
/// Returns `Some((tag, data_residue, status))` if signature and status are valid.
pub const fn decode_usb_bbb_csw_13(raw: &[u8; USB_BOT_CSW_LEN]) -> Option<(u32, u32, u8)> {
    let sig = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if sig != USB_BOT_CSW_SIGNATURE {
        return None;
    }
    let status = raw[12];
    if status > CSW_STATUS_PHASE_ERROR {
        return None;
    }
    let tag = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let residue = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    Some((tag, residue, status))
}
