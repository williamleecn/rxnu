#![forbid(unsafe_code)]

use drv_usb_storage::{
    decode_usb_bbb_csw_13, encode_usb_bbb_cbw_31, CBW_FLAG_DATA_IN, CBW_FLAG_DATA_OUT,
    CSW_STATUS_FAILED, CSW_STATUS_PASSED, CSW_STATUS_PHASE_ERROR, SCSI_OPC_READ_10,
    UAS_IU_ID_COMMAND, UAS_IU_ID_READ_READY, UAS_IU_ID_RESPONSE, UAS_IU_ID_SENSE,
    UAS_IU_ID_TASK_MGMT, UAS_IU_ID_WRITE_READY, UAS_PIPE_ID_CMD, UAS_PIPE_ID_DATA_IN,
    UAS_PIPE_ID_DATA_OUT, UAS_PIPE_ID_STS, USB_BOT_CBW_SIGNATURE, USB_BOT_CSW_LEN,
    USB_BOT_CSW_SIGNATURE, USB_CLASS_MASS_STORAGE, USB_MSC_PROTO_BBB, USB_MSC_PROTO_CBI_IRQ,
    USB_MSC_PROTO_CBI_NOIRQ, USB_MSC_PROTO_UAS, USB_MSC_REQ_ADSC, USB_MSC_REQ_BOMS_RESET,
    USB_MSC_REQ_GET_MAX_LUN, USB_MSC_SUBCLASS_IEEE1667, USB_MSC_SUBCLASS_LSDFS,
    USB_MSC_SUBCLASS_MMC5_ATAPI, USB_MSC_SUBCLASS_RBC, USB_MSC_SUBCLASS_SCSI_TRANSPARENT,
    USB_MSC_SUBCLASS_UFI,
};

#[test]
fn usb_msc_class_subclass_protocol_and_requests_match_spec() {
    assert_eq!(USB_CLASS_MASS_STORAGE, 0x08);
    assert_eq!(USB_MSC_SUBCLASS_RBC, 0x01);
    assert_eq!(USB_MSC_SUBCLASS_MMC5_ATAPI, 0x02);
    assert_eq!(USB_MSC_SUBCLASS_UFI, 0x04);
    assert_eq!(USB_MSC_SUBCLASS_SCSI_TRANSPARENT, 0x06);
    assert_eq!(USB_MSC_SUBCLASS_LSDFS, 0x07);
    assert_eq!(USB_MSC_SUBCLASS_IEEE1667, 0x08);

    assert_eq!(USB_MSC_PROTO_CBI_IRQ, 0x00);
    assert_eq!(USB_MSC_PROTO_CBI_NOIRQ, 0x01);
    assert_eq!(USB_MSC_PROTO_BBB, 0x50);
    assert_eq!(USB_MSC_PROTO_UAS, 0x62);

    assert_eq!(USB_MSC_REQ_ADSC, 0x00);
    assert_eq!(USB_MSC_REQ_GET_MAX_LUN, 0xFE);
    assert_eq!(USB_MSC_REQ_BOMS_RESET, 0xFF);
}

#[test]
fn uasp_iu_and_pipe_usage_ids_match_spec() {
    assert_eq!(UAS_IU_ID_COMMAND, 0x01);
    assert_eq!(UAS_IU_ID_SENSE, 0x03);
    assert_eq!(UAS_IU_ID_RESPONSE, 0x04);
    assert_eq!(UAS_IU_ID_TASK_MGMT, 0x05);
    assert_eq!(UAS_IU_ID_READ_READY, 0x06);
    assert_eq!(UAS_IU_ID_WRITE_READY, 0x07);

    assert_eq!(UAS_PIPE_ID_CMD, 0x01);
    assert_eq!(UAS_PIPE_ID_STS, 0x02);
    assert_eq!(UAS_PIPE_ID_DATA_IN, 0x03);
    assert_eq!(UAS_PIPE_ID_DATA_OUT, 0x04);
}

#[test]
fn encode_usb_bbb_cbw_31_encodes_read10_in_const_context() {
    const CDB: [u8; 10] = [SCSI_OPC_READ_10, 0, 0, 0, 0, 0x08, 0, 0, 1, 0];
    const CBW: [u8; 31] = match encode_usb_bbb_cbw_31(0x1234_5678, 512, CBW_FLAG_DATA_IN, 0xF3, &CDB) {
        Some(v) => v,
        None => [0u8; 31],
    };
    assert_eq!(u32::from_le_bytes([CBW[0], CBW[1], CBW[2], CBW[3]]), USB_BOT_CBW_SIGNATURE);
    assert_eq!(u32::from_le_bytes([CBW[4], CBW[5], CBW[6], CBW[7]]), 0x1234_5678);
    assert_eq!(u32::from_le_bytes([CBW[8], CBW[9], CBW[10], CBW[11]]), 512);
    assert_eq!(CBW[12], CBW_FLAG_DATA_IN);
    assert_eq!(CBW[13], 0x03);
    assert_eq!(CBW[14], 10);
    assert_eq!(&CBW[15..25], &CDB);
    assert_eq!(&CBW[25..31], &[0u8; 6]);
}

#[test]
fn encode_usb_bbb_cbw_31_rejects_empty_or_oversized_cdb() {
    assert_eq!(encode_usb_bbb_cbw_31(1, 0, CBW_FLAG_DATA_OUT, 0, &[]), None);
    assert_eq!(encode_usb_bbb_cbw_31(1, 0, CBW_FLAG_DATA_OUT, 0, &[0u8; 17]), None);
    assert!(encode_usb_bbb_cbw_31(1, 0, CBW_FLAG_DATA_OUT, 0, &[0x55u8; 16]).is_some());
}

#[test]
fn decode_usb_bbb_csw_13_validates_signature_and_status() {
    let mut raw = [0u8; USB_BOT_CSW_LEN];
    raw[0..4].copy_from_slice(&USB_BOT_CSW_SIGNATURE.to_le_bytes());
    raw[4..8].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    raw[8..12].copy_from_slice(&64u32.to_le_bytes());
    raw[12] = CSW_STATUS_PASSED;
    assert_eq!(decode_usb_bbb_csw_13(&raw), Some((0xDEAD_BEEF, 64, CSW_STATUS_PASSED)));

    raw[12] = CSW_STATUS_FAILED;
    assert_eq!(decode_usb_bbb_csw_13(&raw), Some((0xDEAD_BEEF, 64, CSW_STATUS_FAILED)));

    raw[12] = CSW_STATUS_PHASE_ERROR;
    assert_eq!(decode_usb_bbb_csw_13(&raw), Some((0xDEAD_BEEF, 64, CSW_STATUS_PHASE_ERROR)));

    raw[12] = 0x03;
    assert_eq!(decode_usb_bbb_csw_13(&raw), None);

    raw[12] = CSW_STATUS_PASSED;
    raw[0] ^= 0xFF;
    assert_eq!(decode_usb_bbb_csw_13(&raw), None);
}
