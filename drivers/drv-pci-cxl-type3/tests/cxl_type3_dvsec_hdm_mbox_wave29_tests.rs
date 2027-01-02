#![forbid(unsafe_code)]

use drv_pci_cxl_type3::*;

#[test]
fn cxl_type3_dvsec_rbi_and_class_constants() {
    assert_eq!(PCI_CLASS_MEMORY_CXL, 0x05_02_10);
    assert_eq!(CXL_DVSEC_VENDOR_ID, 0x1E98);
    assert_eq!(CXL_DVSEC_ID_PCIE_CXL_DEVICE, 0x0000);
    assert_eq!(CXL_DVSEC_ID_NON_CXL_FUNCTION_MAP, 0x0002);
    assert_eq!(CXL_DVSEC_ID_EXTENSIONS_PORT, 0x0003);
    assert_eq!(CXL_DVSEC_ID_GPF_PORT, 0x0004);
    assert_eq!(CXL_DVSEC_ID_GPF_DEVICE, 0x0005);
    assert_eq!(CXL_DVSEC_ID_PCIE_FLEXBUS_PORT, 0x0007);
    assert_eq!(CXL_DVSEC_ID_REGISTER_LOCATOR, 0x0008);
    assert_eq!(CXL_DVSEC_ID_MLD, 0x0009);

    assert_eq!(CXL_REGLOC_RBI_EMPTY, 0);
    assert_eq!(CXL_REGLOC_RBI_COMPONENT, 1);
    assert_eq!(CXL_REGLOC_RBI_BAR_VIRTUALIZATION, 2);
    assert_eq!(CXL_REGLOC_RBI_CXL_DEVICE, 3);
    assert_eq!(CXL_REGLOC_RBI_CPM, 4);
}

#[test]
fn cxl_type3_hdm_decoder_ctrl_and_mailbox_opcodes() {
    assert_eq!(CXL_HDM_DEC_CTRL_INTERLEAVE_GRANULARITY_MASK, 0x0F);
    assert_eq!(CXL_HDM_DEC_CTRL_INTERLEAVE_WAYS_MASK, 0xF0);
    assert_eq!(CXL_HDM_DEC_CTRL_LOCK_ON_COMMIT, 1 << 8);
    assert_eq!(CXL_HDM_DEC_CTRL_COMMIT, 1 << 9);
    assert_eq!(CXL_HDM_DEC_CTRL_COMMITTED, 1 << 10);
    assert_eq!(CXL_HDM_DEC_CTRL_ERR_NOT_COMMITTED, 1 << 11);
    assert_eq!(CXL_HDM_DEC_CTRL_TARGET_TYPE_MEM_EXPANDER, 1 << 12);

    assert_eq!(CXL_MBOX_OP_EVENTS_GET, 0x0100);
    assert_eq!(CXL_MBOX_OP_EVENTS_CLEAR, 0x0101);
    assert_eq!(CXL_MBOX_OP_FIRMWARE_GET_INFO, 0x0200);
    assert_eq!(CXL_MBOX_OP_TIMESTAMP_GET, 0x0300);
    assert_eq!(CXL_MBOX_OP_LOGS_GET_SUPPORTED, 0x0400);
    assert_eq!(CXL_MBOX_OP_LOGS_GET_LOG, 0x0401);
    assert_eq!(CXL_MBOX_OP_IDENTIFY_MEM_DEV, 0x4000);
    assert_eq!(CXL_MBOX_OP_MEDIA_GET_HEALTH_INFO, 0x4200);
    assert_eq!(CXL_MBOX_RET_SUCCESS, 0x0000);
    assert_eq!(CXL_MBOX_RET_RETRY_REQUIRED, 0x0005);
    assert_eq!(CXL_MBOX_RET_BUSY, 0x0006);
}

#[test]
fn cxl_type3_mailbox_cmd_8b_wire_roundtrip() {
    let cmd = CxlMailboxCmdWire::new(CXL_MBOX_OP_IDENTIFY_MEM_DEV, 0x001F_1234);
    let enc = cmd.encode();
    assert_eq!(enc.len(), 8);
    assert_eq!(CxlMailboxCmdWire::decode(&enc), Some(cmd));
    assert_eq!(CxlMailboxCmdWire::decode(&enc[..7]), None);

    let raw = u64::from_le_bytes(enc);
    assert_eq!(raw & 0xFFFF, CXL_MBOX_OP_IDENTIFY_MEM_DEV as u64);
    assert_eq!((raw >> 16) & 0x001F_FFFF, 0x001F_1234);

    let overflow = CxlMailboxCmdWire::new(CXL_MBOX_OP_LOGS_GET_LOG, 0xFFFF_FFFF);
    assert_eq!(overflow.payload_len, 0x001F_FFFF);
}

#[test]
fn cxl_type3_reg_locator_entry_8b_wire_roundtrip() {
    let entry = CxlRegLocatorEntryWire::new(2, CXL_REGLOC_RBI_CXL_DEVICE, 0x0010_0000);
    let enc = entry.encode();
    assert_eq!(enc.len(), 8);
    assert_eq!(CxlRegLocatorEntryWire::decode(&enc), Some(entry));
    assert_eq!(CxlRegLocatorEntryWire::decode(&enc[..7]), None);
    let masked = CxlRegLocatorEntryWire::new(0x0B, CXL_REGLOC_RBI_COMPONENT, 0x0010_1234);
    assert_eq!(masked.bar_id, 3);
    assert_eq!(masked.offset, 0x0010_0000);
}
