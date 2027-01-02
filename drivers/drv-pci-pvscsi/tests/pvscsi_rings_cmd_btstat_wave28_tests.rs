#![forbid(unsafe_code)]

use drv_pci_pvscsi::*;

#[test]
fn pvscsi_registers_and_admin_commands_match_spec() {
    assert_eq!(PVSCSI_PCI_VENDOR_ID, 0x15AD);
    assert_eq!(PVSCSI_PCI_DEVICE_ID, 0x07C0);
    assert_eq!(PVSCSI_REG_OFFSET_COMMAND, 0x0000);
    assert_eq!(PVSCSI_REG_OFFSET_COMMAND_DATA, 0x0004);
    assert_eq!(PVSCSI_REG_OFFSET_COMMAND_STATUS, 0x0008);
    assert_eq!(PVSCSI_REG_OFFSET_KICK_NON_RW_IO, 0x3014);
    assert_eq!(PVSCSI_REG_OFFSET_KICK_RW_IO, 0x4018);

    assert_eq!(PVSCSI_CMD_ADAPTER_RESET, 1);
    assert_eq!(PVSCSI_CMD_SETUP_RINGS, 3);
    assert_eq!(PVSCSI_CMD_SETUP_MSG_RING, 8);
    assert_eq!(PVSCSI_CMD_UNPLUG, 9);
}

#[test]
fn pvscsi_btstat_codes_and_helpers() {
    assert!(pvscsi_btstat_is_ok(BTSTAT_SUCCESS));
    assert!(pvscsi_btstat_is_ok(BTSTAT_LINKED_COMMAND_COMPLETED));
    assert!(!pvscsi_btstat_is_ok(BTSTAT_HATIMEOUT));
    assert_eq!(BTSTAT_DATARUN, 0x12);
    assert_eq!(BTSTAT_BUSFREE, 0x13);
    assert_eq!(BTSTAT_INVPHASE, 0x14);
    assert_eq!(BTSTAT_LUNMISMATCH, 0x17);
    assert_eq!(BTSTAT_SENSFAILED, 0x1B);
    assert_eq!(BTSTAT_TAGREJECT, 0x1C);
    assert_eq!(PVSCSI_BTSTAT_BADMSG, 0x1D);
    assert_eq!(BTSTAT_HAHARDWARE, 0x20);
    assert_eq!(BTSTAT_NORESPONSE, 0x21);
    assert_eq!(BTSTAT_SENTRST, 0x22);
    assert_eq!(BTSTAT_RECVRST, 0x23);
    assert_eq!(BTSTAT_DISCONNECT, 0x24);
    assert_eq!(BTSTAT_BUSRESET, 0x25);
    assert_eq!(BTSTAT_ABORTQUEUE, 0x26);
    assert_eq!(BTSTAT_HASOFTWARE, 0x27);
    assert_eq!(BTSTAT_HATIMEOUT, 0x30);
    assert_eq!(BTSTAT_SCSIPARITY, 0x34);
    assert_eq!(pvscsi_btstat_name(BTSTAT_SCSIPARITY), "SCSIPARITY");
}

#[test]
fn pvscsi_sge_wire_roundtrip_and_chain_flag() {
    let sge = PvscsiSgeWire::new(0x4B00_3000, 4096, PVSCSI_SGE_FLAG_CHAIN_ELEMENT);
    assert!(sge.is_chain());
    assert!(!sge.is_empty());
    let raw = sge.encode();
    assert_eq!(raw.len(), PvscsiSgeWire::SIZE);
    let dec = PvscsiSgeWire::decode(&raw).expect("valid 16-byte SGE");
    assert_eq!(dec, sge);
    assert!(PvscsiSgeWire::decode(&raw[..15]).is_none());
}
