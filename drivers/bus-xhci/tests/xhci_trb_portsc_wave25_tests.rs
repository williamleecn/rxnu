#![forbid(unsafe_code)]

//! Wave 25 Track 3 (Phase 149): Intel xHCI 1.2 register, TRB, completion code, and PORTSC tests.

use bus_xhci::consts::*;

#[test]
fn xhci_operational_and_runtime_register_bits_match_spec() {
    assert_eq!(XHCI_OP_USBCMD, 0x00);
    assert_eq!(XHCI_OP_USBSTS, 0x04);
    assert_eq!(XHCI_OP_CRCR, 0x18);
    assert_eq!(XHCI_OP_DCBAAP, 0x30);
    assert_eq!(XHCI_OP_CONFIG, 0x38);
    assert_eq!(XHCI_OP_PORTSC_BASE, 0x400);
    assert_eq!(XHCI_RT_IR0, 0x20);

    assert_eq!(USBCMD_RUN, 1 << 0);
    assert_eq!(USBCMD_HCRST, 1 << 1);
    assert_eq!(USBCMD_INTE, 1 << 2);
    assert_eq!(USBSTS_HCH, 1 << 0);
    assert_eq!(USBSTS_EINT, 1 << 3);
    assert_eq!(USBSTS_PCD, 1 << 4);
    assert_eq!(USBSTS_CNR, 1 << 11);
    assert_eq!(CRCR_RCS, 1 << 0);
    assert_eq!(IMAN_IP, 1 << 0);
    assert_eq!(IMAN_IE, 1 << 1);
    assert_eq!(ERDP_EHB, 1 << 3);
}

#[test]
fn xhci_portsc_rw1c_mask_and_preserve_for_write_follow_section_5_4_8() {
    let rw1c_union = PORTSC_PED
        | PORTSC_CSC
        | PORTSC_PEC
        | PORTSC_WRC
        | PORTSC_OCC
        | PORTSC_PRC
        | PORTSC_PLC
        | PORTSC_CEC;
    assert_eq!(PORTSC_RW1C_MASK, rw1c_union);
    assert_eq!(PORTSC_RW1C_MASK, 0x00FE_0002);

    let raw = PORTSC_CCS
        | PORTSC_PED
        | PORTSC_PR
        | PORTSC_PP
        | PORTSC_LWS
        | PORTSC_CSC
        | PORTSC_PEC
        | PORTSC_WRC
        | PORTSC_OCC
        | PORTSC_PRC
        | PORTSC_PLC
        | PORTSC_CEC
        | PORTSC_WCE
        | PORTSC_WDE
        | PORTSC_WOE
        | PORTSC_WPR
        | ((XHCI_SPEED_SUPER as u32) << PORTSC_SPEED_SHIFT);
    let safe_wr = xhci_portsc_preserve_for_write(raw);

    // Must clear RW1C, PED, PR, WPR, LWS so a read-modify-write never clears unrelated events or disables port
    assert_eq!(safe_wr & PORTSC_RW1C_MASK, 0);
    assert_eq!(safe_wr & PORTSC_PED, 0);
    assert_eq!(safe_wr & PORTSC_PR, 0);
    assert_eq!(safe_wr & PORTSC_WPR, 0);
    assert_eq!(safe_wr & PORTSC_LWS, 0);

    // Must preserve RW configuration bits
    assert_ne!(safe_wr & PORTSC_PP, 0);
    assert_ne!(safe_wr & PORTSC_WCE, 0);
    assert_ne!(safe_wr & PORTSC_WDE, 0);
    assert_ne!(safe_wr & PORTSC_WOE, 0);
    assert_eq!(xhci_portsc_speed_mbps(safe_wr), Some(5_000));
}

#[test]
fn xhci_portsc_speed_mbps_decodes_all_usb_protocol_speeds() {
    let mk = |spd: u8| (spd as u32) << PORTSC_SPEED_SHIFT;
    assert_eq!(xhci_portsc_speed_mbps(mk(0)), None);
    assert_eq!(xhci_portsc_speed_mbps(mk(XHCI_SPEED_FULL)), Some(12));
    assert_eq!(xhci_portsc_speed_mbps(mk(XHCI_SPEED_LOW)), Some(1));
    assert_eq!(xhci_portsc_speed_mbps(mk(XHCI_SPEED_HIGH)), Some(480));
    assert_eq!(xhci_portsc_speed_mbps(mk(XHCI_SPEED_SUPER)), Some(5_000));
    assert_eq!(xhci_portsc_speed_mbps(mk(XHCI_SPEED_SUPER_PLUS)), Some(10_000));
    assert_eq!(xhci_portsc_speed_mbps(mk(15)), None);
}

#[test]
fn xhci_trb_types_cover_transfer_command_and_event_ranges() {
    assert_eq!(TRB_TYPE_NORMAL, 1);
    assert_eq!(TRB_TYPE_SETUP_STAGE, 2);
    assert_eq!(TRB_TYPE_DATA_STAGE, 3);
    assert_eq!(TRB_TYPE_STATUS_STAGE, 4);
    assert_eq!(TRB_TYPE_ISOCH, 5);
    assert_eq!(TRB_TYPE_LINK, 6);
    assert_eq!(TRB_TYPE_EVENT_DATA, 7);
    assert_eq!(TRB_TYPE_NOOP, 8);
    assert_eq!(TRB_TYPE_ENABLE_SLOT, 9);
    assert_eq!(TRB_TYPE_DISABLE_SLOT, 10);
    assert_eq!(TRB_TYPE_ADDRESS_DEVICE, 11);
    assert_eq!(TRB_TYPE_CONFIGURE_ENDPOINT, 12);
    assert_eq!(TRB_TYPE_EVALUATE_CONTEXT, 13);
    assert_eq!(TRB_TYPE_RESET_ENDPOINT, 14);
    assert_eq!(TRB_TYPE_STOP_ENDPOINT, 15);
    assert_eq!(TRB_TYPE_SET_TR_DEQUEUE, 16);
    assert_eq!(TRB_TYPE_RESET_DEVICE, 17);
    assert_eq!(TRB_TYPE_NOOP_CMD, 23);
    assert_eq!(TRB_TYPE_TRANSFER_EVENT, 32);
    assert_eq!(TRB_TYPE_CMD_COMPLETION, 33);
    assert_eq!(TRB_TYPE_PORT_STATUS_CHANGE_EVENT, 34);
    assert_eq!(TRB_TYPE_HOST_CONTROLLER_EVENT, 37);
    assert_eq!(TRB_TYPE_MFINDEX_WRAP_EVENT, 39);
}

#[test]
fn xhci_completion_codes_and_names_match_table_6_90() {
    assert_eq!(xhci_completion_code_name(COMP_INVALID), "Invalid");
    assert_eq!(xhci_completion_code_name(COMP_SUCCESS), "Success");
    assert_eq!(xhci_completion_code_name(COMP_DATA_BUFFER_ERROR), "Data Buffer Error");
    assert_eq!(xhci_completion_code_name(COMP_BABBLE_DETECTED), "Babble Detected Error");
    assert_eq!(xhci_completion_code_name(COMP_USB_TRANSACTION_ERROR), "USB Transaction Error");
    assert_eq!(xhci_completion_code_name(COMP_TRB_ERROR), "TRB Error");
    assert_eq!(xhci_completion_code_name(COMP_STALL_ERROR), "Stall Error");
    assert_eq!(xhci_completion_code_name(COMP_SHORT_PACKET), "Short Packet");
    assert_eq!(xhci_completion_code_name(COMP_RING_UNDERRUN), "Ring Underrun");
    assert_eq!(xhci_completion_code_name(COMP_RING_OVERRUN), "Ring Overrun");
    assert_eq!(xhci_completion_code_name(COMP_STOPPED), "Stopped");
    assert_eq!(xhci_completion_code_name(COMP_STOPPED_LENGTH_INVALID), "Stopped - Length Invalid");
    assert_eq!(xhci_completion_code_name(COMP_SPLIT_TRANSACTION_ERROR), "Split Transaction Error");
    assert_eq!(xhci_completion_code_name(254), "Unknown");
}

#[test]
fn xhci_extended_capability_ids_match_table_7_1() {
    assert_eq!(XHCI_EXT_CAP_USB_LEGACY_SUPPORT, 1);
    assert_eq!(XHCI_EXT_CAP_SUPPORTED_PROTOCOL, 2);
    assert_eq!(XHCI_EXT_CAP_EXTENDED_POWER_MGMT, 3);
    assert_eq!(XHCI_EXT_CAP_IO_VIRTUALIZATION, 4);
    assert_eq!(XHCI_EXT_CAP_MESSAGE_INTERRUPT, 5);
    assert_eq!(XHCI_EXT_CAP_LOCAL_MEMORY, 6);
    assert_eq!(XHCI_EXT_CAP_USB_DEBUG_CAP, 10);
}
