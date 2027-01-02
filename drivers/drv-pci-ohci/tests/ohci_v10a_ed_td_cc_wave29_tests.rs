#![forbid(unsafe_code)]

use drv_pci_ohci::*;

#[test]
fn ohci_spec_register_offsets_and_hc_control_states() {
    assert_eq!(OHCI_SPEC_HC_REVISION, 0x00);
    assert_eq!(OHCI_SPEC_HC_CONTROL, 0x04);
    assert_eq!(OHCI_SPEC_HC_COMMAND_STATUS, 0x08);
    assert_eq!(OHCI_SPEC_HC_INTERRUPT_STATUS, 0x0C);
    assert_eq!(OHCI_SPEC_HC_INTERRUPT_ENABLE, 0x10);
    assert_eq!(OHCI_SPEC_HC_INTERRUPT_DISABLE, 0x14);
    assert_eq!(OHCI_SPEC_HC_HCCA, 0x18);
    assert_eq!(OHCI_SPEC_HC_RH_DESCRIPTOR_A, 0x48);
    assert_eq!(OHCI_SPEC_HC_RH_DESCRIPTOR_B, 0x4C);
    assert_eq!(OHCI_SPEC_HC_RH_STATUS, 0x50);
    assert_eq!(OHCI_SPEC_HC_RH_PORT_STATUS, 0x54);
    assert_eq!(ohci_rh_port_status_offset(2), 0x5C);

    assert_eq!(OHCI_HCCTRL_HCFS_MASK, 0xC0);
    assert_eq!(OHCI_HCCTRL_HCFS_USBRESET, 0x00);
    assert_eq!(OHCI_HCCTRL_HCFS_USBRESUME, 0x40);
    assert_eq!(OHCI_HCCTRL_HCFS_USBOPERATIONAL, 0x80);
    assert_eq!(OHCI_HCCTRL_HCFS_USBSUSPEND, 0xC0);
    assert_eq!(
        ohci_hcfs_state(OHCI_HCCTRL_PLE | OHCI_HCCTRL_HCFS_USBOPERATIONAL | OHCI_HCCTRL_RWE),
        OHCI_HCCTRL_HCFS_USBOPERATIONAL
    );
    assert_eq!(OHCI_INT_MIE, 1 << 31);
    assert_eq!(OHCI_INT_OC, 1 << 30);
    assert_eq!(OHCI_INT_RHSC, 1 << 6);
}

#[test]
fn ohci_completion_codes_classify_errors_accurately() {
    assert!(!ohci_cc_is_error(OHCI_CC_NOERROR));
    assert!(!ohci_cc_is_error(OHCI_CC_NOTACCESSED_ALT));
    assert!(!ohci_cc_is_error(OHCI_CC_NOTACCESSED));
    for cc in [
        OHCI_CC_CRC,
        OHCI_CC_BITSTUFFING,
        OHCI_CC_DATATOGGLEMISMATCH,
        OHCI_CC_STALL,
        OHCI_CC_DEVICENOTRESPONDING,
        OHCI_CC_PIDCHECKFAILURE,
        OHCI_CC_UNEXPECTEDPID,
        OHCI_CC_DATAOVERRUN,
        OHCI_CC_DATAUNDERRUN,
        OHCI_CC_BUFFEROVERRUN,
        OHCI_CC_BUFFERUNDERRUN,
    ] {
        assert!(ohci_cc_is_error(cc), "expected error for cc=0x{cc:x}");
    }
}

#[test]
fn ohci_ed32_wire_roundtrip_and_field_decoding() {
    let ed = OhciEd32Wire {
        ctrl: 0x05 | (3 << OHCI_ED32_EN_SHIFT) | OHCI_ED32_SPEED_LOW | (64 << OHCI_ED32_MPS_SHIFT),
        tail_p: 0x4200_1200,
        head_p: 0x4200_1100 | OHCI_ED32_HEAD_CARRY | OHCI_ED32_HEAD_HALTED,
        next_ed: 0x4200_1040,
    };
    let raw = ed.to_le_bytes();
    assert_eq!(raw.len(), 16);
    let parsed = OhciEd32Wire::from_le_bytes(&raw).expect("ed decode");
    assert_eq!(parsed, ed);
    assert_eq!(parsed.func_addr(), 5);
    assert_eq!(parsed.endpoint_num(), 3);
    assert_eq!(parsed.max_packet_size(), 64);
    assert!(parsed.is_low_speed());
    assert!(!parsed.is_skipped());
    assert!(parsed.is_halted());
    assert!(parsed.toggle_carry());
    assert_eq!(parsed.head_ptr_aligned(), 0x4200_1100);
    assert_eq!(parsed.tail_ptr_aligned(), 0x4200_1200);
    assert!(OhciEd32Wire::from_le_bytes(&raw[..15]).is_none());
}

#[test]
fn ohci_td32_wire_roundtrip_and_cc_extraction() {
    let td = OhciTd32Wire {
        ctrl: OHCI_TD32_R
            | (2 << OHCI_TD32_DP_SHIFT)
            | (7 << OHCI_TD32_DI_SHIFT)
            | (3 << OHCI_TD32_T_SHIFT)
            | (1 << OHCI_TD32_EC_SHIFT)
            | ((OHCI_CC_DATAUNDERRUN as u32) << OHCI_TD32_CC_SHIFT),
        cbp: 0x4200_2000,
        next_td: 0x4200_1120,
        be: 0x4200_2011,
    };
    let raw = td.to_le_bytes();
    let parsed = OhciTd32Wire::from_le_bytes(&raw).expect("td decode");
    assert_eq!(parsed, td);
    assert!(parsed.buffer_rounding());
    assert_eq!(parsed.direction_pid(), 2);
    assert_eq!(parsed.delay_interrupt(), 7);
    assert_eq!(parsed.data_toggle(), 3);
    assert_eq!(parsed.error_count(), 1);
    assert_eq!(parsed.condition_code(), OHCI_CC_DATAUNDERRUN);
    assert!(OhciTd32Wire::from_le_bytes(&raw[..8]).is_none());
}
