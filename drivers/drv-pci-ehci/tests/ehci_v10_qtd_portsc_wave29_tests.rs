#![forbid(unsafe_code)]

use drv_pci_ehci::*;

#[test]
fn ehci_capability_and_operational_register_offsets() {
    assert_eq!(EHCI_SPEC_CAP_CAPLENGTH, 0x00);
    assert_eq!(EHCI_SPEC_CAP_HCIVERSION, 0x02);
    assert_eq!(EHCI_SPEC_CAP_HCSPARAMS, 0x04);
    assert_eq!(EHCI_SPEC_CAP_HCCPARAMS, 0x08);
    assert_eq!(EHCI_SPEC_CAP_HCSP_PORTROUTE, 0x0C);

    assert_eq!(EHCI_SPEC_OP_USBCMD, 0x00);
    assert_eq!(EHCI_SPEC_OP_USBSTS, 0x04);
    assert_eq!(EHCI_SPEC_OP_USBINTR, 0x08);
    assert_eq!(EHCI_SPEC_OP_FRINDEX, 0x0C);
    assert_eq!(EHCI_SPEC_OP_CTRLDSSEGMENT, 0x10);
    assert_eq!(EHCI_SPEC_OP_PERIODICLISTBASE, 0x14);
    assert_eq!(EHCI_SPEC_OP_ASYNCLISTADDR, 0x18);
    assert_eq!(EHCI_SPEC_OP_CONFIGFLAG, 0x40);
    assert_eq!(EHCI_SPEC_OP_PORTSC_BASE, 0x44);
    assert_eq!(ehci_spec_portsc_offset(3), 0x50);
}

#[test]
fn ehci_portsc_and_horizontal_link_pointer_encoding() {
    assert_eq!(EHCI_SPEC_PORTSC_CCS, 1 << 0);
    assert_eq!(EHCI_SPEC_PORTSC_CSC, 1 << 1);
    assert_eq!(EHCI_SPEC_PORTSC_PED, 1 << 2);
    assert_eq!(EHCI_SPEC_PORTSC_PEC, 1 << 3);
    assert_eq!(EHCI_SPEC_PORTSC_OCA, 1 << 4);
    assert_eq!(EHCI_SPEC_PORTSC_OCC, 1 << 5);
    assert_eq!(EHCI_SPEC_PORTSC_FPR, 1 << 6);
    assert_eq!(EHCI_SPEC_PORTSC_SUSP, 1 << 7);
    assert_eq!(EHCI_SPEC_PORTSC_PR, 1 << 8);
    assert_eq!(EHCI_SPEC_PORTSC_PP, 1 << 12);
    assert_eq!(EHCI_SPEC_PORTSC_PO, 1 << 13);

    assert_eq!(ehci_make_link_ptr(0x4300_004F, EHCI_LINK_TYP_ITD, false), 0x4300_0040);
    assert_eq!(ehci_make_link_ptr(0x4300_0040, EHCI_LINK_TYP_QH, false), 0x4300_0042);
    assert_eq!(ehci_make_link_ptr(0x4300_0080, EHCI_LINK_TYP_SITD, false), 0x4300_0084);
    assert_eq!(ehci_make_link_ptr(0x4300_00C0, EHCI_LINK_TYP_FSTN, true), 0x4300_00C7);
}

#[test]
fn ehci_qtd32_wire_roundtrip_and_token_fields() {
    let token = QTD_TOKEN_DT
        | (64 << QTD_TOKEN_TOTAL_BYTES_SHIFT)
        | QTD_TOKEN_IOC
        | (3 << QTD_TOKEN_CERR_SHIFT)
        | (QTD_TOKEN_PID_IN << QTD_TOKEN_PID_SHIFT)
        | QTD_TOKEN_STATUS_ACTIVE;
    let qtd = EhciQtd32Wire {
        next_qtd: 0x4300_0120,
        alt_next_qtd: EHCI_LINK_TERM,
        token,
        buf_ptr: [0x4300_0240, 0x4300_1000, 0, 0, 0],
    };
    let raw = qtd.to_le_bytes();
    assert_eq!(raw.len(), 32);
    let parsed = EhciQtd32Wire::from_le_bytes(&raw).expect("qtd decode");
    assert_eq!(parsed, qtd);
    assert!(parsed.is_active());
    assert!(!parsed.is_halted());
    assert_eq!(parsed.pid(), QTD_TOKEN_PID_IN);
    assert_eq!(parsed.total_bytes(), 64);
    assert!(parsed.data_toggle());
    assert!(parsed.ioc());
    assert!(EhciQtd32Wire::from_le_bytes(&raw[..31]).is_none());
}
