#![forbid(unsafe_code)]

use drv_pci_ehci2::*;

#[test]
fn ehci2_ich9_eecp_bios_to_os_handoff_semantics() {
    let hccparams: u32 = 0x0000_6871;
    assert_eq!(ehci2_eecp_offset(hccparams), 0x68);

    let bios_owned = (EHCI2_EECP_CAP_ID_LEGACY as u32) | EHCI2_USBLEGSUP_HC_BIOS_OWNED;
    assert!(!ehci2_is_os_owned(bios_owned));

    let requesting = bios_owned | EHCI2_USBLEGSUP_HC_OS_OWNED;
    assert!(!ehci2_is_os_owned(requesting));

    let os_owned = (EHCI2_EECP_CAP_ID_LEGACY as u32) | EHCI2_USBLEGSUP_HC_OS_OWNED;
    assert!(ehci2_is_os_owned(os_owned));
}

#[test]
fn ehci2_usblegctlsts_smi_and_status_bit_positions() {
    assert_eq!(EHCI2_USBLEGSUP_OFF, 0x00);
    assert_eq!(EHCI2_USBLEGCTLSTS_OFF, 0x04);
    assert_eq!(EHCI2_USBLEGCTLSTS_SMI_OS_OWN_EN, 1 << 13);
    assert_eq!(EHCI2_USBLEGCTLSTS_SMI_PCI_CMD_EN, 1 << 14);
    assert_eq!(EHCI2_USBLEGCTLSTS_SMI_BAR_EN, 1 << 15);
    assert_eq!(EHCI2_USBLEGCTLSTS_SMI_OS_OWN_STS, 1 << 29);
    assert_eq!(EHCI2_USBLEGCTLSTS_SMI_PCI_CMD_STS, 1 << 30);
    assert_eq!(EHCI2_USBLEGCTLSTS_SMI_BAR_STS, 1 << 31);
}

#[test]
fn ehci2_qtd32_wire_roundtrip_and_link_types() {
    assert_eq!(EHCI2_LINK_TYP_ITD, 0);
    assert_eq!(EHCI2_LINK_TYP_QH, 1);
    assert_eq!(EHCI2_LINK_TYP_SITD, 2);
    assert_eq!(EHCI2_LINK_TYP_FSTN, 3);
    assert_eq!(EHCI2_LINK_TERM, 1);

    let qtd = Ehci2Qtd32Wire {
        next_qtd: 0x4700_1120,
        alt_next_qtd: EHCI2_LINK_TERM,
        token: EHCI2_QTD_TOKEN_DT
            | EHCI2_QTD_TOKEN_IOC
            | (EHCI2_QTD_TOKEN_PID_SETUP << EHCI2_QTD_TOKEN_PID_SHIFT)
            | EHCI2_QTD_TOKEN_STATUS_ACTIVE,
        buf_ptr: [0x4700_2000, 0, 0, 0, 0],
    };
    let raw = qtd.to_le_bytes();
    assert_eq!(Ehci2Qtd32Wire::from_le_bytes(&raw), Some(qtd));
    assert_eq!(Ehci2Qtd32Wire::from_le_bytes(&raw[..16]), None);
}
