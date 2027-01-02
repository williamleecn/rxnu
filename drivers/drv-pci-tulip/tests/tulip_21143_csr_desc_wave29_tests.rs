#![forbid(unsafe_code)]

use drv_pci_tulip::{
    CSR0_BUS_MODE, CSR1_TX_POLL, CSR2_RX_POLL, CSR3_RX_LIST, CSR4_TX_LIST, CSR5_STATUS,
    CSR6_OPMODE, CSR7_IEN, CSR8_MISSED, CSR9_SROM_MII, CSR11_GP_TIMER, CSR12_SIA_STATUS,
    CSR13_SIA_CONN, CSR14_SIA_TXRX, CSR15_SIA_GEN, TULIP_21140_PCI_DEVICE_ID, TULIP_CSR5_AIS,
    TULIP_CSR5_NIS, TULIP_CSR5_RI, TULIP_CSR5_TI, TULIP_CSR6_CA, TULIP_CSR6_HBD, TULIP_CSR6_HO,
    TULIP_CSR6_HP, TULIP_CSR6_IF, TULIP_CSR6_PB, TULIP_CSR6_PCS, TULIP_CSR6_PM, TULIP_CSR6_PR,
    TULIP_CSR6_PS, TULIP_CSR6_SCR, TULIP_CSR6_SF, TULIP_CSR6_SR, TULIP_CSR6_ST,
    TULIP_CSR6_TR_MASK, TulipDesc32Wire,
};

#[test]
fn tulip_csr_offsets_and_21140_id_match_spec() {
    assert_eq!(TULIP_21140_PCI_DEVICE_ID, 0x0009);
    assert_eq!(CSR0_BUS_MODE, 0x00);
    assert_eq!(CSR1_TX_POLL, 0x08);
    assert_eq!(CSR2_RX_POLL, 0x10);
    assert_eq!(CSR3_RX_LIST, 0x18);
    assert_eq!(CSR4_TX_LIST, 0x20);
    assert_eq!(CSR5_STATUS, 0x28);
    assert_eq!(CSR6_OPMODE, 0x30);
    assert_eq!(CSR7_IEN, 0x38);
    assert_eq!(CSR8_MISSED, 0x40);
    assert_eq!(CSR9_SROM_MII, 0x48);
    assert_eq!(CSR11_GP_TIMER, 0x58);
    assert_eq!(CSR12_SIA_STATUS, 0x60);
    assert_eq!(CSR13_SIA_CONN, 0x68);
    assert_eq!(CSR14_SIA_TXRX, 0x70);
    assert_eq!(CSR15_SIA_GEN, 0x78);
}

#[test]
fn tulip_csr5_and_csr6_bits_do_not_overlap() {
    let csr6_flags = [
        TULIP_CSR6_HP,
        TULIP_CSR6_SR,
        TULIP_CSR6_HO,
        TULIP_CSR6_PB,
        TULIP_CSR6_IF,
        TULIP_CSR6_PR,
        TULIP_CSR6_PM,
        TULIP_CSR6_ST,
        TULIP_CSR6_TR_MASK,
        TULIP_CSR6_CA,
        TULIP_CSR6_PS,
        TULIP_CSR6_HBD,
        TULIP_CSR6_SF,
        TULIP_CSR6_PCS,
        TULIP_CSR6_SCR,
    ];
    let mut acc = 0u32;
    for f in csr6_flags {
        assert_eq!(acc & f, 0);
        acc |= f;
    }
    assert_ne!(TULIP_CSR5_TI & TULIP_CSR5_NIS, TULIP_CSR5_TI);
    assert_eq!(TULIP_CSR5_RI & TULIP_CSR5_AIS, 0);
}

#[test]
fn tulip_desc32_wire_roundtrip_and_sizes() {
    let flags = TulipDesc32Wire::IC
        | TulipDesc32Wire::FS
        | TulipDesc32Wire::LS
        | TulipDesc32Wire::SET
        | TulipDesc32Wire::TCH
        | TulipDesc32Wire::TER;
    let ctrl = TulipDesc32Wire::pack_ctrl(flags, 192, 512);
    let desc = TulipDesc32Wire::new(TulipDesc32Wire::OWN, ctrl, 0x4600_0200, 0x4600_0110);
    let raw = desc.encode();
    let dec = TulipDesc32Wire::decode(&raw).expect("decode 16B");
    assert_eq!(dec, desc);
    assert!(dec.own());
    assert!(dec.ic());
    assert!(dec.fs());
    assert!(dec.ls());
    assert!(dec.is_set());
    assert!(dec.tch());
    assert!(dec.ter());
    assert_eq!(dec.buf1_size(), 192);
    assert_eq!(dec.buf2_size(), 512);
    assert!(TulipDesc32Wire::decode(&raw[..12]).is_none());
}
