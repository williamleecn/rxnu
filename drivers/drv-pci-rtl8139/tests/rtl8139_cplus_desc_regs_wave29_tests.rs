#![forbid(unsafe_code)]

use drv_pci_rtl8139::{
    CP_DAC, CP_ENDIAN, CP_MUL_RW, CP_RX_CHKSUM, CP_RX_ENABLE, CP_RX_VLAN, CP_TX_ENABLE,
    RTL8139_CP_OPTS2_TX_ADD_VLAN, RTL8139_REG_9346CR, RTL8139_REG_BMCR, RTL8139_REG_BMSR,
    RTL8139_REG_CAPR, RTL8139_REG_CBR, RTL8139_REG_CONFIG0, RTL8139_REG_CONFIG1,
    RTL8139_REG_CONFIG3, RTL8139_REG_CONFIG4, RTL8139_REG_CONFIG5, RTL8139_REG_CPCR,
    RTL8139_REG_CR, RTL8139_REG_ETTHR, RTL8139_REG_IDR0, RTL8139_REG_IMR, RTL8139_REG_ISR,
    RTL8139_REG_MAR0, RTL8139_REG_MSR, RTL8139_REG_POLL, RTL8139_REG_RBSTART, RTL8139_REG_RCR,
    RTL8139_REG_RDSAR, RTL8139_REG_TCR, RTL8139_REG_THPDS, RTL8139_REG_TNPDS, RTL8139_REG_TSAD0,
    RTL8139_REG_TSD0, Rtl8139CpDescWire,
};

#[test]
fn rtl8139_register_map_and_cplus_offsets_match_spec() {
    assert_eq!(RTL8139_REG_IDR0, 0x00);
    assert_eq!(RTL8139_REG_MAR0, 0x08);
    assert_eq!(RTL8139_REG_TSD0, 0x10);
    assert_eq!(RTL8139_REG_TSAD0, 0x20);
    assert_eq!(RTL8139_REG_TNPDS, 0x20);
    assert_eq!(RTL8139_REG_THPDS, 0x28);
    assert_eq!(RTL8139_REG_RBSTART, 0x30);
    assert_eq!(RTL8139_REG_CR, 0x37);
    assert_eq!(RTL8139_REG_CAPR, 0x38);
    assert_eq!(RTL8139_REG_CBR, 0x3A);
    assert_eq!(RTL8139_REG_IMR, 0x3C);
    assert_eq!(RTL8139_REG_ISR, 0x3E);
    assert_eq!(RTL8139_REG_TCR, 0x40);
    assert_eq!(RTL8139_REG_RCR, 0x44);
    assert_eq!(RTL8139_REG_9346CR, 0x50);
    assert_eq!(RTL8139_REG_CONFIG0, 0x51);
    assert_eq!(RTL8139_REG_CONFIG1, 0x52);
    assert_eq!(RTL8139_REG_MSR, 0x58);
    assert_eq!(RTL8139_REG_CONFIG3, 0x59);
    assert_eq!(RTL8139_REG_CONFIG4, 0x5A);
    assert_eq!(RTL8139_REG_BMCR, 0x62);
    assert_eq!(RTL8139_REG_BMSR, 0x64);
    assert_eq!(RTL8139_REG_CONFIG5, 0xD8);
    assert_eq!(RTL8139_REG_POLL, 0xD9);
    assert_eq!(RTL8139_REG_CPCR, 0xE0);
    assert_eq!(RTL8139_REG_RDSAR, 0xE4);
    assert_eq!(RTL8139_REG_ETTHR, 0xEC);
}

#[test]
fn rtl8139_cpcr_bits_are_distinct() {
    let bits = [
        CP_TX_ENABLE,
        CP_RX_ENABLE,
        CP_MUL_RW,
        CP_DAC,
        CP_RX_CHKSUM,
        CP_RX_VLAN,
        CP_ENDIAN,
    ];
    let mut acc = 0u16;
    for b in bits {
        assert_eq!(acc & b, 0);
        acc |= b;
    }
    assert_eq!(acc.count_ones() as usize, bits.len());
}

#[test]
fn rtl8139_cp_desc_wire_roundtrip_and_flags() {
    let tx = Rtl8139CpDescWire::new_tx(
        0x0000_0001_4500_2000,
        1514,
        true,
        true,
        true,
        true,
        true,
        Some(0x0123),
    );
    let raw = tx.encode();
    let dec = Rtl8139CpDescWire::decode(&raw).expect("decode 16B");
    assert_eq!(dec, tx);
    assert!(dec.own());
    assert!(dec.eor());
    assert!(dec.fs());
    assert!(dec.ls());
    assert!(dec.lgsen());
    assert_eq!(dec.len(), 1514);
    assert_eq!(dec.vlan_tag(), 0x0123);
    assert_ne!(dec.opts2 & RTL8139_CP_OPTS2_TX_ADD_VLAN, 0);
    assert!(Rtl8139CpDescWire::decode(&raw[..15]).is_none());
}
