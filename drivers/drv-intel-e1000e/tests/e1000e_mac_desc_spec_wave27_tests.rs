//! Wave 27 (Phase 164) host integration tests for `drv-intel-e1000e` MAC/PHY/descriptor parity.

use drv_intel_e1000e::{
    decode_e1000e_link_speed_mbps, encode_e1000e_legacy_tx_desc_16, E1000E_DEV_82574IT,
    E1000E_DEV_82574L, E1000E_DEV_82579LM, E1000E_DEV_82579V, E1000E_DEV_I217_LM,
    E1000E_DEV_I217_V, E1000E_DEV_I218_LM, E1000E_DEV_I218_V, E1000E_DEV_I219_LM,
    E1000E_DEV_I219_V, E1000_CTRL_EXT, E1000_CTRL_RST, E1000_CTRL_SLU, E1000_EEC, E1000_EERD,
    E1000_EIAC, E1000_ICR_INT_ASSERTED, E1000_ICR_LSC, E1000_ICR_RXT0, E1000_ICR_TXDW, E1000_ITR,
    E1000_IVAR, E1000_MDIC, E1000_MTA_BASE, E1000_RADV, E1000_RAH0, E1000_RAH_AV, E1000_RAL0,
    E1000_RCTL_BAM, E1000_RCTL_EN, E1000_RCTL_SECRC, E1000_RDTR, E1000_RFCTL, E1000_RXCSUM,
    E1000_RXD_ERR_CE, E1000_RXD_ERR_CXE, E1000_RXD_ERR_IPE, E1000_RXD_ERR_RXE, E1000_RXD_ERR_SE,
    E1000_RXD_ERR_SEQ, E1000_RXD_ERR_TCPE, E1000_RXD_STAT_DD, E1000_RXD_STAT_EOP,
    E1000_RXD_STAT_IPCS, E1000_RXD_STAT_IXSM, E1000_RXD_STAT_TCPCS, E1000_RXD_STAT_UDPCS,
    E1000_RXD_STAT_VP, E1000_STATUS_FD, E1000_STATUS_LU, E1000_STATUS_SPEED_10,
    E1000_STATUS_SPEED_100, E1000_STATUS_SPEED_1000, E1000_SYSTIMH, E1000_SYSTIML, E1000_TADV,
    E1000_TCTL_EN, E1000_TCTL_PSP, E1000_TIDV, E1000_TIPG, E1000_TXD_CMD_DEXT, E1000_TXD_CMD_EOP,
    E1000_TXD_CMD_IC, E1000_TXD_CMD_IDE, E1000_TXD_CMD_IFCS, E1000_TXD_CMD_RS, E1000_TXD_CMD_VLE,
    E1000_TXD_STA_DD,
};

#[test]
fn e1000e_pci_device_ids_match_intel_sdm() {
    assert_eq!(E1000E_DEV_82574L, 0x10D3);
    assert_eq!(E1000E_DEV_82574IT, 0x10F6);
    assert_eq!(E1000E_DEV_82579LM, 0x1502);
    assert_eq!(E1000E_DEV_82579V, 0x1503);
    assert_eq!(E1000E_DEV_I217_LM, 0x153A);
    assert_eq!(E1000E_DEV_I217_V, 0x153B);
    assert_eq!(E1000E_DEV_I218_LM, 0x155A);
    assert_eq!(E1000E_DEV_I218_V, 0x1559);
    assert_eq!(E1000E_DEV_I219_LM, 0x15B7);
    assert_eq!(E1000E_DEV_I219_V, 0x15B8);
}

#[test]
fn e1000e_mac_eeprom_mdio_filter_ptp_register_offsets() {
    assert_eq!(E1000_EEC, 0x00010);
    assert_eq!(E1000_EERD, 0x00014);
    assert_eq!(E1000_CTRL_EXT, 0x00018);
    assert_eq!(E1000_MDIC, 0x00020);
    assert_eq!(E1000_ITR, 0x000C4);
    assert_eq!(E1000_EIAC, 0x000DC);
    assert_eq!(E1000_IVAR, 0x000E4);
    assert_eq!(E1000_TIPG, 0x00410);
    assert_eq!(E1000_RDTR, 0x02820);
    assert_eq!(E1000_RADV, 0x0282C);
    assert_eq!(E1000_TIDV, 0x03820);
    assert_eq!(E1000_TADV, 0x0382C);
    assert_eq!(E1000_RXCSUM, 0x05000);
    assert_eq!(E1000_RFCTL, 0x05008);
    assert_eq!(E1000_MTA_BASE, 0x05200);
    assert_eq!(E1000_RAL0, 0x05400);
    assert_eq!(E1000_RAH0, 0x05404);
    assert_eq!(E1000_RAH_AV, 1 << 31);
    assert_eq!(E1000_SYSTIML, 0x0B600);
    assert_eq!(E1000_SYSTIMH, 0x0B604);
}

#[test]
fn e1000e_ctrl_rctl_tctl_icr_bitmasks() {
    assert_eq!(E1000_CTRL_SLU, 1 << 6);
    assert_eq!(E1000_CTRL_RST, 1 << 26);
    assert_ne!(E1000_RCTL_EN & E1000_RCTL_SECRC, 1);
    assert_eq!(E1000_RCTL_EN | E1000_RCTL_BAM | E1000_RCTL_SECRC, (1 << 1) | (1 << 15) | (1 << 26));
    assert_eq!(E1000_TCTL_EN | E1000_TCTL_PSP, (1 << 1) | (1 << 3));
    assert_eq!(E1000_ICR_TXDW, 1 << 0);
    assert_eq!(E1000_ICR_LSC, 1 << 2);
    assert_eq!(E1000_ICR_RXT0, 1 << 7);
    assert_eq!(E1000_ICR_INT_ASSERTED, 1 << 31);
}

#[test]
fn e1000e_tx_and_rx_descriptor_bits_are_distinct() {
    let tx_all = E1000_TXD_CMD_EOP
        | E1000_TXD_CMD_IFCS
        | E1000_TXD_CMD_IC
        | E1000_TXD_CMD_RS
        | E1000_TXD_CMD_DEXT
        | E1000_TXD_CMD_VLE
        | E1000_TXD_CMD_IDE;
    assert_eq!(tx_all, 0xEF);
    assert_eq!(E1000_TXD_STA_DD, 0x01);

    let rx_stat_all = E1000_RXD_STAT_DD
        | E1000_RXD_STAT_EOP
        | E1000_RXD_STAT_IXSM
        | E1000_RXD_STAT_VP
        | E1000_RXD_STAT_UDPCS
        | E1000_RXD_STAT_TCPCS
        | E1000_RXD_STAT_IPCS;
    assert_eq!(rx_stat_all, 0x7F);

    let rx_err_all = E1000_RXD_ERR_CE
        | E1000_RXD_ERR_SE
        | E1000_RXD_ERR_SEQ
        | E1000_RXD_ERR_CXE
        | E1000_RXD_ERR_TCPE
        | E1000_RXD_ERR_IPE
        | E1000_RXD_ERR_RXE;
    assert_eq!(rx_err_all, 0xF7);
}

#[test]
fn e1000e_encode_legacy_tx_desc_16_wire_layout() {
    let addr = 0x0000_0000_D044_2000u64;
    let cmd = E1000_TXD_CMD_EOP | E1000_TXD_CMD_IFCS | E1000_TXD_CMD_RS | E1000_TXD_CMD_VLE;
    let desc = encode_e1000e_legacy_tx_desc_16(addr, 1514, 14, cmd, E1000_TXD_STA_DD, 54, 0x0064);
    assert_eq!(u64::from_le_bytes(desc[0..8].try_into().unwrap()), addr);
    assert_eq!(u16::from_le_bytes(desc[8..10].try_into().unwrap()), 1514);
    assert_eq!(desc[10], 14);
    assert_eq!(desc[11], cmd);
    assert_eq!(desc[12], E1000_TXD_STA_DD);
    assert_eq!(desc[13], 54);
    assert_eq!(u16::from_le_bytes(desc[14..16].try_into().unwrap()), 0x0064);
}

#[test]
fn e1000e_decode_link_speed_checks_link_up_bit() {
    assert_eq!(decode_e1000e_link_speed_mbps(E1000_STATUS_SPEED_1000), None);
    assert_eq!(decode_e1000e_link_speed_mbps(E1000_STATUS_LU | E1000_STATUS_SPEED_10), Some(10));
    assert_eq!(decode_e1000e_link_speed_mbps(E1000_STATUS_LU | E1000_STATUS_SPEED_100), Some(100));
    assert_eq!(
        decode_e1000e_link_speed_mbps(E1000_STATUS_LU | E1000_STATUS_FD | E1000_STATUS_SPEED_1000),
        Some(1000)
    );
}
