#![forbid(unsafe_code)]

use drv_pci_e1000_82545em::{
    E1000_REG_CTRL, E1000_REG_CTRL_EXT, E1000_REG_EECD, E1000_REG_EERD, E1000_REG_ICR,
    E1000_REG_IMC, E1000_REG_IMS, E1000_REG_MDIC, E1000_REG_MTA, E1000_REG_RAH0, E1000_REG_RAL0,
    E1000_REG_RCTL, E1000_REG_RDBAL, E1000_REG_RDTR, E1000_REG_STATUS, E1000_REG_TCTL,
    E1000_REG_TDBAL, E1000_REG_TIDV, E1000_REG_TIPG, E1000_RXD_ERR_CE, E1000_RXD_ERR_IPE,
    E1000_RXD_ERR_RXE, E1000_RXD_ERR_SE, E1000_RXD_ERR_SEQ, E1000_RXD_ERR_TCPE,
    E1000_RXD_STAT_DD, E1000_RXD_STAT_EOP, E1000_RXD_STAT_IPCS, E1000_RXD_STAT_IXSM,
    E1000_RXD_STAT_PIF, E1000_RXD_STAT_TCPCS, E1000_RXD_STAT_VP, E1000_TXD_CMD_DEXT,
    E1000_TXD_CMD_EOP, E1000_TXD_CMD_IC, E1000_TXD_CMD_IDE, E1000_TXD_CMD_IFCS,
    E1000_TXD_CMD_RPS, E1000_TXD_CMD_RS, E1000_TXD_CMD_VLE, Em82545LegacyRxDescWire,
    Em82545LegacyTxDescWire,
};

#[test]
fn e1000_82545em_register_offsets_match_spec() {
    assert_eq!(E1000_REG_CTRL, 0x0000);
    assert_eq!(E1000_REG_STATUS, 0x0008);
    assert_eq!(E1000_REG_EECD, 0x0010);
    assert_eq!(E1000_REG_EERD, 0x0014);
    assert_eq!(E1000_REG_CTRL_EXT, 0x0018);
    assert_eq!(E1000_REG_MDIC, 0x0020);
    assert_eq!(E1000_REG_ICR, 0x00C0);
    assert_eq!(E1000_REG_IMS, 0x00D0);
    assert_eq!(E1000_REG_IMC, 0x00D8);
    assert_eq!(E1000_REG_RCTL, 0x0100);
    assert_eq!(E1000_REG_TCTL, 0x0400);
    assert_eq!(E1000_REG_TIPG, 0x0410);
    assert_eq!(E1000_REG_RDBAL, 0x2800);
    assert_eq!(E1000_REG_RDTR, 0x2820);
    assert_eq!(E1000_REG_TDBAL, 0x3800);
    assert_eq!(E1000_REG_TIDV, 0x3820);
    assert_eq!(E1000_REG_MTA, 0x5200);
    assert_eq!(E1000_REG_RAL0, 0x5400);
    assert_eq!(E1000_REG_RAH0, 0x5404);
}

#[test]
fn e1000_82545em_txd_rxd_bits_are_distinct() {
    let tx_bits = [
        E1000_TXD_CMD_EOP,
        E1000_TXD_CMD_IFCS,
        E1000_TXD_CMD_IC,
        E1000_TXD_CMD_RS,
        E1000_TXD_CMD_RPS,
        E1000_TXD_CMD_DEXT,
        E1000_TXD_CMD_VLE,
        E1000_TXD_CMD_IDE,
    ];
    let mut tx_acc = 0u8;
    for b in tx_bits {
        assert_eq!(tx_acc & b, 0);
        tx_acc |= b;
    }
    assert_eq!(tx_acc, 0xFF);

    let rx_stat = E1000_RXD_STAT_DD
        | E1000_RXD_STAT_EOP
        | E1000_RXD_STAT_IXSM
        | E1000_RXD_STAT_VP
        | E1000_RXD_STAT_TCPCS
        | E1000_RXD_STAT_IPCS
        | E1000_RXD_STAT_PIF;
    assert_eq!(rx_stat.count_ones(), 7);

    let rx_err = E1000_RXD_ERR_CE
        | E1000_RXD_ERR_SE
        | E1000_RXD_ERR_SEQ
        | E1000_RXD_ERR_TCPE
        | E1000_RXD_ERR_IPE
        | E1000_RXD_ERR_RXE;
    assert_eq!(rx_err.count_ones(), 6);
}

#[test]
fn e1000_82545em_legacy_tx_rx_desc_roundtrip() {
    let cmd = E1000_TXD_CMD_EOP | E1000_TXD_CMD_IFCS | E1000_TXD_CMD_RS | E1000_TXD_CMD_VLE;
    let mut tx = Em82545LegacyTxDescWire::new(0x5100_2000, 1514, cmd, 0x0042);
    tx.status = 1;
    let raw_tx = tx.encode();
    let dec_tx = Em82545LegacyTxDescWire::decode(&raw_tx).expect("decode tx");
    assert_eq!(dec_tx, tx);
    assert!(dec_tx.is_eop());
    assert!(dec_tx.is_dd());

    let mut rx = Em82545LegacyRxDescWire::new_armed(0x5100_3000);
    rx.length = 64;
    rx.status = E1000_RXD_STAT_DD | E1000_RXD_STAT_EOP;
    let raw_rx = rx.encode();
    let dec_rx = Em82545LegacyRxDescWire::decode(&raw_rx).expect("decode rx");
    assert_eq!(dec_rx, rx);
    assert!(dec_rx.is_dd());
    assert!(dec_rx.is_eop());
    assert!(!dec_rx.has_error());
    assert!(Em82545LegacyRxDescWire::decode(&raw_rx[..15]).is_none());
}
