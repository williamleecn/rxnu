#![forbid(unsafe_code)]

use drv_pci_lsi53c895a::*;

#[test]
fn lsi53c895a_register_offsets_and_flags() {
    assert_eq!(LSI53C_PCI_VENDOR_ID, 0x1000);
    assert_eq!(LSI53C_PCI_DEVICE_ID, 0x0012);
    assert_eq!(LSI_REG_SCNTL0, 0x00);
    assert_eq!(LSI_REG_DSTAT, 0x0C);
    assert_eq!(LSI_REG_ISTAT, 0x14);
    assert_eq!(LSI_REG_DSP, 0x2C);
    assert_eq!(LSI_REG_DSPS, 0x30);
    assert_eq!(LSI_REG_CCNTL0, 0x33);
    assert_eq!(LSI_REG_CCNTL1, 0x34);
    assert_eq!(LSI_REG_SCRATCHA, 0x34);
    assert_eq!(LSI_REG_SIST0, 0x42);
    assert_eq!(LSI_REG_SIST1, 0x43);
}

#[test]
fn lsi53c895a_istat_and_dstat_bitmasks() {
    assert_eq!(
        LSI_ISTAT_ABRT | LSI_ISTAT_SRST | LSI_ISTAT_SIGP | LSI_ISTAT_SEM
            | LSI_ISTAT_CON | LSI_ISTAT_INTF | LSI_ISTAT_SIP | LSI_ISTAT_DIP,
        0xFF
    );
    assert!(lsi_has_pending_irq(LSI_ISTAT_SIP));
    assert!(lsi_has_pending_irq(LSI_ISTAT_DIP));
    assert!(!lsi_has_pending_irq(LSI_ISTAT_CON));

    assert_eq!(LSI_DSTAT_DFE, 0x80);
    assert_eq!(LSI_DSTAT_MDPE, 0x40);
    assert_eq!(LSI_DSTAT_BF, 0x20);
    assert_eq!(LSI_DSTAT_ABRT, 0x10);
    assert_eq!(LSI_DSTAT_SSI, 0x08);
    assert_eq!(LSI_DSTAT_SIR, 0x04);
    assert_eq!(LSI_DSTAT_IID, 0x01);
    assert!(lsi_has_fatal_dstat(LSI_DSTAT_IID));
    assert!(!lsi_has_fatal_dstat(LSI_DSTAT_DFE | LSI_DSTAT_SIR));
}

#[test]
fn lsi53c895a_scripts_block_move_wire_roundtrip() {
    let bm = LsiScriptsBlockMoveWire::new(LSI_SCRIPTS_PHASE_DATA_IN, 36, 0x4900_1000);
    assert_eq!(bm.phase(), LSI_SCRIPTS_PHASE_DATA_IN);
    assert_eq!(bm.byte_len(), 36);
    assert_eq!(bm.addr, 0x4900_1000);
    let raw = bm.encode();
    assert_eq!(raw.len(), LsiScriptsBlockMoveWire::SIZE);
    let dec = LsiScriptsBlockMoveWire::decode(&raw).expect("valid 8-byte block move");
    assert_eq!(dec, bm);
    assert!(LsiScriptsBlockMoveWire::decode(&raw[..7]).is_none());
}
