#![forbid(unsafe_code)]

use drv_pci_i82559c::{
    FXP_CB_CMD_CONFIGURE, FXP_CB_CMD_DIAGNOSE, FXP_CB_CMD_DUMP, FXP_CB_CMD_EL, FXP_CB_CMD_I,
    FXP_CB_CMD_IA_SETUP, FXP_CB_CMD_LOAD_MICROCODE, FXP_CB_CMD_MC_SETUP, FXP_CB_CMD_NOP,
    FXP_CB_CMD_S, FXP_CB_CMD_TRANSMIT, FXP_CSR_EEPROM_CTRL, FXP_CSR_FLASH_CTRL, FXP_CSR_MDI_CTRL,
    FXP_CSR_PORT, FXP_CSR_SCB_CMD, FXP_CSR_SCB_GENERAL_PTR, FXP_CSR_SCB_IC, FXP_CSR_SCB_RUSCUS,
    FXP_CSR_SCB_STATUS, FXP_CU_DUMP_RESET_STATS, FXP_CU_DUMP_STATS, FXP_CU_LOAD_BASE,
    FXP_CU_LOAD_DUMP_ADDR, FXP_CU_NOP, FXP_CU_RESUME, FXP_CU_START, FXP_CU_STATIC_RESUME,
    FXP_RU_ABORT, FXP_RU_LOAD_BASE, FXP_RU_LOAD_HDS, FXP_RU_NOP, FXP_RU_RESUME, FXP_RU_START,
    FxpCbHeaderWire, FxpRfdHeaderWire, I82557_PCI_DEVICE_ID,
};

#[test]
fn i82559c_csr_and_cu_ru_opcodes_match_spec() {
    assert_eq!(I82557_PCI_DEVICE_ID, 0x1209);
    assert_eq!(FXP_CSR_SCB_STATUS, 0x00);
    assert_eq!(FXP_CSR_SCB_RUSCUS, 0x00);
    assert_eq!(FXP_CSR_SCB_CMD, 0x02);
    assert_eq!(FXP_CSR_SCB_IC, 0x03);
    assert_eq!(FXP_CSR_SCB_GENERAL_PTR, 0x04);
    assert_eq!(FXP_CSR_PORT, 0x08);
    assert_eq!(FXP_CSR_FLASH_CTRL, 0x0C);
    assert_eq!(FXP_CSR_EEPROM_CTRL, 0x0E);
    assert_eq!(FXP_CSR_MDI_CTRL, 0x10);

    assert_eq!(FXP_CU_NOP, 0x00);
    assert_eq!(FXP_CU_START, 0x10);
    assert_eq!(FXP_CU_RESUME, 0x20);
    assert_eq!(FXP_CU_LOAD_DUMP_ADDR, 0x40);
    assert_eq!(FXP_CU_DUMP_STATS, 0x50);
    assert_eq!(FXP_CU_LOAD_BASE, 0x60);
    assert_eq!(FXP_CU_DUMP_RESET_STATS, 0x70);
    assert_eq!(FXP_CU_STATIC_RESUME, 0xA0);

    assert_eq!(FXP_RU_NOP, 0x00);
    assert_eq!(FXP_RU_START, 0x01);
    assert_eq!(FXP_RU_RESUME, 0x02);
    assert_eq!(FXP_RU_ABORT, 0x04);
    assert_eq!(FXP_RU_LOAD_HDS, 0x05);
    assert_eq!(FXP_RU_LOAD_BASE, 0x06);
}

#[test]
fn i82559c_cb_action_commands_and_flags() {
    assert_eq!(FXP_CB_CMD_NOP, 0);
    assert_eq!(FXP_CB_CMD_IA_SETUP, 1);
    assert_eq!(FXP_CB_CMD_CONFIGURE, 2);
    assert_eq!(FXP_CB_CMD_MC_SETUP, 3);
    assert_eq!(FXP_CB_CMD_TRANSMIT, 4);
    assert_eq!(FXP_CB_CMD_LOAD_MICROCODE, 5);
    assert_eq!(FXP_CB_CMD_DUMP, 6);
    assert_eq!(FXP_CB_CMD_DIAGNOSE, 7);
    assert_eq!(FXP_CB_CMD_EL, 0x8000);
    assert_eq!(FXP_CB_CMD_S, 0x4000);
    assert_eq!(FXP_CB_CMD_I, 0x2000);
}

#[test]
fn i82559c_cb_and_rfd_headers_roundtrip() {
    let cb = FxpCbHeaderWire::new(
        0xA000,
        FXP_CB_CMD_EL | FXP_CB_CMD_S | FXP_CB_CMD_I | FXP_CB_CMD_TRANSMIT,
        0x4F00_1040,
        0xFFFF_FFFF,
        0x00E0_8040,
    );
    let raw_cb = cb.encode();
    let dec_cb = FxpCbHeaderWire::decode(&raw_cb).expect("decode cb");
    assert_eq!(dec_cb, cb);
    assert_eq!(dec_cb.opcode(), FXP_CB_CMD_TRANSMIT);
    assert!(dec_cb.is_el());
    assert!(dec_cb.is_suspend());
    assert!(dec_cb.is_interrupt());
    assert!(FxpCbHeaderWire::decode(&raw_cb[..10]).is_none());

    let rfd = FxpRfdHeaderWire::new(0xA000, FXP_CB_CMD_EL, 0xFFFF_FFFF, 0xFFFF_FFFF, 0x8042, 1536);
    let raw_rfd = rfd.encode();
    let dec_rfd = FxpRfdHeaderWire::decode(&raw_rfd).expect("decode rfd");
    assert_eq!(dec_rfd, rfd);
    assert_eq!(dec_rfd.actual_bytes(), 0x42);
    assert!(dec_rfd.is_eof());
}
