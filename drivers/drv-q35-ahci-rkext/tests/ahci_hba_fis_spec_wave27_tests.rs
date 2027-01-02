#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../src/consts.rs"]
mod consts;

use consts::{
    encode_ahci_h2d_reg_fis_20, AHCI_CAP_S64A, AHCI_CAP_SALP, AHCI_CAP_SAM, AHCI_CAP_SMPS,
    AHCI_CAP_SNCQ, AHCI_CAP_SSNTF, AHCI_CAP_SSS, AHCI_GHC_AE, AHCI_GHC_BOHC, AHCI_GHC_CAP,
    AHCI_GHC_CAP2, AHCI_GHC_CCC_CTL, AHCI_GHC_CCC_PORTS, AHCI_GHC_EM_CTL, AHCI_GHC_EM_LOC,
    AHCI_GHC_GHC, AHCI_GHC_HR, AHCI_GHC_IE, AHCI_GHC_IS, AHCI_GHC_MRSM, AHCI_GHC_PI,
    AHCI_GHC_VS, AHCI_PORT_BASE, AHCI_PORT_STRIDE, AHCI_PX_CI, AHCI_PX_CLB, AHCI_PX_CLBU,
    AHCI_PX_CMD, AHCI_PX_CMD_CR, AHCI_PX_CMD_FR, AHCI_PX_CMD_FRE, AHCI_PX_CMD_ST, AHCI_PX_FB,
    AHCI_PX_FBU, AHCI_PX_FBS, AHCI_PX_IE, AHCI_PX_IS, AHCI_PX_IS_TFES, AHCI_PX_SACT,
    AHCI_PX_SCTL, AHCI_PX_SERR, AHCI_PX_SIG, AHCI_PX_SNTF, AHCI_PX_SSTS,
    AHCI_PX_SSTS_DET_PRESENT, AHCI_PX_SSTS_IPM_ACTIVE, AHCI_PX_TFD, AHCI_PX_TFD_STS_BSY,
    AHCI_PX_TFD_STS_DRQ, AHCI_PX_TFD_STS_ERR, AHCI_SIG_ATA, AHCI_SIG_ATAPI, AHCI_SIG_PM,
    AHCI_SIG_SEMB, ATA_CMD_READ_DMA_EXT, ATA_CMD_WRITE_DMA_EXT, FIS_TYPE_REG_H2D,
};

#[test]
fn ahci_ghc_register_offsets_match_spec_1_3_1() {
    assert_eq!(AHCI_GHC_CAP, 0x00);
    assert_eq!(AHCI_GHC_GHC, 0x04);
    assert_eq!(AHCI_GHC_IS, 0x08);
    assert_eq!(AHCI_GHC_PI, 0x0C);
    assert_eq!(AHCI_GHC_VS, 0x10);
    assert_eq!(AHCI_GHC_CCC_CTL, 0x14);
    assert_eq!(AHCI_GHC_CCC_PORTS, 0x18);
    assert_eq!(AHCI_GHC_EM_LOC, 0x1C);
    assert_eq!(AHCI_GHC_EM_CTL, 0x20);
    assert_eq!(AHCI_GHC_CAP2, 0x24);
    assert_eq!(AHCI_GHC_BOHC, 0x28);
}

#[test]
fn ahci_cap_and_ghc_bitmasks_match_spec_1_3_1() {
    assert_eq!(AHCI_GHC_HR, 1 << 0);
    assert_eq!(AHCI_GHC_IE, 1 << 1);
    assert_eq!(AHCI_GHC_MRSM, 1 << 2);
    assert_eq!(AHCI_GHC_AE, 1 << 31);

    assert_eq!(AHCI_CAP_SAM, 1 << 18);
    assert_eq!(AHCI_CAP_SALP, 1 << 26);
    assert_eq!(AHCI_CAP_SSS, 1 << 27);
    assert_eq!(AHCI_CAP_SMPS, 1 << 28);
    assert_eq!(AHCI_CAP_SSNTF, 1 << 29);
    assert_eq!(AHCI_CAP_SNCQ, 1 << 30);
    assert_eq!(AHCI_CAP_S64A, 1 << 31);
}

#[test]
fn ahci_per_port_registers_and_status_bits_match_spec() {
    assert_eq!(AHCI_PORT_BASE, 0x100);
    assert_eq!(AHCI_PORT_STRIDE, 0x80);
    assert_eq!(AHCI_PX_CLB, 0x00);
    assert_eq!(AHCI_PX_CLBU, 0x04);
    assert_eq!(AHCI_PX_FB, 0x08);
    assert_eq!(AHCI_PX_FBU, 0x0C);
    assert_eq!(AHCI_PX_IS, 0x10);
    assert_eq!(AHCI_PX_IE, 0x14);
    assert_eq!(AHCI_PX_CMD, 0x18);
    assert_eq!(AHCI_PX_TFD, 0x20);
    assert_eq!(AHCI_PX_SIG, 0x24);
    assert_eq!(AHCI_PX_SSTS, 0x28);
    assert_eq!(AHCI_PX_SCTL, 0x2C);
    assert_eq!(AHCI_PX_SERR, 0x30);
    assert_eq!(AHCI_PX_SACT, 0x34);
    assert_eq!(AHCI_PX_CI, 0x38);
    assert_eq!(AHCI_PX_SNTF, 0x3C);
    assert_eq!(AHCI_PX_FBS, 0x40);

    assert_eq!(AHCI_PX_CMD_ST, 1 << 0);
    assert_eq!(AHCI_PX_CMD_FRE, 1 << 4);
    assert_eq!(AHCI_PX_CMD_FR, 1 << 14);
    assert_eq!(AHCI_PX_CMD_CR, 1 << 15);
    assert_eq!(AHCI_PX_IS_TFES, 1 << 30);
    assert_eq!(AHCI_PX_TFD_STS_ERR, 1 << 0);
    assert_eq!(AHCI_PX_TFD_STS_DRQ, 1 << 3);
    assert_eq!(AHCI_PX_TFD_STS_BSY, 1 << 7);
    assert_eq!(AHCI_PX_SSTS_DET_PRESENT, 0x03);
    assert_eq!(AHCI_PX_SSTS_IPM_ACTIVE, 0x0100);
}

#[test]
fn ahci_device_signatures_match_sata_spec() {
    assert_eq!(AHCI_SIG_ATA, 0x0000_0101);
    assert_eq!(AHCI_SIG_ATAPI, 0xEB14_0101);
    assert_eq!(AHCI_SIG_SEMB, 0xC33C_0101);
    assert_eq!(AHCI_SIG_PM, 0x9669_0101);
}

#[test]
fn encode_ahci_h2d_reg_fis_20_encodes_lba48_and_sector_count() {
    const FIS: [u8; 20] = encode_ahci_h2d_reg_fis_20(ATA_CMD_READ_DMA_EXT, 0x0000_1234_5678_9ABC, 0x0102);
    assert_eq!(FIS[0], FIS_TYPE_REG_H2D);
    assert_eq!(FIS[1], 0x80);
    assert_eq!(FIS[2], ATA_CMD_READ_DMA_EXT);
    assert_eq!(FIS[3], 0x00);
    assert_eq!(FIS[4], 0xBC);
    assert_eq!(FIS[5], 0x9A);
    assert_eq!(FIS[6], 0x78);
    assert_eq!(FIS[7], 0x40);
    assert_eq!(FIS[8], 0x56);
    assert_eq!(FIS[9], 0x34);
    assert_eq!(FIS[10], 0x12);
    assert_eq!(FIS[11], 0x00);
    assert_eq!(FIS[12], 0x02);
    assert_eq!(FIS[13], 0x01);
    assert_eq!(&FIS[14..20], &[0u8; 6]);

    let write_fis = encode_ahci_h2d_reg_fis_20(ATA_CMD_WRITE_DMA_EXT, 0x0000_0000_0000_0040, 8);
    assert_eq!(write_fis[2], ATA_CMD_WRITE_DMA_EXT);
    assert_eq!(write_fis[4], 0x40);
    assert_eq!(write_fis[12], 8);
}
