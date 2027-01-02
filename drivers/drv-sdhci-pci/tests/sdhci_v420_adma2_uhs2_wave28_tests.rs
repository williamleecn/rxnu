#![forbid(unsafe_code)]

use drv_sdhci_pci::consts::*;

#[test]
fn sdhci_v420_register_offsets_and_ctrl2_bits() {
    assert_eq!(SDHCI_AUTO_CMD_STATUS, 0x3C);
    assert_eq!(SDHCI_HOST_CONTROL2, 0x3E);
    assert_eq!(SDHCI_ADMA_ERR, 0x54);
    assert_eq!(SDHCI_ADMA_ADDRESS, 0x58);
    assert_eq!(SDHCI_ADMA_ADDRESS_HI, 0x5C);
    assert_eq!(SDHCI_PRESET_FOR_INIT, 0x60);
    assert_eq!(SDHCI_PRESET_FOR_DS, 0x62);
    assert_eq!(SDHCI_PRESET_FOR_HS, 0x64);
    assert_eq!(SDHCI_PRESET_FOR_SDR12, 0x66);
    assert_eq!(SDHCI_PRESET_FOR_SDR25, 0x68);
    assert_eq!(SDHCI_PRESET_FOR_SDR50, 0x6A);
    assert_eq!(SDHCI_PRESET_FOR_SDR104, 0x6C);
    assert_eq!(SDHCI_PRESET_FOR_DDR50, 0x6E);
    assert_eq!(SDHCI_SLOT_INT_STATUS, 0xFC);
    assert_eq!(SDHCI_HOST_VERSION, 0xFE);

    assert_eq!(SDHCI_CTRL_UHS_SDR12, 0x0000);
    assert_eq!(SDHCI_CTRL_UHS_HS400, 0x0005);
    assert_eq!(SDHCI_CTRL_UHS_UHS2, 0x0007);
    assert_eq!(SDHCI_CTRL_VDD_180, 0x0008);
    assert_eq!(SDHCI_CTRL_EXEC_TUNING, 0x0040);
    assert_eq!(SDHCI_CTRL_TUNED_CLK, 0x0080);
    assert_eq!(SDHCI_CTRL_V4_MODE, 0x1000);
    assert_eq!(SDHCI_CTRL_64BIT_ADDR, 0x2000);
}

#[test]
fn sdhci_adma2_desc32_wire_roundtrip() {
    let desc = SdhciAdma2Desc32Wire::single_sector(0x4000_0200);
    assert!(desc.is_valid());
    assert!(desc.is_end());
    assert_eq!(desc.action(), SDHCI_ADMA2_ATTR_ACT_TRAN);
    let raw = desc.encode();
    assert_eq!(raw.len(), 8);
    assert_eq!(SdhciAdma2Desc32Wire::decode(&raw), Some(desc));
    assert_eq!(SdhciAdma2Desc32Wire::decode(&raw[..7]), None);

    let link = SdhciAdma2Desc32Wire::link(0x4000_1000);
    assert!(link.is_valid());
    assert!(!link.is_end());
    assert_eq!(link.action(), SDHCI_ADMA2_ATTR_ACT_LINK);
    assert_eq!(SdhciAdma2Desc32Wire::decode(&link.encode()), Some(link));
}

#[test]
fn sdhci_adma2_desc64_wire_roundtrip() {
    let desc = SdhciAdma2Desc64Wire::single_sector(0x0001_2345_6789_0200);
    assert!(desc.is_valid());
    assert!(desc.is_end());
    assert_eq!(desc.action(), SDHCI_ADMA2_ATTR_ACT_TRAN);
    let raw = desc.encode();
    assert_eq!(raw.len(), 12);
    assert_eq!(SdhciAdma2Desc64Wire::decode(&raw), Some(desc));
    assert_eq!(SdhciAdma2Desc64Wire::decode(&raw[..11]), None);

    let nop = SdhciAdma2Desc64Wire::nop();
    assert!(nop.is_valid());
    assert_eq!(nop.action(), SDHCI_ADMA2_ATTR_ACT_NOP);
    assert_eq!(SdhciAdma2Desc64Wire::decode(&nop.encode()), Some(nop));
}
