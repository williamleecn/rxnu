#![forbid(unsafe_code)]

use drv_pci_vmxnet3::*;

#[test]
fn vmxnet3_bar0_and_bar1_register_offsets() {
    assert_eq!(VMXNET3_PCI_VENDOR_ID, 0x15AD);
    assert_eq!(VMXNET3_PCI_DEVICE_ID, 0x07B0);
    assert_eq!(VMXNET3_REG_VRRS, 0x000);
    assert_eq!(VMXNET3_REG_UVRS, 0x008);
    assert_eq!(VMXNET3_REG_DSL, 0x010);
    assert_eq!(VMXNET3_REG_DSH, 0x018);
    assert_eq!(VMXNET3_REG_CMD, 0x020);
    assert_eq!(VMXNET3_REG_MACL, 0x028);
    assert_eq!(VMXNET3_REG_MACH, 0x030);
    assert_eq!(VMXNET3_REG_ICR, 0x038);
    assert_eq!(VMXNET3_REG_EVENT, 0x040);
    assert_eq!(VMXNET3_REG_IMR, 0x000);
    assert_eq!(VMXNET3_REG_TXPROD, 0x600);
    assert_eq!(VMXNET3_REG_RXPROD, 0x800);
    assert_eq!(VMXNET3_REG_RXPROD2, 0xA00);
}

#[test]
fn vmxnet3_cmd_set_and_get_ranges() {
    assert!(vmxnet3_is_set_cmd(VMXNET3_CMD_ACTIVATE_DEV));
    assert!(vmxnet3_is_set_cmd(VMXNET3_CMD_UPDATE_VLAN_FILTERS));
    assert!(vmxnet3_is_set_cmd(VMXNET3_CMD_UPDATE_RSSIDT));
    assert!(vmxnet3_is_set_cmd(VMXNET3_CMD_UPDATE_IML));
    assert!(vmxnet3_is_set_cmd(VMXNET3_CMD_UPDATE_PMCFG));
    assert!(vmxnet3_is_set_cmd(VMXNET3_CMD_UPDATE_FEATURE));
    assert!(!vmxnet3_is_set_cmd(VMXNET3_CMD_GET_LINK));

    assert!(vmxnet3_is_get_cmd(VMXNET3_CMD_GET_STATS));
    assert!(vmxnet3_is_get_cmd(VMXNET3_CMD_GET_LINK));
    assert!(vmxnet3_is_get_cmd(VMXNET3_CMD_GET_PERM_MAC_LO));
    assert!(vmxnet3_is_get_cmd(VMXNET3_CMD_GET_PERM_MAC_HI));
    assert!(vmxnet3_is_get_cmd(VMXNET3_CMD_GET_DID_LO));
    assert!(vmxnet3_is_get_cmd(VMXNET3_CMD_GET_DID_HI));
    assert!(vmxnet3_is_get_cmd(VMXNET3_CMD_GET_DEV_EXTRA_INFO));
    assert!(vmxnet3_is_get_cmd(VMXNET3_CMD_GET_CONF_INTR));
}

#[test]
fn vmxnet3_tx_desc_gen_eop_cq_and_om_roundtrip() {
    let desc = vmxnet3_tx_desc_with_offload(
        0x4400_3000,
        1514,
        true,
        true,
        true,
        VMXNET3_TXD_OM_CSUM,
    );
    assert!(desc.gen());
    assert!(desc.eop());
    assert!(desc.cq());
    assert_eq!(desc.len(), 1514);
    assert_eq!(vmxnet3_tx_desc_om(&desc), VMXNET3_TXD_OM_CSUM);
    let raw = desc.encode();
    assert_eq!(raw.len(), Vmxnet3TxDescWire::SIZE);
    let dec = Vmxnet3TxDescWire::decode(&raw).expect("valid 16-byte TX desc");
    assert_eq!(dec, desc);
    assert_eq!(vmxnet3_tx_desc_om(&dec), VMXNET3_TXD_OM_CSUM);
    assert!(Vmxnet3TxDescWire::decode(&raw[..12]).is_none());
}
