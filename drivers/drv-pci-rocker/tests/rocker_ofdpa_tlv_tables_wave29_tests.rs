#![forbid(unsafe_code)]

use drv_pci_rocker::{
    ROCKER_CMD_GET_PORT_SETTINGS, ROCKER_CMD_OF_DPA_FLOW_ADD, ROCKER_CMD_OF_DPA_FLOW_DEL,
    ROCKER_CMD_OF_DPA_FLOW_GET_STATS, ROCKER_CMD_OF_DPA_FLOW_MOD, ROCKER_CMD_OF_DPA_GROUP_ADD,
    ROCKER_CMD_OF_DPA_GROUP_DEL, ROCKER_CMD_OF_DPA_GROUP_GET_STATS, ROCKER_CMD_OF_DPA_GROUP_MOD,
    ROCKER_CMD_SET_PORT_SETTINGS, ROCKER_MMIO_BOGUS_REG0, ROCKER_MMIO_BOGUS_REG3,
    ROCKER_MMIO_IRQ_MASK, ROCKER_MMIO_IRQ_STATUS, ROCKER_MMIO_PORT_PHYS_COUNT,
    ROCKER_MMIO_PORT_PHYS_ENABLE, ROCKER_MMIO_PORT_PHYS_LINK_STATUS, ROCKER_MMIO_SWITCH_ID,
    ROCKER_MMIO_TEST_DMA_ADDR, ROCKER_MMIO_TEST_DMA_CTRL, ROCKER_MMIO_TEST_DMA_SIZE,
    ROCKER_MMIO_TEST_REG, ROCKER_MMIO_TEST_REG64, ROCKER_OF_DPA_TABLE_ID_ACL_POLICY,
    ROCKER_OF_DPA_TABLE_ID_BRIDGING, ROCKER_OF_DPA_TABLE_ID_INGRESS_PORT,
    ROCKER_OF_DPA_TABLE_ID_MULTICAST_ROUTING, ROCKER_OF_DPA_TABLE_ID_TERMINATION_MAC,
    ROCKER_OF_DPA_TABLE_ID_UNICAST_ROUTING, ROCKER_OF_DPA_TABLE_ID_VLAN, RockerDescWire,
    RockerTlvHeaderWire,
};

#[test]
fn rocker_mmio_offsets_match_spec() {
    assert_eq!(ROCKER_MMIO_BOGUS_REG0, 0x0000);
    assert_eq!(ROCKER_MMIO_BOGUS_REG3, 0x000C);
    assert_eq!(ROCKER_MMIO_TEST_REG, 0x0010);
    assert_eq!(ROCKER_MMIO_TEST_REG64, 0x0018);
    assert_eq!(ROCKER_MMIO_TEST_DMA_ADDR, 0x0028);
    assert_eq!(ROCKER_MMIO_TEST_DMA_SIZE, 0x0030);
    assert_eq!(ROCKER_MMIO_TEST_DMA_CTRL, 0x0034);
    assert_eq!(ROCKER_MMIO_IRQ_STATUS, 0x0050);
    assert_eq!(ROCKER_MMIO_IRQ_MASK, 0x0054);
    assert_eq!(ROCKER_MMIO_PORT_PHYS_COUNT, 0x0304);
    assert_eq!(ROCKER_MMIO_PORT_PHYS_LINK_STATUS, 0x0310);
    assert_eq!(ROCKER_MMIO_PORT_PHYS_ENABLE, 0x0318);
    assert_eq!(ROCKER_MMIO_SWITCH_ID, 0x0320);
}

#[test]
fn rocker_ofdpa_tables_and_cmd_opcodes_match_spec() {
    assert_eq!(ROCKER_OF_DPA_TABLE_ID_INGRESS_PORT, 0);
    assert_eq!(ROCKER_OF_DPA_TABLE_ID_VLAN, 10);
    assert_eq!(ROCKER_OF_DPA_TABLE_ID_TERMINATION_MAC, 20);
    assert_eq!(ROCKER_OF_DPA_TABLE_ID_UNICAST_ROUTING, 30);
    assert_eq!(ROCKER_OF_DPA_TABLE_ID_MULTICAST_ROUTING, 40);
    assert_eq!(ROCKER_OF_DPA_TABLE_ID_BRIDGING, 50);
    assert_eq!(ROCKER_OF_DPA_TABLE_ID_ACL_POLICY, 60);

    assert_eq!(ROCKER_CMD_GET_PORT_SETTINGS, 1);
    assert_eq!(ROCKER_CMD_SET_PORT_SETTINGS, 2);
    assert_eq!(ROCKER_CMD_OF_DPA_FLOW_ADD, 7);
    assert_eq!(ROCKER_CMD_OF_DPA_FLOW_MOD, 8);
    assert_eq!(ROCKER_CMD_OF_DPA_FLOW_DEL, 9);
    assert_eq!(ROCKER_CMD_OF_DPA_FLOW_GET_STATS, 10);
    assert_eq!(ROCKER_CMD_OF_DPA_GROUP_ADD, 11);
    assert_eq!(ROCKER_CMD_OF_DPA_GROUP_MOD, 12);
    assert_eq!(ROCKER_CMD_OF_DPA_GROUP_DEL, 13);
    assert_eq!(ROCKER_CMD_OF_DPA_GROUP_GET_STATS, 14);
}

#[test]
fn rocker_tlv_header_and_desc_wire_roundtrip() {
    let hdr = RockerTlvHeaderWire::new(0x0000_0007, 13);
    let raw_hdr = hdr.encode();
    let dec_hdr = RockerTlvHeaderWire::decode(&raw_hdr).expect("decode 8B");
    assert_eq!(dec_hdr, hdr);
    assert_eq!(dec_hdr.aligned_total_len(), 24);
    assert!(RockerTlvHeaderWire::decode(&raw_hdr[..7]).is_none());

    let desc = RockerDescWire::new(0x4A00_2000, 0xCAFE_BABE, 256, 24);
    let raw_desc = desc.encode();
    let dec_desc = RockerDescWire::decode(&raw_desc).expect("decode 32B");
    assert_eq!(dec_desc, desc);
}
