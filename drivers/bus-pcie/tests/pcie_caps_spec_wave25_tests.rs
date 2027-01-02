#![forbid(unsafe_code)]

//! Wave 25 Track 3 (Phase 149): PCI Local Bus 3.0 & PCIe Base 5.0 capability & header tests.

use bus_pcie::consts::*;

#[test]
fn pci_header_offsets_cmd_status_and_header_types_match_spec() {
    assert_eq!(PCI_CFG_VENDOR_ID, 0x00);
    assert_eq!(PCI_CFG_DEVICE_ID, 0x02);
    assert_eq!(PCI_CFG_COMMAND, 0x04);
    assert_eq!(PCI_CFG_STATUS, 0x06);
    assert_eq!(PCI_CFG_CAP_PTR, 0x34);
    assert_eq!(PCI_CFG_INTERRUPT_LINE, 0x3C);
    assert_eq!(PCI_CFG_BAR5, 0x24);
    assert_eq!(PCI_EXT_CFG_BASE, 0x100);
    assert_eq!(PCI_EXT_CFG_SIZE, 0x1000);

    assert_eq!(PCI_CMD_IO_SPACE, 1 << 0);
    assert_eq!(PCI_CMD_MEM_SPACE, 1 << 1);
    assert_eq!(PCI_CMD_BUS_MASTER, 1 << 2);
    assert_eq!(PCI_CMD_PARITY_ERR, 1 << 6);
    assert_eq!(PCI_CMD_SERR, 1 << 8);
    assert_eq!(PCI_CMD_INTX_DISABLE, 1 << 10);

    assert_eq!(PCI_STATUS_INTERRUPT, 1 << 3);
    assert_eq!(PCI_STATUS_CAP_LIST, 1 << 4);
    assert_eq!(PCI_STATUS_MASTER_DATA_PARITY, 1 << 8);
    assert_eq!(PCI_STATUS_SIG_TARGET_ABORT, 1 << 11);
    assert_eq!(PCI_STATUS_REC_TARGET_ABORT, 1 << 12);
    assert_eq!(PCI_STATUS_REC_MASTER_ABORT, 1 << 13);
    assert_eq!(PCI_STATUS_SIG_SYSTEM_ERR, 1 << 14);
    assert_eq!(PCI_STATUS_DETECTED_PARITY, 1 << 15);

    assert_eq!(PCI_HEADER_TYPE_NORMAL, 0x00);
    assert_eq!(PCI_HEADER_TYPE_BRIDGE, 0x01);
    assert_eq!(PCI_HEADER_TYPE_CARDBUS, 0x02);
    assert_eq!(PCI_HEADER_MULTI_FUNC, 0x80);
}

#[test]
fn pci_standard_capability_ids_cover_0x01_through_0x15() {
    let expected: &[(u8, u8)] = &[
        (PCI_CAP_ID_PM, 0x01),
        (PCI_CAP_ID_AGP, 0x02),
        (PCI_CAP_ID_VPD, 0x03),
        (PCI_CAP_ID_SLOTID, 0x04),
        (PCI_CAP_ID_MSI, 0x05),
        (PCI_CAP_ID_CHSWP, 0x06),
        (PCI_CAP_ID_PCIX, 0x07),
        (PCI_CAP_ID_HT, 0x08),
        (PCI_CAP_ID_VNDR, 0x09),
        (PCI_CAP_ID_DBG, 0x0A),
        (PCI_CAP_ID_CCRC, 0x0B),
        (PCI_CAP_ID_SHPC, 0x0C),
        (PCI_CAP_ID_SSVID, 0x0D),
        (PCI_CAP_ID_AGP3, 0x0E),
        (PCI_CAP_ID_SECDEV, 0x0F),
        (PCI_CAP_ID_EXP, 0x10),
        (PCI_CAP_ID_MSIX, 0x11),
        (PCI_CAP_ID_SATA, 0x12),
        (PCI_CAP_ID_AF, 0x13),
        (PCI_CAP_ID_EA, 0x14),
        (PCI_CAP_ID_FPB, 0x15),
    ];
    for &(actual, want) in expected {
        assert_eq!(actual, want);
    }
    assert_eq!(PCI_CAP_ID_VNDR, PCI_CAP_ID_VENDOR_VIRTIO);
}

#[test]
fn pcie_extended_capability_ids_match_pcie5_spec() {
    assert_eq!(PCIE_EXT_CAP_ID_ERR, 0x0001);
    assert_eq!(PCIE_EXT_CAP_ID_AER, 0x0001);
    assert_eq!(PCIE_EXT_CAP_ID_VC, 0x0002);
    assert_eq!(PCIE_EXT_CAP_ID_DSN, 0x0003);
    assert_eq!(PCIE_EXT_CAP_ID_PWR, 0x0004);
    assert_eq!(PCIE_EXT_CAP_ID_RCLD, 0x0005);
    assert_eq!(PCIE_EXT_CAP_ID_RCILC, 0x0006);
    assert_eq!(PCIE_EXT_CAP_ID_RCEC, 0x0007);
    assert_eq!(PCIE_EXT_CAP_ID_MFVC, 0x0008);
    assert_eq!(PCIE_EXT_CAP_ID_RCRB, 0x000A);
    assert_eq!(PCIE_EXT_CAP_ID_VNDR, 0x000B);
    assert_eq!(PCIE_EXT_CAP_ID_ACS, 0x000D);
    assert_eq!(PCIE_EXT_CAP_ID_ARI, 0x000E);
    assert_eq!(PCIE_EXT_CAP_ID_ATS, 0x000F);
    assert_eq!(PCIE_EXT_CAP_ID_SRIOV, 0x0010);
    assert_eq!(PCIE_EXT_CAP_ID_MRIOV, 0x0011);
    assert_eq!(PCIE_EXT_CAP_ID_MCAST, 0x0012);
    assert_eq!(PCIE_EXT_CAP_ID_PRI, 0x0013);
    assert_eq!(PCIE_EXT_CAP_ID_REBAR, 0x0015);
    assert_eq!(PCIE_EXT_CAP_ID_DPA, 0x0016);
    assert_eq!(PCIE_EXT_CAP_ID_TPH, 0x0017);
    assert_eq!(PCIE_EXT_CAP_ID_LTR, 0x0018);
    assert_eq!(PCIE_EXT_CAP_ID_SECPCI, 0x0019);
    assert_eq!(PCIE_EXT_CAP_ID_PMUX, 0x001A);
    assert_eq!(PCIE_EXT_CAP_ID_PASID, 0x001B);
    assert_eq!(PCIE_EXT_CAP_ID_LNR, 0x001C);
    assert_eq!(PCIE_EXT_CAP_ID_DPC, 0x001D);
    assert_eq!(PCIE_EXT_CAP_ID_L1SS, 0x001E);
    assert_eq!(PCIE_EXT_CAP_ID_PTM, 0x001F);
    assert_eq!(PCIE_EXT_CAP_ID_DVSEC, 0x0023);
    assert_eq!(PCIE_EXT_CAP_ID_DOE, 0x002E);
}

#[test]
fn decode_pcie_ext_cap_header_rejects_sentinels_and_masks_next_offset() {
    assert_eq!(decode_pcie_ext_cap_header(0x0000_0000), None);
    assert_eq!(decode_pcie_ext_cap_header(0xFFFF_FFFF), None);

    // AER (0x0001), version 2, next offset 0x148 (with low 2 reserved bits set to 0b11)
    let raw = (0x14Bu32 << 20) | (2u32 << 16) | (PCIE_EXT_CAP_ID_AER as u32);
    assert_eq!(decode_pcie_ext_cap_header(raw), Some((0x0001, 2, 0x148)));

    // DOE (0x002E), version 1, end-of-list next offset 0x000
    let doe = (1u32 << 16) | (PCIE_EXT_CAP_ID_DOE as u32);
    assert_eq!(decode_pcie_ext_cap_header(doe), Some((0x002E, 1, 0x000)));
}

#[test]
fn decode_pcie_ext_cap_header_walks_multi_entry_chain() {
    let entries: &[(u16, u32)] = &[
        (0x100, (0x140u32 << 20) | (2u32 << 16) | (PCIE_EXT_CAP_ID_AER as u32)),
        (0x140, (0x180u32 << 20) | (1u32 << 16) | (PCIE_EXT_CAP_ID_SRIOV as u32)),
        (0x180, (0x000u32 << 20) | (1u32 << 16) | (PCIE_EXT_CAP_ID_L1SS as u32)),
    ];
    let mut off = 0x100u16;
    let mut seen = Vec::new();
    while off != 0 {
        let raw = entries.iter().find(|(o, _)| *o == off).unwrap().1;
        let (cap_id, _ver, next) = decode_pcie_ext_cap_header(raw).unwrap();
        seen.push(cap_id);
        off = next;
    }
    assert_eq!(
        seen,
        vec![PCIE_EXT_CAP_ID_AER, PCIE_EXT_CAP_ID_SRIOV, PCIE_EXT_CAP_ID_L1SS]
    );
}

#[test]
fn pci_class_base_name_covers_common_and_unknown_classes() {
    assert_eq!(pci_class_base_name(0x01), "Mass Storage Controller");
    assert_eq!(pci_class_base_name(0x02), "Network Controller");
    assert_eq!(pci_class_base_name(0x03), "Display Controller");
    assert_eq!(pci_class_base_name(0x06), "Bridge");
    assert_eq!(pci_class_base_name(0x0C), "Serial Bus Controller");
    assert_eq!(pci_class_base_name(0x40), "Co-Processor");
    assert_eq!(pci_class_base_name(0xFF), "Unassigned Class");
    assert_eq!(pci_class_base_name(0x7E), "Unknown");
}
