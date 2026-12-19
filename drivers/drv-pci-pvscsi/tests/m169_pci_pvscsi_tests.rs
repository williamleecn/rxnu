//! Stage M169 (`v32.4.0`, Phase XXXIV) — `drv-pci-pvscsi` Integration Tests (Part 1: PCI Match
//! Rules, VT-d Domain `34`, `BAR0` `32 KiB` Register Map, `PVSCSICmdDescSetupRings`, Wire Codecs,
//! and Simulated SPC-3 `INQUIRY` DMA Round-Trip).

#![forbid(unsafe_code)]

use drv_pci_pvscsi::*;

#[test]
fn test_m169_01_exact_pci_match_rule_secondary_bus1_and_vtd_domain34_layout() {
    assert_eq!(PVSCSI_PCI_VENDOR_ID, 0x15AD);
    assert_eq!(PVSCSI_PCI_DEVICE_ID, 0x07C0);
    assert_eq!(PVSCSI_PCI_CLASS, 0x01);
    assert_eq!(PVSCSI_PCI_SUBCLASS, 0x00);
    assert_eq!(PVSCSI_PCI_PROG_IF, 0x00);

    assert_eq!(PCIE_ROOT_PORT_VENDOR_ID, 0x1B36);
    assert_eq!(PCIE_ROOT_PORT_DEVICE_ID, 0x000C);
    assert_eq!(PCIE_ROOT_PORT_DEFAULT_DEV, 0x1E);
    assert_eq!(PVSCSI_SECONDARY_BUS_DEFAULT, 1);

    assert_eq!(PVSCSI_PCI_MATCH_RULES.len(), 1);
    assert_eq!(PVSCSI_PCI_MATCH_RULES[0].vendor_id, Some(0x15AD));
    assert_eq!(PVSCSI_PCI_MATCH_RULES[0].device_id, Some(0x07C0));
    assert_eq!(PVSCSI_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(PVSCSI_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(PVSCSI_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_PVSCSI_DOMAIN_ID, 34);
    assert_eq!(PVSCSI_VTD_DOMAIN_ID, 34);
    assert_eq!(PVSCSI_DMA_IOVA_BASE, 0x4B00_0000);
    assert!(PVSCSI_DMA_IOVA_BASE < (1u64 << 32));
    assert_eq!(PVSCSI_DMA_IOVA_BASE & 0xFFF, 0);
    assert_eq!(PVSCSI_DMA_PAGE_BYTES, 4096);
    assert_eq!(PVSCSI_DMA_PAGES, 4);
    assert_eq!(PVSCSI_DMA_REGION_BYTES, 16384);

    assert_eq!(PVSCSI_RINGS_STATE_IOVA, 0x4B00_0000);
    assert_eq!(PVSCSI_REQ_RING_IOVA, 0x4B00_1000);
    assert_eq!(PVSCSI_CMP_RING_IOVA, 0x4B00_2000);
    assert_eq!(PVSCSI_DATA_BUF_IOVA, 0x4B00_3000);
    assert_eq!(PVSCSI_SENSE_BUF_IOVA, 0x4B00_3800);
    assert_eq!(PVSCSI_RINGS_STATE_PPN_DEFAULT, 0x4B000);
    assert_eq!(PVSCSI_REQ_RING_PPN_DEFAULT, 0x4B001);
    assert_eq!(PVSCSI_CMP_RING_PPN_DEFAULT, 0x4B002);
    assert_eq!(PVSCSI_DATA_BUF_PPN_DEFAULT, 0x4B003);

    assert_eq!(IOREG_PVSCSI_CLASS, "AppleVMwarePVSCSI");
    assert_eq!(IOREG_PVSCSI_DRIVER_NAME, "drv-pci-pvscsi");
    assert_eq!(
        IOREG_PVSCSI_BUNDLE_ID,
        "com.rxnu.driver.AppleVMwarePVSCSI"
    );
}

#[test]
fn test_m169_02_qemu_pvscsi_bar0_32k_register_map_and_setup_rings_132_words() {
    assert_eq!(PVSCSI_BAR0_MMIO_INDEX, 0);
    assert_eq!(PVSCSI_BAR0_MMIO_BYTES, 0x8000);
    assert_eq!(PVSCSI_MIN_MMIO_BYTES, 0x1000);

    assert_eq!(PVSCSI_REG_OFFSET_COMMAND, 0x0000);
    assert_eq!(PVSCSI_REG_OFFSET_COMMAND_DATA, 0x0004);
    assert_eq!(PVSCSI_REG_OFFSET_COMMAND_STATUS, 0x0008);
    assert_eq!(PVSCSI_REG_OFFSET_INTR_STATUS, 0x100C);
    assert_eq!(PVSCSI_REG_OFFSET_INTR_MASK, 0x2010);
    assert_eq!(PVSCSI_REG_OFFSET_KICK_NON_RW_IO, 0x3014);
    assert_eq!(PVSCSI_REG_OFFSET_DEBUG, 0x3018);
    assert_eq!(PVSCSI_REG_OFFSET_KICK_RW_IO, 0x4018);

    assert_eq!(PVSCSI_CMD_ADAPTER_RESET, 1);
    assert_eq!(PVSCSI_CMD_SETUP_RINGS, 3);
    assert_eq!(PVSCSI_CMD_SETUP_MSG_RING, 8);
    assert_eq!(PVSCSI_COMMAND_PROCESSING_SUCCEEDED, 0);
    assert_eq!(PVSCSI_COMMAND_PROCESSING_FAILED, u32::MAX);

    assert_eq!(PvscsiCmdDescSetupRingsWire::WORDS, 132);
    assert_eq!(PvscsiCmdDescSetupRingsWire::SIZE, 528);

    let setup = PvscsiCmdDescSetupRingsWire::from_single_page_ppns(
        0x0000_0001_0004_B000,
        0x0000_0002_0004_B001,
        0x0000_0003_0004_B002,
    );
    let words = setup.encode_words();
    assert_eq!(words.len(), 132);
    assert_eq!(words[0], 1);
    assert_eq!(words[1], 1);
    assert_eq!(words[2], 0x0004_B000);
    assert_eq!(words[3], 0x0000_0001);
    assert_eq!(words[4], 0x0004_B001);
    assert_eq!(words[5], 0x0000_0002);
    assert_eq!(words[68], 0x0004_B002);
    assert_eq!(words[69], 0x0000_0003);
    assert_eq!(PvscsiCmdDescSetupRingsWire::decode_words(&words), Some(setup));
    assert_eq!(PvscsiCmdDescSetupRingsWire::decode_words(&words[..131]), None);
}

#[test]
fn test_m169_03_rings_state_128b_req_desc_and_32b_cmp_desc_exact_byte_offsets() {
    assert_eq!(PVSCSI_REQ_RING_SLOTS, 32);
    assert_eq!(PVSCSI_CMP_RING_SLOTS, 128);
    assert_eq!(PvscsiRingsStateWire::SIZE, 24);
    assert_eq!(PvscsiRingReqDescWire::SIZE, 128);
    assert_eq!(PvscsiRingCmpDescWire::SIZE, 32);

    let rs = PvscsiRingsStateWire {
        req_prod_idx: 7,
        req_cons_idx: 6,
        req_num_entries_log2: 5,
        cmp_prod_idx: 6,
        cmp_cons_idx: 5,
        cmp_num_entries_log2: 7,
    };
    let rs_raw = rs.encode();
    assert_eq!(
        u32::from_le_bytes(rs_raw[PVSCSI_RINGS_STATE_REQ_PROD_IDX_OFF..4].try_into().unwrap()),
        7
    );
    assert_eq!(
        u32::from_le_bytes(rs_raw[PVSCSI_RINGS_STATE_REQ_CONS_IDX_OFF..8].try_into().unwrap()),
        6
    );
    assert_eq!(
        u32::from_le_bytes(rs_raw[PVSCSI_RINGS_STATE_REQ_NUM_LOG2_OFF..12].try_into().unwrap()),
        5
    );
    assert_eq!(
        u32::from_le_bytes(rs_raw[PVSCSI_RINGS_STATE_CMP_PROD_IDX_OFF..16].try_into().unwrap()),
        6
    );
    assert_eq!(
        u32::from_le_bytes(rs_raw[PVSCSI_RINGS_STATE_CMP_CONS_IDX_OFF..20].try_into().unwrap()),
        5
    );
    assert_eq!(
        u32::from_le_bytes(rs_raw[PVSCSI_RINGS_STATE_CMP_NUM_LOG2_OFF..24].try_into().unwrap()),
        7
    );
    assert_eq!(PvscsiRingsStateWire::decode(&rs_raw), Some(rs));
    assert_eq!(PvscsiRingsStateWire::decode(&rs_raw[..23]), None);

    let req = PvscsiRingReqDescWire::new_inquiry_6(
        0x5056_5343_0000_0001,
        PVSCSI_DATA_BUF_IOVA,
        PVSCSI_SENSE_BUF_IOVA,
        PVSCSI_SENSE_BUF_LEN,
        SCSI_OP_INQUIRY,
        2,
        36,
    );
    let raw_req = req.encode();
    assert_eq!(&raw_req[0..8], &0x5056_5343_0000_0001u64.to_le_bytes());
    assert_eq!(&raw_req[8..16], &0x4B00_3000u64.to_le_bytes());
    assert_eq!(&raw_req[16..24], &36u64.to_le_bytes());
    assert_eq!(&raw_req[24..32], &0x4B00_3800u64.to_le_bytes());
    assert_eq!(&raw_req[32..36], &96u32.to_le_bytes());
    assert_eq!(&raw_req[36..40], &0x04u32.to_le_bytes());
    assert_eq!(raw_req[40], 0x12);
    assert_eq!(raw_req[44], 36);
    assert_eq!(raw_req[56], 6);
    assert_eq!(&raw_req[57..65], &[0u8; 8]);
    assert_eq!(raw_req[65], 0x20);
    assert_eq!(raw_req[66], 0);
    assert_eq!(raw_req[67], 2);
    assert_eq!(raw_req[68], 0);
    assert_eq!(&raw_req[69..128], &[0u8; 59]);
    assert_eq!(PvscsiRingReqDescWire::decode(&raw_req), Some(req));
    assert_eq!(PvscsiRingReqDescWire::decode(&raw_req[..127]), None);

    let cmp = PvscsiRingCmpDescWire::new(0x5056_5343_0000_0001, 36, 0, BTSTAT_SUCCESS, 0);
    let raw_cmp = cmp.encode();
    assert_eq!(&raw_cmp[0..8], &0x5056_5343_0000_0001u64.to_le_bytes());
    assert_eq!(&raw_cmp[8..16], &36u64.to_le_bytes());
    assert_eq!(&raw_cmp[16..20], &0u32.to_le_bytes());
    assert_eq!(&raw_cmp[20..22], &0u16.to_le_bytes());
    assert_eq!(&raw_cmp[22..24], &0u16.to_le_bytes());
    assert_eq!(&raw_cmp[24..32], &0u64.to_le_bytes());
    assert_eq!(PvscsiRingCmpDescWire::decode(&raw_cmp), Some(cmp));
    assert_eq!(PvscsiRingCmpDescWire::decode(&raw_cmp[..31]), None);
}

#[test]
fn test_m169_04_simulated_32k_bar0_init_and_spc3_inquiry_dma_round_trip() {
    let ctrl = PciPvscsiController::from_simulated_for_test(1).unwrap();
    assert_eq!(ctrl.bdf().bus, 1);
    assert_eq!(ctrl.bdf().device, 0);
    assert_eq!(ctrl.bdf().function, 0);
    assert_eq!(ctrl.mapped_bar_index(), 0);
    assert_eq!(ctrl.bar0_len_bytes(), PVSCSI_BAR0_MMIO_BYTES);
    assert_eq!(ctrl.controller_info(), (1, 32, 128, 0x4B00_0000));
    assert!(!ctrl.is_vtd_iova_active());
    assert_eq!(ctrl.last_vtd_fsts(), 0);

    let setup = ctrl.last_setup_rings_desc();
    assert_eq!(setup.req_ring_num_pages, 1);
    assert_eq!(setup.cmp_ring_num_pages, 1);
    assert_eq!(setup.rings_state_ppn, 0x4B000);
    assert_eq!(setup.req_ring_ppns[0], 0x4B001);
    assert_eq!(setup.cmp_ring_ppns[0], 0x4B002);
    assert_eq!(
        ctrl.read_reg_u32(PVSCSI_REG_OFFSET_COMMAND),
        Ok(PVSCSI_CMD_SETUP_RINGS)
    );
    assert_eq!(
        ctrl.read_reg_u32(PVSCSI_REG_OFFSET_COMMAND_STATUS),
        Ok(PVSCSI_COMMAND_PROCESSING_SUCCEEDED)
    );

    let rs0 = ctrl.read_rings_state().unwrap();
    assert_eq!(
        rs0,
        PvscsiRingsStateWire {
            req_prod_idx: 0,
            req_cons_idx: 0,
            req_num_entries_log2: 5,
            cmp_prod_idx: 0,
            cmp_cons_idx: 0,
            cmp_num_entries_log2: 7,
        }
    );

    assert_eq!(
        ctrl.probe_inquiry_dma(SCSI_OP_INQUIRY, 0, 36),
        Ok((BTSTAT_SUCCESS as u32, 36))
    );

    let rs1 = ctrl.read_rings_state().unwrap();
    assert_eq!(rs1.req_prod_idx, 1);
    assert_eq!(rs1.req_cons_idx, 1);
    assert_eq!(rs1.cmp_prod_idx, 1);
    assert_eq!(rs1.cmp_cons_idx, 1);

    let req0 = ctrl.read_req_desc(0).unwrap();
    assert_eq!(req0.data_addr, PVSCSI_DATA_BUF_IOVA);
    assert_eq!(req0.sense_addr, PVSCSI_SENSE_BUF_IOVA);
    assert_eq!(req0.flags, PVSCSI_FLAG_CMD_DIR_TOHOST);
    assert_eq!(req0.cdb[0], SCSI_OP_INQUIRY);
    assert_eq!(req0.cdb[4], 36);
    assert_eq!(req0.cdb_len, 6);
    assert_eq!(req0.tag, MSG_SIMPLE_TAG);
    assert_eq!(req0.target, 0);

    let cmp0 = ctrl.read_cmp_desc(0).unwrap();
    assert_eq!(cmp0.context, req0.context);
    assert_eq!(cmp0.host_status, BTSTAT_SUCCESS);
    assert_eq!(cmp0.scsi_status, SCSI_STATUS_GOOD);

    let mut inq = [0u8; 36];
    assert_eq!(ctrl.read_inquiry_data(&mut inq), Ok(36));
    assert_eq!(&inq[8..16], b"RXNU    ");
    assert_eq!(&inq[16..32], b"VMWARE-PVSCSI   ");
    assert_eq!(&inq[32..36], b"2.5+");
}
