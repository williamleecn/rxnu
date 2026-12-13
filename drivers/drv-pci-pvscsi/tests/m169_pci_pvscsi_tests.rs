//! Stage M169 (`v32.4.0`, Phase XXXIV) — `drv-pci-pvscsi` Secondary PCIe `Bus 1` (`01:00.0`
//! behind `00:1e.0` `pcie-root-port` `1b36:000c`) VMware `PVSCSI` Paravirtual Multi-Ring SCSI
//! Controller (`15ad:07c0`, Class `0x0100`, Intel VT-d Domain `34`, `IOVA = 0x4B00_0000`, `BAR0`
//! `32 KiB` `0x8000` MMIO + `4096`-Byte Host Test `IoMem` Window Compatibility), `132`-Word
//! `PVSCSICmdDescSetupRings` 64-Bit PPN Setup, `PVSCSIRingsState` / `128B` `PVSCSIRingReqDesc` /
//! `32B` `PVSCSIRingCmpDesc` Wire Codecs, `probe_inquiry_dma` Multi-Ring Wraparound & Target
//! Selection Timeout, and `SeqLock<PvscsiTelemetry>` / `AppleVMwarePVSCSI` `IoRegistry` Suite.

#![forbid(unsafe_code)]

use drv_pci_pvscsi::*;
use rio_kit::ServiceInstance;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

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

    // Must bind ONLY exact vendor/device `15ad:07c0` (`pvscsi`), with no wildcard class fallback.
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

    // Verify every byte offset of `PVSCSIRingReqDesc` (`128` bytes).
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
    assert_eq!(&raw_req[36..40], &0x04u32.to_le_bytes()); // PVSCSI_FLAG_CMD_DIR_TOHOST = 1 << 2
    assert_eq!(raw_req[40], 0x12); // INQUIRY opcode
    assert_eq!(raw_req[44], 36); // alloc_len
    assert_eq!(raw_req[56], 6); // cdbLen = 6
    assert_eq!(&raw_req[57..65], &[0u8; 8]); // lun
    assert_eq!(raw_req[65], 0x20); // MSG_SIMPLE_TAG
    assert_eq!(raw_req[66], 0); // bus = 0
    assert_eq!(raw_req[67], 2); // target = 2
    assert_eq!(raw_req[68], 0); // vcpuHint = 0
    assert_eq!(&raw_req[69..128], &[0u8; 59]);
    assert_eq!(PvscsiRingReqDescWire::decode(&raw_req), Some(req));
    assert_eq!(PvscsiRingReqDescWire::decode(&raw_req[..127]), None);

    // Verify every byte offset of `PVSCSIRingCmpDesc` (`32` bytes).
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

    // Verify `SETUP_RINGS` programmed exact VT-d Domain 34 PPNs (`0x4B000`, `0x4B001`, `0x4B002`).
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

    // Submit SPC-3 `INQUIRY` (`0x12`) to target `0` with `alloc_len = 36`.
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

#[test]
fn test_m169_05_request_and_completion_ring_wraparound_and_target_seltimeo() {
    // Only target 0 (`0x0001`) has an attached `scsi-hd`; target 7 has no disk attached.
    let ctrl = PciPvscsiController::from_simulated_with_targets_for_test(1, 0x0001).unwrap();

    // Drive 35 probes across the 32-slot Request Ring to verify `reqProdIdx & 31` wraparound!
    for i in 0..35u32 {
        let alloc = if i % 2 == 0 { 36 } else { 96 };
        assert_eq!(
            ctrl.probe_inquiry_dma(SCSI_OP_INQUIRY, 0, alloc),
            Ok((BTSTAT_SUCCESS as u32, 36))
        );
    }

    let rs = ctrl.read_rings_state().unwrap();
    assert_eq!(rs.req_prod_idx, 35);
    assert_eq!(rs.req_cons_idx, 35);
    assert_eq!(rs.cmp_prod_idx, 35);
    assert_eq!(rs.cmp_cons_idx, 35);

    // Slot `34 & 31 == 2` holds probe #35 (`context = PVSCSI_REQ_CONTEXT_MAGIC | 35`).
    let wrapped_req = ctrl.read_req_desc(2).unwrap();
    assert_eq!(wrapped_req.context, PVSCSI_REQ_CONTEXT_MAGIC | 35);
    let cmp34 = ctrl.read_cmp_desc(34).unwrap();
    assert_eq!(cmp34.context, PVSCSI_REQ_CONTEXT_MAGIC | 35);

    // Probing unattached target 7 deterministically yields `BTSTAT_SELTIMEO` (`0x11`) & `0` bytes.
    assert_eq!(
        ctrl.probe_inquiry_dma(SCSI_OP_INQUIRY, 7, 36),
        Ok((BTSTAT_SELTIMEO as u32, 0))
    );
    assert_eq!(ctrl.telemetry_snapshot().inquiry_probes, 36);
    assert_eq!(
        ctrl.telemetry_snapshot().last_host_status,
        BTSTAT_SELTIMEO as u32
    );
    assert_eq!(ctrl.telemetry_snapshot().last_xfer_bytes, 0);
}

#[test]
fn test_m169_06_invalid_probe_arguments_and_register_bounds_guards() {
    let ctrl = PciPvscsiController::from_simulated_for_test(0).unwrap();
    // `pci_bus == 0` falls back cleanly to Secondary Bus `1` (`01:00.0`).
    assert_eq!(ctrl.pci_bus_number(), 1);
    let seq0 = ctrl.telemetry_sequence();

    // Invalid `cdb_opcode == 0`, `target_id >= 16`, `alloc_len == 0`, or `alloc_len > 4096`.
    assert_eq!(
        ctrl.probe_inquiry_dma(0, 0, 36),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.probe_inquiry_dma(SCSI_OP_INQUIRY, 16, 36),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.probe_inquiry_dma(SCSI_OP_INQUIRY, 0, 0),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.probe_inquiry_dma(SCSI_OP_INQUIRY, 0, 4097),
        Err(KernReturn::InvalidArgument)
    );

    // Rejected calls must never mutate ring state or `SeqLock` telemetry!
    assert_eq!(ctrl.telemetry_sequence(), seq0);
    assert_eq!(ctrl.telemetry_snapshot().inquiry_probes, 0);
    assert_eq!(ctrl.read_rings_state().unwrap().req_prod_idx, 0);

    // Full 4096-byte allocation (`senseLen = 0` so data never overlaps `0x4B00_3800`) succeeds.
    assert_eq!(
        ctrl.probe_inquiry_dma(SCSI_OP_INQUIRY, 0, 4096),
        Ok((BTSTAT_SUCCESS as u32, 36))
    );
    let full_req = ctrl.read_req_desc(0).unwrap();
    assert_eq!(full_req.data_len, 4096);
    assert_eq!(full_req.sense_addr, 0);
    assert_eq!(full_req.sense_len, 0);
    assert_eq!(full_req.cdb[4], 255);

    // Out-of-bounds ring & register indices return `InvalidArgument`.
    assert_eq!(
        ctrl.read_req_desc(PVSCSI_REQ_RING_SLOTS),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.read_cmp_desc(PVSCSI_CMP_RING_SLOTS),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(ctrl.read_reg_u32(0x0003), Err(KernReturn::InvalidArgument));
    assert_eq!(
        ctrl.read_reg_u32(PVSCSI_BAR0_MMIO_BYTES),
        Err(KernReturn::InvalidArgument)
    );
}

#[test]
fn test_m169_07_host_4kib_iomem_window_cap_compatibility() {
    // Verify `IoMem::alloc_ram_backed_test_window` rejects `> 4096` (`0x8000`) with `InvalidArgument`.
    assert_eq!(
        IoMem::alloc_ram_backed_test_window(PVSCSI_BAR0_MMIO_BYTES).err(),
        Some(HalError::InvalidArgument)
    );

    // Undersized `< 4096` window is rejected by `from_mmio_for_test` with `NotSupported`.
    if let Ok(tiny) = IoMem::alloc_ram_backed_test_window(0x0400) {
        assert_eq!(
            PciPvscsiController::from_mmio_for_test(tiny).err(),
            Some(KernReturn::NotSupported)
        );
    }

    // 4096-byte RAM-backed test window cleanly exercises `0x0000..0x000C` (`ADAPTER_RESET` +
    // `SETUP_RINGS` + `COMMAND_STATUS`) while guarding offsets `>= 0x1000` (`KICK_NON_RW_IO`)!
    match IoMem::alloc_ram_backed_test_window(4096) {
        Ok(bar0) => {
            let mmio_ctrl = PciPvscsiController::from_mmio_for_test(bar0).unwrap();
            assert_eq!(mmio_ctrl.bar0_len_bytes(), 4096);
            assert_eq!(
                mmio_ctrl.read_reg_u32(PVSCSI_REG_OFFSET_COMMAND),
                Ok(PVSCSI_CMD_SETUP_RINGS)
            );
            assert_eq!(
                mmio_ctrl.read_reg_u32(PVSCSI_REG_OFFSET_COMMAND_STATUS),
                Ok(PVSCSI_COMMAND_PROCESSING_SUCCEEDED)
            );
            assert_eq!(
                mmio_ctrl.read_reg_u32(PVSCSI_REG_OFFSET_KICK_NON_RW_IO),
                Ok(0)
            );
            assert_eq!(
                mmio_ctrl.probe_inquiry_dma(SCSI_OP_INQUIRY, 0, 24),
                Ok((BTSTAT_SUCCESS as u32, 24))
            );
            assert_eq!(mmio_ctrl.telemetry_snapshot().inquiry_probes, 1);
        }
        Err(err) => {
            assert_eq!(err, HalError::OutOfMemory);
        }
    }
}

#[test]
fn test_m169_08_seqlock_even_sequence_parity_and_apple_vmware_pvscsi_ioreg() {
    let sl = SeqLock::new(PvscsiTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    assert_eq!(sl.sequence() & 1, 0);

    let mut raw = sl.read();
    raw.online = true;
    raw.inquiry_probes = 1;
    raw.last_xfer_bytes = 36;
    sl.write(raw);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.sequence() & 1, 0);
    assert_eq!(sl.read(), raw);

    let ctrl = PciPvscsiController::from_simulated_for_test(1).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    assert_eq!(
        ctrl.probe_inquiry_dma(SCSI_OP_INQUIRY, 0, 36),
        Ok((BTSTAT_SUCCESS as u32, 36))
    );
    assert_eq!(ctrl.telemetry_sequence(), 2);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    assert_eq!(
        ctrl.probe_inquiry_dma(SCSI_OP_MODE_SENSE_6, 1, 18),
        Ok((BTSTAT_SUCCESS as u32, 18))
    );
    assert_eq!(ctrl.telemetry_sequence(), 4);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let snap = ctrl.telemetry_snapshot();
    assert!(snap.online);
    assert_eq!(snap.vtd_domain_id, 34);
    assert_eq!(snap.pci_bus, 1);
    assert_eq!(snap.req_ring_slots, 32);
    assert_eq!(snap.cmp_ring_slots, 128);
    assert_eq!(snap.iova_base, 0x4B00_0000);
    assert_eq!(snap.adapter_resets, 1);
    assert_eq!(snap.inquiry_probes, 2);
    assert_eq!(snap.last_host_status, 0);
    assert_eq!(snap.last_xfer_bytes, 18);

    let summary = ctrl.format_summary();
    assert!(summary.contains("online=1"));
    assert!(summary.contains("vtd_domain=34"));
    assert!(summary.contains("pci_bus=1"));
    assert!(summary.contains("iova_base=0x4b000000"));
    assert!(summary.contains("req_slots=32"));
    assert!(summary.contains("cmp_slots=128"));
    assert!(summary.contains("inquiry_probes=2"));
    assert!(summary.contains("seqlock_seq=4"));

    assert_eq!(ctrl.class_name(), "AppleVMwarePVSCSI");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string(IOREG_PVSCSI_BUNDLE_ID))
    );
    assert_eq!(
        props.get("IOClass"),
        Some(&OsValue::string("AppleVMwarePVSCSI"))
    );
    assert_eq!(
        props.get("Transport"),
        Some(&OsValue::string(IOREG_PVSCSI_TRANSPORT))
    );
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(34)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x4B00_0000)));
    assert_eq!(props.get("PciSecondaryBus"), Some(&OsValue::u64(1)));
    assert_eq!(props.get("ReqRingSlots"), Some(&OsValue::u64(32)));
    assert_eq!(props.get("CmpRingSlots"), Some(&OsValue::u64(128)));
    assert_eq!(props.get("InquiryProbes"), Some(&OsValue::u64(2)));
}
